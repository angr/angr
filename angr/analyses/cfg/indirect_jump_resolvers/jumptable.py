from __future__ import annotations

import contextlib
import enum
import functools
import logging
import re
import struct
from collections import OrderedDict, defaultdict
from typing import TYPE_CHECKING, Literal, cast

import pyvex
from archinfo.arch_arm import is_arm_arch
from cle.backends.region import Section

from angr import claripy
from angr import sim_options as o
from angr.analyses.propagator.top_checker_mixin import ClaripyDataVEXEngineMixin
from angr.annocfg import AnnotatedCFG
from angr.blade import Blade
from angr.claripy.annotation import UninitializedAnnotation
from angr.concretization_strategies import SimConcretizationStrategyAny
from angr.engines.light import RegisterOffset, SimEngineNostmtVEX, SpOffset
from angr.engines.vex.claripy import ccall
from angr.engines.vex.claripy.datalayer import value
from angr.errors import AngrError, SimError
from angr.exploration_techniques.explorer import Explorer
from angr.exploration_techniques.local_loop_seer import LocalLoopSeer
from angr.exploration_techniques.slicecutor import Slicecutor
from angr.knowledge_plugins.cfg import IndirectJump, IndirectJumpType
from angr.misc.ux import once
from angr.state_plugins.inspect import BP, BP_AFTER, BP_BEFORE
from angr.utils.constants import DEFAULT_STATEMENT

from .constant_value_manager import ConstantValueManager
from .resolver import IndirectJumpResolver

try:
    from angr.engines import pcode
except ImportError:
    pcode = None

if TYPE_CHECKING:
    from angr.block import Block
    from angr.knowledge_plugins import Function
    from angr.project import Project
    from angr.sim_state import SimState

l = logging.getLogger(name=__name__)


def has_niche_decoded_index(irsb: pyvex.IRSB) -> bool:
    """
    Check if the block computes ``idx = (x <s 0) ? x ^ SIGN_BIT : C``, which is how rustc decodes a niche-encoded
    enum discriminant (e.g., serde_json::Value) into a jump table index. ``x ^ SIGN_BIT`` is unbounded in the code;
    the compiler knows the valid niche values, so the table size must come from the data.
    """
    defs = {stmt.tmp: stmt.data for stmt in irsb.statements if isinstance(stmt, pyvex.IRStmt.WrTmp)}

    def resolve(expr):
        while isinstance(expr, pyvex.IRExpr.RdTmp) and expr.tmp in defs:
            expr = defs[expr.tmp]
        return expr

    def same_tmp(expr0, expr1) -> bool:
        # follow tmp-to-tmp copies only, so that both sides name the same value
        def base(expr):
            while (
                isinstance(expr, pyvex.IRExpr.RdTmp)
                and expr.tmp in defs
                and isinstance(defs[expr.tmp], pyvex.IRExpr.RdTmp)
            ):
                expr = defs[expr.tmp]
            return expr

        expr0, expr1 = base(expr0), base(expr1)
        return (
            isinstance(expr0, pyvex.IRExpr.RdTmp) and isinstance(expr1, pyvex.IRExpr.RdTmp) and expr0.tmp == expr1.tmp
        )

    def sign_test_operand(cond):
        # returns x for `x <s 0` or `(x >> (bits - 1)) to 1`
        cond = resolve(cond)
        if isinstance(cond, pyvex.IRExpr.Unop) and cond.op.endswith("to1"):
            inner = resolve(cond.args[0])
            if (
                isinstance(inner, pyvex.IRExpr.Binop)
                and (m := re.fullmatch(r"Iop_Shr(\d+)", inner.op)) is not None
                and isinstance(inner.args[1], pyvex.IRExpr.Const)
                and inner.args[1].con.value == int(m.group(1)) - 1
            ):
                return inner.args[0]
        if (
            isinstance(cond, pyvex.IRExpr.Binop)
            and cond.op.startswith("Iop_CmpLT")
            and cond.op.endswith("S")
            and isinstance(cond.args[1], pyvex.IRExpr.Const)
            and cond.args[1].con.value == 0
        ):
            return cond.args[0]
        return None

    for data in defs.values():
        if not isinstance(data, pyvex.IRExpr.ITE) or not isinstance(data.iffalse, pyvex.IRExpr.Const):
            continue
        x = sign_test_operand(data.cond)
        if x is None:
            continue
        iftrue = resolve(data.iftrue)
        if (
            isinstance(iftrue, pyvex.IRExpr.Binop)
            and iftrue.op.startswith("Iop_Xor")
            and any(same_tmp(x, arg) for arg in iftrue.args)
        ):
            return True
    return False


class NotAJumpTableNotification(AngrError):
    """
    Exception raised to indicate this is not (or does not appear to be) a jump table.
    """


class UninitReadMeta:
    """
    Uninitialized read remapping details.
    """

    uninit_read_base = 0xC000000


class AddressTransformationTypes(int, enum.Enum):
    """
    Address transformation operations.
    """

    Assignment = 0
    SignedExtension = 1
    UnsignedExtension = 2
    Truncation = 3
    Or1 = 4
    ShiftLeft = 5
    ShiftRight = 6
    Add = 7
    Load = 8


class AddressTransformation:
    """
    Describe and record an address transformation operation.
    """

    def __init__(self, op: AddressTransformationTypes, operands: list, first_load: bool = False):
        self.op = op
        self.operands = operands
        self.first_load = first_load

    def __repr__(self):
        return f"<Transformation: {self.op} {self.operands}>"


class AddressOperand:
    """
    The class for the singleton class AddressSingleton. It represents the address being transformed before using as an
    indirect jump target.
    """

    def __repr__(self):
        return "ADDR"


AddressSingleton = AddressOperand()


class Tmp:
    """
    For modeling Tmp variables.
    """

    def __init__(self, tmp_idx):
        self.tmp_idx = tmp_idx


class JumpTargetBaseAddr:
    """
    Model for jump targets and their data origin.
    """

    def __init__(
        self, stmt_loc, stmt: pyvex.stmt.IRStmt, tmp: int, base_addr: int | None = None, tmp_1: int | None = None
    ):
        self.stmt_loc = stmt_loc
        self.stmt = stmt
        self.tmp = tmp
        self.tmp_1 = tmp_1
        self.base_addr = base_addr

        assert base_addr is not None or tmp_1 is not None

    @property
    def base_addr_available(self):
        return self.base_addr is not None


#
# Jump table pre-check
#

_x86_ct = ccall.data["X86"]["CondTypes"]
_amd64_ct = ccall.data["AMD64"]["CondTypes"]
EXPECTED_COND_TYPES = {
    "X86": {
        _x86_ct["CondB"],
        _x86_ct["CondNB"],
        _x86_ct["CondBE"],
        _x86_ct["CondNBE"],
        _x86_ct["CondL"],
        _x86_ct["CondNL"],
        _x86_ct["CondLE"],
        _x86_ct["CondNLE"],
    },
    "AMD64": {
        _amd64_ct["CondB"],
        _amd64_ct["CondNB"],
        _amd64_ct["CondBE"],
        _amd64_ct["CondNBE"],
        _amd64_ct["CondL"],
        _amd64_ct["CondNL"],
        _amd64_ct["CondLE"],
        _amd64_ct["CondNLE"],
    },
    "ARM": {
        ccall.ARMCondHS,
        ccall.ARMCondLO,
        ccall.ARMCondHI,
        ccall.ARMCondLS,
        ccall.ARMCondGE,
        ccall.ARMCondLT,
        ccall.ARMCondGT,
        ccall.ARMCondLE,
    },
    "AARCH64": {
        ccall.ARM64CondCS,
        ccall.ARM64CondCC,
        ccall.ARM64CondHI,
        ccall.ARM64CondLS,
        ccall.ARM64CondGE,
        ccall.ARM64CondLT,
        ccall.ARM64CondGT,
        ccall.ARM64CondLE,
    },
}


class JumpTableProcessorState:
    """
    The state used in JumpTableProcessor.
    """

    __slots__ = (
        "_registers",
        "_stack",
        "_tmpvar_source",
        "arch",
        "bound_inputs",
        "bound_is_opaque",
        "is_jumptable",
        "load_sites",
        "mem_inputs",
        "reg_inputs",
        "regs_to_initialize",
        "stmts_to_instrument",
        "tmp_inputs",
    )

    def __init__(self, arch):
        self.arch = arch

        self._registers = {}
        self._stack = {}
        self._tmpvar_source = {}  # a mapping from temporary variables to their origins

        # the registers and memory locations that each value is computed from, transitively (see
        # JumpTableProcessor._memory_input for how a memory location is named)
        self.tmp_inputs: dict[int, frozenset] = {}
        self.reg_inputs: dict[int, frozenset] = {}
        self.mem_inputs: dict[tuple, frozenset] = {}
        self.load_sites: dict[tuple, set[tuple[int, int]]] = {}  # the statements that load each memory location

        self.is_jumptable: bool | None = None  # is the current slice representing a jump table?
        self.stmts_to_instrument = []  # Store/Put statements that we should instrument
        self.regs_to_initialize = []  # registers that we should initialize
        # the inputs of the values that comparisons bound. a bound whose inputs are unknown (a mask, or a comparison
        # of values we could not trace) sets bound_is_opaque instead, and is assumed to bound the jump table index.
        self.bound_inputs: set = set()
        self.bound_is_opaque = False


class RegOffsetAnnotation(claripy.Annotation):
    """
    Register Offset annotation.
    """

    __slots__ = ("reg_offset",)

    relocatable = False
    eliminatable = False

    def __init__(self, reg_offset: RegisterOffset):
        self.reg_offset = reg_offset


binop_handler = SimEngineNostmtVEX[JumpTableProcessorState, claripy.ast.BV, JumpTableProcessorState].binop_handler


class JumpTableProcessor(
    SimEngineNostmtVEX[JumpTableProcessorState, claripy.ast.BV, JumpTableProcessorState],
    ClaripyDataVEXEngineMixin[JumpTableProcessorState, claripy.ast.BV, JumpTableProcessorState, None],
):  # pylint:disable=abstract-method
    """
    Implements a simple and stupid data dependency tracking for stack and register variables.

    Also determines which statements to instrument during static execution of the slice later. For example, the
    following example is not uncommon in non-optimized binaries::

            mov  [rbp+var_54], 1
        loc_4051a6:
            cmp  [rbp+var_54], 6
            ja   loc_405412 (default)
        loc_4051b0:
            mov  eax, [rbp+var_54]
            mov  rax, qword [rax*8+0x223a01]
            jmp  rax

    We want to instrument the first instruction and replace the constant 1 with a symbolic variable, otherwise we will
    not be able to recover all jump targets later in block 0x4051b0.
    """

    def __init__(self, project, indirect_jump_node_pred_addrs: set[int], bp_sp_diff=0x100):
        super().__init__(project)
        self._bp_sp_diff = bp_sp_diff  # bp - sp
        self._tsrc: set[Literal["const"] | tuple[int, int]] = (
            set()
        )  # a scratch variable to store source information for values
        self._tin: set = set()  # a scratch variable to store the inputs of values
        self._indirect_jump_node_pred_addrs = indirect_jump_node_pred_addrs

        self._SPOFFSET_BASE = claripy.BVS("SpOffset", self.project.arch.bits, explicit_name=True)
        self._REGOFFSET_BASE: dict[int, claripy.ast.BV] = {}

    def _process_block_end(self, stmt_result, whitelist):
        return self.state

    @staticmethod
    def _is_spoffset(expr) -> bool:
        return "SpOffset" in expr.variables

    def _get_spoffset_expr(self, sp_offset: SpOffset) -> claripy.ast.BV:
        return self._SPOFFSET_BASE.annotate(RegOffsetAnnotation(sp_offset))

    def _within_last_two_insns(self, ins_addr: int) -> bool:
        if not self.block.instruction_addrs:
            return False
        if len(self.block.instruction_addrs) == 1:
            return ins_addr == self.block.instruction_addrs[0]
        if self.arch.branch_delay_slot:
            # The branch and its delay slot are the last two instructions
            return ins_addr in self.block.instruction_addrs[-4:]
        return ins_addr in self.block.instruction_addrs[-2:]

    @staticmethod
    def _extract_spoffset_from_expr(expr: claripy.ast.Base) -> RegisterOffset | None:
        if expr.op == "BVS":
            for anno in expr.annotations:
                if isinstance(anno, RegOffsetAnnotation):
                    return anno.reg_offset
        elif expr.op == "__add__":
            if len(expr.args) == 1:
                return JumpTableProcessor._extract_spoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
            if len(expr.args) == 2 and cast(claripy.ast.BV, expr.args[1]).op == "BVV":
                sp_offset = JumpTableProcessor._extract_spoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
                if sp_offset is not None:
                    delta = cast(claripy.ast.BV, expr.args[1]).concrete_value
                    sp_offset += delta
                    return sp_offset
        elif expr.op == "__sub__" and len(expr.args) == 2 and cast(claripy.ast.BV, expr.args[1]).op == "BVV":
            sp_offset = JumpTableProcessor._extract_spoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
            if sp_offset is not None:
                delta = cast(claripy.ast.BV, expr.args[1]).concrete_value
                sp_offset -= delta
                return sp_offset
        elif expr.op == "__and__" and len(expr.args) == 2 and cast(claripy.ast.BV, expr.args[1]).op == "BVV":
            # ignore all masking on SpOffsets
            return JumpTableProcessor._extract_spoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
        return None

    @staticmethod
    def _is_registeroffset(expr) -> bool:
        return "RegisterOffset" in expr.variables

    def _get_regoffset_expr(self, reg_offset: RegisterOffset, bits: int) -> claripy.ast.BV:
        if bits not in self._REGOFFSET_BASE:
            self._REGOFFSET_BASE[bits] = claripy.BVS("RegisterOffset", bits, explicit_name=True)
        return self._REGOFFSET_BASE[bits].annotate(RegOffsetAnnotation(reg_offset))

    @staticmethod
    def _extract_regoffset_from_expr(expr: claripy.ast.Base) -> RegisterOffset | None:
        if expr.op == "BVS":
            for anno in expr.annotations:
                if isinstance(anno, RegOffsetAnnotation):
                    return anno.reg_offset
        elif expr.op == "__add__":
            if len(expr.args) == 1:
                return JumpTableProcessor._extract_regoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
            if len(expr.args) == 2 and cast(claripy.ast.BV, expr.args[1]).op == "BVV":
                reg_offset = JumpTableProcessor._extract_regoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
                if reg_offset is not None:
                    delta = cast(claripy.ast.BV, expr.args[1]).concrete_value
                    reg_offset += delta
                    return reg_offset
        elif expr.op == "__sub__" and len(expr.args) == 2 and cast(claripy.ast.BV, expr.args[1]).op == "BVV":
            reg_offset = JumpTableProcessor._extract_regoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
            if reg_offset is not None:
                delta = cast(claripy.ast.BV, expr.args[1]).concrete_value
                reg_offset -= delta
                return reg_offset
        elif expr.op == "__and__" and len(expr.args) == 2 and cast(claripy.ast.BV, expr.args[1]).op == "BVV":
            # ignore all masking on SpOffsets
            return JumpTableProcessor._extract_spoffset_from_expr(cast(claripy.ast.BV, expr.args[0]))
        return None

    def _handle_stmt_WrTmp(self, stmt):
        self._tsrc = set()
        self._tin = set()

        self.tmps[stmt.tmp] = self._expr(stmt.data)
        if self._tsrc:
            self.state._tmpvar_source[stmt.tmp] = self._tsrc
        self.state.tmp_inputs[stmt.tmp] = frozenset(self._tin)

    def _handle_stmt_Put(self, stmt):
        self._tsrc = set()
        self._tin = set()
        offset = stmt.offset
        data = self._expr(stmt.data)
        r = (self._tsrc, data) if self._tsrc is not None else ((self.block.addr, self.stmt_idx), data)
        self.state._registers[offset] = r
        size = stmt.data.result_size(self.tyenv) // self.arch.byte_width
        reg = self._base_register(offset, size)
        if reg != offset or size < self.arch.bytes:
            # a write to part of a register keeps what the rest of it holds
            self.state.reg_inputs[reg] = self.state.reg_inputs.get(reg, frozenset()) | self._tin
        else:
            self.state.reg_inputs[reg] = frozenset(self._tin)

    def _handle_stmt_Store(self, stmt):
        self._tsrc = set()
        addr = self._expr(stmt.addr)
        self._tin = set()
        data = self._expr(stmt.data)

        if addr is None:
            return

        location = self._memory_input(addr)
        if location[0] != "load":
            self.state.mem_inputs[location] = frozenset(self._tin)

        if isinstance(addr, SpOffset):
            self.state._stack[addr.offset] = ((self.block.addr, self.stmt_idx), data)

    def _handle_expr_RdTmp(self, expr):
        try:
            v = self.tmps[expr.tmp]
        except KeyError:
            v = self._top(expr.result_size(self.tyenv))
        if expr.tmp in self.state._tmpvar_source:
            self._tsrc |= set(self.state._tmpvar_source[expr.tmp])
        self._tin |= self.state.tmp_inputs.get(expr.tmp, frozenset())
        return v

    def _handle_expr_Get(self, expr):
        if expr.offset == self.arch.bp_offset:
            v = self._get_spoffset_expr(SpOffset(self.arch.bits, self._bp_sp_diff))
        elif expr.offset == self.arch.sp_offset:
            v = self._get_spoffset_expr(SpOffset(self.arch.bits, 0))
        else:
            if expr.offset in self.state._registers:
                self._tsrc |= set(self.state._registers[expr.offset][0])
                v = self.state._registers[expr.offset][1]
            else:
                # the register does not exist
                # we initialize it here
                v = RegisterOffset(expr.result_size(self.tyenv), expr.offset, 0)
                v = self._get_regoffset_expr(v, expr.result_size(self.tyenv))
                src = (self.block.addr, self.stmt_idx)
                self._tsrc.add(src)
                self.state._registers[expr.offset] = ([src], v)
            reg = self._base_register(expr.offset, expr.result_size(self.tyenv) // self.arch.byte_width)
            self._tin |= self.state.reg_inputs.setdefault(reg, frozenset({("reg", reg)}))

        # make sure the size matches
        # note that this is sometimes incorrect. for example, we do not differentiate between reads at ah and al...
        # but it should be good enough for now (without switching state._registers to a real SimMemory, which will
        # surely slow down stuff quite a bit)
        if v is not None:
            bits = expr.result_size(self.tyenv)
            if v.size() > bits:
                v = v[bits - 1 : 0]
            elif v.size() < bits:
                v = claripy.ZeroExt(bits - v.size(), v)
        return v

    def _handle_function(self, expr):  # pylint:disable=unused-argument,no-self-use
        return None  # This analysis is not interprocedural

    def _handle_expr_Load(self, expr):
        addr = self._expr(expr.addr)
        size = expr.result_size(self.tyenv) // 8
        return self._do_load(addr, size)

    def _handle_stmt_LoadG(self, stmt: pyvex.stmt.LoadG):
        self._tsrc = set()
        self._tin = set()

        guard = self._expr(stmt.guard) != 0
        iftrue = self._do_load(self._expr(stmt.addr), stmt.addr.result_size(self.tyenv) // 8)
        iffalse = self._expr(stmt.alt)
        result = claripy.If(guard, iftrue, iffalse)
        self.tmps[stmt.dst] = result
        if self._tsrc:
            self.state._tmpvar_source[stmt.dst] = self._tsrc
        self.state.tmp_inputs[stmt.dst] = frozenset(self._tin)

    def _handle_expr_Const(self, expr):
        v = value(expr.con.type, expr.con.value)
        self._tsrc.add("const")
        if not isinstance(v, claripy.ast.BV):
            return self._top(expr.result_size(self.tyenv))
        return v

    @binop_handler
    def _handle_binop_And(self, expr):
        arg0 = self._expr(expr.args[0])
        # if (
        #     isinstance(arg0, claripy.ast.BV)
        #     and self._is_registeroffset(arg0)
        #     and isinstance(expr.args[1], pyvex.IRExpr.Const)
        # ):
        if isinstance(expr.args[1], pyvex.IRExpr.Const):
            mask_value = expr.args[1].con.value
            if mask_value in {1, 3, 7, 15, 31, 63, 127, 255}:
                # 1cbbf108f44c8f4babde546d26425ca5340dccf878d306b90eb0fbec2f83ab51:0x40bd1b
                self.state.is_jumptable = True
                self.state.bound_is_opaque = True
                return arg0 & mask_value
        return self._top(expr.result_size(self.tyenv))

    @binop_handler
    def _handle_binop_CmpLE(self, expr):
        return self._handle_Comparison(*expr.args)

    @binop_handler
    def _handle_binop_CmpGE(self, expr):
        return self._handle_Comparison(*expr.args)

    @binop_handler
    def _handle_binop_CmpLT(self, expr):
        return self._handle_Comparison(*expr.args)

    @binop_handler
    def _handle_binop_CmpGT(self, expr):
        return self._handle_Comparison(*expr.args)

    @binop_handler
    def _handle_binop_CmpEQ(self, expr):
        shr_args = self._match_shr_zero_bound_check(expr)
        if shr_args is not None:
            return self._handle_Comparison(*shr_args)
        return super()._handle_binop_CmpEQ(expr)

    @binop_handler
    def _handle_binop_CmpNE(self, expr):
        shr_args = self._match_shr_zero_bound_check(expr)
        if shr_args is not None:
            return self._handle_Comparison(*shr_args)
        return super()._handle_binop_CmpNE(expr)

    def _match_shr_zero_bound_check(self, expr) -> tuple[pyvex.IRExpr.IRExpr, pyvex.IRExpr.Const] | None:
        # libVEX 3.27+ spechelpers fold the unsigned bound check `x <=u 2**k-1` into `CmpEQ(Shr(x, k), 0)` (and its
        # negation into CmpNE). Recognize this form and return (x, k) so it can be treated as a comparison against
        # a constant bound.
        arg0, arg1 = expr.args
        if not (isinstance(arg1, pyvex.IRExpr.Const) and arg1.con.value == 0 and isinstance(arg0, pyvex.IRExpr.RdTmp)):
            return None
        for stmt in self.block.vex.statements:
            if isinstance(stmt, pyvex.IRStmt.WrTmp) and stmt.tmp == arg0.tmp:
                data = stmt.data
                if (
                    isinstance(data, pyvex.IRExpr.Binop)
                    and data.op in {"Iop_Shr8", "Iop_Shr16", "Iop_Shr32", "Iop_Shr64"}
                    and isinstance(data.args[1], pyvex.IRExpr.Const)
                    and data.args[1].con.value > 0
                ):
                    return data.args[0], data.args[1]
                return None
        return None

    def _handle_expr_CCall(self, expr):
        if isinstance(expr.args[0], pyvex.IRExpr.Const):
            cond_type_enum = expr.args[0].con.value

            if self.arch.name in {"X86", "AMD64", "AARCH64"}:
                if cond_type_enum in EXPECTED_COND_TYPES[self.arch.name]:
                    self._handle_Comparison(expr.args[2], expr.args[3])
            elif is_arm_arch(self.arch):
                if cond_type_enum in EXPECTED_COND_TYPES["ARM"]:
                    self._handle_Comparison(expr.args[2], expr.args[3])
            else:
                # other architectures
                l.warning("Please fill in EXPECTED_COND_TYPES for %s.", self.arch.name)
                self._handle_Comparison(expr.args[2], expr.args[3])

        return self._top(expr.result_size(self.tyenv))

    def _handle_expr_VECRET(self, expr):
        return self._top(expr.result_size(self.tyenv))

    def _handle_expr_GSPTR(self, expr):
        return self._top(expr.result_size(self.tyenv))

    def _handle_expr_GetI(self, expr):
        return self._top(expr.result_size(self.tyenv))

    def _handle_expr_ITE(self, expr):
        return self._top(expr.result_size(self.tyenv))

    def _handle_Comparison(self, arg0: pyvex.expr.IRExpr, arg1: pyvex.expr.IRExpr) -> claripy.ast.BV:
        if self.block.addr not in self._indirect_jump_node_pred_addrs:
            return self._top(1)

        # found the comparison
        arg0_src, arg1_src = None, None

        if isinstance(arg0, pyvex.IRExpr.RdTmp):
            if arg0.tmp in self.state._tmpvar_source:
                arg0_src = self.state._tmpvar_source[arg0.tmp]
                arg0_src = None if not arg0_src or len(arg0_src) > 1 else next(iter(arg0_src))
        elif isinstance(arg0, pyvex.IRExpr.Const):
            arg0_src = "const"
        if isinstance(arg1, pyvex.IRExpr.RdTmp):
            if arg1.tmp in self.state._tmpvar_source:
                arg1_src = self.state._tmpvar_source[arg1.tmp]
                arg1_src = None if not arg1_src or len(arg1_src) > 1 else next(iter(arg1_src))
        elif isinstance(arg1, pyvex.IRExpr.Const):
            arg1_src = "const"

        if arg0_src == "const" and arg1_src == "const":
            # comparison of two consts... there is nothing we can do
            if self._within_last_two_insns(self.ins_addr):  # noqa: SIM102
                # let's still try to do something - comparison against 0 is probably bad and indicates a `js`
                # instruction in x86
                if not (isinstance(arg0, pyvex.IRExpr.Const) and arg0.con.value == 0) and not (
                    isinstance(arg1, pyvex.IRExpr.Const) and arg1.con.value == 0
                ):
                    self.state.is_jumptable = True
                    self.state.bound_is_opaque = True
            return self._top(1)
        if arg0_src not in {"const", None} and arg1_src not in {"const", None}:
            # this is probably not a jump table
            return self._top(1)
        if arg1_src == "const":
            # make sure arg0_src is const
            arg0_src, arg1_src = arg1_src, arg0_src

        if self._within_last_two_insns(self.ins_addr):
            self.state.is_jumptable = True
            bound_inputs = self._inputs_of(arg0) | self._inputs_of(arg1)
            if bound_inputs:
                self.state.bound_inputs |= bound_inputs
            else:
                self.state.bound_is_opaque = True

        if arg0_src != "const":
            # we failed during dependency tracking so arg0_src couldn't be determined
            # but we will still try to resolve it as a jump table as a fall back
            return self._top(1)

        if isinstance(arg1_src, tuple):
            arg1_src_stmt = self.project.factory.block(arg1_src[0], cross_insn_opt=True).vex.statements[arg1_src[1]]
            if isinstance(arg1_src_stmt, pyvex.IRStmt.Store):
                # Storing a constant/variable in memory
                # We will need to overwrite it when executing the slice to guarantee the full recovery of jump table
                # targets.
                #
                # Here is an example:
                #     mov  [rbp+var_54], 1
                # loc_4051a6:
                #     cmp  [rbp+var_54], 6
                #     ja   loc_405412 (default)
                #
                # Instead of writing 1 to [rbp+var_54], we want to write a symbolic variable there instead. Otherwise
                # we will only recover the second jump target instead of all 7 targets.
                self.state.stmts_to_instrument.append(("mem_write", *arg1_src))
            elif isinstance(arg1_src_stmt, pyvex.IRStmt.WrTmp) and isinstance(arg1_src_stmt.data, pyvex.IRExpr.Load):
                # Loading a constant/variable from memory (and later the value is stored in a register)
                # Same as above, we will need to overwrite it when executing the slice to guarantee the full recovery
                # of jump table targets.
                #
                # Here is an example:
                #     mov eax, [0x625a3c]
                #     cmp eax, 0x4
                #     ja  0x40899d  (default)
                # loc_408899:
                #     mov eax, eax
                #     mov rax, qword [rax*8+0x220741]
                #     jmp rax
                #
                self.state.stmts_to_instrument.append(("mem_read", *arg1_src))
            elif isinstance(arg1_src_stmt, pyvex.IRStmt.Put):
                # Storing a constant/variable in register
                # Same as above...
                #
                # Here is an example:
                #     movzx eax, byte ptr [rax+12h]
                #     movzx eax, al
                #     cmp   eax, 0xe
                #     ja    0x405b9f (default)
                # loc_405b34:
                #     mov   eax, eax
                #     mov   rax, qword [rax*8+0x2231ae]
                #
                self.state.stmts_to_instrument.append(("reg_write", *arg1_src))

        return self._top(1)

    def _base_register(self, offset: int, size: int) -> int:
        base = self.arch.get_base_register(offset, size)
        return offset if base is None else base[0]

    def _inputs_of(self, expr: pyvex.IRExpr.IRExpr) -> frozenset:
        if isinstance(expr, pyvex.IRExpr.RdTmp):
            return self.state.tmp_inputs.get(expr.tmp, frozenset())
        return frozenset()

    def _memory_input(self, addr: claripy.ast.BV) -> tuple:
        """
        Name the memory location at an abstract address, so that two accesses to the same stack slot, the same offset
        from the same incoming register, or the same constant address are recognized as one input. Any other address
        is named by the statement that accesses it.
        """

        if addr.op == "BVV":
            return "mem", addr.concrete_value
        if self._is_spoffset(addr):
            sp_offset = self._extract_spoffset_from_expr(addr)
            if sp_offset is not None:
                return "stack", sp_offset.offset
        elif self._is_registeroffset(addr):
            reg_offset = self._extract_regoffset_from_expr(addr)
            if reg_offset is not None:
                return "regmem", self._base_register(reg_offset.reg, reg_offset.bits // 8), reg_offset.offset
        return "load", (self.block.addr, self.stmt_idx)

    def _do_load(self, addr: claripy.ast.BV, size: int) -> claripy.ast.BV:
        src = (self.block.addr, self.stmt_idx)
        self._tsrc = {src}

        location = self._memory_input(addr)
        self._tin.add(location)
        self._tin |= self.state.mem_inputs.get(location, frozenset())
        self.state.load_sites.setdefault(location, set()).add(src)

        if self._is_spoffset(addr):
            spoffset = self._extract_spoffset_from_expr(addr)
            if spoffset is not None and spoffset.offset in self.state._stack:
                self._tsrc = {self.state._stack[spoffset.offset][0]}
                return self.state._stack[spoffset.offset][1]
        elif self._is_registeroffset(addr):
            # Load data from a register, but this register hasn't been initialized at this point
            # We will need to initialize this register during slice execution later

            # Try to get where this register is first accessed
            reg_offset = self._extract_regoffset_from_expr(addr)
            if reg_offset is not None and reg_offset.reg in self.state._registers:
                try:
                    source = next(iter(src for src in self.state._registers[reg_offset.reg][0] if src != "const"))
                    assert isinstance(source, tuple)
                    self.state.regs_to_initialize.append((*source, reg_offset.reg, reg_offset.bits))
                except StopIteration:
                    # we don't need to initialize this register
                    # it might be caused by an incorrect analysis result
                    # e.g.  PN-337140.bin 11e918  r0 comes from r4, r4 comes from r0@11e8c0, and r0@11e8c0 comes from
                    # function call sub_375c04. Since we do not analyze sub_375c04, we treat r0@11e918 as a constant 0.
                    pass

        return self._top(size)


#
# State hooks
#


class StoreHook:
    """
    Hook for memory stores.
    """

    @staticmethod
    def hook(state):
        write_length = state.inspect.attrs.mem_write_length
        if write_length is None:
            write_length = len(state.inspect.attrs.mem_write_expr)
        else:
            write_length = write_length * state.arch.byte_width
        state.inspect.attrs.mem_write_expr = claripy.BVS("instrumented_store", write_length)


class LoadHook:
    """
    Hook for memory loads.
    """

    def __init__(self):
        self._var = None

    def hook_before(self, state):
        addr = state.inspect.attrs.mem_read_address
        size = state.solver.eval(state.inspect.attrs.mem_read_length)
        self._var = claripy.BVS("instrumented_load", size * 8)
        state.memory.store(addr, self._var, endness=state.arch.memory_endness)

    def hook_after(self, state):
        state.inspect.attrs.mem_read_expr = self._var


class PutHook:
    """
    Hook for register writes.
    """

    @staticmethod
    def hook(state):
        state.inspect.attrs.reg_write_expr = claripy.BVS(
            "instrumented_put", state.solver.eval(state.inspect.attrs.reg_write_length) * 8
        )


class ShrBoundsConstraintHook:
    """
    Hook for rewriting folded bound-check constraints.

    libVEX 3.27+ spechelpers fold the unsigned bound check `x <=u 2**k-1` into `Shr(x, k) == 0`. The VSA constraint
    handler keys its replacement on the LShR expression instead of x itself, so the bound never narrows x (and thus
    the jump table address) during slice execution. Rewrite such constraints into the canonical ULE/UGT form.
    """

    @staticmethod
    def hook(state):
        constraints = state.inspect.attrs.added_constraints
        if constraints:
            rewritten = [ShrBoundsConstraintHook._rewrite(c) for c in constraints]
            if any(r is not c for c, r in zip(constraints, rewritten)):
                state.inspect.attrs.added_constraints = tuple(rewritten)

    @staticmethod
    def _rewrite(cons):
        if cons.op == "Not":
            r = ShrBoundsConstraintHook._rewrite_cmp(cons.args[0], invert=True)
        else:
            r = ShrBoundsConstraintHook._rewrite_cmp(cons, invert=False)
        return r if r is not None else cons

    @staticmethod
    def _rewrite_cmp(cons, invert: bool):
        if cons.op not in {"__eq__", "__ne__"}:
            return None
        arg0, arg1 = cons.args
        if arg1.op == "LShR":
            arg0, arg1 = arg1, arg0
        if not (arg0.op == "LShR" and arg1.op == "BVV" and arg1.args[0] == 0):
            return None
        value_expr, shift = arg0.args
        if shift.op != "BVV" or not 0 < shift.args[0] < value_expr.size():
            return None
        bound = (1 << shift.args[0]) - 1
        is_le = (cons.op == "__eq__") ^ invert
        return claripy.ULE(value_expr, bound) if is_le else claripy.UGT(value_expr, bound)


class BitCountHook:
    """
    Hook for tmp writes of trailing-zero counts and leading-zero counts.

    angr lowers CtzNat and ClzNat to a chain of conditions over every bit of the operand, so the VSA result of `bsf`
    on a nonzero 16-bit mask is [0, 64]. This hook only counts the bits below the maximum value of the operand, so
    that the count of a nonzero 16-bit mask is at most 15.

    `bsf r, r` and `bsr r, r` are lifted to `ITE(x != 0, count(x), x)`, and VSA joins both arms. This hook uses 0 as
    the result of a zero operand, so that the result is not the range of the operand.
    """

    CTZ = frozenset({"Iop_CtzNat32", "Iop_CtzNat64"})
    CLZ = frozenset({"Iop_ClzNat32", "Iop_ClzNat64"})
    CMP_NE = frozenset(
        {"Iop_CmpNE32", "Iop_CmpNE64", "Iop_ExpCmpNE32", "Iop_ExpCmpNE64", "Iop_CasCmpNE32", "Iop_CasCmpNE64"}
    )
    # The key in `state.globals` for the width of a bit count whose operand is not bounded in the slice
    UNBOUNDED_COUNT_WIDTH = "jumptable_unbounded_count_width"

    def __init__(self, b: Blade):
        # A dict of (block address, tmp) -> (is ctz, operand tmp) for the bit counts in the slice
        self.counts: dict[tuple[int, int], tuple[bool, int]] = {}
        # A dict of (block address, tmp) -> (operand tmp, count tmp) for each `ITE(x != 0, count(x), x)` in the slice
        self.zero_arms: dict[tuple[int, int], tuple[int, int]] = {}
        for block_addr, stmt_idx in b.slice.nodes():
            if stmt_idx == DEFAULT_STATEMENT:
                continue
            stmts = b.get_block(block_addr).vex.statements
            stmt = stmts[stmt_idx]
            if not isinstance(stmt, pyvex.IRStmt.WrTmp):
                continue
            if (
                isinstance(stmt.data, pyvex.IRExpr.Unop)
                and stmt.data.op in self.CTZ | self.CLZ
                and isinstance(stmt.data.args[0], pyvex.IRExpr.RdTmp)
            ):
                self.counts[(block_addr, stmt.tmp)] = (stmt.data.op in self.CTZ, stmt.data.args[0].tmp)
            elif (
                isinstance(stmt.data, pyvex.IRExpr.ITE)
                and isinstance(stmt.data.cond, pyvex.IRExpr.RdTmp)
                and isinstance(stmt.data.iftrue, pyvex.IRExpr.RdTmp)
                and isinstance(stmt.data.iffalse, pyvex.IRExpr.RdTmp)
                and self._is_count_of(stmts[:stmt_idx], stmt.data.iftrue.tmp, stmt.data.iffalse.tmp)
                and self._is_nonzero_test_of(stmts[:stmt_idx], stmt.data.cond.tmp, stmt.data.iffalse.tmp)
            ):
                self.zero_arms[(block_addr, stmt.tmp)] = (stmt.data.iffalse.tmp, stmt.data.iftrue.tmp)

    @staticmethod
    def _definition(stmts, tmp: int):
        """
        Find the expression that a tmp is set to in `stmts`, following copies of tmps.
        """
        for stmt in reversed(stmts):
            if isinstance(stmt, pyvex.IRStmt.WrTmp) and stmt.tmp == tmp:
                if not isinstance(stmt.data, pyvex.IRExpr.RdTmp):
                    return stmt.data
                tmp = stmt.data.tmp
        return None

    def _is_count_of(self, stmts, tmp: int, operand: int) -> bool:
        data = self._definition(stmts, tmp)
        return (
            isinstance(data, pyvex.IRExpr.Unop)
            and data.op in self.CTZ | self.CLZ
            and isinstance(data.args[0], pyvex.IRExpr.RdTmp)
            and data.args[0].tmp == operand
        )

    def _is_nonzero_test_of(self, stmts, tmp: int, operand: int) -> bool:
        data = self._definition(stmts, tmp)
        return (
            isinstance(data, pyvex.IRExpr.Binop)
            and data.op in self.CMP_NE
            and isinstance(data.args[0], pyvex.IRExpr.RdTmp)
            and data.args[0].tmp == operand
            and isinstance(data.args[1], pyvex.IRExpr.Const)
            and data.args[1].con.value == 0
        )

    def hook(self, state):
        key = (state.scratch.bbl_addr, state.inspect.attrs.tmp_write_num)
        zero_arm = self.zero_arms.get(key)
        if zero_arm is not None:
            x = state.scratch.tmp_expr(zero_arm[0])
            y = state.scratch.tmp_expr(zero_arm[1])
            if y.op == "If" and y.args[0].op == "__eq__" and y.args[0].args[0].hash() == x.hash():
                # This hook wrote the count as `If(x == 0, width, count)`, and we take the arm of a nonzero operand
                y = y.args[2]
            state.inspect.attrs.tmp_write_expr = claripy.If(x == 0, claripy.BVV(0, x.size()), y)
            return
        count = self.counts.get(key)
        if count is None:
            return
        is_ctz, operand = count
        x = state.scratch.tmp_expr(operand)
        width = x.size()
        k = state.solver.max(x).bit_length()
        if k >= width:
            # The count is in [0, width], which only reflects the size of the register, so we record the width
            state.globals[self.UNBOUNDED_COUNT_WIDTH] = max(width, state.globals.get(self.UNBOUNDED_COUNT_WIDTH, 0))
            return
        if k == 0:
            return
        # A nonzero operand below 2**k has a set bit below bit k
        if is_ctz:
            r = claripy.BVV(k - 1, width)
            for bit in reversed(range(k - 1)):
                r = claripy.If(x[bit] == 1, claripy.BVV(bit, width), r)
        else:
            r = claripy.BVV(width - 1, width)
            for bit in range(1, k):
                r = claripy.If(x[bit] == 1, claripy.BVV(width - bit - 1, width), r)
        state.inspect.attrs.tmp_write_expr = claripy.If(x == 0, claripy.BVV(width, width), r)


class RegisterInitializerHook:
    """
    Hook for register init.
    """

    def __init__(self, reg_offset, reg_bits, initial_value):
        self.reg_offset = reg_offset
        self.reg_bits = reg_bits
        self.value = initial_value

    def hook(self, state):
        state.registers.store(self.reg_offset, claripy.BVV(self.value, self.reg_bits))


class WritableMemoryHook:
    """
    Hook for reads from and writes to writable memory regions.

    A read from a writable memory region returns an unconstrained value unless the slice has written to the address.
    A pointer-sized read from initialized data keeps its initial value when the initial value is an address inside a
    loaded object.
    """

    def __init__(self, project: Project, regions: list[tuple[int, int, bool]]):
        self.project = project
        self._regions = regions
        self._written_addrs: set[int] = set()

    def _in_regions(self, addr: int) -> bool:
        return any(start <= addr < start + size for start, size, _ in self._regions)

    def _holds_pointer(self, addr: int) -> bool:
        if not any(start <= addr < start + size and initialized for start, size, initialized in self._regions):
            return False
        try:
            value = self.project.loader.memory.unpack_word(addr)
        except KeyError:
            return False
        # a MIPS GOT entry may hold a page address that is not mapped, so we do not check the membership
        return self.project.loader.find_object_containing(value, membership_check=False) is not None

    def memory_read_hook(self, state):
        read_addr = state.inspect.attrs.mem_read_address
        read_length = state.inspect.attrs.mem_read_length

        if not isinstance(read_addr, int) and read_addr.symbolic:
            # don't touch it
            return

        concrete_read_addr = state.solver.eval(read_addr)
        concrete_read_length = state.solver.eval(read_length)

        if not self._in_regions(concrete_read_addr) or concrete_read_addr in self._written_addrs:
            return
        if concrete_read_length == self.project.arch.bytes and self._holds_pointer(concrete_read_addr):
            return

        for i in range(0, concrete_read_length, self.project.arch.bytes):
            state.memory.store(
                concrete_read_addr + i,
                state.solver.Unconstrained("unconstrained", self.project.arch.bits),
                endness=self.project.arch.memory_endness,
            )

    def memory_write_hook(self, state):
        write_addr = state.inspect.attrs.mem_write_address

        if not isinstance(write_addr, int) and write_addr.symbolic:
            return

        concrete_write_addr = state.solver.eval(write_addr)
        concrete_write_length = (
            state.solver.eval(state.inspect.attrs.mem_write_length)
            if state.inspect.attrs.mem_write_length is not None
            else len(state.inspect.attrs.mem_write_expr) // state.arch.byte_width
        )

        if not self._in_regions(concrete_write_addr):
            return

        if concrete_write_length > 1024:
            l.warning("Writing more 1024 bytes to a writable region, only considering the first 1024 bytes.")
            concrete_write_length = 1024

        self._written_addrs.update(range(concrete_write_addr, concrete_write_addr + concrete_write_length))


class MIPSGPHook:
    """
    Hooks all reads from and writes into the gp register for MIPS32 binaries.
    """

    def __init__(self, gp_offset: int, gp: int):
        self.gp_offset = gp_offset
        self.gp = gp

    def gp_register_read_hook(self, state):
        read_offset = state.inspect.attrs.reg_read_offset
        read_length = state.inspect.attrs.reg_read_length
        if state.solver.eval(read_offset) == self.gp_offset and read_length == 4:
            state.inspect.attrs.reg_read_expr = claripy.BVV(self.gp, size=32)

    def gp_register_write_hook(self, state):
        write_offset = state.inspect.attrs.reg_write_offset
        write_length = state.inspect.attrs.reg_write_length
        if state.solver.eval(write_offset) == self.gp_offset and write_length == 4:
            state.inspect.attrs.reg_write_expr = claripy.BVV(self.gp, size=32)


#
# Main class
#


class JumpTableResolver(IndirectJumpResolver):
    """
    A generic jump table resolver.

    This is a fast jump table resolution. For performance concerns, we made the following assumptions:
        - The final jump target comes from the memory.
        - The final jump target must be directly read out of the memory, without any further modification or altering.

    Progressively larger program slices will be analyzed to determine jump table location and size. If the size of the
    table cannot be determined, a *guess* will be made based on how many entries in the table *appear* valid.
    """

    def __init__(
        self,
        project,
        resolve_calls: bool = True,
        check_tables: bool | None = None,
    ):
        """
        :param resolve_calls:       Resolve indirect calls through call tables too.
        :param check_tables:        Check tables as the Rust resolver does: a table that runs past the next referenced
                                    data with a target that does not decode is cut at that data when every entry
                                    before it decodes and the bound is at most twice the kept entries, and rejected
                                    otherwise. Vtables are exempt. None: on in a CFGFast run where the Rust
                                    JumpTableResolver answers first, off otherwise.
        """
        super().__init__(project, timeless=False)

        self.resolve_calls = resolve_calls
        self.check_tables = check_tables
        # what a check_tables of None means in the current CFGFast run
        self.check_tables_in_run = False
        # (jump, table, entries, entry size, reason) of every table check_tables rejected
        self.rejected_tables: list[tuple[int, int, int, int, str]] = []
        # (jump, table, entries, entries kept, entry size) of every table check_tables truncated
        self.truncated_tables: list[tuple[int, int, int, int, int]] = []

        self._writable_regions: list[tuple[int, int, bool]] = []
        # the maximum number of resolved targets. Will be initialized from CFG.
        self._max_targets = 0

        # cached memory read addresses that are used to initialize uninitialized registers
        # should be cleared before every symbolic execution run on the slice
        self._cached_memread_addrs = {}

        # the address-independent part of the slice-execution start state; copied for every slice source
        self._blank_state_template: SimState | None = None

        # set when resolution was declined because the data references that bound an unbounded jump table are not
        # collected yet. the CFG re-runs these jumps once the rest of the analysis is exhausted.
        self.deferred = False

        # set when a table was rejected because none of its targets is executable; reported once per jump
        self._rejected_unmapped_table = False

        self._find_writable_regions()

    def filter(self, cfg, addr, func_addr, block, jumpkind):
        if pcode is not None and isinstance(block.vex, pcode.lifter.IRSB):  # type: ignore
            if once("pcode__indirect_jump_resolver"):
                l.warning("JumpTableResolver does not support P-Code IR yet; CFG may be incomplete.")
            return False

        if jumpkind == "Ijk_Boring":
            return True
        return bool(self.resolve_calls and jumpkind == "Ijk_Call")

    def resolve(self, cfg, addr, func_addr, block, jumpkind, func_graph_complete: bool = True, **kwargs):
        """
        Resolves jump tables.

        :param cfg: A CFG instance.
        :param int addr: IRSB address.
        :param int func_addr: The function address.
        :param pyvex.IRSB block: The IRSB.
        :return: A bool indicating whether the indirect jump is resolved successfully, and a list of resolved targets
        :rtype: tuple
        """

        self.deferred = False
        self._rejected_unmapped_table = False

        if not cfg.kb.functions.contains_addr(func_addr):
            # fix for angr issue #3768
            # the function must exist in the KB
            return False, None

        func: Function = cfg.kb.functions[func_addr]
        self._max_targets = cfg._indirect_jump_target_limit

        # this is an indirect call if (1) the instruction is a call, or (2) the instruction is a tail jump (we detect
        # sp moving up to approximate)
        potential_call_table = jumpkind == "Ijk_Call" or self._sp_moved_up(block) or len(func.block_addrs_set) <= 5
        # we only perform full-function propagation for jump tables or call tables in really small functions
        if not potential_call_table or len(func.block_addrs_set) <= 5:
            cv_manager = ConstantValueManager(self.project, cfg.kb, func, addr, fcp=cfg._ijr_fcp, cfg=cfg)
        else:
            cv_manager = None

        try:
            return self._resolve_with_slices(cfg, addr, func, cv_manager, potential_call_table, func_graph_complete)
        finally:
            if cv_manager is not None:
                cv_manager.release()

    def _resolve_with_slices(
        self,
        cfg,
        addr: int,
        func: Function,
        cv_manager: ConstantValueManager | None,
        potential_call_table: bool,
        func_graph_complete: bool,
    ):
        # blocks lifted for one slice are reused by the deeper slices and by the precheck
        block_cache: dict[int, Block] = {}

        # A bit mask in the block of the indirect jump also bounds the index, but the only predecessor may check the
        # index against a smaller bound. In this case, we include the predecessor first.
        # We do not do so on ARM, where the block of the indirect jump can check the index itself, e.g.,
        # `cmp r3, #5; addls pc, pc, r3, lsl #2`.
        check_pred_first = (
            func_graph_complete and not is_arm_arch(self.project.arch) and self._predecessor_may_check_index(func, addr)
        )
        for slice_steps in (2, 1, 3, 4) if check_pred_first else (1, 2, 3, 4):
            # Perform a backward slicing from the jump target
            # Important: Do not go across function call boundaries
            b = Blade(
                cfg.graph,
                addr,
                -1,
                cfg=cfg,
                project=self.project,
                ignore_sp=False,
                ignore_bp=False,
                max_level=slice_steps,
                base_state=self.base_state,
                stop_at_calls=True,
                cross_insn_opt=True,
                block_cache=block_cache,
            )

            l.debug("Try resolving %#x with a %d-level backward slice...", addr, slice_steps)
            r, targets = self._resolve(
                cfg, addr, func, b, cv_manager, potential_call_table=False, func_graph_complete=func_graph_complete
            )
            if r:
                return r, targets

        if potential_call_table:
            b = Blade(
                cfg.graph,
                addr,
                -1,
                cfg=cfg,
                project=self.project,
                ignore_sp=False,
                ignore_bp=False,
                max_level=1,
                base_state=self.base_state,
                stop_at_calls=True,
                cross_insn_opt=True,
                block_cache=block_cache,
            )
            r, targets = self._resolve(
                cfg, addr, func, b, cv_manager, potential_call_table=True, func_graph_complete=func_graph_complete
            )
            if r:
                return r, targets

        if self._rejected_unmapped_table:
            l.warning(
                "Jump table at %#x has no target in executable memory; treating the indirect jump as unresolved.", addr
            )
        return False, None

    #
    # Private methods
    #

    @staticmethod
    def _predecessor_may_check_index(func: Function, addr: int) -> bool:
        """
        Test if the block of an indirect jump has only one predecessor, and the predecessor also goes to another block.

        :param func:    The function that has the indirect jump.
        :param addr:    Address of the block where the indirect jump is.
        :return:        True if the predecessor may check the index of a jump table. False otherwise.
        """
        node = func.get_node(addr)
        if node is None or not func.has_node(node):
            return False
        preds = node.predecessors()
        return len(preds) == 1 and preds[0].addr != addr and len(preds[0].successors()) == 2

    def _resolve(
        self,
        cfg,
        addr: int,
        func: Function,
        b: Blade,
        cv_manager: ConstantValueManager | None,
        potential_call_table: bool = False,
        func_graph_complete: bool = True,
    ):
        """
        Internal method for resolving jump tables.

        :param cfg:       A CFG instance.
        :param addr:      Address of the block where the indirect jump is.
        :param func:      The Function instance.
        :param b:         The generated backward slice.
        :return:          A bool indicating whether the indirect jump is resolved successfully, and a list of
                          resolved targets.
        """

        project = self.project  # short-hand
        func_addr = func.addr
        is_arm = is_arm_arch(self.project.arch)

        stmt_loc = (addr, DEFAULT_STATEMENT)
        if stmt_loc not in b.slice:
            return False, None

        (
            load_stmt_loc,
            load_stmt,
            load_size,
            stmts_to_remove,
            stmts_adding_base_addr,
            transformations,
        ) = self._find_load_statement(b, stmt_loc)
        ite_stmt, ite_stmt_loc = None, None

        if load_stmt_loc is None:
            # the load statement is not found
            # maybe it's a typical ARM-style jump table like the following:
            #   SUB    R3, R5, #34
            #   CMP    R3, #28
            #   ADDLS  PC, PC, R3,LSL#2
            if is_arm:
                ite_stmt, ite_stmt_loc, stmts_to_remove = self._find_load_pc_ite_statement(b, stmt_loc)
            if ite_stmt is None:
                l.debug("Could not find load statement in this slice")
                return False, None

        # more sanity checks

        # for a typical jump table, the current block has only one predecessor, and the predecessor to the current
        # block has two successors. the predecessor can also be a loop that jumps to itself and to the current block,
        # like `sub rdx, 0x80; jae loop`
        # for a typical vtable call (or jump if at the end of a function), the block as two predecessors that form a
        # diamond shape
        curr_node = func.get_node(addr)
        if curr_node is None or not func.has_node(curr_node):
            l.debug("Could not find the node %#x in the function transition graph", addr)
            return False, None
        preds = curr_node.predecessors()
        pred_endaddrs = {pred.addr + pred.size for pred in preds}  # handle non-normalized CFGs
        # sometimes if the compiler (e.g., LLVM) can prove that the index must be in range, it will not generate any
        # predecessor block to check the range of the index varaible (common in Rust binaries). in this case, we rely
        # on the location of the next jump table offset to determine the size of the current jump table.
        # Rust also decodes niche-encoded enum discriminants into an index without any bounds check
        niche_index = (
            func_graph_complete
            and not is_arm
            and not potential_call_table
            and has_niche_decoded_index(b.get_block(addr).vex)
        )
        unbounded_jumptable = (
            func_graph_complete and not is_arm and not potential_call_table and (not pred_endaddrs or niche_index)
        )
        defer_unbounded_jumptable = cfg._defer_unbounded_jumptables and not cfg._unbounded_jumptable_final_pass
        if unbounded_jumptable and defer_unbounded_jumptable:
            # Sizing an unbounded table depends on the data references collected so far, and resolving it now would
            # bake in a size that is too large when a closer reference shows up later. Let the CFG come back to it
            # once everything else is exhausted.
            l.debug("Deferring unbounded jump table at %#x until data references are complete.", addr)
            self.deferred = True
            return False, None
        # Without the expected predecessor if-else shape, the indirect jump must bound the index (e.g.,
        # `setb al; jmp [eax*4+table]`). We check it with a block-local slice and only accept indirect
        # jumps with two targets.
        needs_block_local_bound = False
        needs_two_targets = False
        if func_graph_complete and not is_arm and not potential_call_table and pred_endaddrs and not niche_index:
            # on ARM you can do a single-block jump table...
            if len(pred_endaddrs) == 1:
                all_pred_succs = preds[0].successors()
                pred_succs = [succ for succ in all_pred_succs if succ.addr != preds[0].addr]
                if len(pred_succs) != 2 and not (len(pred_succs) == 1 and len(all_pred_succs) == 2):
                    l.debug("Expect two successors to the single predecessor, found %d.", len(pred_succs))
                    needs_block_local_bound = True
            elif len(pred_endaddrs) == 2 and len(preds) == 2 and all(p in func.graph for p in preds):
                pred_succs = set(
                    [succ for succ in func.graph.successors(preds[0]) if succ.addr != preds[0].addr]
                    + [succ for succ in func.graph.successors(preds[1]) if succ.addr != preds[1].addr]
                )
                is_diamond = False
                if len(pred_succs) == 2:
                    non_node_succ = next(iter(pred_succ for pred_succ in pred_succs if pred_succ is not curr_node))
                    while func.graph.out_degree[non_node_succ] == 1:
                        non_node_succ = next(iter(func.graph.successors(non_node_succ)))
                        if non_node_succ == curr_node:
                            is_diamond = True
                            break
                if not is_diamond:
                    l.debug("Expect a diamond shape.")
                    needs_block_local_bound = True
            else:
                l.debug("The predecessor-successor shape does not look like a jump table or a vtable jump/call.")
                needs_block_local_bound = True
        if needs_block_local_bound and b.max_level != 1:
            return False, None

        try:
            jump_target = self._try_resolve_single_constant_loads(load_stmt, cfg, addr)
        except NotAJumpTableNotification:
            return False, None
        if jump_target is not None:
            if self._is_target_valid(cfg, jump_target):
                ij = cfg.indirect_jumps.get(addr, None)
                if ij is not None:
                    ij.jumptable = False
                    ij.resolved_targets = {jump_target}
                return True, [jump_target]
            l.debug("Found single constant load, but it does not appear to be a valid target")
            return False, None

        # Well, we have a real jump table to resolve!

        # We get the sources first because a statement that only follows a removed statement is not a source
        sources = [n_ for n_ in b.slice.nodes() if b.slice.in_degree(n_) == 0]

        # skip all statements after the load statement
        # We want to leave the final loaded value as symbolic, so we can
        # get the full range of possibilities
        b.slice.remove_nodes_from(stmts_to_remove)

        # Create the annotated CFG; shared by the precheck and the slice execution below
        annotatedcfg = AnnotatedCFG(project, None, detect_loops=False)
        annotatedcfg.from_digraph(b.slice)

        stmts_to_instrument, regs_to_initialize = [], []
        try:
            stmts_to_instrument, regs_to_initialize, index_loads = self._jumptable_precheck(
                b, {pred.addr for pred in preds}, annotatedcfg, load_stmt, load_stmt_loc
            )
            l.debug(
                "jumptable_precheck provides stmts_to_instrument = %s, regs_to_initialize = %s",
                stmts_to_instrument,
                regs_to_initialize,
            )
            if (
                index_loads is not None
                and cfg.tag == "CFGFast"
                and cfg._collect_data_ref  # pylint:disable=protected-access
                and func_graph_complete
                and not is_arm
                and not potential_call_table
            ):
                # Nothing in the slice bounds the index, so size the table from the data. Without data references the
                # entry scan is the only bound, and it runs past the end of a table whose following bytes also decode
                # as jump targets, so the slice's own result is kept then.
                if defer_unbounded_jumptable:
                    l.debug(
                        "Deferring jump table at %#x with an unbounded index until data references are complete.", addr
                    )
                    self.deferred = True
                    return False, None
                l.debug("Indirect jump at %#x has no bounds check on its index; trying data-driven table sizing.", addr)
                unbounded_jumptable = True
                # the writable-memory hook already leaves most index loads unconstrained, but it covers only the main
                # object's writable sections and keeps a pointer-sized value that is an address, so make the index
                # symbolic wherever it is read from
                stmts_to_instrument = stmts_to_instrument + index_loads
        except NotAJumpTableNotification:
            if unbounded_jumptable:
                # no bounds check exists to find; keep going and size the table from data
                l.debug("Indirect jump at %#x has no bounds check; trying data-driven table sizing.", addr)
            elif not potential_call_table and not is_arm and not needs_block_local_bound:
                if not func_graph_complete or b.max_level != 1:
                    l.debug("Indirect jump at %#x does not look like a jump table. Skip.", addr)
                    return False, None
                # the predecessors do not check the index, so the block of the indirect jump must select between two
                # targets
                needs_block_local_bound = True
                needs_two_targets = True
            if (
                potential_call_table
                and transformations
                and next(iter(transformations.values())).op != AddressTransformationTypes.Load
            ):
                # targets of call tables must be directly loaded from memory
                l.debug("Indirect jump/call at %#x does not look like an indirect call from a call table. Skip", addr)
                return False, None

        # Debugging output
        if l.level == logging.DEBUG:
            self._dbg_repr_slice(b)

        sources = [n_ for n_ in sources if n_ in b.slice]
        bit_counts = BitCountHook(b)

        # pylint: disable=too-many-nested-blocks
        for block_addr, _ in sources:
            # Use slicecutor to execute each one, and get the address
            # We simply give up if any exception occurs on the way
            start_state = self._initial_state(block_addr, cfg, func_addr)

            # instrument specified store/put/load statements
            self._instrument_statements(start_state, stmts_to_instrument, regs_to_initialize)

            self._cached_memread_addrs.clear()
            init_registers_on_demand_bp = BP(when=BP_BEFORE, enabled=True, action=self._init_registers_on_demand)
            start_state.inspect.add_breakpoint("mem_read", init_registers_on_demand_bp)

            # rewrite folded bound-check constraints (Shr(x, k) == 0) into forms that VSA can narrow x with
            shr_bounds_bp = BP(when=BP_BEFORE, enabled=True, action=ShrBoundsConstraintHook.hook)
            start_state.inspect.add_breakpoint("constraints", shr_bounds_bp)
            if bit_counts.counts:
                # We only count the bits that the operands of Ctz and Clz can set
                bit_count_bp = BP(when=BP_BEFORE, enabled=True, action=bit_counts.hook)
                start_state.inspect.add_breakpoint("tmp_write", bit_count_bp)

            # constant value manager
            if cv_manager is not None:
                constant_value_reg_read_bp = BP(when=BP_AFTER, enabled=True, action=cv_manager.reg_read_callback)
                start_state.inspect.add_breakpoint("reg_read", constant_value_reg_read_bp)

            # use Any as the concretization strategy
            start_state.memory.read_strategies = [SimConcretizationStrategyAny()]
            start_state.memory.write_strategies = [SimConcretizationStrategyAny()]

            # Create the slicecutor
            simgr = self.project.factory.simulation_manager(start_state, resilience=True)
            slicecutor = Slicecutor(annotatedcfg, force_taking_exit=True)
            simgr.use_technique(slicecutor)
            simgr.use_technique(LocalLoopSeer(bound=1))
            if load_stmt is not None:
                assert load_stmt_loc is not None
                explorer = Explorer(find=load_stmt_loc[0])
            elif ite_stmt is not None:
                assert ite_stmt_loc is not None
                explorer = Explorer(find=ite_stmt_loc[0])
            else:
                raise TypeError("Unsupported type of jump table.")
            simgr.use_technique(explorer)

            # Run it!
            try:
                simgr.run()
            except KeyError as ex:
                # This is because the program slice is incomplete.
                # Blade will support more IRExprs and IRStmts in the future
                l.debug("KeyError occurred due to incomplete program slice.", exc_info=ex)
                continue

            # Get the jumping targets
            for r in simgr.found:
                jt2, jt2_addr, jt2_entrysize, jt2_size = None, None, None, None
                entries_guessed = False
                if load_stmt is not None:
                    ret = self._try_resolve_targets_load(
                        r,
                        addr,
                        cfg,
                        annotatedcfg,
                        load_stmt,
                        load_size,
                        stmts_adding_base_addr,
                        transformations,
                        potential_call_table,
                        unbounded_jumptable,
                        block_local_slice=b.max_level == 1,
                        last_slice=b.max_level == 4,
                    )
                    if ret is None:
                        # Try the next state
                        continue
                    (
                        jump_table,
                        jumptable_addr,
                        entry_size,
                        jumptable_size,
                        all_targets,
                        sort,
                        jt2,
                        jt2_addr,
                        jt2_entrysize,
                        jt2_size,
                        entries_guessed,
                    ) = ret
                    count_width = r.globals.get(BitCountHook.UNBOUNDED_COUNT_WIDTH, None)
                    if count_width is not None and len(all_targets) > count_width:
                        # Only the size of the register bounds this table, so we do not accept the table
                        l.debug(
                            "Jump table at %#x has %d targets and is only bounded by a bit count of a %d-bit "
                            "operand. Try the next state.",
                            addr,
                            len(all_targets),
                            count_width,
                        )
                        continue
                    if sort == "jumptable":
                        ij_type = IndirectJumpType.Jumptable_AddressLoadedFromMemory
                    elif sort == "vtable":
                        ij_type = IndirectJumpType.Vtable
                    else:
                        ij_type = IndirectJumpType.Unknown
                elif ite_stmt is not None:
                    ret = self._try_resolve_targets_ite(r, addr, cfg, annotatedcfg, ite_stmt)
                    if ret is None:
                        # Try the next state
                        continue
                    jumptable_addr = None
                    sort = None
                    jump_table, jumptable_size, entry_size = ret
                    all_targets = jump_table
                    ij_type = IndirectJumpType.Jumptable_AddressComputed
                else:
                    raise TypeError("Unsupported type of jump table.")

                assert ret is not None

                if needs_block_local_bound and len(set(all_targets)) > 2:
                    l.debug("Jump table at %#x is not bounded to two targets by its own block. Skip.", addr)
                    continue
                if needs_two_targets and len(set(all_targets)) != 2:
                    l.debug("Jump table at %#x does not select between two targets in its own block. Skip.", addr)
                    continue
                check_tables = self.check_tables_in_run if self.check_tables is None else self.check_tables
                if check_tables and load_stmt is not None and sort != "vtable" and jumptable_addr is not None:
                    checked = self._check_table(
                        cfg, jumptable_addr, entry_size, jump_table, all_targets if jt2 is None else None
                    )
                    if isinstance(checked, str):
                        l.debug(
                            "Jump table at %#x for %#x rejected: %s. Try the next state.", jumptable_addr, addr, checked
                        )
                        self.rejected_tables.append((addr, jumptable_addr, len(jump_table), entry_size, checked))
                        continue
                    if checked is not None:
                        self.truncated_tables.append((addr, jumptable_addr, len(jump_table), checked, entry_size))
                        jump_table = jump_table[:checked]
                        all_targets = all_targets[:checked]
                        jumptable_size = checked * entry_size

                # finally, we filter jump targets according to the alignment of the architecture
                if is_arm_arch(self.project.arch):
                    alignment = 4 if addr % 2 == 0 else 2
                else:
                    alignment = self.project.arch.instruction_alignment
                if alignment != 1:
                    if is_arm_arch(self.project.arch) and addr % 2 == 1:
                        # Special logic for handling THUMB addresses
                        all_targets = [t_ for t_ in all_targets if (t_ - 1) % alignment == 0]
                    else:
                        all_targets = [t_ for t_ in all_targets if t_ % alignment == 0]

                if not any(self._is_target_valid(cfg, t_) for t_ in all_targets):
                    # e.g., entries read from wrongly relocated memory; do not record a bogus table
                    l.debug("Jump table at %#x has no target in executable memory. Try the next state.", addr)
                    self._rejected_unmapped_table = True
                    if jumptable_addr is not None and cfg.tag == "CFGFast":
                        # the table location is still known; keep it from being scanned as code
                        cfg._seg_list.occupy(jumptable_addr, jumptable_size, "data")
                    continue

                l.info(
                    "Jump table at %#x has %d targets: %s (guessed: %s)",
                    addr,
                    len(all_targets),
                    ", ".join([hex(a) for a in all_targets]),
                    entries_guessed,
                )

                # write to the IndirectJump object in CFG
                ij: IndirectJump = cfg.indirect_jumps.get(addr, None)
                if ij is not None:
                    if len(all_targets) > 1:
                        # It can be considered a jump table only if there are more than one jump target
                        if ij_type in {
                            IndirectJumpType.Jumptable_AddressComputed,
                            IndirectJumpType.Jumptable_AddressLoadedFromMemory,
                        }:
                            ij.jumptable = True
                        else:
                            ij.jumptable = False
                        ij.add_jumptable(
                            jumptable_addr,
                            jumptable_size,
                            entry_size,
                            jump_table,
                            is_primary=True,
                            entries_guessed=entries_guessed,
                        )
                        ij.resolved_targets = set(jump_table)
                        ij.type = ij_type
                    else:
                        ij.jumptable = False
                        ij.resolved_targets = set(jump_table)
                    if jt2 is not None and jt2_addr is not None and jt2_size is not None and jt2_entrysize is not None:
                        ij.add_jumptable(jt2_addr, jt2_size, jt2_entrysize, jt2, is_primary=False)

                return True, all_targets

        l.info("Could not resolve indirect jump %#x in function %#x.", addr, func_addr)
        return False, None

    def _find_load_statement(
        self, b, stmt_loc: tuple[int, int]
    ) -> tuple[
        tuple[int, int] | None,
        pyvex.stmt.IRStmt | None,
        int | None,
        list[tuple[int, int]],
        list[JumpTargetBaseAddr],
        OrderedDict[tuple[int, int], AddressTransformation],
    ]:
        """
        Find the location of the final Load statement that loads indirect jump targets from the jump table.
        """

        # pylint:disable=no-else-continue

        # shorthand
        project = self.project

        # initialization
        load_stmt_loc, load_stmt, load_size = None, None, None
        stmts_to_remove = [stmt_loc]
        stmts_adding_base_addr: list[JumpTargetBaseAddr] = []
        # All temporary variables that hold indirect addresses loaded out of the memory
        # Obviously, load_stmt.tmp must be here
        # if there are additional data transferring statements between the Load statement and the base-address-adding
        # statement, all_addr_holders will have more than one temporary variables
        #
        # Here is an example:
        #
        # IRSB 0x4c64c4
        #  + 06 | t12 = LDle:I32(t7)
        #  + 07 | t11 = 32Sto64(t12)
        #  + 10 | t2 = Add64(0x0000000000571df0,t11)
        #
        # all_addr_holders will be {(0x4c64c4, 11): (AddressTransferringTypes.SignedExtension, 32, 64,),
        #           (0x4c64c4, 12); (AddressTransferringTypes.Assignment,),
        #           }
        transformations: dict[tuple[int, int], AddressTransformation] = OrderedDict()

        initial_block_addr = stmt_loc[0]
        all_load_stmts = sorted(self._all_qualified_load_stmts_in_slice(b, stmt_loc[0]))

        while True:
            preds = list(b.slice.predecessors(stmt_loc))
            if len(preds) != 1:
                break
            block_addr, stmt_idx = stmt_loc = preds[0]
            block = project.factory.block(block_addr, cross_insn_opt=True, backup_state=self.base_state).vex
            if stmt_idx == DEFAULT_STATEMENT:
                # it's the default exit. continue
                continue
            stmt = block.statements[stmt_idx]
            if isinstance(stmt, (pyvex.IRStmt.WrTmp, pyvex.IRStmt.Put)):
                if isinstance(stmt.data, (pyvex.IRExpr.Get, pyvex.IRExpr.RdTmp)):
                    # data transferring
                    stmts_to_remove.append(stmt_loc)
                    if isinstance(stmt, pyvex.IRStmt.WrTmp):
                        transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                            AddressTransformationTypes.Assignment, [stmt.tmp, AddressSingleton]
                        )
                    continue
                if isinstance(stmt.data, pyvex.IRExpr.ITE):
                    # data transferring
                    #   t16 = if (t43) ILGop_Ident32(LDle(t29)) else 0x0000c844
                    # > t44 = ITE(t43,t16,0x0000c844)
                    stmts_to_remove.append(stmt_loc)
                    if isinstance(stmt, pyvex.IRStmt.WrTmp):
                        transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                            AddressTransformationTypes.Assignment, [stmt.tmp, AddressSingleton]
                        )
                    continue
                if isinstance(stmt.data, pyvex.IRExpr.Unop):
                    if stmt.data.op == "Iop_32Sto64":
                        # data transferring with conversion
                        # t11 = 32Sto64(t12)
                        stmts_to_remove.append(stmt_loc)
                        if isinstance(stmt, pyvex.IRStmt.WrTmp):
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.SignedExtension, [32, 64, AddressSingleton]
                            )
                        continue
                    if stmt.data.op == "Iop_64to32":
                        # data transferring with conversion
                        # t24 = 64to32(t21)
                        stmts_to_remove.append(stmt_loc)
                        if isinstance(stmt, pyvex.IRStmt.WrTmp):
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.Truncation, [64, 32, AddressSingleton]
                            )
                        continue
                    if stmt.data.op == "Iop_32Uto64":
                        # data transferring with conversion
                        # t21 = 32Uto64(t22)
                        stmts_to_remove.append(stmt_loc)
                        if isinstance(stmt, pyvex.IRStmt.WrTmp):
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.UnsignedExtension, [32, 64, AddressSingleton]
                            )
                        continue
                    if stmt.data.op == "Iop_16Uto32":
                        # data transferring with conversion
                        stmts_to_remove.append(stmt_loc)
                        if isinstance(stmt, pyvex.IRStmt.WrTmp):
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.UnsignedExtension, [16, 32, AddressSingleton]
                            )
                        continue
                    if stmt.data.op == "Iop_8Uto32":
                        # data transferring with conversion
                        stmts_to_remove.append(stmt_loc)
                        if isinstance(stmt, pyvex.IRStmt.WrTmp):
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.UnsignedExtension, [8, 32, AddressSingleton]
                            )
                        continue
                    if stmt.data.op == "Iop_8Uto64":
                        stmts_to_remove.append(stmt_loc)
                        if isinstance(stmt, pyvex.IRStmt.WrTmp):
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.UnsignedExtension, [8, 64, AddressSingleton]
                            )
                        continue
                elif isinstance(stmt.data, pyvex.IRExpr.Binop):
                    if stmt.data.op.startswith("Iop_Add"):
                        # GitHub issue #1289, an S390X binary
                        # jump_label = &jump_table + *(jump_table[index])
                        #       IRSB 0x4007c0
                        #   00 | ------ IMark(0x4007c0, 4, 0) ------
                        # + 01 | t0 = GET:I32(212)
                        # + 02 | t1 = Add32(t0,0xffffffff)
                        #   03 | PUT(352) = 0x0000000000000003
                        #   04 | t13 = 32Sto64(t0)
                        #   05 | t6 = t13
                        #   06 | PUT(360) = t6
                        #   07 | PUT(368) = 0xffffffffffffffff
                        #   08 | PUT(376) = 0x0000000000000000
                        #   09 | PUT(212) = t1
                        #   10 | PUT(ia) = 0x00000000004007c4
                        #   11 | ------ IMark(0x4007c4, 6, 0) ------
                        # + 12 | t14 = 32Uto64(t1)
                        # + 13 | t8 = t14
                        # + 14 | t16 = CmpLE64U(t8,0x000000000000000b)
                        # + 15 | t15 = 1Uto32(t16)
                        # + 16 | t10 = t15
                        # + 17 | t11 = CmpNE32(t10,0x00000000)
                        # + 18 | if (t11) { PUT(offset=336) = 0x4007d4; Ijk_Boring }
                        #   Next: 0x4007ca
                        #
                        #       IRSB 0x4007d4
                        #   00 | ------ IMark(0x4007d4, 6, 0) ------
                        # + 01 | t8 = GET:I64(r2)
                        # + 02 | t7 = Shr64(t8,0x3d)
                        # + 03 | t9 = Shl64(t8,0x03)
                        # + 04 | t6 = Or64(t9,t7)
                        # + 05 | t11 = And64(t6,0x00000007fffffff8)
                        #   06 | ------ IMark(0x4007da, 6, 0) ------
                        #   07 | PUT(r1) = 0x0000000000400a50
                        #   08 | PUT(ia) = 0x00000000004007e0
                        #   09 | ------ IMark(0x4007e0, 6, 0) ------
                        # + 10 | t12 = Add64(0x0000000000400a50,t11)
                        # + 11 | t16 = LDbe:I64(t12)
                        #   12 | PUT(r2) = t16
                        #   13 | ------ IMark(0x4007e6, 4, 0) ------
                        # + 14 | t17 = Add64(0x0000000000400a50,t16)
                        # + Next: t17
                        #
                        # Special case: a base address is added to the loaded offset before jumping to it.
                        if isinstance(stmt.data.args[0], pyvex.IRExpr.Const) and isinstance(
                            stmt.data.args[1], pyvex.IRExpr.RdTmp
                        ):
                            assert isinstance(stmt, pyvex.stmt.WrTmp)
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.Add, [stmt.data.args[0].con.value, AddressSingleton]
                            )
                            # we no longer update stmts_adding_base_addr in this case because it's replaced by
                            # transformations
                            stmts_to_remove.append(stmt_loc)
                        elif isinstance(stmt.data.args[0], pyvex.IRExpr.RdTmp) and isinstance(
                            stmt.data.args[1], pyvex.IRExpr.Const
                        ):
                            assert isinstance(stmt, pyvex.stmt.WrTmp)
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.Add, [AddressSingleton, stmt.data.args[1].con.value]
                            )
                            # we no longer update stmts_adding_base_addr in this case because it's replaced by
                            # transformations
                            stmts_to_remove.append(stmt_loc)
                        elif isinstance(stmt.data.args[0], pyvex.IRExpr.RdTmp) and isinstance(
                            stmt.data.args[1], pyvex.IRExpr.RdTmp
                        ):
                            # one of the tmps must be holding a concrete value at this point. we will know this when
                            # we perform constant propagation before running JumpTableResolver. this can act as an
                            # indicator that we need to run constant propagation for this function.
                            # for now, we don't support it :)
                            # FIXME: Run constant propagation for the function when necessary. we can also remove
                            #  stmts_adding_base_addr and the surrounding logic then.
                            # transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                            #     AddressTransferringTypes.Add,
                            #     [Tmp(stmt.data.args[0].tmp), Tmp(stmt.data.args[1].tmp)],
                            # )
                            stmts_adding_base_addr.append(
                                JumpTargetBaseAddr(stmt_loc, stmt, stmt.data.args[0].tmp, tmp_1=stmt.data.args[1].tmp)
                            )
                            stmts_to_remove.append(stmt_loc)
                        else:
                            # not supported
                            pass
                        continue
                    if stmt.data.op.startswith("Iop_Or"):
                        # this is sometimes used in VEX statements in THUMB mode code to adjust the address to an odd
                        # number
                        # e.g.
                        #        IRSB 0x4b63
                        #    00 | ------ IMark(0x4b62, 4, 1) ------
                        #    01 | PUT(itstate) = 0x00000000
                        #  + 02 | t11 = GET:I32(r2)
                        #  + 03 | t10 = Shl32(t11,0x01)
                        #  + 04 | t9 = Add32(0x00004b66,t10)
                        #  + 05 | t8 = LDle:I16(t9)
                        #  + 06 | t7 = 16Uto32(t8)
                        #  + 07 | t14 = Shl32(t7,0x01)
                        #  + 08 | t13 = Add32(0x00004b66,t14)
                        #  + 09 | t12 = Or32(t13,0x00000001)
                        #  + Next: t12
                        if (
                            isinstance(stmt.data.args[0], pyvex.IRExpr.RdTmp)
                            and isinstance(stmt.data.args[1], pyvex.IRExpr.Const)
                            and stmt.data.args[1].con.value == 1
                        ):
                            assert isinstance(stmt, pyvex.stmt.WrTmp)
                            # great. here it is
                            stmts_to_remove.append(stmt_loc)
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.Or1, [AddressSingleton]
                            )
                            continue
                    elif stmt.data.op.startswith("Iop_Shl"):
                        # this is sometimes used when dealing with TBx instructions in ARM code.
                        # e.g.
                        #        IRSB 0x4b63
                        #    00 | ------ IMark(0x4b62, 4, 1) ------
                        #    01 | PUT(itstate) = 0x00000000
                        #  + 02 | t11 = GET:I32(r2)
                        #  + 03 | t10 = Shl32(t11,0x01)
                        #  + 04 | t9 = Add32(0x00004b66,t10)
                        #  + 05 | t8 = LDle:I16(t9)
                        #  + 06 | t7 = 16Uto32(t8)
                        #  + 07 | t14 = Shl32(t7,0x01)
                        #  + 08 | t13 = Add32(0x00004b66,t14)
                        #  + 09 | t12 = Or32(t13,0x00000001)
                        #  + Next: t12
                        if isinstance(stmt.data.args[0], pyvex.IRExpr.RdTmp) and isinstance(
                            stmt.data.args[1], pyvex.IRExpr.Const
                        ):
                            assert isinstance(stmt, pyvex.stmt.WrTmp)
                            # found it
                            stmts_to_remove.append(stmt_loc)
                            transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                                AddressTransformationTypes.ShiftLeft, [AddressSingleton, stmt.data.args[1].con.value]
                            )
                            continue
                        # AArch64
                        #
                        # LDRB            W0, [X20,W26,UXTW]
                        # ADR             X1, loc_11F85C
                        # ADD             X0, X1, W0,SXTB#2
                        # BR              X0
                        #
                        #        IRSB 0x51f84c
                        #  + 00 | ------ IMark(0x51f84c, 4, 0) ------
                        #  + 01 | t8 = GET:I64(x26)
                        #  + 02 | t7 = 64to32(t8)
                        #  + 03 | t6 = 32Uto64(t7)
                        #  + 04 | t9 = GET:I64(x20)
                        #  + 05 | t5 = Add64(t9,t6)
                        #  + 06 | t11 = LDle:I8(t5)
                        #  + 07 | t10 = 8Uto64(t11)
                        #  + 08 | ------ IMark(0x51f850, 4, 0) ------
                        #    09 | PUT(x1) = 0x000000000051f85c
                        #  + 10 | ------ IMark(0x51f854, 4, 0) ------
                        #  + 11 | t14 = Shl64(t10,0x38)
                        #  + 12 | t13 = Sar64(t14,0x38)
                        #  + 13 | t12 = Shl64(t13,0x02)
                        #  + 14 | t4 = Add64(0x000000000051f85c,t12)
                        #    15 | PUT(x0) = t4
                        #  + 16 | ------ IMark(0x51f858, 4, 0) ------
                        #  + Next: t4
                    elif (
                        stmt.data.op.startswith("Iop_Sar")
                        and isinstance(stmt.data.args[0], pyvex.IRExpr.RdTmp)
                        and isinstance(stmt.data.args[1], pyvex.IRExpr.Const)
                    ):
                        assert isinstance(stmt, pyvex.stmt.WrTmp)
                        # found it
                        stmts_to_remove.append(stmt_loc)
                        transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                            AddressTransformationTypes.ShiftRight, [AddressSingleton, stmt.data.args[1].con.value]
                        )
                        continue
                elif isinstance(stmt.data, pyvex.IRExpr.Load):
                    assert isinstance(stmt, pyvex.stmt.WrTmp)
                    # Got it!
                    load_stmt, load_stmt_loc, load_size = (
                        stmt,
                        stmt_loc,
                        block.tyenv.sizeof(stmt.tmp) // self.project.arch.byte_width,
                    )
                    stmts_to_remove.append(stmt_loc)
                    is_first_load_stmt = (
                        True if not all_load_stmts else (stmt_loc == (initial_block_addr, all_load_stmts[0]))
                    )
                    transformations[(stmt_loc[0], stmt.tmp)] = AddressTransformation(
                        AddressTransformationTypes.Load, [AddressSingleton, load_size], first_load=is_first_load_stmt
                    )
                    if not is_first_load_stmt:
                        # This is not the first load statement in the block. more to go
                        continue
            elif isinstance(stmt, pyvex.IRStmt.LoadG):
                # Got it!
                #
                # this is how an ARM jump table is translated to VEX
                # > t16 = if (t43) ILGop_Ident32(LDle(t29)) else 0x0000c844
                load_stmt, load_stmt_loc, load_size = (
                    stmt,
                    stmt_loc,
                    block.tyenv.sizeof(stmt.dst) // self.project.arch.byte_width,
                )
                stmts_to_remove.append(stmt_loc)
            elif isinstance(stmt, pyvex.IRStmt.IMark):
                continue

            break

        return load_stmt_loc, load_stmt, load_size, stmts_to_remove, stmts_adding_base_addr, transformations

    def _find_load_pc_ite_statement(self, b: Blade, stmt_loc: tuple[int, int]):
        """
        Find the location of the final ITE statement that loads indirect jump targets into a tmp.

        The slice looks like the following:

               IRSB 0x41d0fc
          00 | ------ IMark(0x41d0fc, 4, 0) ------
        + 01 | t0 = GET:I32(r5)
        + 02 | t2 = Sub32(t0,0x00000022)
          03 | PUT(r3) = t2
          04 | ------ IMark(0x41d100, 4, 0) ------
          05 | PUT(cc_op) = 0x00000002
          06 | PUT(cc_dep1) = t2
          07 | PUT(cc_dep2) = 0x0000001c
          08 | PUT(cc_ndep) = 0x00000000
          09 | ------ IMark(0x41d104, 4, 0) ------
        + 10 | t25 = CmpLE32U(t2,0x0000001c)
          11 | t24 = 1Uto32(t25)
        + 12 | t8 = Shl32(t2,0x02)
        + 13 | t10 = Add32(0x0041d10c,t8)
        + 14 | t26 = ITE(t25,t10,0x0041d104)    <---- this is the statement that we are looking for. Note that
                                                      0x0041d104 *must* be ignored since it is a side effect generated
                                                      by the VEX ARM lifter
          15 | PUT(pc) = t26
          16 | t21 = Xor32(t24,0x00000001)
          17 | t27 = 32to1(t21)
          18 | if (t27) { PUT(offset=68) = 0x41d108; Ijk_Boring }
        + Next: t26

        :param b:           The Blade instance, which comes with the slice.
        :param stmt_loc:    The location of the final statement.
        :return:
        """

        project = self.project
        ite_stmt, ite_stmt_loc = None, None
        stmts_to_remove = [stmt_loc]

        while True:
            preds = list(b.slice.predecessors(stmt_loc))
            if len(preds) != 1:
                break
            block_addr, stmt_idx = stmt_loc = preds[0]
            stmts_to_remove.append(stmt_loc)
            block = project.factory.block(block_addr, cross_insn_opt=True).vex
            if stmt_idx == DEFAULT_STATEMENT:
                # we should not reach the default exit (which belongs to a predecessor block)
                break
            if not isinstance(block.next, pyvex.IRExpr.RdTmp):
                # next must be an RdTmp
                break
            stmt = block.statements[stmt_idx]
            if isinstance(stmt, pyvex.IRStmt.WrTmp) and stmt.tmp == block.next.tmp:
                if isinstance(stmt.data, pyvex.IRExpr.ITE):
                    # yes!
                    ite_stmt, ite_stmt_loc = stmt, stmt_loc
                    break
                if self._is_const_plus_tmp(stmt.data):
                    # unconditional ADD PC, PC, Rn / ADD PC, Rm, Rn; keep the statement so its value can be read
                    stmts_to_remove.pop()
                    ite_stmt, ite_stmt_loc = stmt, stmt_loc
                    break

        return ite_stmt, ite_stmt_loc, stmts_to_remove

    @staticmethod
    def _is_const_plus_tmp(expr: pyvex.IRExpr.IRExpr) -> bool:
        return (
            isinstance(expr, pyvex.IRExpr.Binop)
            and expr.op.startswith("Iop_Add")
            and isinstance(expr.args[0], pyvex.IRExpr.Const)
            and isinstance(expr.args[1], pyvex.IRExpr.RdTmp)
        )

    def _jumptable_precheck(
        self,
        b,
        indirect_jump_node_pred_addrs,
        annotatedcfg: AnnotatedCFG,
        load_stmt: pyvex.IRStmt.IRStmt | None = None,
        load_stmt_loc: tuple[int, int] | None = None,
    ):
        """
        Perform a pre-check on the slice to determine whether it is a jump table or not. Please refer to the docstring
        of JumpTableProcessor for how precheck and statement instrumentation works. A NotAJumpTableNotification
        exception will be raised if the slice fails this precheck.

        A comparison in a predecessor only bounds the jump table if the address that the table is loaded from depends
        on the value it compares. When the address is known (load_stmt), the table index is loaded from memory, and
        every walk of the slice that finds a comparison finds one the address does not depend on, the slice has no
        bounds check on the index, and resolving it would read the table for every value the index can take. The
        loads that the index is read with are then returned, so that the caller can make the index symbolic and size
        the table some other way. A comparison whose relation to the address cannot be traced counts as a bound.

        :param b:               The statement slice generated by Blade.
        :param annotatedcfg:    The annotated CFG built from the slice.
        :param load_stmt:       The statement that loads from the jump table.
        :param load_stmt_loc:   The location of load_stmt.
        :return:                A list of statements to instrument, a list of registers to initialize, and either None
                                if the table index is bounded or a list of the index loads to instrument if it is not.
        :rtype:                 tuple
        """

        # pylint:disable=no-else-continue

        engine = JumpTableProcessor(self.project, indirect_jump_node_pred_addrs)

        table_addr_tmp = None
        if load_stmt is not None and load_stmt_loc is not None:
            table_addr = None
            if isinstance(load_stmt, pyvex.IRStmt.LoadG):
                table_addr = load_stmt.addr
            elif isinstance(load_stmt, pyvex.IRStmt.WrTmp) and isinstance(load_stmt.data, pyvex.IRExpr.Load):
                table_addr = load_stmt.data.addr
            if isinstance(table_addr, pyvex.IRExpr.RdTmp):
                table_addr_tmp = load_stmt_loc[0], table_addr.tmp

        sources = [n for n in b.slice.nodes() if b.slice.in_degree(n) == 0]

        # what the first walk that finds a comparison would have returned on its own. a later walk can only confirm
        # that the comparisons do not bound the index, never replace this.
        first_accepted = None
        index_load_sites = set()

        for src in sources:
            state = JumpTableProcessorState(self.project.arch)
            traced = {src[0]}
            accepted = None
            unrelated = False
            while src is not None:
                state._tmpvar_source.clear()
                state.tmp_inputs.clear()
                block_addr, _ = src

                block = b.get_block(block_addr)
                stmt_whitelist = annotatedcfg.get_whitelisted_statements(block_addr)
                assert isinstance(stmt_whitelist, list)
                try:
                    engine.process(
                        state, block=block, whitelist=set(stmt_whitelist) if stmt_whitelist is not None else None
                    )
                except (claripy.ClaripyError, SimError, AngrError):
                    # anything can happen
                    break

                if accepted is None:
                    if state.is_jumptable:
                        accepted = list(state.stmts_to_instrument), list(state.regs_to_initialize)
                        if first_accepted is None:
                            first_accepted = accepted
                        if table_addr_tmp is None or state.bound_is_opaque:
                            return *first_accepted, None
                    elif state.is_jumptable is False:
                        if first_accepted is None:
                            raise NotAJumpTableNotification
                        break

                if accepted is not None and table_addr_tmp is not None and block_addr == table_addr_tmp[0]:
                    assert first_accepted is not None
                    addr_inputs = state.tmp_inputs.get(table_addr_tmp[1])
                    if (
                        not addr_inputs
                        or state.bound_is_opaque
                        or addr_inputs & state.bound_inputs
                        # the stack pointer is not tracked, so one stack slot can be named in two ways
                        or any(location[0] == "stack" for location in addr_inputs | state.bound_inputs)
                    ):
                        return *first_accepted, None
                    # the comparison bounds something other than the index, such as the counter of an enclosing loop
                    walk_load_sites = {
                        site
                        for location in addr_inputs
                        if location[0] in {"regmem", "load"}
                        or (location[0] == "mem" and not self._is_read_only(location[1]))
                        for site in state.load_sites.get(location, ())
                    }
                    if not walk_load_sites:
                        # an index held in a register stays symbolic in the slice, which bounds it if anything does
                        return *first_accepted, None
                    unrelated = True
                    index_load_sites |= walk_load_sites
                    break

                # find the next block
                src = None
                for idx in reversed(stmt_whitelist):
                    loc = (block_addr, idx)
                    successors = list(b.slice.successors(loc))
                    if len(successors) == 1:
                        block_addr_ = successors[0][0]
                        if block_addr_ not in traced:
                            src = successors[0]
                            traced.add(block_addr_)
                            break

            if accepted is not None and not unrelated:
                # the walk never reached the table address
                assert first_accepted is not None
                return *first_accepted, None

        if first_accepted is None:
            raise NotAJumpTableNotification
        return *first_accepted, [("mem_read", *site) for site in sorted(index_load_sites)]

    @staticmethod
    def _try_resolve_single_constant_loads(load_stmt, cfg, addr):
        """
        Resolve cases where only a single constant load is required to resolve the indirect jump. Strictly speaking, it
        is not a jump table, but we resolve it here anyway.

        :param load_stmt:   The pyvex.IRStmt.Load statement that loads an address.
        :param cfg:         The CFG instance.
        :param int addr:    Address of the jump table block.
        :return:            A jump target, or None if it cannot be resolved.
        :rtype:             int or None
        """

        # If we're just reading a constant, don't bother with the rest of this mess!
        if isinstance(load_stmt, pyvex.IRStmt.WrTmp):
            assert isinstance(load_stmt.data, pyvex.IRExpr.Load)
            if isinstance(load_stmt.data.addr, pyvex.IRExpr.Const):
                # It's directly loading from a constant address
                # e.g.,
                #  ldr r0, =main+1
                #  blx r0
                # It's not a jump table, but we resolve it anyway
                jump_target_addr = load_stmt.data.addr.con.value
                jump_target = cfg._fast_memory_load_pointer(jump_target_addr)
                if jump_target is None:
                    l.info(
                        "Constant indirect jump %#x points outside of loaded memory to %#08x", addr, jump_target_addr
                    )
                    raise NotAJumpTableNotification

                l.info("Resolved constant indirect jump from %#08x to %#08x", addr, jump_target_addr)
                return jump_target

        elif isinstance(load_stmt, pyvex.IRStmt.LoadG) and isinstance(load_stmt.addr, pyvex.IRExpr.Const):
            # It's directly loading from a constant address
            # e.g.,
            #  4352c     SUB     R1, R11, #0x1000
            #  43530     LDRHI   R3, =loc_45450
            #  ...
            #  43540     MOV     PC, R3
            #
            # It's not a jump table, but we resolve it anyway
            # Note that this block has two branches: One goes to 45450, the other one goes to whatever the original
            # value of R3 is. Some intensive data-flow analysis is required in this case.
            jump_target_addr = load_stmt.addr.con.value
            jump_target = cfg._fast_memory_load_pointer(jump_target_addr)
            l.info("Resolved constant indirect jump from %#08x to %#08x", addr, jump_target_addr)
            return jump_target

        return None

    def _load_jumptable_entries(
        self, cfg, table_base: int, stride: int, load_size: int, count: int
    ) -> list[int] | None:
        """
        Read `count` table entries of `load_size` bytes spaced `stride` bytes apart, or None if any entry is not
        mapped. When the whole table lies in one memory backer, which is what unpack_word() would consult for every
        entry, the entries are unpacked from that backer directly instead of resolving the backer per entry.
        """
        memory = self.project.loader.memory
        if count > 0 and load_size <= 8:
            try:
                backer_start, backer = next(memory.backers(table_base))
            except StopIteration:
                backer_start, backer = None, None
            if (
                backer_start is not None
                and not isinstance(backer, list)
                and backer_start <= table_base
                and table_base + (count - 1) * stride + load_size <= backer_start + len(backer)
            ):
                fmt = memory._arch.struct_fmt(size=load_size, signed=False, endness=None)
                unpack_from = struct.Struct(fmt).unpack_from
                offset = table_base - backer_start
                return [unpack_from(backer, offset + i * stride)[0] for i in range(count)]

        entries = []
        for i in range(count):
            a = table_base + i * stride
            target = cfg._fast_memory_load_pointer(a, size=load_size)
            if target is None:
                l.debug("Cannot load pointer from address %#x. Skip.", a)
                return None
            entries.append(target)
        return entries

    def _is_jumptable_base_plausible(self, table_base: int) -> bool:
        """
        A jump table lives in mapped, read-only memory. Loads whose address is not a constant base plus an index
        (state.solver.min() returns 0 for those) are rejected here.
        """

        return bool(table_base) and self._is_read_only(table_base)

    def _is_read_only(self, addr: int) -> bool:
        section = self.project.loader.find_section_containing(addr)
        if section is not None:
            return not section.is_writable
        segment = self.project.loader.find_segment_containing(addr)
        return segment is not None and not segment.is_writable

    def _build_target_reconstructor(
        self,
        cfg,
        transformations: dict[tuple[int, int], AddressTransformation],
        stmts_adding_base_addr,
        jt_2nd_memloads: dict[int, int],
    ):
        """
        Build a callable that turns a raw jump table entry into a jump target by applying the address
        transformations that the slice performs (sign extension, shifts, base addition, secondary loads, ...).

        :return:    A callable taking a raw entry and returning a jump target (or None when the entry cannot be
                    transformed), or None if the transformation chain is unsupported.
        """

        mask = (2**self.project.arch.bits) - 1
        transformation_list = list(reversed([v for v in transformations.values() if not v.first_load]))

        def handle_signed_ext(a):
            return (a | 0xFFFFFFFF00000000) if a >= 0x80000000 else a

        def handle_unsigned_ext(a):
            return a

        def handle_trunc_64_32(a):
            return a & 0xFFFFFFFF

        def handle_or1(a):
            return a | 1

        def handle_lshift(num_bits, a):
            return a << num_bits

        def handle_rshift(num_bits, a):
            return a >> num_bits

        def handle_add(con, a):
            return (a + con) & mask

        def handle_load(size, a):
            if a not in jt_2nd_memloads:
                jt_2nd_memloads[a] = size
            else:
                jt_2nd_memloads[a] = max(jt_2nd_memloads[a], size)
            return cfg._fast_memory_load_pointer(a, size=size)

        invert_conversion_ops = []
        for tran in transformation_list:
            tran_op, args = tran.op, tran.operands
            if tran_op is AddressTransformationTypes.SignedExtension:
                if args == [32, 64, AddressSingleton]:
                    lam = handle_signed_ext
                else:
                    raise NotImplementedError("Unsupported signed extension operation.")
            elif tran_op is AddressTransformationTypes.UnsignedExtension:
                lam = handle_unsigned_ext
            elif tran_op is AddressTransformationTypes.Truncation:
                if args == [64, 32, AddressSingleton]:
                    lam = handle_trunc_64_32
                else:
                    raise NotImplementedError("Unsupported truncation operation.")
            elif tran_op is AddressTransformationTypes.Or1:
                lam = handle_or1
            elif tran_op is AddressTransformationTypes.ShiftLeft:
                lam = functools.partial(handle_lshift, next(iter(arg for arg in args if arg is not AddressSingleton)))
            elif tran_op is AddressTransformationTypes.ShiftRight:
                lam = functools.partial(handle_rshift, next(iter(arg for arg in args if arg is not AddressSingleton)))
            elif tran_op is AddressTransformationTypes.Add:
                add_arg = next(iter(arg for arg in args if arg is not AddressSingleton))
                if not isinstance(add_arg, int):
                    # unsupported cases (Tmp, for example). abort
                    return None
                lam = functools.partial(handle_add, add_arg)
            elif tran_op is AddressTransformationTypes.Load:
                lam = functools.partial(handle_load, args[1])
            elif tran_op is AddressTransformationTypes.Assignment:
                continue
            else:
                raise NotImplementedError("Unsupported transformation operation.")
            invert_conversion_ops.append(lam)

        base_addr = None
        if len(stmts_adding_base_addr) == 1:
            base_addr = stmts_adding_base_addr[0].base_addr
            if base_addr is None:
                return None

        def reconstruct(entry: int) -> int | None:
            for lam in invert_conversion_ops:
                entry = lam(entry)
                if entry is None:
                    return None
            if base_addr is not None:
                entry = (entry + base_addr) & mask
            return entry

        return reconstruct

    def _scan_jumptable_bound(self, cfg, table_base: int, stride: int, load_size: int, reconstruct, cap: int) -> int:
        """
        Determine how many entries a jump table has by reading it until an entry no longer transforms into a legal
        jump target in executable memory. Used to bound jump tables that the compiler emitted without a bounds check.

        :return:    The number of consecutive plausible entries starting at ``table_base``.
        """

        count = 0
        for i in range(cap):
            entry = cfg._fast_memory_load_pointer(table_base + i * stride, size=load_size)
            if entry is None:
                break
            try:
                target = reconstruct(entry)
            except (AngrError, SimError):
                break
            if target is None or not self._is_target_valid(cfg, target) or not self._is_jumptarget_legal(target):
                break
            count += 1
        return count

    def _try_resolve_targets_load(
        self,
        r,
        addr,
        cfg,
        annotatedcfg,
        load_stmt,
        load_size,
        stmts_adding_base_addr,
        transformations: dict[tuple[int, int], AddressTransformation],
        potential_call_table: bool = False,
        unbounded_jumptable: bool = False,
        block_local_slice: bool = False,
        last_slice: bool = False,
    ):
        """
        Try loading all jump targets from a jump table or a vtable.

        :param block_local_slice:   True if the slice does not go beyond the block of the indirect jump.
        :param last_slice:          True if there is no larger slice to try.
        """

        # shorthand
        project = self.project

        try:
            whitelist = annotatedcfg.get_whitelisted_statements(r.addr)
            last_stmt = annotatedcfg.get_last_statement_index(r.addr)
            succ = project.factory.successors(r, whitelist=whitelist, last_stmt=last_stmt)
        except (AngrError, SimError):
            # oops there are errors
            l.debug("Cannot get jump successor states from a path that has reached the target. Skip it.")
            return None

        all_states = succ.flat_successors + succ.unconstrained_successors
        if not all_states:
            l.debug("Slicecutor failed to execute the program slice. No output state is available.")
            return None

        state = all_states[0]  # Just take the first state
        self._cached_memread_addrs.clear()  # clear the cache to save some memory (and avoid confusion when debugging)
        count_width = state.globals.get(BitCountHook.UNBOUNDED_COUNT_WIDTH, None)
        if count_width is not None:
            # A bit count in the block of the jump is executed on this state, so we copy the width to `r` for the caller
            r.globals[BitCountHook.UNBOUNDED_COUNT_WIDTH] = count_width

        # Parse the memory load statement and get the memory address of where the jump table is stored
        jumptable_addr = self._parse_load_statement(load_stmt, state)
        if jumptable_addr is None:
            return None

        # sanity check and necessary pre-processing
        jump_base_addr = None
        if stmts_adding_base_addr:
            if len(stmts_adding_base_addr) == 1:
                jump_base_addr = stmts_adding_base_addr[0]
                if jump_base_addr.base_addr_available:
                    addr_holders = {(jump_base_addr.stmt_loc[0], jump_base_addr.tmp)}
                else:
                    addr_holders = {
                        (jump_base_addr.stmt_loc[0], jump_base_addr.tmp),
                        (jump_base_addr.stmt_loc[0], jump_base_addr.tmp_1),
                    }
                if len(set(transformations.keys()).intersection(addr_holders)) != 1:
                    # for some reason it's trying to add a base address onto a different temporary variable that we
                    # are not aware of. skip.
                    return None

                if not jump_base_addr.base_addr_available:
                    # we need to decide which tmp is the address holder and which tmp holds the base address
                    addr_holder = next(iter(set(transformations.keys()).intersection(addr_holders)))
                    if jump_base_addr.tmp_1 == addr_holder[1]:
                        # swap the two tmps
                        jump_base_addr.tmp, jump_base_addr.tmp_1 = jump_base_addr.tmp_1, jump_base_addr.tmp
                    # Load the concrete base address. The statement that adds the base is removed
                    # from the slice before the slice runs, so this tmp holds a value only when some
                    # other statement that stayed in the slice wrote it.
                    base_addr_expr = state.scratch.temps[jump_base_addr.tmp_1]
                    if base_addr_expr is not None:
                        with contextlib.suppress(SimError):
                            # silently eat the claripy exception
                            jump_base_addr.base_addr = state.solver.eval(base_addr_expr)
            else:
                # We do not support the cases where the base address involves more than one addition.
                # One such case exists in libc-2.27.so shipped with Ubuntu x86 where esi is used as the address of the
                # data region.
                #
                # .text:00047316 mov     eax, esi
                # .text:00047318 mov     esi, [ebp+data_region_ptr]
                # .text:0004731E movsx   eax, al
                # .text:00047321 movzx   eax, byte ptr [esi+eax-603A0h]
                # .text:00047329 mov     eax, ds:(jpt_47337 - 1D8000h)[esi+eax*4] ; switch 32 cases
                # .text:00047330 lea     eax, (loc_47033 - 1D8000h)[esi+eax] ; jumptable 00047337 cases 0-13,27-31
                # .text:00047337 jmp     eax             ; switch
                #
                # the proper solution requires angr to correctly determine that esi is the beginning address of the data
                # region (in this case, 0x1d8000). we give up in such cases until we can reasonably perform a
                # full-function data propagation before performing jump table recovery.
                l.debug("Multiple statements adding bases, not supported yet")  # FIXME: Just check the addresses?

        if jumptable_addr.has_annotation_type(claripy.RegionAnnotation):
            return None

        jumptable_addr = self._drop_masked_bits(jumptable_addr)
        assert self._max_targets is not None
        if jumptable_addr.cardinality > self._max_targets:
            jumptable_addr = self._assume_zero_high_bits(jumptable_addr, assume_after_bit_tests=last_slice)

        all_targets = []
        jump_table = []

        if jumptable_addr.op == "BVV":
            stride = 0
        else:
            try:
                jumptable_si = claripy.vsa.simplify(jumptable_addr)
                si_annotation = jumptable_si.get_annotation(claripy.annotation.StridedIntervalAnnotation)
                stride = si_annotation.stride if si_annotation is not None else 0
            except claripy.ClaripyError:
                return None

        # we may resolve a vtable (in C, e.g., the IO_JUMPS_FUNC in libc), but the stride of this load is usually 1
        # while the read statement reads a word size at a time.
        # we use this to differentiate between traditional jump tables (where each entry is some blocks that belong to
        # the current function) and vtables (where each entry is a function).
        if block_local_slice and jumptable_addr.cardinality == 1:
            # The block itself bounds the index to a single value, e.g., `setb` on a comparison that always holds.
            # We do not accept cases if the slice contains more than one block, otherwise we may resolve indirect jumps
            # to fewer targets because the switch expr is constrained to one value along one or some incoming paths.
            stride = load_size
            total_cases = 1
            sort = "jumptable"
        elif stride < load_size:
            stride = load_size
            total_cases = jumptable_addr.cardinality // load_size
            sort = "vtable"  # it's probably a vtable!
        else:
            total_cases = jumptable_addr.cardinality
            sort = "jumptable"

        data_bounded_base: int | None = None
        if unbounded_jumptable and sort == "jumptable" and total_cases > 1 and jumptable_addr.op != "BVV":
            # The index is unconstrained because the compiler omitted the bounds check, so the table size must come
            # from the data. Two independent bounds are combined: the next address that any instruction references
            # (LLVM emits jump tables back to back, so the next table's base ends this one), and a scan that stops at
            # the first entry which does not transform into a legal jump target.
            table_base = state.solver.min(jumptable_addr)
            if jumptable_addr.op == "__add__":
                # an unbounded index can wrap the address around; the concrete addend is the table base then
                concrete_bases = [state.solver.eval(arg) for arg in jumptable_addr.args if arg.concrete]
                if len(concrete_bases) == 1 and table_base < concrete_bases[0]:
                    table_base = concrete_bases[0]
            if stride != load_size or not self._is_jumptable_base_plausible(table_base):
                l.debug("Unbounded jump table at %#x: implausible table base. Skip.", table_base)
                return None

            next_ref = cfg.kb.xrefs.get_next_xref_addr_by_dst(table_base + 1)
            nextref_cases = (
                (next_ref - table_base) // stride if next_ref is not None and next_ref > table_base else None
            )

            reconstruct = self._build_target_reconstructor(cfg, transformations, stmts_adding_base_addr, {})
            scan_cases = (
                self._scan_jumptable_bound(
                    cfg, table_base, stride, load_size, reconstruct, min(total_cases, self._max_targets)
                )
                if reconstruct is not None
                else None
            )

            bounds = [b for b in (nextref_cases, scan_cases) if b is not None]
            if not bounds:
                l.debug("Unbounded jump table at %#x: nothing bounds it. Skip.", table_base)
                return None
            bounded_cases = min(bounds)
            if bounded_cases < 2:
                l.debug("Unbounded jump table at %#x: implausible size %d. Skip.", table_base, bounded_cases)
                return None
            l.debug(
                "Unbounded jump table at %#x: bounded to %d entries (next referenced address %s -> %s, scan -> %s).",
                table_base,
                bounded_cases,
                f"{next_ref:#x}" if next_ref is not None else None,
                nextref_cases,
                scan_cases,
            )
            total_cases = min(total_cases, bounded_cases)
            data_bounded_base = table_base

        assert self._max_targets is not None
        if total_cases > self._max_targets:
            if (
                potential_call_table
                and sort == "jumptable"
                and stride * 8 == state.arch.bits
                and jumptable_addr.op == "__add__"
            ):
                # Undetermined table size. Take a guess based on target plausibility.
                table_base_addr = None
                for arg in jumptable_addr.args:
                    assert isinstance(arg, (claripy.ast.BV, claripy.ast.FP, claripy.ast.Bool))
                    if arg.concrete:
                        table_base_addr = state.solver.eval(arg)
                        break

                if table_base_addr is not None:
                    addr = table_base_addr
                    # Stop at the immediate next referenced data address
                    stop_addr = cfg.kb.xrefs.get_next_xref_addr_by_dst(table_base_addr + 1)
                    # FIXME: May want to support NULL targets for handlers that are not filled in / placeholders
                    # FIXME: Try negative offsets too? (this would be unusual)
                    l.debug("Inspecting table at %#x for plausible targets...", addr)
                    for i in range(self._max_targets):
                        target = cfg._fast_memory_load_pointer(addr, size=load_size)
                        if stop_addr is not None and addr >= stop_addr:
                            l.debug("Reached the next referenced data address %#x. Stop scanning.", stop_addr)
                            break
                        if target is None or not self._is_jumptarget_legal(target):
                            break
                        l.debug("- %#x[%d] -> %#x", table_base_addr, i, target)
                        jump_table.append(target)
                        addr += stride
                    num_targets = len(jump_table)
                    if num_targets == 0:
                        l.debug("Didn't find any plausible targets in suspected jump table %#x", table_base_addr)
                    elif num_targets == self._max_targets:
                        l.debug(
                            "Reached maximum number of targets (%d) while scanning jump table %#x. It might not be "
                            "a jump table, or the limit might be too low.",
                            num_targets,
                            table_base_addr,
                        )
                    else:
                        l.debug("Table at %#x has %d plausible targets", table_base_addr, num_targets)
                        return (
                            jump_table,
                            table_base_addr,
                            load_size,
                            num_targets * load_size,
                            jump_table,
                            sort,
                            None,
                            None,
                            None,
                            None,
                            True,
                        )

            # We resolved too many targets for this indirect jump. Something might have gone wrong.
            l.debug(
                "%d targets are resolved for the indirect jump at %#x. It may not be a jump table. Try the "
                "next source, if there is any.",
                total_cases,
                addr,
            )
            return None

            # Or alternatively, we can ask user, which is meh...
            #
            # jump_base_addr = int(raw_input("please give me the jump base addr: "), 16)
            # total_cases = int(raw_input("please give me the total cases: "))
            # jump_target = state.solver.SI(bits=64, lower_bound=jump_base_addr, upper_bound=jump_base_addr +
            # (total_cases - 1) * 8, stride=8)

        if data_bounded_base is not None:
            min_jumptable_addr = data_bounded_base
            max_jumptable_addr = data_bounded_base + (total_cases - 1) * stride
        else:
            min_jumptable_addr = state.solver.min(jumptable_addr)
            max_jumptable_addr = state.solver.max(jumptable_addr)

        # Both the min jump target and the max jump target should be within a mapped memory region
        # i.e., we shouldn't be jumping to the stack or somewhere unmapped
        if not (
            (
                project.loader.find_segment_containing(min_jumptable_addr)
                and project.loader.find_segment_containing(max_jumptable_addr)
            )
            or (
                project.loader.find_section_containing(min_jumptable_addr)
                and project.loader.find_section_containing(max_jumptable_addr)
            )
        ):
            l.debug(
                "Jump table %#x might have jump targets outside mapped memory regions. "
                "Continue to resolve it from the next data source.",
                addr,
            )
            return None

        # Load the jump table from memory
        entry_count = min(total_cases, len(range(min_jumptable_addr, max_jumptable_addr + 1, stride)))
        loaded = self._load_jumptable_entries(cfg, min_jumptable_addr, stride, load_size, entry_count)
        if loaded is None:
            return None
        all_targets = loaded

        # Adjust entries inside the jump table
        transformation_list = list(reversed([v for v in transformations.values() if not v.first_load]))
        jt_2nd_memloads: dict[int, int] = {}
        reconstruct = self._build_target_reconstructor(cfg, transformations, stmts_adding_base_addr, jt_2nd_memloads)
        if reconstruct is None:
            return None
        all_targets_copy = all_targets
        all_targets = []
        for target_ in all_targets_copy:
            target_ = reconstruct(target_)
            if target_ is None:
                # transformation failed. abort
                return None
            all_targets.append(target_)

        # special case for ARM: if the source block is in THUMB mode, all jump targets should be in THUMB mode, too
        if is_arm_arch(self.project.arch) and (addr & 1) == 1:
            all_targets = [target | 1 for target in all_targets]

        if len(all_targets) == 0:
            l.debug("Could not recover jump table")
            return None

        # there might be a secondary jumptable
        jt_2nd = self._get_secondary_jumptable_from_transformations(transformation_list)
        jt_2nd_entries: list[int] | None = None
        jt_2nd_baseaddr: int | None = None
        jt_2nd_entrysize: int | None = None
        jt_2nd_size: int | None = None
        if jt_2nd is not None and jt_2nd_memloads:
            # determine the size of the secondary jump table
            jt_2nd_baseaddr, jt_2nd_entrysize = jt_2nd
            if jt_2nd_baseaddr in jt_2nd_memloads:
                jt_2nd_size = max(jt_2nd_memloads) - jt_2nd_baseaddr + jt_2nd_entrysize
                if jt_2nd_size % jt_2nd_entrysize == 0:
                    jt_2nd_entrycount = jt_2nd_size // jt_2nd_entrysize
                    if jt_2nd_entrycount <= len(all_targets):
                        # we found it!
                        jt_2nd_entries = []
                        for i in range(jt_2nd_entrycount):
                            target = cfg._fast_memory_load_pointer(
                                jt_2nd_baseaddr + i * jt_2nd_entrysize,
                                size=jt_2nd_entrysize,
                            )
                            if target is None:
                                break
                            jt_2nd_entries.append(target)

        # Finally... all targets are ready
        illegal_target_found = False
        for target in all_targets:
            # if the total number of targets is suspicious (it usually implies a failure in applying the
            # constraints), check if all jump targets are legal
            if len(all_targets) in {1, 0x100, 0x10000} and not self._is_jumptarget_legal(target):
                l.info(
                    "Jump target %#x is probably illegal. Try to resolve indirect jump at %#x from the next source.",
                    target,
                    addr,
                )
                illegal_target_found = True
                break
            jump_table.append(target)
        if illegal_target_found:
            return None

        return (
            jump_table,
            min_jumptable_addr,
            load_size,
            total_cases * load_size,
            all_targets,
            sort,
            jt_2nd_entries,
            jt_2nd_baseaddr,
            jt_2nd_entrysize,
            jt_2nd_size,
            False,
        )

    def _try_resolve_targets_ite(self, r, addr, cfg, annotatedcfg, ite_stmt: pyvex.IRStmt.WrTmp):  # pylint:disable=unused-argument
        """
        Try loading all jump targets from parsing an ITE block.
        """
        project = self.project

        try:
            whitelist = annotatedcfg.get_whitelisted_statements(r.addr)
            last_stmt = annotatedcfg.get_last_statement_index(r.addr)
            succ = project.factory.successors(r, whitelist=whitelist, last_stmt=last_stmt)
        except (AngrError, SimError):
            # oops there are errors
            l.warning("Cannot get jump successor states from a path that has reached the target. Skip it.")
            return None

        all_states = succ.flat_successors + succ.unconstrained_successors
        if not all_states:
            l.warning("Slicecutor failed to execute the program slice. No output state is available.")
            return None

        state = all_states[0]  # Just take the first state
        temps = state.scratch.temps
        if self._is_const_plus_tmp(ite_stmt.data):
            # unconditional computed jump
            target_expr = temps[ite_stmt.tmp]
        elif isinstance(ite_stmt.data, pyvex.IRExpr.ITE):
            # load the default
            if not isinstance(ite_stmt.data.iffalse, pyvex.IRExpr.Const):
                return None
            # ite_stmt.data.iffalse.con.value is garbage introduced by the VEX ARM lifter and should be ignored
            if not isinstance(ite_stmt.data.iftrue, pyvex.IRExpr.RdTmp):
                return None
            if not isinstance(ite_stmt.data.cond, pyvex.IRExpr.RdTmp):
                return None
            cond = temps[ite_stmt.data.cond.tmp]
            # apply the constraint
            state.add_constraints(cond == 1)
            # load the target
            target_expr = temps[ite_stmt.data.iftrue.tmp]
        else:
            return None
        if target_expr is None:
            return None
        try:
            jump_table = state.solver.eval_upto(target_expr, self._max_targets + 1)
        except SimError:
            return None
        entry_size = len(target_expr) // self.project.arch.byte_width

        if len(jump_table) == self._max_targets + 1:
            # so many targets! failed
            return None

        return jump_table, len(jump_table), entry_size

    @staticmethod
    def _instrument_statements(state, stmts_to_instrument, regs_to_initialize):
        """
        Hook statements as specified in stmts_to_instrument and overwrite values loaded in those statements.

        :param SimState state:              The program state to insert hooks to.
        :param list stmts_to_instrument:    A list of statements to instrument.
        :param list regs_to_initialize:     A list of registers to initialize.
        :return:                            None
        """

        def _scratch_gated(hook, block_addr, stmt_idx):
            def _action(_s):
                if _s.scratch.bbl_addr == block_addr and _s.scratch.stmt_idx == stmt_idx:
                    hook(_s)

            return _action

        def _statement_gated(hook, block_addr, stmt_idx):
            def _action(_s):
                if _s.scratch.bbl_addr == block_addr and _s.inspect.attrs.statement == stmt_idx:
                    hook(_s)

            return _action

        for sort, block_addr, stmt_idx in stmts_to_instrument:
            l.debug("Add a %s hook to overwrite memory/register values at %#x:%d.", sort, block_addr, stmt_idx)
            if sort == "mem_write":
                bp = BP(
                    when=BP_BEFORE,
                    enabled=True,
                    action=_scratch_gated(StoreHook.hook, block_addr, stmt_idx),
                )
                state.inspect.add_breakpoint("mem_write", bp)
            elif sort == "mem_read":
                hook = LoadHook()
                bp0 = BP(
                    when=BP_BEFORE,
                    enabled=True,
                    action=_scratch_gated(hook.hook_before, block_addr, stmt_idx),
                )
                state.inspect.add_breakpoint("mem_read", bp0)
                bp1 = BP(
                    when=BP_AFTER,
                    enabled=True,
                    action=_scratch_gated(hook.hook_after, block_addr, stmt_idx),
                )
                state.inspect.add_breakpoint("mem_read", bp1)
            elif sort == "reg_write":
                bp = BP(
                    when=BP_BEFORE,
                    enabled=True,
                    action=_scratch_gated(PutHook.hook, block_addr, stmt_idx),
                )
                state.inspect.add_breakpoint("reg_write", bp)
            else:
                raise NotImplementedError(f"Unsupported sort {sort} in stmts_to_instrument.")

        reg_val = 0x13370000

        for block_addr, stmt_idx, reg_offset, reg_bits in regs_to_initialize:
            l.debug(
                "Add a hook to initialize register %s at %x:%d.",
                state.arch.translate_register_name(reg_offset, size=reg_bits),
                block_addr,
                stmt_idx,
            )
            bp = BP(
                when=BP_BEFORE,
                enabled=True,
                action=_statement_gated(
                    RegisterInitializerHook(reg_offset, reg_bits, reg_val).hook,
                    block_addr,
                    stmt_idx,
                ),
            )
            state.inspect.add_breakpoint("statement", bp)
            reg_val += 16

    def _find_writable_regions(self):
        # we use segments when the main object has no sections
        obj = self.project.loader.main_object
        regions = obj.sections or obj.segments
        self._writable_regions = []
        for r in regions:
            if r.memsize > 0 and r.is_writable and not r.is_executable:
                uninitialized = isinstance(r, Section) and (r.only_contains_uninitialized_data or r.name == ".bss")
                self._writable_regions.append((r.vaddr, r.memsize, not uninitialized))

    def _init_registers_on_demand(self, state):
        # for uninitialized read using a register as the source address, we replace them in memory on demand
        read_addr = state.inspect.attrs.mem_read_address
        cond = state.inspect.attrs.mem_read_condition

        if not isinstance(read_addr, int) and read_addr.has_annotation_type(UninitializedAnnotation) and cond is None:
            # if this AST has been initialized before, just use the cached addr
            cached_addr = self._cached_memread_addrs.get(read_addr, None)
            if cached_addr is not None:
                state.inspect.attrs.mem_read_address = cached_addr
                return

            read_length = state.inspect.attrs.mem_read_length
            if not isinstance(read_length, int):
                read_length = read_length.args[3]  # max
            if read_length > 16:
                return
            new_read_addr = claripy.BVV(UninitReadMeta.uninit_read_base, state.arch.bits)
            UninitReadMeta.uninit_read_base += read_length

            # replace the expression in registers
            state.registers.replace_all(read_addr, new_read_addr)

            # extra caution: if this read_addr AST comes up again in the future, we want to replace it with the same
            # address again.
            self._cached_memread_addrs[read_addr] = new_read_addr

            state.inspect.attrs.mem_read_address = new_read_addr

            # job done :-)

    def _dbg_repr_slice(self, blade, in_slice_stmts_only=False):
        stmts = defaultdict(set)

        for addr, stmt_idx in sorted(blade.slice.nodes()):
            stmts[addr].add(stmt_idx)

        for addr in sorted(stmts.keys()):
            stmt_ids = stmts[addr]
            irsb = self.project.factory.block(addr, cross_insn_opt=True, backup_state=self.base_state).vex

            print("  ####")
            print(f"  #### Block {addr:#x}")
            print("  ####")

            for i, stmt in enumerate(irsb.statements):
                stmt_taken = i in stmt_ids
                display = stmt_taken if in_slice_stmts_only else True
                if display:
                    s = (
                        f"{'+' if stmt_taken else ' '} {addr:x}:{i:02d} | "
                        f"{stmt.pp_str(arch=self.project.arch, tyenv=irsb.tyenv)} "
                    )
                    if stmt_taken:
                        s += f"IN: {blade.slice.in_degree((addr, i))}"
                    print(s)

            # the default exit
            default_exit_taken = DEFAULT_STATEMENT in stmt_ids
            s = "{} {:x}:default | PUT({}) = {}; {}".format(
                "+" if default_exit_taken else " ", addr, irsb.offsIP, irsb.next, irsb.jumpkind
            )
            print(s)

    def _make_blank_state_template(self) -> SimState:
        add_options = {
            o.DO_RET_EMULATION,
            o.TRUE_RET_EMULATION_GUARD,
            o.AVOID_MULTIVALUED_READS,
            # Keep IP symbolic to avoid unnecessary concretization
            o.KEEP_IP_SYMBOLIC,
            o.NO_IP_CONCRETIZATION,
            # be quiet!!!!!!
            o.SYMBOL_FILL_UNCONSTRAINED_REGISTERS,
            o.SYMBOL_FILL_UNCONSTRAINED_MEMORY,
            # we execute a slice, so guards may refer to stale values; never drop successors on them
            o.LAZY_SOLVES,
        }
        state = self.project.factory.blank_state(
            mode="static",
            add_options=add_options,
            remove_options={
                o.CGC_ZERO_FILL_UNCONSTRAINED_MEMORY,
                o.UNINITIALIZED_ACCESS_AWARENESS,
            }
            | o.refs,
        )
        state.regs._sp = 0x7FFF_FFF0

        # FIXME:
        # this is a hack: for certain architectures, we do not initialize the base pointer, since the jump table on
        # those architectures may use the bp register to store value
        if self.project.arch.name != "S390X":
            state.regs.bp = state.arch.initial_sp + 0x2000

        return state

    def _initial_state(self, block_addr, cfg, func_addr: int):
        # blank_state() is expensive (permission maps, OS-specific memory setup); build it once and copy. The copy
        # carries no breakpoints, so the per-slice hooks below are installed in the same order as before.
        if self._blank_state_template is None:
            self._blank_state_template = self._make_blank_state_template()
        state = self._blank_state_template.copy()
        state.regs._ip = block_addr
        state.scratch.ins_addr = block_addr
        state.scratch.bbl_addr = block_addr

        if self._writable_regions:
            writable_hook = WritableMemoryHook(self.project, self._writable_regions)
            memory_write_bp = BP(when=BP_AFTER, enabled=True, action=writable_hook.memory_write_hook)
            state.inspect.add_breakpoint("mem_write", memory_write_bp)
            memory_read_bp = BP(when=BP_BEFORE, enabled=True, action=writable_hook.memory_read_hook)
            state.inspect.add_breakpoint("mem_read", memory_read_bp)

        if self.project.arch.name == "MIPS32":
            try:
                func = cfg.kb.functions.get_by_addr(func_addr)
                if func.info and "gp" in func.info:
                    state.regs._gp = func.info["gp"]
            except KeyError:
                pass

            # instrument all reads from gp and all writes to gp
            gp = None
            try:
                func = cfg.kb.functions.get_by_addr(func_addr)
                if func.info and "gp" in func.info:
                    gp = func.info["gp"]
            except KeyError:
                pass
            if gp is not None:
                mips_gp_hook = MIPSGPHook(self.project.arch.registers["gp"][0], gp)
                mips_gp_read_bp = BP(when=BP_AFTER, enabled=True, action=mips_gp_hook.gp_register_read_hook)
                mips_gp_write_bp = BP(when=BP_AFTER, enabled=True, action=mips_gp_hook.gp_register_write_hook)
                state.inspect.add_breakpoint("reg_read", mips_gp_read_bp)
                state.inspect.add_breakpoint("reg_write", mips_gp_write_bp)

        return state

    @staticmethod
    def _parse_load_statement(load_stmt, state):
        """
        Parse a memory load VEX statement and get the jump target addresses.

        :param load_stmt:   The VEX statement for loading the jump target addresses.
        :param state:       The SimState instance (in static mode).
        :return:            An abstract value (or a concrete value) representing the jump target addresses. Return None
                            if we fail to parse the statement.
        """

        # The jump table address is stored in a tmp. In this case, we find the jump-target loading tmp.
        load_addr_tmp = None

        if isinstance(load_stmt, pyvex.IRStmt.WrTmp):
            assert isinstance(load_stmt.data, pyvex.IRExpr.Load)
            if isinstance(load_stmt.data.addr, pyvex.IRExpr.RdTmp):
                load_addr_tmp = load_stmt.data.addr.tmp
            elif isinstance(load_stmt.data.addr, pyvex.IRExpr.Const):
                # It's directly loading from a constant address
                # e.g.,
                #  ldr r0, =main+1
                #  blx r0
                # It's not a jump table, but we resolve it anyway
                jump_target_addr = load_stmt.data.addr.con.value
                return claripy.BVV(jump_target_addr, state.arch.bits)
        elif isinstance(load_stmt, pyvex.IRStmt.LoadG):
            if isinstance(load_stmt.addr, pyvex.IRExpr.RdTmp):
                load_addr_tmp = load_stmt.addr.tmp
            elif isinstance(load_stmt.addr, pyvex.IRExpr.Const):
                # It's directly loading from a constant address
                # e.g.,
                #  4352c     SUB     R1, R11, #0x1000
                #  43530     LDRHI   R3, =loc_45450
                #  ...
                #  43540     MOV     PC, R3
                #
                # It's not a jump table, but we resolve it anyway
                # Note that this block has two branches: One goes to 45450, the other one goes to whatever the original
                # value of R3 is. Some intensive data-flow analysis is required in this case.
                jump_target_addr = load_stmt.addr.con.value
                return claripy.BVV(jump_target_addr, state.arch.bits)
        else:
            raise TypeError(f"Unsupported address loading statement type {type(load_stmt)}.")

        if state.scratch.temps[load_addr_tmp] is None:
            # the tmp variable is not there... umm...
            return None

        jump_addr = state.scratch.temps[load_addr_tmp]

        if isinstance(load_stmt, pyvex.IRStmt.LoadG) and not isinstance(load_stmt.guard, pyvex.IRExpr.Const):
            # LoadG comes with a guard. We should apply this guard to the load expression
            assert isinstance(load_stmt.guard, pyvex.expr.RdTmp)
            guard_tmp = load_stmt.guard.tmp
            guard = state.scratch.temps[guard_tmp] != 0
            try:
                jump_addr = state.memory._apply_condition_to_symbolic_addr(jump_addr, guard)
            except Exception:  # pylint: disable=broad-except
                l.exception("Error computing jump table address!")
                return None
        return jump_addr

    @staticmethod
    def _drop_masked_bits(addr: claripy.ast.BV) -> claripy.ast.BV:
        """
        Drop the high bits that a bit mask or a truncation clears before the additions and the subtractions in its
        operand.
        VSA loses the bound on the low bits of `(high .. low) - 0x61` when the high bits are unknown.

        :param addr:    The address of the jump table entry.
        :return:        The address with narrowed operands.
        """

        def low_bits(ast, bits: int) -> claripy.ast.BV:
            if ast.size() == bits:
                return ast
            if ast.op in {"__add__", "__sub__"}:
                return functools.reduce(
                    lambda a, b: a + b if ast.op == "__add__" else a - b, [low_bits(arg, bits) for arg in ast.args]
                )
            if ast.op in {"SignExt", "ZeroExt"} and ast.args[1].size() >= bits:
                return low_bits(ast.args[1], bits)
            if ast.op == "Extract" and ast.args[1] == 0:
                return low_bits(ast.args[2], bits)
            if ast.op == "Concat" and ast.args[-1].size() >= bits:
                return low_bits(ast.args[-1], bits)
            return ast[bits - 1 : 0]

        visited: set[int] = set()

        def rewrite(ast):
            if not isinstance(ast, claripy.ast.Base) or not ast.args or ast.hash() in visited:
                return ast
            visited.add(ast.hash())
            if ast.op == "__and__" and len(ast.args) == 2 and ast.args[1].op == "BVV":
                mask = ast.args[1].args[0]
                bits = mask.bit_length()
                if mask == (1 << bits) - 1 and 0 < bits < ast.size():
                    return claripy.ZeroExt(ast.size() - bits, low_bits(ast.args[0], bits))
            if ast.op == "Extract" and ast.args[2].op in {"__add__", "__sub__"}:
                msb, lsb, inner = ast.args
                return low_bits(inner, msb + 1)[msb:lsb]
            for arg in ast.args:
                new_arg = rewrite(arg)
                if new_arg is not arg:
                    return claripy.replace(ast, arg, new_arg)
            return ast

        return rewrite(addr)

    @staticmethod
    def _assume_zero_high_bits(addr: claripy.ast.BV, assume_after_bit_tests: bool = False) -> claripy.ast.BV:
        """
        Replace the unknown high bits of checked values with zeros in the address of a jump table entry.

        `cmp ax, 0x15; ja default; jmp [rax * 8 + table]` only checks the low 16 bits of rax. The index must be in the
        table, so the code that goes before the slice has cleared the high bits of rax.

        :param addr:                    The address of the jump table entry.
        :param assume_after_bit_tests:  True to also replace the bits above a bit that is tested alone. The bits below
                                        may have other tests in a larger slice.
        :return:                        The address without the unknown high bits.
        """

        def unknown_high_bits() -> claripy.ast.BV | None:
            stack: list[claripy.ast.Base] = [addr]
            visited: set[int] = set()
            while stack:
                ast = stack.pop()
                if ast.hash() in visited:
                    continue
                visited.add(ast.hash())
                if ast.op == "Concat" and ast.args[0].op == "Extract":
                    high, *low = ast.args
                    msb, lsb, inner = high.args
                    low_bits = low[0] if len(low) == 1 else claripy.Concat(*low)
                    if (
                        msb == inner.size() - 1
                        and lsb == low_bits.size()
                        and low_bits.cardinality < 1 << lsb
                        and (len(low) == 1 or assume_after_bit_tests)
                    ):
                        return ast
                stack.extend(arg for arg in ast.args if isinstance(arg, claripy.ast.Base))
            return None

        while (ast := unknown_high_bits()) is not None:
            high, *low = ast.args
            addr = claripy.replace(addr, ast, claripy.Concat(claripy.BVV(0, high.size()), *low))
        return addr

    def _get_secondary_jumptable_from_transformations(
        self, transformations: list[AddressTransformation]
    ) -> tuple[int, int] | None:
        """
        Find the potential secondary "jump table" from a list of transformations.

        :param transformations: A list of address transformations.
        :return:    A tuple of [jump_table_addr, entry_size] if a secondary jump table is found. None otherwise.
        """

        # find all add-(add-)load sequence

        for i in range(len(transformations) - 1):
            prev_tran = transformations[i - 1] if i - 1 >= 0 else None
            tran = transformations[i]
            if not (
                tran.op == AddressTransformationTypes.Add
                and (prev_tran is None or prev_tran.op != AddressTransformationTypes.Add)
            ):
                continue
            next_tran = transformations[i + 1]
            add_tran, load_tran = None, None
            if next_tran.op == AddressTransformationTypes.Load:
                add_tran = None
                load_tran = next_tran
            elif next_tran.op == AddressTransformationTypes.Add:
                next2_tran = transformations[i + 2] if i + 2 < len(transformations) else None
                if next2_tran is not None and next2_tran.op == AddressTransformationTypes.Load:
                    add_tran = next_tran
                    load_tran = next2_tran

            if load_tran is None:
                continue
            # we have found an add-(add-)load sequence
            jumptable_base_addr = None
            if isinstance(tran.operands[0], AddressOperand) and isinstance(tran.operands[1], int):
                jumptable_base_addr = tran.operands[1]
            elif isinstance(tran.operands[1], AddressOperand) and isinstance(tran.operands[0], int):
                jumptable_base_addr = tran.operands[0]
            else:
                # unsupported first add
                continue

            if add_tran is not None:
                mask = (1 << self.project.arch.bits) - 1
                if isinstance(add_tran.operands[0], AddressOperand) and isinstance(add_tran.operands[1], int):
                    jumptable_base_addr = (jumptable_base_addr + add_tran.operands[1]) & mask
                elif isinstance(add_tran.operands[1], AddressOperand) and isinstance(add_tran.operands[0], int):
                    jumptable_base_addr = (jumptable_base_addr + add_tran.operands[0]) & mask
                else:
                    # unsupported second add
                    continue

            load_size = load_tran.operands[1]
            # we have a potential secondary jump table!
            return jumptable_base_addr, load_size
        return None

    def _sp_moved_up(self, block) -> bool:
        """
        Examine if the stack pointer moves up (if any values are popped out of the stack) within a single block.
        """

        spt = self.project.analyses.StackPointerTracker(
            None, {self.project.arch.sp_offset}, block=block, track_memory=False
        )
        offset_after = spt.offset_after(block.addr, self.project.arch.sp_offset)
        return offset_after is not None and offset_after > 0

    def _check_table(
        self, cfg, table_addr: int, entry_size: int, entries: list[int], targets: list[int] | None
    ) -> str | int | None:
        """
        The Rust resolver's acceptance checks on a resolved table: the reason it fails them, the number of entries to
        keep when it runs past the next referenced data with every entry before that decoding, or None.

        :param targets: The table's targets when they are its entries one to one (truncation is possible), else None.
        """
        next_ref = cfg.kb.xrefs.get_next_xref_addr_by_dst(table_addr + 1)
        if next_ref is None or table_addr + len(entries) * entry_size <= next_ref:
            return None
        if all(self._is_jumptarget_legal(t) for t in sorted(set(entries))):
            return None
        # over-read into the next data: keep the prefix when it decodes and the bound is not far past it
        keep = (next_ref - table_addr) // entry_size
        if (
            targets is not None
            and targets == entries
            and keep > 0
            and len(entries) <= 2 * keep
            and all(self._is_jumptarget_legal(t) for t in sorted(set(entries[:keep])))
        ):
            return keep
        return "illegal_past_next_ref"

    def _is_jumptarget_legal(self, target):
        try:
            vex_block = self.project.factory.block(target, cross_insn_opt=True).vex_nostmt
        except (AngrError, SimError):
            return False
        if vex_block.jumpkind == "Ijk_NoDecode":
            return False
        return vex_block.size != 0

    def _is_address_mapped(self, addr: int) -> bool:
        return (
            self.project.loader.find_segment_containing(addr) is not None
            or self.project.loader.find_section_containing(addr) is not None
        )

    def _all_qualified_load_stmts_in_slice(self, b: Blade, addr: int) -> list[int]:
        """
        Recognize all qualified load statements in a slice. A qualified load statements refers to those that are
        loading jump targets (or jump offsets) from a jump table, or loading jump table offsets from a jump-table
        offset table.

        :param b:       The Blade object.
        :param addr:    Address of the last block.
        :return:        A list of qualified load statement IDs.
        """

        stmt_ids = []
        for block_addr, stmt_id in b.slice.nodes:
            if block_addr == addr and stmt_id != DEFAULT_STATEMENT:
                stmt_ids.append(stmt_id)

        if not stmt_ids:
            return []
        stmt_ids = sorted(stmt_ids)
        qualified_load_stmt_ids = []
        load_stmt_ids = []
        block = self.project.factory.block(addr, cross_insn_opt=True, backup_state=self.base_state).vex
        tmp_values = {}
        mask = (2**self.project.arch.bits) - 1
        for stmt_id in stmt_ids:
            stmt = block.statements[stmt_id]
            if isinstance(stmt, pyvex.IRStmt.WrTmp):
                if isinstance(stmt.data, pyvex.IRExpr.Const):
                    tmp_values[stmt.tmp] = stmt.data.con.value
                elif isinstance(stmt.data, pyvex.IRExpr.Binop) and stmt.data.op.startswith("Iop_Add"):
                    op0 = None
                    if isinstance(stmt.data.args[0], pyvex.IRExpr.RdTmp):
                        op0 = tmp_values.get(stmt.data.args[0].tmp)
                    elif isinstance(stmt.data.args[0], pyvex.IRExpr.Const):
                        op0 = stmt.data.args[0].con.value
                    op1 = None
                    if isinstance(stmt.data.args[1], pyvex.IRExpr.RdTmp):
                        op1 = tmp_values.get(stmt.data.args[1].tmp)
                    elif isinstance(stmt.data.args[1], pyvex.IRExpr.Const):
                        op1 = stmt.data.args[1].con.value
                    if isinstance(op1, int) and not isinstance(op0, int):
                        op0, op1 = op1, op0
                    if isinstance(op0, int):
                        if op1 is None:
                            tmp_values[stmt.tmp] = ("+", op0, op1)
                        elif isinstance(op1, int):
                            tmp_values[stmt.tmp] = (op0 + op1) & mask
                        elif isinstance(op1, tuple) and op1[0] == "+":
                            tmp_values[stmt.tmp] = ("+", (op0 + op1[1]) & mask, op1[2])
                elif isinstance(stmt.data, pyvex.IRExpr.Load) and isinstance(stmt.data.addr, pyvex.IRExpr.RdTmp):
                    # is this load statement loading from a static address + an offset?
                    v = tmp_values.get(stmt.data.addr.tmp)
                    if isinstance(v, tuple) and v[0] == "+" and v[2] is None and self._is_address_mapped(v[1]):
                        qualified_load_stmt_ids.append(stmt_id)
                    load_stmt_ids.append(stmt_id)
        if qualified_load_stmt_ids and len(qualified_load_stmt_ids) <= 2:
            return qualified_load_stmt_ids
        if load_stmt_ids:
            return [load_stmt_ids[-1]]
        return []
