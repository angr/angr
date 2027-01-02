"""
Rewrite accesses to ARM Cortex-M system registers into CMSIS intrinsic calls.

VEX lifts `mrs` and `msr` into reads and writes of registers such as basepri and primask. Nothing in the function reads
back a write to a system register, so dead assignment elimination used to remove the write, even though the write
changes how the processor handles interrupts. VEX also drops `cpsid` and `cpsie` entirely.
We turn each access into a call, which the decompiler always keeps.

We also turn memory barriers such as `dmb`, `dsb` and `isb` into their CMSIS intrinsics, because VEX lifts all of them
into the same fence.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import networkx
from archinfo.arch_arm import is_arm_arch

from angr import sim_type
from angr.ailment import AILBlockRewriter
from angr.ailment.block import Block
from angr.ailment.expression import Call, DirtyExpression, Expression, Register, Symbol, Tmp
from angr.ailment.statement import (
    Assignment,
    ConditionalJump,
    DirtyStatement,
    Jump,
    Return,
    SideEffectStatement,
    Statement,
)
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.utils.ssa.tmp_user_finder import TmpUserFinder

if TYPE_CHECKING:
    from angr.ailment.manager import Manager
    from angr.knowledge_plugins.functions import Function
    from angr.project import Project

# register name -> the CMSIS name of the register
SYSTEM_REGISTERS = {
    "basepri": "BASEPRI",
    "primask": "PRIMASK",
    "faultmask": "FAULTMASK",
    "control": "CONTROL",
    "msp": "MSP",
    "psp": "PSP",
    "cpsr": "xPSR",
}

# mnemonic -> the CMSIS intrinsic of a barrier
_BARRIER_INTRINSICS = {"dmb": "__DMB", "dsb": "__DSB", "isb": "__ISB"}

# the label of the DirtyStatement that a VEX memory fence becomes
_MEMORY_FENCE = "MBusEvent-Imbe_Fence"

# (mnemonic, operand) -> the CMSIS intrinsic
_CPS_INTRINSICS = {
    ("cpsid", "i"): "__disable_irq",
    ("cpsie", "i"): "__enable_irq",
    ("cpsid", "f"): "__disable_fault_irq",
    ("cpsie", "f"): "__enable_fault_irq",
}


class _SystemRegisterRewriter(AILBlockRewriter):
    """
    Replace reads of system registers with calls to their CMSIS getters.
    """

    def __init__(self, project: Project, manager: Manager, reg_names: dict[int, str]):
        super().__init__(update_block=False)
        self._project = project
        self._manager = manager
        self._reg_names = reg_names
        self.changed = False

    def _handle_Register(
        self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        name = self._reg_names.get(expr.reg_offset)
        if name is None:
            return expr
        self.changed = True
        return make_intrinsic_call(self._project, self._manager, f"__get_{name}", (), expr.bits, expr.tags)


def make_intrinsic_call(
    project: Project, manager: Manager, name: str, args: tuple[Expression, ...], bits: int | None, tags: dict
) -> Call:
    tags = dict(tags)
    tags["is_prototype_guessed"] = False
    call = Call(manager.next_atom(), Symbol(None, name), args=args, bits=bits, **tags)
    returnty = sim_type.SimTypeNum(bits, signed=False) if bits else sim_type.SimTypeBottom(label="void")
    prototype = sim_type.SimTypeFunction([sim_type.SimTypeNum(arg.bits, signed=False) for arg in args], returnty)
    variable_map_of(manager).set_prototype(call, prototype.with_arch(project.arch))
    return call


def rewrite_system_register_accesses(
    project: Project, func: Function, ail_graph: networkx.DiGraph, manager: Manager
) -> None:
    """
    Rewrite accesses to system registers and `cps` instructions in every block of `ail_graph` into intrinsic calls.
    """
    arch = project.arch
    if not is_arm_arch(arch):
        return
    cortex_m = arch.name == "ARMCortexM"
    reg_names: dict[int, str] = {}
    if cortex_m:
        for reg_name, cmsis_name in SYSTEM_REGISTERS.items():
            if reg_name in arch.registers:
                reg_names[arch.registers[reg_name][0]] = cmsis_name

    cps_insns, barrier_insns = _special_instructions(func, cortex_m)
    rewriter = _SystemRegisterRewriter(project, manager, reg_names)
    for block in ail_graph:
        statements: list[Statement] = []
        changed = False
        cps_calls = _cps_calls(project, manager, block, cps_insns) if cps_insns else []
        for stmt_idx, stmt in enumerate(block.statements):
            ins_addr = stmt.tags.get("ins_addr")
            while cps_calls and ins_addr is not None and cps_calls[0][0] < ins_addr & ~1:
                statements.append(cps_calls.pop(0)[1])
                changed = True
            if (
                isinstance(stmt, DirtyStatement)
                and isinstance(stmt.dirty, DirtyExpression)
                and stmt.dirty.callee == _MEMORY_FENCE
                and ins_addr is not None
                and ins_addr & ~1 in barrier_insns
            ):
                call = make_intrinsic_call(project, manager, barrier_insns[ins_addr & ~1], (), None, stmt.tags)
                statements.append(SideEffectStatement(stmt.idx, call, **stmt.tags))
                changed = True
                continue
            if isinstance(stmt, Assignment) and isinstance(stmt.dst, Register) and stmt.dst.reg_offset in reg_names:
                rewriter.changed = False
                src = rewriter.walk_expression(stmt.src, stmt_idx=stmt_idx, stmt=stmt, block=block)
                assert src is not None
                name = reg_names[stmt.dst.reg_offset]
                call = make_intrinsic_call(project, manager, f"__set_{name}", (src,), None, stmt.tags)
                statements.append(SideEffectStatement(stmt.idx, call, **stmt.tags))
                changed = True
                continue
            rewriter.changed = False
            new_stmt = rewriter.walk_statement(stmt, block=block)
            if rewriter.changed and new_stmt is not None:
                statements.append(new_stmt)
                changed = True
            else:
                statements.append(stmt)
        if cps_calls:
            # these instructions come after the last statement of the block, but before its jump
            exits = bool(statements) and isinstance(statements[-1], (Jump, ConditionalJump, Return))
            idx = len(statements) - 1 if exits else len(statements)
            statements[idx:idx] = [call_stmt for _, call_stmt in cps_calls]
            changed = True
        if changed:
            _fold_getter_tmps(statements)
            block.statements = statements


def _fold_getter_tmps(statements: list[Statement]) -> None:
    """
    Assign each getter call directly to the register that the next statement copies its Tmp into. A call is never
    propagated, so the Tmp would otherwise stay as a variable of its own.
    """
    i = 0
    while i + 1 < len(statements):
        stmt, nxt = statements[i], statements[i + 1]
        if (
            isinstance(stmt, Assignment)
            and isinstance(stmt.dst, Tmp)
            and isinstance(stmt.src, Call)
            and isinstance(stmt.src.target, Symbol)
            and stmt.src.target.name.startswith("__get_")
            and isinstance(nxt, Assignment)
            and isinstance(nxt.src, Tmp)
            and nxt.src.tmp_idx == stmt.dst.tmp_idx
        ):
            finder = TmpUserFinder(stmt.dst.tmp_idx)
            for later in statements[i + 2 :]:
                finder.walk_statement(later)
            if not finder.found:
                statements[i : i + 2] = [Assignment(nxt.idx, nxt.dst, stmt.src, **nxt.tags)]
        i += 1


def _special_instructions(func: Function, cortex_m: bool) -> tuple[dict[int, str], dict[int, str]]:
    """
    For `cps` and barrier instructions in the function, returns two dicts of instruction addresses -> CMSIS
    intrinsics. We only collect `cps` instructions on Cortex-M.
    """
    cps_insns = {}
    barrier_insns = {}
    for vex_block in func.blocks:
        for insn in vex_block.capstone.insns:
            name = _CPS_INTRINSICS.get((insn.mnemonic, insn.op_str.strip())) if cortex_m else None
            if name is not None:
                cps_insns[insn.address & ~1] = name
            name = _BARRIER_INTRINSICS.get(insn.mnemonic)
            if name is not None:
                barrier_insns[insn.address & ~1] = name
    return cps_insns, barrier_insns


def _cps_calls(
    project: Project, manager: Manager, block: Block, cps_insns: dict[int, str]
) -> list[tuple[int, Statement]]:
    if not block.original_size:
        return []
    start = block.addr & ~1
    calls = []
    for insn_addr in sorted(a for a in cps_insns if start <= a < start + block.original_size):
        # instruction addresses in AIL carry the Thumb bit of the block
        tags = {"ins_addr": insn_addr | (block.addr & 1)}
        call = make_intrinsic_call(project, manager, cps_insns[insn_addr], (), None, tags)
        calls.append((insn_addr, SideEffectStatement(manager.next_atom(), call, **tags)))
    return calls
