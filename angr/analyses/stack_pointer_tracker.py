# pylint:disable=abstract-method
from __future__ import annotations

import bisect
import contextlib
import logging
import re
from collections import defaultdict
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import pypcode
import pyvex
from archinfo.arch_arm import is_arm_arch

from angr.analyses.analysis import AnalysesHub
from angr.analyses.forward_analysis import ForwardAnalysis, visitors
from angr.block import BlockNode
from angr.calling_conventions import SimCC, SimReferenceArgument, SimStackArg, is_stack_probe
from angr.codenode import FuncNode
from angr.engines import pcode
from angr.engines.vm_deobfuscation.context import existing_vm_context
from angr.errors import SimTranslationError
from angr.knowledge_plugins import Function
from angr.knowledge_plugins.callsite_prototypes import CallsitePrototypeKind
from angr.sim_type import SimTypeFunction
from angr.utils.constants import is_alignment_mask
from angr.utils.types import dereference_simtype_by_lib

from .analysis import Analysis

if TYPE_CHECKING:
    from collections.abc import Sequence

    from angr.block import Block

_l = logging.getLogger(name=__name__)


class BottomType:
    """
    The bottom value for register values.
    """

    def __repr__(self):
        return "<Bottom>"


TOP = None
BOTTOM = BottomType()


class Constant:
    """
    Represents a constant value.
    """

    __slots__ = ("val",)

    def __init__(self, val):
        self.val = val

    def __eq__(self, other):
        if type(other) is Constant or isinstance(other, Constant):
            return self.val == other.val
        return False

    def __hash__(self):
        return hash((Constant, self.val))

    def __repr__(self):
        return repr(self.val)

    def __add__(self, other):
        if type(self) is type(other):
            return Constant(self.val + other.val)
        return other + self

    def __sub__(self, other):
        if type(self) is type(other):
            return Constant(self.val - other.val)
        raise CouldNotResolveException


class Register:
    """
    Represent a register.
    """

    __slots__ = ("bitlen", "offset")

    def __init__(self, offset, bitlen):
        self.offset = offset
        self.bitlen = bitlen

    def __hash__(self):
        return hash((Register, self.offset))

    def __eq__(self, other):
        if type(other) is Register or isinstance(other, Register):
            return self.offset == other.offset
        return False

    def __add__(self, other) -> OffsetVal:
        if type(other) is Constant:
            return OffsetVal(self, other.val)
        raise CouldNotResolveException

    def __repr__(self):
        return str(self.offset)


class OffsetVal:
    """
    Represent a value with an offset added.
    """

    __slots__ = (
        "_offset",
        "_reg",
    )

    def __init__(self, reg, offset):
        self._reg = reg
        self._offset = offset

    @property
    def reg(self):
        return self._reg

    @property
    def offset(self):
        return self._offset

    def __add__(self, other):
        if type(other) is Constant:
            return OffsetVal(self._reg, (self._offset + other.val) & (2**self.reg.bitlen - 1))
        raise CouldNotResolveException

    def __radd__(self, other):
        return self.__add__(other)

    def __sub__(self, other):
        if type(other) is Constant:
            return OffsetVal(self._reg, self._offset - other.val & (2**self.reg.bitlen - 1))
        raise CouldNotResolveException

    def __rsub__(self, other):
        raise CouldNotResolveException

    def __eq__(self, other):
        if type(other) is OffsetVal or isinstance(other, OffsetVal):
            return self.reg == other.reg and self.offset == other.offset
        return False

    def __lt__(self, other):
        if isinstance(other, OffsetVal):
            return self.reg == other.reg and self.offset < other.offset
        return False

    def __le__(self, other):
        if isinstance(other, OffsetVal):
            return self.reg == other.reg and self.offset <= other.offset
        return False

    def __hash__(self):
        return hash((type(self), self._reg, self._offset))

    def __repr__(self):
        return f"reg({self.reg}){(self.offset - 2**self.reg.bitlen) if self.offset != 0 else 0:+}"


class Eq:
    """
    Represent an equivalence condition.
    """

    __slots__ = ("val0", "val1")

    def __init__(self, val0, val1):
        self.val0 = val0
        self.val1 = val1

    def __hash__(self):
        return hash((type(self), self.val0, self.val1))


class Not:
    """
    The value `~expr + offset`.

    VMProtect writes `sub rsp, N` as `not(not(rsp) + N)`, so the tracker carries a negated register through an
    expression and folds the pair of negations back.
    """

    __slots__ = ("expr", "offset")

    def __init__(self, expr, offset):
        self.expr = expr
        self.offset = offset

    def __add__(self, other):
        if type(other) is Constant:
            return Not(self.expr, (self.offset + other.val) & (2**self.expr.reg.bitlen - 1))
        raise CouldNotResolveException

    def __radd__(self, other):
        return self.__add__(other)

    def __sub__(self, other):
        if type(other) is Constant:
            return Not(self.expr, (self.offset - other.val) & (2**self.expr.reg.bitlen - 1))
        raise CouldNotResolveException

    def __rsub__(self, other):
        raise CouldNotResolveException

    def __hash__(self):
        return hash((Not, self.expr, self.offset))

    def __eq__(self, other):
        return isinstance(other, Not) and self.expr == other.expr and self.offset == other.offset

    def __repr__(self):
        return f"NOT({self.expr})+{self.offset}"


def _resolve_not(v, bits: int):
    """
    Compute `~v` for a value of `bits` bits. `~(reg + o)` is `~reg - o` and `~(~reg + k)` is `reg - k`.
    """
    mask = (1 << bits) - 1
    if v is BOTTOM:
        return BOTTOM
    if type(v) is Constant:
        return Constant(~v.val & mask)
    if type(v) is OffsetVal and v.reg.bitlen == bits:
        return Not(OffsetVal(v.reg, 0), -v.offset & mask)
    if type(v) is Not and v.expr.reg.bitlen == bits:
        return OffsetVal(v.expr.reg, (v.expr.offset - v.offset) & mask)
    raise CouldNotResolveException


class Xor:
    """
    An unresolved `a ^ b`. We keep it only so that `a ^ b ^ a` folds back to `b`.
    """

    __slots__ = ("arg0", "arg1")

    def __init__(self, arg0, arg1):
        self.arg0 = arg0
        self.arg1 = arg1

    def __add__(self, other):
        raise CouldNotResolveException

    def __radd__(self, other):
        return self.__add__(other)

    def __sub__(self, other):
        raise CouldNotResolveException

    def __rsub__(self, other):
        raise CouldNotResolveException

    def __hash__(self):
        return hash((Xor, self.arg0, self.arg1))

    def __eq__(self, other):
        return isinstance(other, Xor) and self.arg0 == other.arg0 and self.arg1 == other.arg1

    def __repr__(self):
        return f"XOR({self.arg0},{self.arg1})"


class FrozenStackPointerTrackerState:
    """
    Abstract state for StackPointerTracker analysis with registers and memory values being in frozensets.
    """

    __slots__ = "is_tracking_memory", "memory", "regs", "resilient"

    def __init__(
        self,
        regs,
        memory,
        is_tracking_memory,
        resilient,
    ):
        self.regs = regs
        self.memory = memory
        self.is_tracking_memory = is_tracking_memory
        self.resilient = resilient

    def unfreeze(self):
        return StackPointerTrackerState(dict(self.regs), dict(self.memory), self.is_tracking_memory, self.resilient)

    def __hash__(self):
        if self.is_tracking_memory:
            return hash((FrozenStackPointerTrackerState, self.regs, self.memory, self.is_tracking_memory))
        return hash((FrozenStackPointerTrackerState, self.regs, self.is_tracking_memory))

    def merge(
        self, other, addr: int, reg_merge_cache: dict[tuple[int, int], Any], mem_merge_cache: dict[tuple[int, int], Any]
    ):
        return self.unfreeze().merge(other.unfreeze(), addr, reg_merge_cache, mem_merge_cache).freeze()

    def __eq__(self, other):
        if type(other) is FrozenStackPointerTrackerState or isinstance(other, FrozenStackPointerTrackerState):
            cond1 = self.regs == other.regs and self.is_tracking_memory == other.is_tracking_memory
            if self.is_tracking_memory:
                cond1 &= self.memory == other.memory
            return cond1
        return False


MAX_MEMORY_ENTRIES = 100


class StackPointerTrackerState:
    """
    Abstract state for StackPointerTracker analysis.
    """

    __slots__ = "_dirty_mem", "_dirty_regs", "is_tracking_memory", "memory", "regs", "resilient"

    def __init__(self, regs, memory, is_tracking_memory, resilient: bool):
        self.regs = regs
        if is_tracking_memory:
            self.memory = memory
        else:
            self.memory = {}
        self.is_tracking_memory = is_tracking_memory
        self.resilient = resilient
        # Bookkeeping for per-instruction delta capture by StackPointerTracker. `put`/`store` add the
        # written register offset / memory address here; `pop_dirty` then materializes a delta dict at
        # IMark boundaries and resets the sets. Avoids snapshotting and diffing the full state at every
        # instruction. Not propagated by `copy`/`freeze`: each fresh state starts with empty dirty sets,
        # since these markers are only meaningful within a single `_run_on_node` IR replay.
        self._dirty_regs: set[int] = set()
        self._dirty_mem: set[int] = set()

    def give_up_on_memory_tracking(self):
        self.memory = {}
        self.is_tracking_memory = False
        self._dirty_mem = set()
        return self

    def store(self, addr, val):
        # This is a strong update. An unresolved value, which is TOP, must still replace what the slot held.
        if self.is_tracking_memory and addr is not None:
            self.memory[addr] = val
            self._dirty_mem.add(addr)

        if len(self.memory) >= MAX_MEMORY_ENTRIES:
            self.give_up_on_memory_tracking()

    def pop_dirty(self):
        # Return (reg_delta, mem_delta) capturing the *current* values of every register / memory cell
        # written since the last call (or since construction), then reset the dirty sets. Called at each
        # IMark boundary so that StackPointerTracker can record one delta entry per instruction.
        reg_delta = {r: self.regs[r] for r in self._dirty_regs if r in self.regs}
        mem_delta = {m: self.memory[m] for m in self._dirty_mem if m in self.memory}
        self._dirty_regs = set()
        self._dirty_mem = set()
        return reg_delta, mem_delta

    def load(self, addr):
        if not self.is_tracking_memory:
            return TOP
        try:
            val = self.memory[addr]
            if val is not TOP:
                return val
        except KeyError:
            pass
        raise CouldNotResolveException

    def get(self, reg):
        try:
            val = self.regs[reg]
            if val is not TOP:
                return val
        except KeyError:
            pass
        raise CouldNotResolveException

    def put(self, reg, val, force: bool = False):
        # strong update, but we only update values for registers that are already in self.regs and ignore all other
        # registers. obviously, self.regs should be initialized with registers that should be considered during
        # tracking,
        if reg in self.regs or force:
            self.regs[reg] = val
            self._dirty_regs.add(reg)

    def copy(self):
        return StackPointerTrackerState(self.regs.copy(), self.memory.copy(), self.is_tracking_memory, self.resilient)

    def freeze(self):
        return FrozenStackPointerTrackerState(
            frozenset(self.regs.items()), frozenset(self.memory.items()), self.is_tracking_memory, self.resilient
        )

    def __eq__(self, other):
        if type(other) is StackPointerTrackerState or isinstance(other, StackPointerTrackerState):
            cond1 = self.regs == other.regs and self.is_tracking_memory == other.is_tracking_memory
            if self.is_tracking_memory:
                cond1 &= self.memory == other.memory
            return cond1
        return False

    def __hash__(self):
        if self.is_tracking_memory:
            return hash((StackPointerTrackerState, self.regs, self.memory, self.is_tracking_memory))
        return hash((StackPointerTrackerState, self.regs, self.is_tracking_memory))

    def merge(
        self, other, addr: int, reg_merge_cache: dict[tuple[int, int], Any], mem_merge_cache: dict[tuple[int, int], Any]
    ):
        return StackPointerTrackerState(
            regs=_dict_merge(self.regs, other.regs, self.resilient, addr, reg_merge_cache),
            memory=_dict_merge(self.memory, other.memory, self.resilient, addr, mem_merge_cache),
            is_tracking_memory=self.is_tracking_memory and other.is_tracking_memory,
            resilient=self.resilient or other.resilient,
        )


def _dict_merge(d1, d2, resilient: bool, addr: int, merge_cache: dict[tuple[int, int], Any]):
    all_keys = set(d1.keys()) | set(d2.keys())
    merged = {}
    for k in all_keys:
        if k not in d1 or d1[k] is TOP or (k not in d2 or d2[k] is TOP):
            merged[k] = TOP
        elif d1[k] is BOTTOM:
            merged[k] = d2[k]
        elif d2[k] is BOTTOM or d1[k] == d2[k]:
            merged[k] = d1[k]
        else:  # d1[k] != d2[k]
            if resilient and isinstance(d1[k], OffsetVal) and isinstance(d2[k], OffsetVal):
                if (addr, k) in merge_cache:
                    merged[k] = merge_cache[(addr, k)]
                else:
                    v = min(d1[k], d2[k])
                    merge_cache[(addr, k)] = v
                    merged[k] = v
            else:
                merged[k] = TOP
    return merged


class CouldNotResolveException(Exception):
    """
    An exception used in StackPointerTracker analysis to represent internal resolving failures.
    """


IROP_CONVERT_REGEX = re.compile(r"^Iop_(\d+)(U{0,1})to(\d+)(U{0,1})$")


def abi_entry_sp_alignment(arch) -> tuple[int, int]:
    """
    Get `(modulus, residue)`, which is what the ABI says about the incoming stack pointer modulo `modulus`.

    The SysV and Microsoft x64 ABIs both call with a 16-byte aligned stack, so rsp + 8 is 16-aligned on entry.
    We only assume word alignment elsewhere.
    """
    if arch.name == "AMD64":
        return 16, 8
    return arch.bytes, 0


def vm_entry_sp_alignment(project) -> tuple[int, int]:
    """
    Get `(modulus, residue)` of sp on entry to a devirtualized VM body.

    VM deobfuscation explores the VM body from a state whose sp is preconstrained to one value. The value is
    the `vm_sp_start_value` of the VM deobfuscation context, or `arch.initial_sp` of a blank state when it is not set.
    """
    ctx = existing_vm_context(project)
    start = None if ctx is None else ctx.vm_sp_start_value
    if start is None:
        start = project.arch.initial_sp
    return 1 << 16, start & 0xFFFF


class StackPointerTracker(Analysis, ForwardAnalysis):
    """
    Track the offset of stack pointer at the end of each basic block of a function.
    """

    def __init__(
        self,
        func: Function | None,
        reg_offsets: set[int],
        block: Block | None = None,
        track_memory=True,
        cross_insn_opt=True,
        initial_reg_values=None,
        resilient: bool = True,
        cross_insn_opt_callback: Callable[[int, int], bool] | None = None,
        flavor: str | None = None,
        entry_sp_alignment: tuple[int, int] | None = None,
    ):
        """
        :param flavor:  The decompilation flavor whose callee and call-site prototypes are consulted (None: the
                        default flavor).
        :param entry_sp_alignment: `(modulus, residue)` that is known of the incoming sp. With it, we only align a
                        stack address where the result is known. Without it, we ignore an alignment mask.
        """
        if func is not None:
            if not func.normalized:
                # Make a copy before normalizing the function
                func = func.copy()
                func.normalize()
            graph_visitor = visitors.FunctionGraphVisitor(func)
        elif block is not None:
            graph_visitor = visitors.SingleNodeGraphVisitor(block)
        else:
            raise ValueError("StackPointerTracker must work on either a function or a single block.")

        super().__init__(order_jobs=False, allow_merging=True, allow_widening=track_memory, graph_visitor=graph_visitor)

        self.track_mem = track_memory
        self._entry_sp_alignment = entry_sp_alignment
        self._initial_reg_values = initial_reg_values
        self._func = func
        self._flavor = flavor
        self.reg_offsets = reg_offsets
        self.reg_values: dict[int, dict[int, Any]] = defaultdict(dict)
        self.mem_values: dict[int, dict[int, Any]] = defaultdict(dict)
        self.reg_deltas: dict[int, dict[int, dict[int, Any]]] = {}
        self.mem_deltas: dict[int, dict[int, dict[int, Any]]] = {}
        self._block_meta: dict[int, tuple[bool, bool]] = {}
        self._sorted_block_addrs: list[int] = []
        self._blocks = {}
        # Per-instruction lookups normally derive the containing block and the position inside it from
        # address arithmetic. Blocks synthesized by VM deobfuscation combine instructions from many source
        # blocks, so their addresses are neither inside `[addr, addr + size)` nor monotonic. We give those
        # blocks an explicit index. Both dicts stay empty otherwise.
        self._nonlinear_insns: dict[int, int] = {}  # maps an instruction address to its block address
        self._nonlinear_block_insns: dict[int, tuple[int, ...]] = {}  # maps a block address to its ordered insn addrs
        self._curr_insn_addrs: list[int] = []
        self._reg_value_at_block_start = defaultdict(dict)
        self.cross_insn_opt = cross_insn_opt
        self._cross_insn_opt_callback = cross_insn_opt_callback
        self._resilient = resilient
        # Each call instruction maps to how far its callee moves sp, or None if the amount is not a constant.
        # We measure from sp after the return-address push to sp after the callee returns.
        self.call_sp_adjustments: dict[int, int | None] = {}
        # in resilience mode, cache previously merged values to ensure we reach a fixed point
        self._reg_merge_cache = {}
        self._mem_merge_cache = {}

        if initial_reg_values:
            block_start_addr = func.addr if func is not None else block.addr  # type: ignore
            self._reg_value_at_block_start[block_start_addr] = initial_reg_values

        self._itstate_regoffset = None
        if is_arm_arch(self.project.arch):
            self._itstate_regoffset = self.project.arch.registers["itstate"][0]

        _l.debug("Running on function %r", self._func)
        self._analyze()

    def _index_block_insns(self, block_addr: int, block_size: int | None, insn_addrs: list[int]) -> None:
        """
        Index `block_addr` explicitly if its instruction addresses are not laid out linearly.
        Linear addresses are all inside `[block_addr, block_addr + block_size)` and strictly increasing.
        """
        end = block_addr + block_size if block_size else block_addr
        prev = -1
        for a in insn_addrs:
            if not (block_addr <= a < end) or a <= prev:
                break
            prev = a
        else:
            self._nonlinear_block_insns.pop(block_addr, None)
            return
        self._nonlinear_block_insns[block_addr] = tuple(insn_addrs)
        for a in insn_addrs:
            self._nonlinear_insns[a] = block_addr

    def _insn_addrs_of_block(self, block_addr: int) -> Sequence[int] | None:
        order = self._nonlinear_block_insns.get(block_addr)
        if order is not None:
            return order
        block = self._blocks.get(block_addr)
        return None if block is None else block.instruction_addrs

    def _block_addr_for_insn(self, insn_addr: int) -> int | None:
        block_addr = self._nonlinear_insns.get(insn_addr)
        if block_addr is not None:
            return block_addr
        idx = bisect.bisect_right(self._sorted_block_addrs, insn_addr) - 1
        if idx < 0:
            return None
        block_addr = self._sorted_block_addrs[idx]
        block = self._blocks.get(block_addr)
        if block is None or insn_addr >= block_addr + block.size:
            return None
        return block_addr

    def _value_for(self, addr, pre_or_post, store, deltas, key):
        block_addr = self._block_addr_for_insn(addr)
        if block_addr is None:
            return TOP
        per_block = store.get(key)
        if per_block is None or block_addr not in per_block:
            return TOP
        val = per_block[block_addr]
        block_deltas = deltas.get(block_addr)
        if block_deltas:
            include_target = pre_or_post == "post"
            order = self._nonlinear_block_insns.get(block_addr)
            if order is None:
                target = addr - block_addr
                for off in sorted(block_deltas):
                    if off > target or (off == target and not include_target):
                        break
                    inner = block_deltas[off]
                    if key in inner:
                        val = inner[key]
            elif self._nonlinear_insns.get(addr) != block_addr:
                # `addr` only reached this block through the address-range fallback, and is not one of its
                # instructions
                return TOP
            else:
                # addresses do not order the instructions here, so we replay them in execution order
                for insn_addr in order:
                    if insn_addr == addr and not include_target:
                        break
                    inner = block_deltas.get(insn_addr - block_addr)
                    if inner is not None and key in inner:
                        val = inner[key]
                    if insn_addr == addr:
                        break
        return val

    def _offset_for(self, addr, pre_or_post, reg):
        regval = self._value_for(addr, pre_or_post, self.reg_values, self.reg_deltas, reg)
        if type(regval) is not OffsetVal:
            # a Not, Xor or Eq is not a stack offset, even though some of them have an `offset`
            return TOP
        return regval.offset

    def offset_after(self, addr, reg):
        return self._offset_for(addr, "post", reg)

    def offset_before(self, addr, reg):
        return self._offset_for(addr, "pre", reg)

    def offset_after_block(self, block_addr, reg):
        instr_addrs = self._insn_addrs_of_block(block_addr)
        if not instr_addrs:
            return TOP
        return self.offset_after(instr_addrs[-1], reg)

    def offset_before_block(self, block_addr, reg):
        instr_addrs = self._insn_addrs_of_block(block_addr)
        if not instr_addrs:
            return TOP
        return self.offset_before(instr_addrs[0], reg)

    def _constant_for(self, addr, pre_or_post, reg):
        regval = self._value_for(addr, pre_or_post, self.reg_values, self.reg_deltas, reg)
        if type(regval) is Constant:
            return regval.val
        return TOP

    def constant_after(self, addr, reg):
        return self._constant_for(addr, "post", reg)

    def constant_before(self, addr, reg):
        return self._constant_for(addr, "pre", reg)

    def constant_after_block(self, block_addr, reg):
        instr_addrs = self._insn_addrs_of_block(block_addr)
        if not instr_addrs:
            return TOP
        return self.constant_after(instr_addrs[-1], reg)

    def constant_before_block(self, block_addr, reg):
        instr_addrs = self._insn_addrs_of_block(block_addr)
        if not instr_addrs:
            return TOP
        return self.constant_before(instr_addrs[0], reg)

    @property
    def inconsistent(self):
        return any(self.inconsistent_for(r) for r in self.reg_offsets)

    def inconsistent_for(self, reg):
        if self._func is None:
            raise ValueError("inconsistent_for() is only supported in function mode")
        return any(self.offset_after_block(endpoint.addr, reg) is TOP for endpoint in self._func.endpoints)

    def lowest_offset(self, reg) -> int | None:
        """
        The lowest (signed) offset ``reg`` takes relative to its own initial value anywhere in the function.
        """
        lowest = None
        values = list(self.reg_values.get(reg, {}).values())
        for block_deltas in self.reg_deltas.values():
            for inner in block_deltas.values():
                if reg in inner:
                    values.append(inner[reg])
        for v in values:
            if type(v) is not OffsetVal or v.reg.offset != reg:
                continue
            bits = v.reg.bitlen
            off = v.offset - (1 << bits) if v.offset >= 1 << (bits - 1) else v.offset
            if lowest is None or off < lowest:
                lowest = off
        return lowest

    def offsets_for(self, reg):
        if self._func is None:
            raise ValueError("offsets_for() is only supported in function mode")
        return [
            o for block in self._func.blocks if (o := self.offset_after_block(block.addr, reg)) not in (TOP, BOTTOM)
        ]

    #
    # Overridable methods
    #

    def _pre_analysis(self):
        pass

    def _intra_analysis(self):
        pass

    def _post_analysis(self):
        pass

    def _get_register(self, offset) -> Register:
        name = self.project.arch.register_names[offset]
        size = self.project.arch.registers[name][1]
        return Register(offset, size * self.project.arch.byte_width)

    def _initial_abstract_state(self, node: BlockNode):
        if self._func is None:
            # in single-block mode, at the beginning of the block, we set each tracking register to their initial values
            initial_regs = {r: OffsetVal(self._get_register(r), 0) for r in self.reg_offsets}
        else:
            # function mode
            if node.addr == self._func.addr:
                # at the beginning of the function, we set each tracking register to their "initial values"
                initial_regs = {r: OffsetVal(self._get_register(r), 0) for r in self.reg_offsets}
            else:
                # if we are requesting initial states for blocks that are not the starting point of this function, we
                # are probably dealing with dangling blocks (those without a predecessor due to CFG recovery failures).
                # Setting register values to fresh ones will cause problems down the line when merging with normal
                # register values happen. therefore, we set their values to BOTTOM. these BOTTOMs will be replaced once
                # a merge with normal blocks happen.
                initial_regs = dict.fromkeys(self.reg_offsets, BOTTOM)

        return StackPointerTrackerState(
            regs=initial_regs, memory={}, is_tracking_memory=self.track_mem, resilient=self._resilient
        ).freeze()

    def _merge_into_block_start(self, block_addr: int, state: StackPointerTrackerState) -> StackPointerTrackerState:
        """
        Merge ``state`` (this iteration's block-start) with whatever is already stored for ``block_addr``,
        write the merged result back, and return it.
        """
        if block_addr in self._block_meta:
            prev_regs = {
                r: per_block[block_addr] for r, per_block in self.reg_values.items() if block_addr in per_block
            }
            prev_mem = {m: per_block[block_addr] for m, per_block in self.mem_values.items() if block_addr in per_block}
            prev_itm, prev_res = self._block_meta[block_addr]
            prev = StackPointerTrackerState(prev_regs, prev_mem, prev_itm, prev_res)
            state = prev.merge(state, block_addr, self._reg_merge_cache, self._mem_merge_cache)
        for r, v in state.regs.items():
            self.reg_values[r][block_addr] = v
        for m, v in state.memory.items():
            self.mem_values[m][block_addr] = v
        self._block_meta[block_addr] = (state.is_tracking_memory, state.resilient)
        return state

    def _record_delta(self, block_addr: int, insn_offset: int, reg_delta: dict, mem_delta: dict):
        if reg_delta:
            self.reg_deltas.setdefault(block_addr, {})[insn_offset] = reg_delta
        if mem_delta:
            self.mem_deltas.setdefault(block_addr, {})[insn_offset] = mem_delta

    def _run_on_node(self, node: BlockNode, state):
        cross_insn_opt = self.cross_insn_opt
        if self._cross_insn_opt_callback is not None:
            cross_insn_opt = self._cross_insn_opt_callback(node.addr, node.size)

        # The nodes of the VM-deobfuscation function graph carry their own rewritten IRSBs, and there
        # are no bytes to lift at their addresses.
        node_irsb = getattr(node, "irsb", None)
        if node_irsb is not None:
            block = node
            self._blocks[node.addr] = node
        else:
            block = self.project.factory.block(node.addr, size=node.size, cross_insn_opt=cross_insn_opt)
            self._blocks[node.addr] = block
        if not self._sorted_block_addrs or self._sorted_block_addrs[-1] != node.addr:
            idx = bisect.bisect_left(self._sorted_block_addrs, node.addr)
            if idx >= len(self._sorted_block_addrs) or self._sorted_block_addrs[idx] != node.addr:
                self._sorted_block_addrs.insert(idx, node.addr)

        state = state.unfreeze()
        _l.debug("START:       Running on block at %x", node.addr)
        _l.debug("Regs: %s", state.regs)
        _l.debug("Mem: %s", state.memory)
        curr_stmt_start_addr = None

        vex_block = None
        if node_irsb is not None:
            vex_block = node_irsb
        else:
            with contextlib.suppress(SimTranslationError):
                vex_block = block.vex

        if node.addr in self._reg_value_at_block_start:
            for reg, val in self._reg_value_at_block_start[node.addr].items():
                state.put(reg, val)

        # merge this iteration's block-start state with what's already stored, and use the merged state going forward
        state = self._merge_into_block_start(node.addr, state)

        # deltas are deterministic given the (merged) block-start state, so regenerate from scratch
        self.reg_deltas.pop(node.addr, None)
        self.mem_deltas.pop(node.addr, None)
        # discard any dirty markers carried over from setup; only IR-driven changes should be captured as deltas
        state.pop_dirty()

        self._curr_insn_addrs = []
        if vex_block is not None:
            if isinstance(vex_block, pyvex.IRSB):
                curr_stmt_start_addr = self._process_vex_irsb(node, vex_block, state)
            elif pypcode is not None and isinstance(vex_block, pcode.lifter.IRSB):  # type: ignore
                curr_stmt_start_addr = self._process_pcode_irsb(node, vex_block, state)
            else:
                raise NotImplementedError(f"Unsupported block type {type(vex_block)}")

        if curr_stmt_start_addr is not None:
            reg_delta, mem_delta = state.pop_dirty()
            self._record_delta(node.addr, curr_stmt_start_addr - node.addr, reg_delta, mem_delta)

        self._index_block_insns(node.addr, getattr(block, "size", None), self._curr_insn_addrs)

        _l.debug("FINISH:      After running on block at %x", node.addr)
        _l.debug("Regs: %s", state.regs)
        _l.debug("Mem: %s", state.memory)

        output_state = state.freeze()
        return None, output_state

    def _resolve_vex_expr(self, tmps: dict, state: StackPointerTrackerState, expr):
        if type(expr) is pyvex.IRExpr.Binop:
            arg0, arg1 = expr.args
            if expr.op.startswith("Iop_Add"):
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                if arg0_expr is None:
                    raise CouldNotResolveException
                if arg0_expr is BOTTOM:
                    return BOTTOM
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if arg1_expr is None:
                    raise CouldNotResolveException
                if arg1_expr is BOTTOM:
                    return BOTTOM
                return arg0_expr + arg1_expr  # type: ignore
            if expr.op.startswith("Iop_Sub"):
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                if arg0_expr is None:
                    raise CouldNotResolveException
                if arg0_expr is BOTTOM:
                    return BOTTOM
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if arg1_expr is None:
                    raise CouldNotResolveException
                if arg1_expr is BOTTOM:
                    return BOTTOM
                return arg0_expr - arg1_expr  # type: ignore
            if expr.op.startswith("Iop_And"):
                # handle stack pointer alignments
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if (
                    isinstance(arg1_expr, (Register, OffsetVal))
                    and isinstance(arg0_expr, Constant)
                    and is_alignment_mask(arg0_expr.val)
                ):
                    return self._align(arg1_expr, arg0_expr.val)
                if (
                    isinstance(arg0_expr, (Register, OffsetVal))
                    and isinstance(arg1_expr, Constant)
                    and is_alignment_mask(arg1_expr.val)
                ):
                    return self._align(arg0_expr, arg1_expr.val)
                # also handle bitwise-and between constants
                if isinstance(arg0_expr, Constant) and isinstance(arg1_expr, Constant):
                    return Constant(arg0_expr.val & arg1_expr.val)
                if isinstance(arg0_expr, (OffsetVal, Not)) and arg0_expr == arg1_expr:
                    # x & x. The NOR of VMProtect is ~a & ~b.
                    return arg0_expr
            elif expr.op.startswith("Iop_Or"):
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if arg0_expr == arg1_expr:
                    # x | x
                    return arg1_expr
            elif expr.op.startswith("Iop_Xor"):
                # handle bitwise-xor between constants, and fold a ^ b ^ a back to b
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if isinstance(arg0_expr, Constant) and isinstance(arg1_expr, Constant):
                    return Constant(arg0_expr.val ^ arg1_expr.val)
                if isinstance(arg0_expr, Xor) and not isinstance(arg1_expr, Xor):
                    if arg0_expr.arg0 == arg1_expr:
                        return arg0_expr.arg1
                    if arg0_expr.arg1 == arg1_expr:
                        return arg0_expr.arg0
                elif isinstance(arg1_expr, Xor) and not isinstance(arg0_expr, Xor):
                    if arg1_expr.arg0 == arg0_expr:
                        return arg1_expr.arg1
                    if arg1_expr.arg1 == arg0_expr:
                        return arg1_expr.arg0
                elif arg0_expr is not None and arg1_expr is not None:
                    return Xor(arg0_expr, arg1_expr)
            elif expr.op.startswith("Iop_CmpEQ"):
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if isinstance(arg0_expr, (Register, OffsetVal)) and isinstance(arg1_expr, (Register, OffsetVal)):
                    return Eq(arg0_expr, arg1_expr)
            elif expr.op.startswith("Iop_CmpNE"):
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if isinstance(arg0_expr, Constant) and isinstance(arg1_expr, Constant):
                    return Constant(1 if arg0_expr.val == arg1_expr.val else 0)
            elif expr.op.startswith(("Iop_Shl", "Iop_Shr", "Iop_Sar")):
                arg0_expr = self._resolve_vex_expr(tmps, state, arg0)
                arg1_expr = self._resolve_vex_expr(tmps, state, arg1)
                if isinstance(arg1_expr, Constant) and arg1_expr.val == 0:
                    # a shift by zero is VMProtect junk and returns its operand
                    return arg0_expr
                if (
                    expr.op.startswith("Iop_Shr")
                    and isinstance(arg0_expr, Constant)
                    and isinstance(arg1_expr, Constant)
                ):
                    return Constant(arg0_expr.val >> arg1_expr.val)
            raise CouldNotResolveException
        if type(expr) is pyvex.IRExpr.RdTmp and expr.tmp in tmps and tmps[expr.tmp] is not None:
            return tmps[expr.tmp]
        if type(expr) is pyvex.IRExpr.Const:
            return Constant(expr.con.value)
        if type(expr) is pyvex.IRExpr.Get:
            if self._itstate_regoffset is not None and expr.offset == self._itstate_regoffset:
                return Constant(0)
            return state.get(expr.offset)
        if type(expr) is pyvex.IRExpr.ITE:
            cond = self._resolve_vex_expr(tmps, state, expr.cond)
            if isinstance(cond, Constant):
                return (
                    self._resolve_vex_expr(tmps, state, expr.iftrue)
                    if cond.val == 1
                    else self._resolve_vex_expr(tmps, state, expr.iffalse)
                )
        if type(expr) is pyvex.IRExpr.Unop:
            if expr.op.startswith("Iop_Not") and expr.op[7:].isdigit():
                return _resolve_not(self._resolve_vex_expr(tmps, state, expr.args[0]), int(expr.op[7:]))
            m = IROP_CONVERT_REGEX.match(expr.op)
            if m is not None:
                from_bits = int(m.group(1))
                # from_unsigned = m.group(2) == "U"
                to_bits = int(m.group(3))
                # to_unsigned = m.group(4) == "U"
                v = self._resolve_vex_expr_or_top(tmps, state, expr.args[0])
                if isinstance(v, Constant):
                    if from_bits > to_bits:
                        # truncation
                        mask = (1 << to_bits) - 1
                        return Constant(v.val & mask)
                    return v
                if isinstance(v, Eq):
                    return v
                return TOP
        elif type(expr) is pyvex.IRExpr.CCall and expr.callee.name == "armg_calculate_condition":
            # this is a hack for handling ARM THUMB conditional instructions and may not always work...
            return Constant(0)
        elif self.track_mem and type(expr) is pyvex.IRExpr.Load:
            return state.load(self._resolve_vex_expr(tmps, state, expr.addr))
        raise CouldNotResolveException

    def _resolve_vex_expr_or_top(self, tmps: dict, state: StackPointerTrackerState, expr):
        try:
            return self._resolve_vex_expr(tmps, state, expr)
        except CouldNotResolveException:
            return TOP

    def _align(self, value, mask: int):
        """Compute `value & mask` for an alignment mask."""
        if self._entry_sp_alignment is None:
            return value
        if isinstance(value, Register):
            value = OffsetVal(value, 0)
        sp = self.project.arch.sp_offset
        full = 2**value.reg.bitlen - 1
        gran = (~mask & full) + 1
        modulus, residue = self._entry_sp_alignment
        if value.reg.offset != sp or modulus % gran != 0:
            # the mask is coarser than the known alignment of the incoming sp, so the result is unknown
            raise CouldNotResolveException
        initial = (self._initial_reg_values or {}).get(sp)
        shift = initial.offset if isinstance(initial, OffsetVal) else 0
        return OffsetVal(value.reg, (value.offset - (residue + value.offset - shift) % gran) & full)

    def _process_vex_irsb(self, node, vex_block: pyvex.IRSB, state: StackPointerTrackerState) -> int | None:
        tmps = {}
        curr_stmt_start_addr = None

        def resolve_expr(expr):
            return self._resolve_vex_expr_or_top(tmps, state, expr)

        def resolve_stmt(stmt):
            if type(stmt) is pyvex.IRStmt.WrTmp:
                tmps[stmt.tmp] = resolve_expr(stmt.data)
            elif self.track_mem and type(stmt) is pyvex.IRStmt.Store:
                state.store(resolve_expr(stmt.addr), resolve_expr(stmt.data))
            elif type(stmt) is pyvex.IRStmt.Put:
                if exit_observed and stmt.offset == self.project.arch.sp_offset:
                    return
                state.put(stmt.offset, resolve_expr(stmt.data))
            else:
                raise CouldNotResolveException

        exit_observed = False
        for stmt in vex_block.statements:
            if type(stmt) is pyvex.IRStmt.IMark:
                if curr_stmt_start_addr is not None:
                    # we've reached a new instruction. record the previous instruction's delta
                    reg_delta, mem_delta = state.pop_dirty()
                    self._record_delta(node.addr, curr_stmt_start_addr - node.addr, reg_delta, mem_delta)
                curr_stmt_start_addr = stmt.addr + stmt.delta
                self._curr_insn_addrs.append(curr_stmt_start_addr)
            elif (
                type(stmt) is pyvex.IRStmt.Exit
                and curr_stmt_start_addr in vex_block.instruction_addresses
                and vex_block.instruction_addresses.index(curr_stmt_start_addr) == vex_block.instructions - 1
            ):
                exit_observed = True
                if (
                    type(stmt.guard) is pyvex.IRExpr.RdTmp
                    and stmt.guard.tmp in tmps
                    and isinstance(stmt.dst, pyvex.IRConst.IRConst)
                ):
                    guard = tmps[stmt.guard.tmp]
                    if isinstance(guard, Eq):
                        for reg, val in state.regs.items():
                            if reg in {self.project.arch.sp_offset, self.project.arch.bp_offset}:
                                cond = None
                                if val == guard.val0:
                                    cond = guard.val1
                                elif val == guard.val1:
                                    cond = guard.val0
                                if cond is not None:
                                    self._reg_value_at_block_start[stmt.dst.value][reg] = cond
            else:
                with contextlib.suppress(CouldNotResolveException):
                    resolve_stmt(stmt)

        # stack pointer adjustment
        if self.project.arch.sp_offset in self.reg_offsets and vex_block.jumpkind == "Ijk_Call":
            ret_pop = self.project.arch.bytes if self.project.arch.call_pushes_ret else 0
            if self.project.arch.call_pushes_ret:
                # pop the return address on the stack
                try:
                    v = state.get(self.project.arch.sp_offset)
                    incremented = BOTTOM if v is BOTTOM else v + Constant(self.project.arch.bytes)
                    state.put(self.project.arch.sp_offset, incremented)
                except CouldNotResolveException:
                    pass
            # who are we calling?
            callees = [] if self._func is None else self._find_callees(node)
            sp_adjusted = False
            if len(callees) == 1:
                callee = callees[0]
                if callee.info.get("is_rust_probestack", False):
                    # sp = sp - rax/eax right after returning from the call
                    rust_probe_stack_rax_regname: str | None = None
                    if self.project.arch.name == "AMD64":
                        rust_probe_stack_rax_regname = "rax"
                    elif self.project.arch.name == "X86":
                        rust_probe_stack_rax_regname = "eax"

                    if rust_probe_stack_rax_regname is not None:
                        for stmt in reversed(vex_block.statements):
                            if (
                                isinstance(stmt, pyvex.IRStmt.Put)
                                and stmt.offset == self.project.arch.registers[rust_probe_stack_rax_regname][0]
                                and isinstance(stmt.data, pyvex.IRExpr.Const)
                            ):
                                sp_adjusted = True
                                state.put(stmt.offset, Constant(stmt.data.con.value), force=True)
                                break

                if not sp_adjusted and is_stack_probe(callee):
                    # the probe moves sp by rax
                    ret_pop = None
                    # sp = sp - rax, but it's adjusted within the callee
                    chkstk_stack_rax_regname: str | None = None
                    if self.project.arch.name == "AMD64":
                        chkstk_stack_rax_regname = "rax"
                    elif self.project.arch.name == "X86":
                        chkstk_stack_rax_regname = "eax"

                    if chkstk_stack_rax_regname is not None:
                        for stmt in reversed(vex_block.statements):
                            if (
                                isinstance(stmt, pyvex.IRStmt.Put)
                                and stmt.offset == self.project.arch.registers[chkstk_stack_rax_regname][0]
                                and isinstance(stmt.data, pyvex.IRExpr.Const)
                                and self.project.arch.sp_offset in state.regs
                            ):
                                sp_adjusted = True
                                sp_v = state.regs[self.project.arch.sp_offset]
                                if sp_v is not None:
                                    sp_v -= Constant(stmt.data.con.value)
                                    state.put(self.project.arch.sp_offset, sp_v, force=True)  # sp -= OFFSET
                                    state.put(stmt.offset, Constant(0), force=True)  # rax = 0
                                break

            cleanup = self._apply_callee_cleanup(node, callees, state)
            self._record_call_sp_adjustment(curr_stmt_start_addr, ret_pop, cleanup)

        return curr_stmt_start_addr

    def _process_pcode_irsb(self, node, pcode_irsb: pcode.lifter.IRSB, state: StackPointerTrackerState) -> int | None:
        unique = {}
        curr_stmt_start_addr = None

        def _resolve_expr(varnode: pypcode.Varnode):
            if varnode.space.name == "register":
                return state.get(varnode.offset)
            if varnode.space.name == "unique":
                key = (varnode.offset, varnode.size)
                if key not in unique:
                    raise CouldNotResolveException
                return unique[key]
            if varnode.space.name == "const":
                return Constant(varnode.offset)
            raise CouldNotResolveException

        def resolve_expr(varnode: pypcode.Varnode):
            try:
                return _resolve_expr(varnode)
            except CouldNotResolveException:
                return TOP

        def resolve_op(op: pypcode.PcodeOp):
            if op.opcode == pypcode.OpCode.INT_ADD and len(op.inputs) == 2:
                input0, input1 = op.inputs
                input0_v = resolve_expr(input0)
                input1_v = resolve_expr(input1)
                if isinstance(input0_v, (Register, OffsetVal)) and isinstance(input1_v, Constant):
                    v = input0_v + input1_v
                else:
                    raise CouldNotResolveException
            elif op.opcode == pypcode.OpCode.COPY:
                v = resolve_expr(op.inputs[0])
            else:
                # unsupported opcode
                raise CouldNotResolveException

            # write the output
            if op.output.space.name == "unique":
                offset, size = op.output.offset, op.output.size
                unique[(offset, size)] = v
            elif op.output.space.name == "register":
                state.put(op.output.offset, v)
            else:
                raise CouldNotResolveException

        is_call = False
        for op in pcode_irsb._ops:
            if op.opcode == pypcode.OpCode.IMARK:
                if curr_stmt_start_addr is not None:
                    # we've reached a new instruction. record the previous instruction's delta
                    reg_delta, mem_delta = state.pop_dirty()
                    self._record_delta(node.addr, curr_stmt_start_addr - node.addr, reg_delta, mem_delta)
                curr_stmt_start_addr = op.inputs[0].offset
                self._curr_insn_addrs.append(curr_stmt_start_addr)
            else:
                with contextlib.suppress(CouldNotResolveException):
                    resolve_op(op)

                is_call |= op.opcode == pypcode.OpCode.CALL

        # stack pointer adjustment
        if self.project.arch.sp_offset in self.reg_offsets and is_call:
            if self.project.arch.call_pushes_ret:
                # pop the return address on the stack
                try:
                    v = state.get(self.project.arch.sp_offset)
                    incremented = BOTTOM if v is BOTTOM else v + Constant(self.project.arch.bytes)
                    state.put(self.project.arch.sp_offset, incremented)
                except CouldNotResolveException:
                    pass
            # who are we calling?
            callees = [] if self._func is None else self._find_callees(node)
            cleanup = self._apply_callee_cleanup(node, callees, state)
            self._record_call_sp_adjustment(
                curr_stmt_start_addr, self.project.arch.bytes if self.project.arch.call_pushes_ret else 0, cleanup
            )

        return curr_stmt_start_addr

    def _record_call_sp_adjustment(self, call_insn: int | None, ret_pop: int | None, cleanup: int) -> None:
        if call_insn is not None:
            self.call_sp_adjustments[call_insn] = None if ret_pop is None else ret_pop + cleanup

    def _merge_states(self, node, *states: FrozenStackPointerTrackerState):
        merged_state = states[0]
        for other in states[1:]:
            merged_state = merged_state.merge(other, node.addr, self._reg_merge_cache, self._mem_merge_cache)
        return merged_state, merged_state == states[0]

    def _callsite_cc_and_prototype(self, node, callees: list[Function]) -> tuple[SimCC, SimTypeFunction] | None:
        # same precedence as CallSiteMaker: manual call-site prototype > callee function > inferred call-site prototype
        callsite_protos = self.kb.callsite_prototypes
        flavor = self._flavor
        if callsite_protos.is_prototype_manual(node.addr, flavor=flavor):
            cc = callsite_protos.get_cc(node.addr, kind=CallsitePrototypeKind.MANUAL, flavor=flavor)
            proto = callsite_protos.get_prototype(node.addr, kind=CallsitePrototypeKind.MANUAL, flavor=flavor)
            if cc is not None and proto is not None:
                return cc, proto

        known = [
            (callee, callee_proto)
            for callee in callees
            if callee.calling_convention is not None and (callee_proto := callee.get_prototype(flavor)) is not None
        ]
        if known:
            callee, proto = next(((c, p) for c, p in known if c.calling_convention.CALLEE_CLEANUP), known[0])  # type: ignore
            assert callee.calling_convention is not None
            if callee.prototype_libname and callee.uses_default_prototype_for(flavor):
                # only the C prototype comes from a C library
                proto = dereference_simtype_by_lib(proto, callee.prototype_libname)
            assert isinstance(proto, SimTypeFunction)
            return callee.calling_convention, proto

        cc = callsite_protos.get_cc(node.addr, flavor=flavor)
        proto = callsite_protos.get_prototype(node.addr, flavor=flavor)
        if cc is not None and proto is not None:
            return cc, proto
        return None

    def _callee_cleanup_size(self, cc: SimCC, proto: SimTypeFunction) -> int:
        """
        The number of argument bytes a callee-cleanup callee pops off the stack upon returning.
        """
        locs = cc.arg_locs(proto)
        if proto.returnty is not None and cc.return_in_implicit_outparam(proto.returnty):
            ret_loc = cc.return_val(proto.returnty)
            assert isinstance(ret_loc, SimReferenceArgument)
            locs.append(ret_loc.ptr_loc)
        stack_end = max(
            (
                leaf.stack_offset + leaf.size
                for loc in locs
                for leaf in loc.get_footprint()
                if isinstance(leaf, SimStackArg)
            ),
            default=cc.STACKARG_SP_DIFF,
        )
        size = stack_end - cc.STACKARG_SP_DIFF
        slot = self.project.arch.bytes
        return (size + slot - 1) // slot * slot

    def _apply_callee_cleanup(self, node, callees: list[Function], state: StackPointerTrackerState) -> int:
        """
        Pop the stack arguments of the callee if the callee cleans them up. Return the number of bytes popped.
        """
        r = self._callsite_cc_and_prototype(node, callees)
        if r is None:
            return 0
        cc, proto = r
        if not cc.CALLEE_CLEANUP:
            return 0
        cleanup_size = self._callee_cleanup_size(cc, proto)
        try:
            v = state.get(self.project.arch.sp_offset)
            if v is BOTTOM:
                state.put(self.project.arch.sp_offset, BOTTOM)
                return cleanup_size
            if cleanup_size > 0:
                state.put(self.project.arch.sp_offset, v + Constant(cleanup_size))
        except CouldNotResolveException:
            pass
        return cleanup_size

    def callee_cleanup_size_at(self, node) -> int:
        """
        The number of bytes this analysis assumes the callee pops at the call site ending ``node``.
        """
        callees = [] if self._func is None else self._find_callees(node)
        r = self._callsite_cc_and_prototype(node, callees)
        if r is None or not r[0].CALLEE_CLEANUP:
            return 0
        return self._callee_cleanup_size(*r)

    def _find_callees(self, node) -> list[Function]:
        if self._func is None:
            raise ValueError("find_callees() is only supported in function mode")

        callees: list[Function] = []
        for _, dst, data in self._func.transition_graph.out_edges(node, data=True):
            # a callee outside the CFG's analysis regions is registered on the edge but never becomes a function
            if data.get("type") != "call":
                continue
            if isinstance(dst, FuncNode) and self.kb.functions.contains_addr(dst.addr):
                callees.append(self.kb.functions.get_by_addr(dst.addr, meta_only=True))
            elif isinstance(dst, Function):
                # VM deobfuscation uses Function objects as the nodes of callees
                callees.append(dst)
        return callees


AnalysesHub.register_default("StackPointerTracker", StackPointerTracker)
