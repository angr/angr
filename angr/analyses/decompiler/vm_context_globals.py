"""
Store-to-load forwarding for the global context of a virtual machine in a devirtualized function.

Themida keeps its VM registers, the saved host registers, the VM frame pointer and an entry spin lock in a writable data
area inside its own section.
A devirtualized function stores host values in this area and reads them back a few statements later.
This module forwards these loads to the stored values.
The global store liveness pass then removes the stores and the lock operations that nothing reads.

The section of the protector is a writable and executable image section that holds the lock word of a VM entry.
A VM entry acquires the lock with an atomic compare-exchange of 0 to 1 on a constant address, and the result is unused.
The VM context is the span of the data that the function accesses with constant addresses inside this section.

`VMContext` is an escape analysis that decides whether a callee or a pointer may reach the VM context.
If no address of the VM context escapes, only a call that receives this address may access the VM context.
Otherwise, library calls write through their pointer arguments, and any other call or unknown pointer may write
anything.
An atomic operation only writes its own operand.

Forwarding is a must-reaching-store dataflow analysis over the bytes of the VM context.
We only forward stores of values that do not read memory, which are constants, virtual variables, stack addresses, and
pure operations on them.
"""

from __future__ import annotations

import heapq
import logging
from collections import defaultdict
from typing import TYPE_CHECKING

import networkx

from angr.ailment import AILBlockRewriter, AILBlockViewer
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Expression,
    Load,
    Phi,
    Register,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import (
    CAS,
    Assignment,
    ConditionalJump,
    DirtyStatement,
    Jump,
    Label,
    Return,
    SideEffectStatement,
    Statement,
    Store,
)
from angr.sim_type import SimTypeBool, SimTypeChar, SimTypeInt
from angr.utils.ail import dirty_has_side_effects
from angr.utils.ssa import AILBlacklistExprTypeWalker

from .block_walkers import PURE_INTRINSIC_CALLS
from .dead_global_stores import CallGlobalReads
from .peephole_optimizations.cas_intrinsics import _INTRINSICS_NAMES

if TYPE_CHECKING:
    from angr.project import Project

l = logging.getLogger(name=__name__)

_ATOMIC_INTRINSICS = frozenset(name for names in _INTRINSICS_NAMES.values() for name in names.values())
_CMPXCHG_INTRINSICS = frozenset(
    name for mnemonic, names in _INTRINSICS_NAMES.items() if mnemonic.startswith("cmpxchg") for name in names.values()
)

# IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE
_SCN_EXECUTE = 0x20000000
_SCN_WRITE = 0x80000000


def _const_value(expr) -> int | None:
    if isinstance(expr, Const) and isinstance(expr.value, int):
        return expr.value
    return None


#
# Provenance
#


def image_sections(project: Project) -> list[tuple[int, int, bool, bool]]:
    """
    Get `(start, end, writable, executable)` of every section of the loaded images.
    An image that is loaded as a raw blob has no sections in CLE, so we parse the PE section table of the image.
    """
    sections: list[tuple[int, int, bool, bool]] = []
    for obj in project.loader.all_objects:
        obj_sections = list(getattr(obj, "sections", None) or ())
        if obj_sections:
            for sec in obj_sections:
                if sec.memsize:
                    sections.append(
                        (sec.vaddr, sec.vaddr + sec.memsize, bool(sec.is_writable), bool(sec.is_executable))
                    )
            continue
        sections += _pe_header_sections(project, obj)
    return sections


def _pe_header_sections(project: Project, obj) -> list[tuple[int, int, bool, bool]]:
    base = getattr(obj, "mapped_base", None)
    if base is None:
        return []
    try:
        header = project.loader.memory.load(base, 0x1000)
    except KeyError:
        return []
    if header[:2] != b"MZ":
        return []
    import pefile  # pylint:disable=import-outside-toplevel

    try:
        pe = pefile.PE(data=bytes(header), fast_load=True)
    except pefile.PEFormatError:
        return []
    return [
        (
            base + sec.VirtualAddress,
            base + sec.VirtualAddress + sec.Misc_VirtualSize,
            bool(sec.Characteristics & _SCN_WRITE),
            bool(sec.Characteristics & _SCN_EXECUTE),
        )
        for sec in pe.sections
        if sec.Misc_VirtualSize
    ]


def _block_const(expr, defs: dict, depth: int = 0) -> int | None:
    """
    Resolve an expression to a constant through the earlier tmp and register definitions of the block.
    """
    if depth > 8:
        return None
    if isinstance(expr, Const) and isinstance(expr.value, int):
        return expr.value
    if isinstance(expr, Convert) and expr.from_type == Convert.TYPE_INT and expr.to_type == Convert.TYPE_INT:
        value = _block_const(expr.operand, defs, depth + 1)
        return None if value is None else value & ((1 << expr.to_bits) - 1)
    key = _def_key(expr)
    if key is not None and key in defs:
        return _block_const(defs[key], defs, depth + 1)
    return None


def _def_key(expr) -> tuple | None:
    if isinstance(expr, Tmp):
        return "tmp", expr.tmp_idx
    if isinstance(expr, VirtualVariable):
        return "vvar", expr.varid
    if isinstance(expr, Register):
        return "reg", expr.reg_offset, expr.bits
    return None


def spin_lock_words(graph: networkx.DiGraph) -> set[int]:
    """
    Find the constant addresses that the function acquires as spin locks.
    A spin lock acquisition is a compare-exchange of 0 to 1 whose old value is unused.
    We resolve operands through earlier definitions in the same block.
    """
    vvar_defs = {}
    for block in graph:
        for stmt in block.statements:
            if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                vvar_defs[("vvar", stmt.dst.varid)] = stmt.src
    words = set()
    for block in graph:
        defs = dict(vvar_defs)
        for stmt in block.statements:
            if isinstance(stmt, CAS):
                if (
                    stmt.old_hi is None
                    and _block_const(stmt.expd_lo, defs) == 0
                    and _block_const(stmt.data_lo, defs) == 1
                    and _block_const(stmt.addr, defs) is not None
                ):
                    words.add(_block_const(stmt.addr, defs))
            elif isinstance(stmt, SideEffectStatement) and stmt.ret_expr is None and isinstance(stmt.expr, Call):
                call = stmt.expr
                if (
                    isinstance(call.target, str)
                    and call.target in _CMPXCHG_INTRINSICS
                    and call.args is not None
                    and len(call.args) == 3
                    and _block_const(call.args[1], defs) == 1
                    and _block_const(call.args[2], defs) == 0
                    and _block_const(call.args[0], defs) is not None
                ):
                    words.add(_block_const(call.args[0], defs))
            elif isinstance(stmt, Assignment):
                key = _def_key(stmt.dst)
                if key is not None:
                    defs[key] = stmt.src
    return words


class _ConstAccesses(AILBlockViewer):
    """
    Collect `(address, size)` of every memory access through a constant address.
    """

    def __init__(self):
        super().__init__()
        self.accesses: list[tuple[int, int]] = []

    def _add(self, addr_expr, size: int) -> None:
        addr = _const_value(addr_expr)
        if addr is not None and size > 0:
            self.accesses.append((addr, size))

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self._add(expr.addr, expr.size)
        super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Store(self, stmt_idx, stmt, block):
        self._add(stmt.addr, stmt.size)
        super()._handle_Store(stmt_idx, stmt, block)

    def _handle_CAS(self, stmt_idx, stmt, block):
        self._add(stmt.addr, stmt.data_lo.size)
        super()._handle_CAS(stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        if isinstance(expr.target, str) and expr.target in _ATOMIC_INTRINSICS and expr.args and expr.bits:
            self._add(expr.args[0], expr.bits // 8)
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)


class VMContextLayout:
    """
    The location of the VM context of a devirtualized function.

    :ivar sections: The writable and executable image sections that hold a VM spin lock word.
    :ivar regions:  The span of the data in each section that the function accesses with constant addresses.
    """

    __slots__ = ("regions", "scalar_args", "sections")

    def __init__(self, sections: list[tuple[int, int]], regions: list[tuple[int, int]], scalar_args=None):
        self.sections = sections
        self.regions = regions
        # this callable returns the indices of the call arguments that cannot carry an address
        self.scalar_args = scalar_args

    def __bool__(self) -> bool:
        return bool(self.regions)

    def in_region(self, addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in self.regions)

    def in_section(self, addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in self.sections)


class NarrowScalarArgs:
    """
    Find the arguments of a library call whose declared prototype types are integers narrower than a pointer, such as
    `int c` of memset on a 64-bit target.
    The callee only sees the low bits of these arguments, so these arguments cannot carry an address.
    """

    def __init__(self, project: Project):
        self._reads = CallGlobalReads(project)
        self._bits = project.arch.bits
        self._memo: dict = {}

    def __call__(self, call: Call) -> frozenset[int]:
        key = call.target if isinstance(call.target, str) else _const_value(call.target)
        if key is None:
            return frozenset()
        if key not in self._memo:
            _, proto = self._reads._library_prototype(call)
            self._memo[key] = (
                frozenset()
                if proto is None
                else frozenset(
                    i
                    for i, ty in enumerate(proto.args)
                    if isinstance(ty, (SimTypeInt, SimTypeChar, SimTypeBool))
                    and ty.size is not None
                    and ty.size < self._bits
                )
            )
        return self._memo[key]


def find_vm_context_layout(
    project: Project, graph: networkx.DiGraph, lock_words: set[int] | None = None
) -> VMContextLayout:
    """
    Find the VM context of a function.
    A writable and executable image section that contains a VM spin lock word is a section of the protector.
    The VM context is the span of the data that the function accesses with constant addresses inside this section.

    :param lock_words:  Spin lock words that an earlier stage found.
    """
    words = spin_lock_words(graph) | (lock_words or set())
    sections = sorted(
        {
            (lo, hi)
            for lo, hi, writable, executable in image_sections(project)
            if writable and executable and any(lo <= w < hi for w in words)
        }
    )
    if not sections:
        return VMContextLayout([], [])
    walker = _ConstAccesses()
    for block in graph:
        walker.walk(block)
    regions = []
    for lo, hi in sections:
        inside = [(a, size) for a, size in walker.accesses if lo <= a and a + size <= hi]
        if inside:
            regions.append((min(a for a, _ in inside), max(a + size for a, size in inside)))
    return VMContextLayout(sections, regions, NarrowScalarArgs(project))


#
# Forwarding helpers
#


class _Purity(AILBlockViewer):
    """
    Check whether an expression reads no memory and no mutable state.
    """

    def __init__(self):
        super().__init__()
        self.pure = True

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False

    def _handle_Tmp(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False

    def _handle_Register(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False

    def _handle_DirtyExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False

    def _handle_FunctionLikeMacro(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False

    def _handle_MultiStatementExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False


def _is_pure(expr: Expression) -> bool:
    if isinstance(expr, (Const, VirtualVariable, StackBaseOffset)):
        return True
    if isinstance(expr, (Load, Call, Tmp, Register, Phi)):
        return False
    viewer = _Purity()
    viewer.walk_expression(expr)
    return viewer.pure


class _StmtFacts(AILBlockViewer):
    """
    Collect calls, loads, and other barriers inside one statement.
    """

    def __init__(self):
        super().__init__()
        self.calls: list[Call] = []
        self.barrier = False
        self.loads: list[Load] = []

    def reset(self):
        self.calls = []
        self.barrier = False
        self.loads = []

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self.loads.append(expr)
        super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        if not (isinstance(expr.target, str) and expr.target in PURE_INTRINSIC_CALLS):
            self.calls.append(expr)
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_DirtyExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        if dirty_has_side_effects(expr):
            self.barrier = True
        super()._handle_DirtyExpression(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_FunctionLikeMacro(self, expr_idx, expr, stmt_idx, stmt, block):
        self.barrier = True
        super()._handle_FunctionLikeMacro(expr_idx, expr, stmt_idx, stmt, block)


def _top_level_call(stmt: Statement) -> Call | None:
    if isinstance(stmt, SideEffectStatement) and isinstance(stmt.expr, Call):
        return stmt.expr
    if isinstance(stmt, Assignment):
        src = stmt.src
        # we look through conversions of the call result
        while isinstance(src, Convert):
            src = src.operand
        if isinstance(src, Call):
            return src
    return None


#
# Escape analysis
#

# The tainted bytes of the VM context at a program point, as `(top, addrs)`.
# When `top` is False, `addrs` are the tainted bytes. When `top` is True, every byte except `addrs` is tainted.
SlotTaint = tuple[bool, frozenset[int]]
_ALL_TAINTED: SlotTaint = (True, frozenset())


def _taint_join(a: SlotTaint, b: SlotTaint) -> SlotTaint:
    a_top, a_set = a
    b_top, b_set = b
    if not a_top and not b_top:
        return False, a_set | b_set
    if a_top and b_top:
        return True, a_set & b_set
    return (True, a_set - b_set) if a_top else (True, b_set - a_set)


def _taint_set(state: SlotTaint, addrs: range, tainted: bool) -> SlotTaint:
    top, s = state
    if top:
        return top, (s - frozenset(addrs)) if tainted else (s | frozenset(addrs))
    return top, (s | frozenset(addrs)) if tainted else (s - frozenset(addrs))


def _taint_any(state: SlotTaint, addrs: range) -> bool:
    top, s = state
    if top:
        return any(b not in s for b in addrs)
    return any(b in s for b in addrs)


class _Taint(AILBlockViewer):
    """
    Check whether an expression may carry an address inside the VM context.
    """

    def __init__(self, ctx: VMContext, loc):
        super().__init__()
        self.ctx = ctx
        self.loc = loc
        self.hit = False

    def check(self, expr: Expression) -> bool:
        self.hit = False
        self.walk_expression(expr)
        return self.hit

    def _handle_Const(self, expr_idx, expr, stmt_idx, stmt, block):
        if isinstance(expr.value, int) and self.ctx.layout.in_region(expr.value):
            self.hit = True

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.varid in self.ctx.tainted_vvars:
            self.hit = True

    def _handle_Tmp(self, expr_idx, expr, stmt_idx, stmt, block):
        if self.loc is None or (self.loc[0], expr.tmp_idx) in self.ctx.tainted_tmps:
            self.hit = True

    def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.op.name.startswith("Cmp"):
            # a comparison yields a truth value
            return
        if expr.op == BinaryOpKind.Sub:
            left = _Taint(self.ctx, self.loc).check(expr.operands[0])
            right = _Taint(self.ctx, self.loc).check(expr.operands[1])
            # the distance between two context addresses is an offset
            if left != right:
                self.hit = True
            return
        super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VEXCCallExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        # condition-code helpers yield flags
        return

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        if self.ctx.load_tainted(expr, self.loc):
            self.hit = True


class SlotValues:
    """
    The knowledge of the store forwarder about the bytes of the VM context before each statement.

    Each byte has a token. A token stands for the latest execution of one statement, which is either a store of a value
    that does not read memory or a load.
    Two loads of the same bytes with the same token read the same value.
    """

    __slots__ = ("origins", "states", "stores")

    def __init__(self, stores: dict):
        self.stores = stores
        self.states: dict[tuple, dict[int, tuple]] = {}
        # this dict maps `(loc, base, size)` to the token that a load at this location creates
        self.origins: dict[tuple, tuple] = {}

    def token(self, loc, base: int, size: int, endness: str):
        """
        Get the token that describes a load of these bytes at this statement and the value of the token, if any.
        """
        state = self.states.get(loc)
        token = None
        if state is not None:
            tokens = {state.get(b) for b in range(base, base + size)}
            if len(tokens) == 1:
                token = tokens.pop()
        if token is None:
            token = self.origins.get((loc, base, size))
            if token is None:
                return None
        t_base, t_size, t_endness, value = self.stores[token]
        if (t_base, t_size, t_endness) != (base, size, endness):
            return None
        return token, value


_LINEAR_OPS = frozenset({BinaryOpKind.Add, BinaryOpKind.Sub, UnaryOpKind.Neg, BinaryOpKind.Mul, BinaryOpKind.Shl})


class _Budget(Exception):
    pass


class _Normalizer:
    """
    A canonical form of an expression that we use to decide taint.

    Chains of Add, Sub, Neg and Mul by a constant become sums of terms with coefficients.
    Xor chains become sets of terms with odd multiplicity.
    We follow the definitions of virtual variables.
    Terms that cancel out do not contribute taint.
    Constants inside the VM context are kept as separate terms, so we never fold them into other constants.
    """

    MAX_DEPTH = 8
    MAX_NODES = 4000

    def __init__(self, ctx: VMContext):
        self.ctx = ctx
        self.nodes = 0
        self._vvar_keys: dict[int, tuple] = ctx._nf_memo

    def key(self, expr: Expression, loc, depth: int = 0) -> tuple:
        self.nodes += 1
        if self.nodes > self.MAX_NODES:
            raise _Budget
        if isinstance(expr, Const):
            if not isinstance(expr.value, int):
                return ("o", str(expr))
            if self.ctx.layout.in_region(expr.value):
                return ("lin", expr.bits, frozenset({(("C", expr.value), 1)}), 0)
            return ("lin", expr.bits, frozenset(), expr.value & ((1 << expr.bits) - 1))
        if isinstance(expr, VirtualVariable):
            return self._vvar(expr, depth)
        if isinstance(expr, Tmp) and loc is not None:
            return self._tmp(expr, loc, depth)
        if isinstance(expr, BinaryOp):
            if expr.op.name.startswith("Cmp"):
                return ("cmp", expr.op, tuple(self.key(o, loc, depth) for o in expr.operands))
            if expr.op in _LINEAR_OPS or expr.op == BinaryOpKind.Xor:
                return self._chain(expr, loc, depth)
            return ("op", expr.op, expr.bits, tuple(self.key(o, loc, depth) for o in expr.operands))
        if isinstance(expr, UnaryOp):
            if expr.op == UnaryOpKind.Neg:
                return self._chain(expr, loc, depth)
            return ("op", expr.op, expr.bits, (self.key(expr.operand, loc, depth),))
        if isinstance(expr, Convert):
            return ("conv", expr.from_bits, expr.to_bits, expr.is_signed, self.key(expr.operand, loc, depth))
        if isinstance(expr, Load):
            return self._load(expr, loc, depth)
        return ("leaf", expr, loc)

    def _vvar(self, expr: VirtualVariable, depth: int) -> tuple:
        varid = expr.varid
        if varid in self._vvar_keys:
            return self._vvar_keys[varid]
        src = self.ctx._stack_defs.get(varid)
        key = ("V", varid)
        if src is not None and depth < self.MAX_DEPTH and _is_pure_or_loads(src, tmps=True):
            key = self.key(src, self.ctx._def_locs.get(varid), depth + 1)
        self._vvar_keys[varid] = key
        return key

    def _tmp(self, expr: Tmp, loc, depth: int) -> tuple:
        # a temporary is defined once, earlier in its block
        found = self.ctx._tmp_defs.get((loc[0], expr.tmp_idx))
        if found is None or depth >= self.MAX_DEPTH or found[1] >= loc or not _is_pure_or_loads(found[0], tmps=True):
            return ("leaf", expr, loc)
        return self.key(found[0], found[1], depth + 1)

    def _load(self, load: Load, loc, depth: int) -> tuple:
        addr = _const_value(load.addr)
        if addr is not None and self.ctx.layout.in_region(addr):
            values = self.ctx.slot_values
            found = None if values is None or loc is None else values.token(loc, addr, load.size, load.endness)
            if found is not None:
                token, value = found
                if value is not None and token != loc:
                    return self.key(value, loc, depth + 1)
                return ("R", token, addr, load.size)
            return ("S", addr, load.size, loc)
        return ("L", self.key(load.addr, loc, depth), load.size, load, loc)

    def _chain(self, expr, loc, depth) -> tuple:
        bits = expr.bits
        mask = (1 << bits) - 1
        if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.Xor:
            terms: dict = {}
            const = 0
            for operand in expr.operands:
                k = self.key(operand, loc, depth)
                if k[0] == "xor" and k[1] == bits:
                    for t in k[2]:
                        terms[t] = terms.get(t, 0) ^ 1
                    const ^= k[3]
                elif k[0] == "lin" and k[1] == bits and not k[2]:
                    const ^= k[3]
                else:
                    terms[k] = terms.get(k, 0) ^ 1
            return ("xor", bits, frozenset(t for t, odd in terms.items() if odd), const & mask)
        terms = {}
        const = 0

        def add(k, coeff):
            nonlocal const
            if k[0] == "lin" and k[1] == bits:
                for t, c in k[2]:
                    terms[t] = (terms.get(t, 0) + c * coeff) & mask
                const = (const + k[3] * coeff) & mask
            else:
                terms[k] = (terms.get(k, 0) + coeff) & mask

        if isinstance(expr, UnaryOp):
            add(self.key(expr.operand, loc, depth), mask)
        elif expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
            add(self.key(expr.operands[0], loc, depth), 1)
            add(self.key(expr.operands[1], loc, depth), 1 if expr.op == BinaryOpKind.Add else mask)
        else:
            # Mul or Shl by a constant scales the operand. Any other operation is a single term.
            left = self.key(expr.operands[0], loc, depth)
            right = self.key(expr.operands[1], loc, depth)
            scale = None
            if right[0] == "lin" and not right[2] and (expr.op == BinaryOpKind.Mul or right[3] < bits):
                scale = right[3] if expr.op == BinaryOpKind.Mul else 1 << right[3]
                other = left
            elif expr.op == BinaryOpKind.Mul and left[0] == "lin" and not left[2]:
                scale, other = left[3], right
            if scale is None:
                return ("op", expr.op, bits, (left, right))
            add(other, scale & mask)
        terms = {t: c for t, c in terms.items() if c}
        if not const and len(terms) == 1:
            ((term, coeff),) = terms.items()
            if coeff == 1 and (term[0] == "V" or (term[0] == "xor" and term[1] == bits)):
                # v + 0 is v
                return term
        return ("lin", bits, frozenset(terms.items()), const)

    def tainted(self, key: tuple) -> bool:
        kind = key[0]
        if kind == "xor":
            return any(self._term_tainted(t) for t in key[2])
        if kind == "lin":
            # context constants whose coefficients sum to zero form an offset between context addresses
            mask = (1 << key[1]) - 1
            if sum(c for t, c in key[2] if t[0] == "C") & mask == 0:
                return any(self._term_tainted(t) for t, _ in key[2] if t[0] != "C")
            return any(self._term_tainted(t) for t, _ in key[2])
        return self._term_tainted(key)

    def _term_tainted(self, key: tuple) -> bool:
        kind = key[0]
        if kind == "C":
            return True
        if kind == "V":
            return key[1] in self.ctx.tainted_vvars
        if kind == "cmp":
            return False
        if kind in ("lin", "xor"):
            return self.tainted(key)
        if kind == "op":
            return any(self.tainted(k) for k in key[3])
        if kind == "conv":
            return self.tainted(key[4])
        if kind == "S":
            state = self.ctx._states.get(key[3], _ALL_TAINTED)
            return _taint_any(state, range(key[1], key[1] + key[2]))
        if kind == "R":
            # we check the bytes that the load of the token read
            origin = key[1][1] if key[1][0] == "read" else key[1]
            state = self.ctx._states.get(origin, _ALL_TAINTED)
            return _taint_any(state, range(key[2], key[2] + key[3]))
        if kind == "L":
            _, addr_key, _, load, loc = key
            if self.tainted(addr_key):
                return True
            return self.ctx.stack_load_tainted(load, loc)
        if kind == "leaf":
            return _Taint(self.ctx, key[2]).check(key[1])
        return True


class _PurityWithLoads(_Purity):
    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self._handle_expr(0, expr.addr, stmt_idx, stmt, block)

    def _handle_Phi(self, expr_idx, expr, stmt_idx, stmt, block):
        self.pure = False


class _PurityWithLoadsAndTmps(_PurityWithLoads):
    def _handle_Tmp(self, expr_idx, expr, stmt_idx, stmt, block):
        pass


def _is_pure_or_loads(expr: Expression, tmps: bool = False) -> bool:
    """
    Check whether an expression has no calls, phis, registers or side effects.
    Temporaries are only allowed when `tmps` is True.
    """
    if isinstance(expr, (Const, VirtualVariable, StackBaseOffset)):
        return True
    if isinstance(expr, Phi):
        return False
    viewer = _PurityWithLoadsAndTmps() if tmps else _PurityWithLoads()
    viewer.walk_expression(expr)
    return viewer.pure


class VMContext:
    """
    The analysis of which values may carry an address inside the VM context, and whether this address escapes.

    A value carries a context address if the value is derived from a constant inside the VM context.
    A value also carries a context address if the value is loaded from the memory of the protector outside the VM
    context, from a context slot or a stack location that may hold a context address, or through a pointer that carries
    a context address.
    Context slots may hold anything on function entry.
    Flags, comparisons and the distance between two context addresses do not carry a context address.

    The VM context escapes if a context address is stored to memory outside the section of the protector and the stack,
    returned, or used as a jump target.
    If the VM context does not escape, a call can only reach the VM context through an argument that carries a context
    address or points to a stack object that holds a context address.
    """

    MAX_ROUNDS = 8
    # after this many out-state changes of a node, we join each new out-state into the old out-state
    JOIN_AFTER_CHANGES = 8

    def __init__(self, layout: VMContextLayout, slot_values: SlotValues | None = None):
        self.layout = layout
        self.slot_values = slot_values
        self.tainted_vvars: set[int] = set()
        self.tainted_tmps: set[tuple] = set()
        # Stack ranges that hold a context address. We set `stack_tainted` for a store to an unknown stack offset.
        self.tainted_stack: set[tuple[int, int]] = set()
        self.stack_tainted = False
        self.escapes = False
        # the slot taint before each statement, with `((block addr, block idx), stmt idx)` as the key
        self._states: dict[tuple, SlotTaint] = {}
        self._stack_defs: dict[int, Expression] = {}
        self._def_locs: dict[int, tuple] = {}
        # this dict maps `(block key, tmp idx)` to `(definition, location of the definition)`
        self._tmp_defs: dict[tuple, tuple] = {}
        self._nf_memo: dict[int, tuple] = {}

    @property
    def private(self) -> bool:
        return bool(self.layout) and not self.escapes

    def tainted(self, expr: Expression, loc=None) -> bool:
        """
        :param loc: `((block addr, block idx), stmt idx)` of the statement that evaluates the expression. If `loc` is
                    None, every slot may be tainted.
        """
        if not _Taint(self, loc).check(expr):
            return False
        normalizer = _Normalizer(self)
        try:
            return normalizer.tainted(normalizer.key(expr, loc))
        except (_Budget, RecursionError):
            return True

    def load_tainted(self, load: Load, loc=None) -> bool:
        addr = _const_value(load.addr)
        if addr is not None:
            if self.layout.in_region(addr):
                state = self._states.get(loc, _ALL_TAINTED)
                return _taint_any(state, range(addr, addr + load.size))
            # other protector data may hold context addresses
            return self.layout.in_section(addr)
        if self.tainted(load.addr, loc):
            return True
        return self.stack_load_tainted(load, loc)

    def stack_load_tainted(self, load: Load, loc=None) -> bool:
        """
        Check whether a load through an untainted address may read a context address that the function stored to the
        stack.
        """
        if not self.is_stack_address(load.addr, loc=loc):
            return False
        offset = self.stack_offset(load.addr, loc=loc)
        if self.stack_tainted or (offset is None and self.tainted_stack):
            return True
        return offset is not None and any(lo < offset + load.size and offset < hi for lo, hi in self.tainted_stack)

    def _tmp_def(self, expr: Tmp, loc) -> tuple | None:
        # a temporary is defined once, earlier in its block
        if loc is None:
            return None
        found = self._tmp_defs.get((loc[0], expr.tmp_idx))
        return found if found is not None and found[1] < loc else None

    def is_stack_address(self, expr: Expression, depth: int = 0, loc=None) -> bool:
        """
        :param loc: The location where the expression is evaluated. We use it to resolve the temporaries of the block.
        """
        if depth > 8:
            return False
        if isinstance(expr, StackBaseOffset):
            return True
        if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Reference:
            return isinstance(expr.operand, VirtualVariable) and expr.operand.was_stack
        if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
            left = self.is_stack_address(expr.operands[0], depth + 1, loc)
            right = self.is_stack_address(expr.operands[1], depth + 1, loc)
            return left != right if expr.op == BinaryOpKind.Add else left and not right
        if isinstance(expr, Convert):
            return self.is_stack_address(expr.operand, depth + 1, loc)
        if isinstance(expr, VirtualVariable):
            src = self._stack_defs.get(expr.varid)
            return src is not None and self.is_stack_address(src, depth + 1, self._def_locs.get(expr.varid))
        if isinstance(expr, Tmp):
            found = self._tmp_def(expr, loc)
            return found is not None and self.is_stack_address(found[0], depth + 1, found[1])
        return False

    def stack_offset(self, expr: Expression, depth: int = 0, loc=None) -> int | None:
        if depth > 8:
            return None
        if isinstance(expr, StackBaseOffset):
            return expr.offset
        if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Reference:
            operand = expr.operand
            return operand.stack_offset if isinstance(operand, VirtualVariable) and operand.was_stack else None
        if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
            const = _const_value(expr.operands[1])
            if const is None and expr.op == BinaryOpKind.Add:
                const, other = _const_value(expr.operands[0]), expr.operands[1]
            else:
                other = expr.operands[0]
            base = None if const is None else self.stack_offset(other, depth + 1, loc)
            if base is None:
                return None
            bits = expr.bits
            const = const - (1 << bits) if const >= 1 << (bits - 1) else const
            return base + const if expr.op == BinaryOpKind.Add else base - const
        if isinstance(expr, Convert):
            return self.stack_offset(expr.operand, depth + 1, loc)
        if isinstance(expr, VirtualVariable):
            src = self._stack_defs.get(expr.varid)
            return None if src is None else self.stack_offset(src, depth + 1, self._def_locs.get(expr.varid))
        if isinstance(expr, Tmp):
            found = self._tmp_def(expr, loc)
            return None if found is None else self.stack_offset(found[0], depth + 1, found[1])
        return None

    def call_may_access(self, call: Call, loc=None) -> bool:
        """
        Check whether a call may read or write the VM context.
        A call can only access the VM context through an argument or a target that carries a context address, or
        through a stack object that holds a context address.
        """
        if not self.private:
            return True
        if not isinstance(call.target, str) and self.tainted(call.target, loc):
            return True
        scalar = self.layout.scalar_args(call) if self.layout.scalar_args is not None else frozenset()
        for i, arg in enumerate(call.args or ()):
            if i in scalar:
                continue
            if self.tainted(arg, loc):
                return True
            if (self.stack_tainted or self.tainted_stack) and self.is_stack_address(arg, loc=loc):
                # the callee may access the stack object at or above the stack offset of the argument
                offset = self.stack_offset(arg, loc=loc)
                if self.stack_tainted or offset is None or any(hi > offset for _, hi in self.tainted_stack):
                    return True
        return False

    def private_bytes(self, addrs) -> frozenset[int]:
        return frozenset(b for b in addrs if self.layout.in_region(b)) if self.private else frozenset()

    @classmethod
    def analyze(
        cls,
        graph: networkx.DiGraph,
        layout: VMContextLayout,
        blocks: dict | None = None,
        slot_values: SlotValues | None = None,
    ) -> VMContext:
        """
        :param blocks:      A mapping from graph nodes to their up-to-date blocks.
        :param slot_values: The knowledge of the store forwarder about the bytes of the VM context.
        """
        ctx = cls(layout, slot_values)
        if not layout:
            return ctx
        current = (lambda node: blocks.get(node, node)) if blocks else (lambda node: node)
        for node in graph:
            block = current(node)
            for idx, stmt in enumerate(block.statements):
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    ctx._stack_defs[stmt.dst.varid] = stmt.src
                    ctx._def_locs[stmt.dst.varid] = ((block.addr, block.idx), idx)
                elif isinstance(stmt, Assignment) and isinstance(stmt.dst, Tmp):
                    key = (block.addr, block.idx)
                    ctx._tmp_defs[(key, stmt.dst.tmp_idx)] = (stmt.src, (key, idx))
        facts = _StmtFacts()

        def summary():
            return (
                len(ctx.tainted_vvars),
                len(ctx.tainted_tmps),
                ctx.stack_tainted,
                len(ctx.tainted_stack),
                ctx.escapes,
            )

        for _ in range(cls.MAX_ROUNDS):
            before = summary()
            ctx._dataflow(graph, current, facts)
            if ctx.escapes:
                return ctx
            if before == summary():
                return ctx
        ctx.escapes = True
        return ctx

    def _dataflow(self, graph: networkx.DiGraph, current, facts: _StmtFacts) -> None:
        out_states: dict = {}
        changes: defaultdict = defaultdict(int)
        heads = [n for n in graph if graph.in_degree(n) == 0]
        worklist = list(heads) + [n for n in graph if n not in set(heads)]
        in_worklist = set(worklist)
        while worklist:
            node = worklist.pop(0)
            in_worklist.discard(node)
            state = self._in_state(graph, node, out_states)
            block = current(node)
            key = (block.addr, block.idx)
            for idx, stmt in enumerate(block.statements):
                self._states[(key, idx)] = state
                state = self._visit(stmt, (key, idx), state, facts)
                if self.escapes:
                    return
            old = out_states.get(node)
            if old is not None and changes[node] >= self.JOIN_AFTER_CHANGES:
                # from here on, the out-state of this node only grows
                state = _taint_join(old, state)
            if old == state:
                continue
            changes[node] += 1
            out_states[node] = state
            for succ in graph.successors(node):
                if succ not in in_worklist:
                    worklist.append(succ)
                    in_worklist.add(succ)

    @staticmethod
    def _in_state(graph, node, out_states) -> SlotTaint:
        preds = list(graph.predecessors(node))
        if not preds:
            # slots hold whatever earlier code left there
            return _ALL_TAINTED
        state = None
        for pred in preds:
            if pred in out_states:
                state = out_states[pred] if state is None else _taint_join(state, out_states[pred])
        return state if state is not None else (False, frozenset())

    def _write(self, addr: Expression, data: Expression, size: int, loc, state: SlotTaint) -> SlotTaint:
        tainted = self.tainted(data, loc)
        base = _const_value(addr)
        if base is not None:
            if self.layout.in_region(base):
                return _taint_set(state, range(base, base + size), tainted)
            if tainted and not self.layout.in_section(base):
                self.escapes = True
            return state
        if not tainted:
            return state
        if self.tainted(addr, loc):
            return _ALL_TAINTED
        if self.is_stack_address(addr, loc=loc):
            offset = self.stack_offset(addr, loc=loc)
            if offset is None:
                self.stack_tainted = True
            else:
                self.tainted_stack.add((offset, offset + size))
            return state
        self.escapes = True
        return state

    def _visit(self, stmt: Statement, loc, state: SlotTaint, facts: _StmtFacts) -> SlotTaint:
        facts.reset()
        facts.walk_statement(stmt)
        if facts.barrier:
            viewer = _Taint(self, loc)
            viewer.walk_statement(stmt)
            if viewer.hit:
                self.escapes = True
                return state
        new_state = state
        for call in facts.calls:
            args = list(call.args or ())
            if isinstance(call.target, str) and call.target in _ATOMIC_INTRINSICS and args:
                for arg in args[1:]:
                    new_state = self._write(args[0], arg, max(call.bits // 8, 1), loc, new_state)
            elif self.call_may_access(call, loc):
                # the callee may store anything into the context
                new_state = _ALL_TAINTED
        if isinstance(stmt, Assignment):
            if self.tainted(stmt.src, loc):
                if isinstance(stmt.dst, VirtualVariable):
                    self.tainted_vvars.add(stmt.dst.varid)
                elif isinstance(stmt.dst, Tmp):
                    self.tainted_tmps.add((loc[0], stmt.dst.tmp_idx))
                else:
                    self.escapes = True
        elif isinstance(stmt, Store):
            new_state = self._write(stmt.addr, stmt.data, stmt.size, loc, new_state)
        elif isinstance(stmt, CAS):
            for data in (stmt.data_lo, stmt.data_hi):
                if data is not None:
                    new_state = self._write(stmt.addr, data, stmt.data_lo.size, loc, new_state)
        elif isinstance(stmt, (Return, Jump, ConditionalJump)):
            if isinstance(stmt, ConditionalJump):
                exprs = [t for t in (stmt.true_target, stmt.false_target) if t is not None]
            elif isinstance(stmt, Jump):
                exprs = [stmt.target]
            else:
                exprs = list(stmt.ret_exprs or ())
            if any(self.tainted(e, loc) for e in exprs):
                self.escapes = True
        return new_state


def _phi_source_renamed(stmt: Statement, old: tuple, new: tuple) -> Statement:
    """Rename the phi source `old` to `new` in a statement."""
    if not (isinstance(stmt, Assignment) and isinstance(stmt.src, Phi)):
        return stmt
    srcs = stmt.src.src_and_vvars
    if all(src != old for src, _ in srcs):
        return stmt
    phi = Phi(stmt.src.idx, stmt.src.bits, [(new if src == old else src, v) for src, v in srcs], **stmt.src.tags)
    return Assignment(stmt.idx, stmt.dst, phi, **stmt.tags)


def _has_tmp(stmt: Statement) -> bool:
    walker = AILBlacklistExprTypeWalker((Tmp,))
    walker.walk_statement(stmt)
    return walker.has_blacklisted_exprs


class VMContextStoreForwarder:
    """
    Forward stores into the VM context to the loads that must read them.

    Copies of one block share the address of the block. We only rewrite the copies if every copy becomes the same.
    """

    MAX_ROUNDS = 8

    def __init__(
        self,
        graph: networkx.DiGraph,
        layout: VMContextLayout,
        ail_manager,
        call_reads: CallGlobalReads | None = None,
        entry_addr: int | None = None,
        new_vvar_id=None,
        named_vvars: set[int] | None = None,
        merge_copies: bool = False,
    ):
        self.graph = graph
        self._merge_copies = merge_copies
        self._new_vvar_id = new_vvar_id
        # the stores whose values read memory and need a name before we can forward a load to them
        self._to_name: set[tuple] = set()
        self._named: set[int] = named_vvars if named_vvars is not None else set()
        self.layout = layout
        self._entry_addr = entry_addr
        self.ctx = VMContext(layout)
        self._ail_manager = ail_manager
        self._call_reads = call_reads
        self._tokens: dict[tuple, list] = {}
        self.forwarded = 0
        self.slot_values: SlotValues | None = None

    def _store_effect(self, stmt: Store, key, state: dict[int, tuple], stores: dict) -> dict[int, tuple] | None:
        """
        Apply a store to a state. We return None if the store may write any byte of the VM context.
        """
        base = _const_value(stmt.addr)
        if base is None:
            if self.ctx.is_stack_address(stmt.addr, loc=key) or (
                self.ctx.private and not self.ctx.tainted(stmt.addr, key)
            ):
                return state
            return None
        if stmt.size <= 0:
            return None
        written = [b for b in range(base, base + stmt.size) if self.layout.in_region(b)]
        if not written:
            return state
        state = dict(state)
        token = None
        if stmt.guard is None and stmt.data.bits == stmt.size * 8:
            if _is_pure(stmt.data):
                token = self._token(key, (base, stmt.size, stmt.endness, stmt.data), stores)
            elif len(written) == stmt.size and _is_pure_or_loads(stmt.data):
                # The stored value reads memory. The token only identifies the bytes until we name the value.
                token = ("stored", key, base, stmt.size)
                stores[token] = (base, stmt.size, stmt.endness, None)
        for b in written:
            if token is None:
                state.pop(b, None)
            else:
                state[b] = token
        return state

    def _token(self, key, store, stores: dict):
        """
        Get the token of a store. Stores of the same value to the same bytes share a token.
        """
        base, size, endness, value = store
        bucket = self._tokens.setdefault((base, size, endness), [])
        for token in bucket:
            if stores[token][3].likes(value):
                return token
        bucket.append(key)
        stores[key] = store
        return key

    @staticmethod
    def _kill(state: dict[int, tuple], ranges) -> dict[int, tuple]:
        if not state or not ranges:
            return state
        return {b: t for b, t in state.items() if not any(lo <= b < hi for lo, hi in ranges)}

    def _call_writes(self, call: Call, loc) -> list[tuple[int, int]] | None:
        """
        Get the global ranges that a call may write. We return None if the call may write every byte.
        """
        if isinstance(call.target, str) and call.target in _ATOMIC_INTRINSICS:
            addr = _const_value(call.args[0]) if call.args else None
            if addr is None or not call.bits:
                return None
            return [(addr, addr + call.bits // 8)]
        if not self.ctx.call_may_access(call, loc):
            return []
        if self._call_reads is None:
            return None
        return self._call_reads.writes(call)

    def _block_pass(self, block, state, facts: _StmtFacts, stores, pre_states, values: SlotValues | None = None):
        key = (block.addr, block.idx)
        for idx, stmt in enumerate(block.statements):
            facts.reset()
            facts.walk_statement(stmt)
            barrier = facts.barrier or bool(facts.calls) or isinstance(stmt, (CAS, DirtyStatement))
            if pre_states is not None and facts.loads and state:
                forwardable = not barrier or (
                    not facts.barrier and len(facts.calls) == 1 and _top_level_call(stmt) is not None
                )
                if forwardable:
                    pre_states[(key, idx)] = state
            if not barrier and facts.loads:
                if values is not None and state:
                    values.states[(key, idx)] = state
                state = self._load_tokens(stmt, (key, idx), facts.loads, state, stores, values)
            if barrier:
                if facts.barrier or isinstance(stmt, DirtyStatement):
                    state = {}
                    continue
                if isinstance(stmt, CAS):
                    addr = _const_value(stmt.addr)
                    size = stmt.data_lo.size * (2 if stmt.data_hi is not None else 1)
                    state = {} if addr is None else self._kill(state, [(addr, addr + size)])
                    continue
                for call in facts.calls:
                    ranges = self._call_writes(call, (key, idx))
                    state = {} if ranges is None else self._kill(state, ranges)
                if not isinstance(stmt, Store):
                    continue
            if isinstance(stmt, Store):
                new_state = self._store_effect(stmt, (key, idx), state, stores)
                state = {} if new_state is None else new_state
        return state

    def _load_tokens(self, stmt, loc, loads, state, stores, values: SlotValues | None) -> dict[int, tuple]:
        """
        Create tokens for loads of context bytes that no token describes.
        The bytes hold the loaded value until something writes them.
        After `v = Load(a)`, the value of the token is `v`.
        Otherwise the token has no value and only identifies the load.
        """
        for load in loads:
            base = _const_value(load.addr)
            if base is None or load.guard is not None or load.size <= 0:
                continue
            span = range(base, base + load.size)
            if not all(self.layout.in_region(b) for b in span) or all(b in state for b in span):
                continue
            if (
                isinstance(stmt, Assignment)
                and isinstance(stmt.dst, VirtualVariable)
                and isinstance(stmt.src, Load)
                and stmt.src.likes(load)
                and stmt.dst.bits == load.size * 8
            ):
                token = self._token(loc, (base, load.size, load.endness, stmt.dst), stores)
            elif any(b in state for b in span):
                # a read token has no value, so we do not let it replace a known token
                continue
            else:
                token = ("read", loc, base, load.size)
                stores[token] = (base, load.size, load.endness, None)
            if values is not None:
                values.origins[(loc, base, load.size)] = token
            state = dict(state)
            for b in span:
                state[b] = token
        return state

    def _solve(self):
        self._tokens = {}
        facts = _StmtFacts()
        stores: dict = {}
        out_states: dict = {}
        entries = self._entries()
        # we ignore blocks that are unreachable from the entry
        rank = self._reverse_postorder(entries)
        worklist = [rank[node] for node in entries]
        heapq.heapify(worklist)
        in_worklist = set(entries)
        by_rank = {r: node for node, r in rank.items()}
        # the in-state of a block only loses bytes across iterations
        in_states: dict = {}
        while worklist:
            node = by_rank[heapq.heappop(worklist)]
            in_worklist.discard(node)
            state = {} if node in entries else self._in_state(node, out_states)
            if node in in_states:
                old = in_states[node]
                state = {b: t for b, t in state.items() if old.get(b) == t}
            in_states[node] = state
            out = self._block_pass(node, state, facts, stores, None)
            if out_states.get(node) == out:
                continue
            out_states[node] = out
            for succ in self.graph.successors(node):
                if succ not in in_worklist:
                    heapq.heappush(worklist, rank[succ])
                    in_worklist.add(succ)
        pre_states: dict = {}
        values = SlotValues(stores)
        for node in self.graph:
            if node in out_states:
                state = {} if node in entries else self._in_state(node, out_states)
                self._block_pass(node, state, facts, stores, pre_states, values)
        self.slot_values = values
        return stores, pre_states

    def _reverse_postorder(self, entries) -> dict:
        """Get the reverse-postorder rank of every block that is reachable from the entries."""
        order = []
        visited = set()
        for entry in sorted(entries, key=lambda n: (n.addr, n.idx)):
            if entry in visited:
                continue
            visited.add(entry)
            stack = [(entry, iter(self.graph.successors(entry)))]
            while stack:
                node, succs = stack[-1]
                for succ in succs:
                    if succ not in visited:
                        visited.add(succ)
                        stack.append((succ, iter(self.graph.successors(succ))))
                        break
                else:
                    stack.pop()
                    order.append(node)
        return {node: i for i, node in enumerate(reversed(order))}

    def _entries(self) -> set:
        heads = [n for n in self.graph if self.graph.in_degree(n) == 0]
        if self._entry_addr is not None:
            entries = {n for n in self.graph if n.addr == self._entry_addr}
            if entries:
                return entries
        return set(heads)

    def _in_state(self, node, out_states) -> dict:
        state = None
        for pred in self.graph.predecessors(node):
            if pred not in out_states:
                # this predecessor is not reached yet
                continue
            pred_out = out_states[pred]
            state = dict(pred_out) if state is None else {b: t for b, t in state.items() if pred_out.get(b) == t}
            if not state:
                return {}
        return state or {}

    #
    # rewriting
    #

    def _replacement(self, load: Load, state: dict, stores: dict) -> Expression | None:
        addr = _const_value(load.addr)
        if addr is None or load.size <= 0 or load.guard is not None:
            return None
        tokens = [state.get(b) for b in range(addr, addr + load.size)]
        if None in tokens:
            return None
        if any(stores[t][3] is None for t in set(tokens)):
            if len(set(tokens)) == 1 and tokens[0][0] == "stored":
                _, store_loc, base, size = tokens[0]
                if base == addr and size == load.size and stores[tokens[0]][2] == load.endness:
                    self._to_name.add(store_loc)
            elif load.endness == "Iend_LE":
                # The load is assembled from several stores. We name each stored value that reads memory.
                unnamed = [t for t in set(tokens) if stores[t][3] is None]
                if all(t[0] == "stored" and stores[t][2] == "Iend_LE" for t in unnamed):
                    self._to_name.update(t[1] for t in unnamed)
            return None
        if len(set(tokens)) == 1:
            base, size, endness, value = stores[tokens[0]]
            if endness == load.endness and addr == base and load.size == size:
                return value
        if load.endness != "Iend_LE":
            return None
        # we assemble the little-endian bytes of the load from the stores that wrote them
        tags = dict(load.tags)
        bits = load.size * 8
        result = None
        start = 0
        while start < load.size:
            token = tokens[start]
            end = start
            while end < load.size and tokens[end] == token:
                end += 1
            base, size, endness, value = stores[token]
            if endness != "Iend_LE" or value.bits != size * 8:
                return None
            if _const_value(value) != 0:
                piece = self._bytes_of(value, addr + start - base, end - start, tags)
                if piece.bits != bits:
                    piece = Convert(self._ail_manager.next_atom(), piece.bits, bits, False, piece, **tags)
                if start:
                    piece = self._shift(piece, BinaryOpKind.Shl, start * 8, tags)
                result = (
                    piece
                    if result is None
                    else BinaryOp(
                        self._ail_manager.next_atom(), BinaryOpKind.Or, [result, piece], False, bits=bits, **tags
                    )
                )
            start = end
        return result if result is not None else Const(self._ail_manager.next_atom(), 0, bits, **tags)

    def _shift(self, value: Expression, op: BinaryOpKind, amount: int, tags) -> Expression:
        return BinaryOp(
            self._ail_manager.next_atom(),
            op,
            [value, Const(self._ail_manager.next_atom(), amount, 8)],
            False,
            bits=value.bits,
            **tags,
        )

    def _bytes_of(self, value: Expression, offset: int, size: int, tags) -> Expression:
        """
        Get `size` bytes of a little-endian value, starting at byte `offset`.
        """
        if offset == 0 and size * 8 == value.bits:
            return value
        if offset:
            value = self._shift(value, BinaryOpKind.Shr, offset * 8, tags)
        return Convert(self._ail_manager.next_atom(), value.bits, size * 8, False, value, **tags)

    def _rewrite(self, stores, pre_states) -> int:
        forwarder = self

        class _Rewriter(AILBlockRewriter):
            def __init__(self):
                super().__init__(update_block=False)
                self.state = None
                self.count = 0

            def _handle_stmt(self, stmt_idx, stmt, block):
                self.state = pre_states.get(((block.addr, block.idx), stmt_idx))
                if self.state is None:
                    return stmt
                return super()._handle_stmt(stmt_idx, stmt, block)

            def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
                rebuilt = super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)
                current = rebuilt if rebuilt is not None else expr
                repl = forwarder._replacement(current, self.state, stores)
                if repl is None:
                    return rebuilt
                self.count += 1
                return repl

        rewriter = _Rewriter()
        keys = {key for key, _ in pre_states}
        copies: dict[int, list] = defaultdict(list)
        for block in self.graph:
            copies[block.addr].append(block)
        count = 0
        merges = []
        for group in copies.values():
            if not any((block.addr, block.idx) in keys for block in group):
                continue
            rewritten = []
            counts = []
            for block in group:
                rewriter.count = 0
                new_block = rewriter.walk(block)
                rewritten.append(block.statements if new_block is None else list(new_block.statements))
                counts.append(rewriter.count)
            if not sum(counts):
                continue
            if len(group) > 1 and not all(
                len(stmts) == len(rewritten[0]) and all(a.likes(b) for a, b in zip(stmts, rewritten[0]))
                for stmts in rewritten[1:]
            ):
                # The copies differ after the rewrite. We only rewrite the copies that can merge into their predecessor.
                if self._merge_copies:
                    merges.extend((block, stmts, n) for block, stmts, n in zip(group, rewritten, counts) if n)
                continue
            for block, stmts in zip(group, rewritten):
                block.statements = stmts
            count += sum(counts)
        pending = {block for block, _, _ in merges}
        for block, stmts, n in merges:
            if self._merge_into_predecessor(block, stmts, pending):
                count += n
        return count

    def _merge_into_predecessor(self, block, stmts, pending: set) -> bool:
        """
        Append `stmts`, which is `block` as rewritten for its in-state, to the only predecessor of `block`.
        We only merge when the predecessor only flows into `block`.
        """
        graph = self.graph
        preds = list(graph.predecessors(block))
        if len(preds) != 1:
            return False
        pred = preds[0]
        succs = list(graph.successors(block))
        if pred is block or pred.addr == block.addr or list(graph.successors(pred)) != [block] or pred in succs:
            return False
        if pred in pending or block in succs:
            # we do not merge into a predecessor that this pass also rewrites
            return False
        if any((isinstance(s, Assignment) and isinstance(s.src, Phi)) or _has_tmp(s) for s in stmts):
            # temporaries are numbered per block
            return False
        head = list(pred.statements)
        if head and isinstance(head[-1], Jump):
            if _const_value(head[-1].target) != block.addr:
                return False
            head.pop()
        elif head and isinstance(head[-1], (ConditionalJump, Return)):
            return False
        old, new = (block.addr, block.idx), (pred.addr, pred.idx)
        for succ in succs:
            succ.statements = [_phi_source_renamed(s, old, new) for s in succ.statements]
        pred.statements = head + [s for s in stmts if not isinstance(s, Label)]
        graph.remove_node(block)
        graph.add_edges_from((pred, succ) for succ in succs)
        return True

    def _name_stored_values(self) -> int:
        """
        Rewrite `Store(a, e)` into `v = e` followed by `Store(a, v)`, so that loads can be forwarded to `v`.
        """
        if not self._to_name or self._new_vvar_id is None:
            return 0
        copies = defaultdict(int)
        for block in self.graph:
            copies[block.addr] += 1
        named = 0
        for block in self.graph:
            if copies[block.addr] > 1:
                continue
            todo = sorted(
                (loc[1] for loc in self._to_name if loc[0] == (block.addr, block.idx)),
                reverse=True,
            )
            if not todo:
                continue
            stmts = list(block.statements)
            for idx in todo:
                stmt = stmts[idx]
                if not isinstance(stmt, Store):
                    continue
                varid = self._new_vvar_id()
                vvar = VirtualVariable(
                    self._ail_manager.next_atom(),
                    varid,
                    stmt.data.bits,
                    VirtualVariableCategory.TMP,
                    oident=varid,
                    **stmt.tags,
                )
                stmts[idx : idx + 1] = [
                    Assignment(self._ail_manager.next_atom(), vvar, stmt.data, **stmt.tags),
                    Store(stmt.idx, stmt.addr, vvar, stmt.size, stmt.endness, stmt.guard, **stmt.tags),
                ]
                named += 1
                self._named.add(varid)
            block.statements = stmts
        self._to_name = set()
        return named

    def run(self) -> int:
        if not self.layout or self._ail_manager is None:
            return 0
        for _ in range(self.MAX_ROUNDS):
            self.ctx = VMContext.analyze(self.graph, self.layout)
            self._solve()
            self.ctx = VMContext.analyze(self.graph, self.layout, slot_values=self.slot_values)
            stores, pre_states = self._solve()
            if not pre_states:
                break
            self._to_name = set()
            count = self._rewrite(stores, pre_states)
            named = self._name_stored_values()
            if not count and not named:
                break
            self.forwarded += count
        self._unname()
        return self.forwarded

    def _unname(self) -> None:
        """
        Replace a name with its value.
        We replace a value that does not read memory at every use of the name.
        We replace a value that reads memory only when the store right after the definition is the only use of the name.
        """
        if not self._named:
            return
        uses: dict[int, int] = defaultdict(int)
        in_phis: set[int] = set()
        defs: dict[int, tuple] = {}

        class _Uses(AILBlockViewer):
            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                uses[expr.varid] += 1

            def _handle_Phi(self, expr_idx, expr, stmt_idx, stmt, block):
                for _, vvar in expr.src_and_vvars:
                    if vvar is not None:
                        uses[vvar.varid] += 1
                        in_phis.add(vvar.varid)

        viewer = _Uses()
        for block in self.graph:
            for idx, stmt in enumerate(block.statements):
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    if stmt.dst.varid in self._named:
                        defs[stmt.dst.varid] = (block, idx)
                    viewer.walk_expression(stmt.src)
                else:
                    viewer.walk_statement(stmt)
        replace: dict[int, Expression] = {}
        drop: set[int] = set()
        for varid, (block, idx) in defs.items():
            src = block.statements[idx].src
            nxt = block.statements[idx + 1] if idx + 1 < len(block.statements) else None
            if (
                isinstance(src, VirtualVariable)
                or (_is_pure(src) and varid not in in_phis)
                or (
                    uses[varid] == 1
                    and isinstance(nxt, Store)
                    and isinstance(nxt.data, VirtualVariable)
                    and nxt.data.varid == varid
                )
            ):
                replace[varid] = src
                drop.add(varid)
        if not replace:
            return
        for varid in list(replace):
            seen = {varid}
            value = replace[varid]
            while isinstance(value, VirtualVariable) and value.varid in replace and value.varid not in seen:
                seen.add(value.varid)
                value = replace[value.varid]
            replace[varid] = value
        for varid in in_phis & set(replace):
            if not isinstance(replace[varid], VirtualVariable):
                # a phi operand must stay a variable, so we keep this name
                del replace[varid]
                drop.discard(varid)

        class _Replace(AILBlockRewriter):
            def __init__(self):
                # phi operands read the names too
                super().__init__(update_block=False, replace_phi_stmt=True)

            def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                return replace.get(expr.varid, expr)

        rewriter = _Replace()
        for block in self.graph:
            stmts = []
            for stmt in block.statements:
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid in drop:
                    continue
                new_stmt = rewriter.walk_statement(stmt, block=block)
                stmts.append(stmt if new_stmt is None else new_stmt)
            block.statements = stmts
        self._named -= drop


def analyze_vm_context(graph: networkx.DiGraph, layout: VMContextLayout, blocks: dict | None = None) -> VMContext:
    """
    Run `VMContext.analyze` with the knowledge of the store forwarder about the bytes of the VM context.
    """
    ctx = VMContext.analyze(graph, layout, blocks)
    if not layout:
        return ctx
    if blocks:
        graph = networkx.relabel_nodes(graph, {node: blocks[node] for node in graph if node in blocks}, copy=True)
    forwarder = VMContextStoreForwarder(graph, layout, None)
    forwarder.ctx = ctx
    forwarder._solve()  # pylint:disable=protected-access
    return VMContext.analyze(graph, layout, slot_values=forwarder.slot_values)


class _SlotAccesses(AILBlockViewer):
    """
    Collect constant-address accesses of VM-context bytes in one statement as `(base, size, endness, is load)`.
    """

    def __init__(self, layout: VMContextLayout):
        super().__init__()
        self.layout = layout
        self.accesses: list[tuple[int, int, str, bool]] = []
        # bytes that are accessed by anything other than a plain load or store, such as atomics and CAS
        self.other: set[int] = set()

    def _const_in(self, addr_expr) -> int | None:
        addr = _const_value(addr_expr)
        return addr if addr is not None and self.layout.in_region(addr) else None

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        base = self._const_in(expr.addr)
        if base is not None:
            if expr.guard is not None:
                self.other.update(range(base, base + expr.size))
            else:
                self.accesses.append((base, expr.size, expr.endness, True))
        super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Store(self, stmt_idx, stmt, block):
        base = self._const_in(stmt.addr)
        if base is not None:
            if stmt.guard is not None or stmt.data.bits != stmt.size * 8:
                self.other.update(range(base, base + stmt.size))
            else:
                self.accesses.append((base, stmt.size, stmt.endness, False))
        super()._handle_Store(stmt_idx, stmt, block)

    def _handle_CAS(self, stmt_idx, stmt, block):
        base = _const_value(stmt.addr)
        if base is not None:
            self.other.update(range(base, base + stmt.data_lo.size * (2 if stmt.data_hi is not None else 1)))
        super()._handle_CAS(stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        if isinstance(expr.target, str) and expr.target in _ATOMIC_INTRINSICS and expr.args:
            base = _const_value(expr.args[0])
            if base is not None:
                self.other.update(range(base, base + max(expr.bits // 8, 8)))
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)


class VMContextSlotPromoter:
    """
    Promote slots of a private VM context to SSA variables.
    This handles cases that store forwarding cannot express, such as a VM register that is carried around a loop or a
    flag that is set on some paths.

    We only promote a slot of a private VM context.
    Every access to the bytes of the slot must be a whole-slot load or store with a constant address, and nothing else
    may write the slot.
    Every path from the entry to a promoted load must store the slot first.
    We keep the stores.
    """

    def __init__(
        self,
        graph: networkx.DiGraph,
        layout: VMContextLayout,
        ail_manager,
        new_vvar_id,
        entry_addr=None,
        stack_addresses_only: bool = False,
    ):
        self.graph = graph
        self.layout = layout
        self._ail_manager = ail_manager
        self._new_vvar_id = new_vvar_id
        self._entry_addr = entry_addr
        # only promote slots that always hold a stack address, such as a VM stack pointer or a frame pointer
        self._stack_addresses_only = stack_addresses_only
        self.promoted_loads = 0
        self.names: set[int] = set()

    def run(self) -> int:
        if not self.layout or self._ail_manager is None or self._new_vvar_id is None:
            return 0
        entry = self._entry()
        if entry is None:
            return 0
        if self._stack_addresses_only and not self._stores_stack_address():
            return 0
        ctx = analyze_vm_context(self.graph, self.layout)
        if not ctx.private:
            return 0
        slots = self._slots(ctx)
        if not slots:
            return 0
        copies = defaultdict(int)
        for block in self.graph:
            copies[block.addr] += 1
        idom = networkx.immediate_dominators(self.graph, entry)
        frontiers = networkx.dominance_frontiers(self.graph, entry)
        children = defaultdict(list)
        for node, dom in idom.items():
            if node is not dom:
                children[dom].append(node)
        order = []
        stack = [entry]
        while stack:
            node = stack.pop()
            order.append(node)
            stack.extend(children[node])
        for base, size, endness in slots:
            self.promoted_loads += self._promote(base, size, endness, entry, idom, frontiers, order, copies)
        return self.promoted_loads

    def _entry(self):
        heads = [n for n in self.graph if self.graph.in_degree(n) == 0]
        if self._entry_addr is not None:
            entries = [n for n in self.graph if n.addr == self._entry_addr]
            if len(entries) == 1 and self.graph.in_degree(entries[0]) == 0:
                return entries[0]
        return heads[0] if len(heads) == 1 else None

    def _slots(self, ctx: VMContext) -> list[tuple[int, int, str]]:
        facts = _StmtFacts()
        scan = _SlotAccesses(self.layout)
        for block in self.graph:
            key = (block.addr, block.idx)
            for idx, stmt in enumerate(block.statements):
                loc = (key, idx)
                facts.reset()
                facts.walk_statement(stmt)
                if facts.barrier or isinstance(stmt, DirtyStatement):
                    return []
                for call in facts.calls:
                    if isinstance(call.target, str) and call.target in _ATOMIC_INTRINSICS and call.args:
                        if _const_value(call.args[0]) is None and ctx.tainted(call.args[0], loc):
                            return []
                    elif ctx.call_may_access(call, loc):
                        return []
                if (
                    isinstance(stmt, (Store, CAS))
                    and _const_value(stmt.addr) is None
                    and not ctx.is_stack_address(stmt.addr, loc=loc)
                    and ctx.tainted(stmt.addr, loc)
                ):
                    return []
                scan.walk_statement(stmt, block=block)
        shapes: dict[int, set] = defaultdict(set)
        stored: set[tuple] = set()
        loaded: set[tuple] = set()
        for base, size, endness, is_load in scan.accesses:
            for b in range(base, base + size):
                shapes[b].add((base, size, endness))
            (loaded if is_load else stored).add((base, size, endness))
        slots = []
        for shape in loaded & stored:
            base, size, _ = shape
            span = range(base, base + size)
            if any(b in scan.other or shapes[b] != {shape} for b in span):
                continue
            if self._stack_addresses_only and not self._holds_stack_address(ctx, base, size):
                continue
            slots.append(shape)
        return sorted(slots)

    def _stores_stack_address(self) -> bool:
        """
        Check whether any constant-address store into the VM context stores a stack address.
        """
        ctx = VMContext(self.layout)
        for block in self.graph:
            for stmt in block.statements:
                if (
                    isinstance(stmt, Store)
                    and (addr := _const_value(stmt.addr)) is not None
                    and self.layout.in_region(addr)
                    and ctx.is_stack_address(stmt.data)
                ):
                    return True
        return False

    def _holds_stack_address(self, ctx: VMContext, base: int, size: int) -> bool:
        """
        Check whether every store to the slot stores a stack address. The value of the slot itself counts as one.
        """

        def stack_like(expr, key, idx, depth=0) -> bool:
            if depth > 16:
                return False
            if ctx.is_stack_address(expr) or self._is_load(expr, base, size):
                return True
            if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
                if _const_value(expr.operands[1]) is not None:
                    return stack_like(expr.operands[0], key, idx, depth + 1)
                if expr.op == BinaryOpKind.Add and _const_value(expr.operands[0]) is not None:
                    return stack_like(expr.operands[1], key, idx, depth + 1)
                return False
            if isinstance(expr, Tmp):
                found = ctx._tmp_defs.get((key, expr.tmp_idx))
                return found is not None and found[1][1] < idx and stack_like(found[0], key, found[1][1], depth + 1)
            if isinstance(expr, VirtualVariable):
                src = ctx._stack_defs.get(expr.varid)
                loc = ctx._def_locs.get(expr.varid)
                return src is not None and not isinstance(src, Phi) and stack_like(src, loc[0], loc[1], depth + 1)
            return False

        found = False
        for block in self.graph:
            key = (block.addr, block.idx)
            for idx, stmt in enumerate(block.statements):
                if isinstance(stmt, Store) and _const_value(stmt.addr) == base and stmt.size == size:
                    if not stack_like(stmt.data, key, idx):
                        return False
                    found = True
        return found

    def _is_load(self, expr, base, size) -> bool:
        return isinstance(expr, Load) and _const_value(expr.addr) == base and expr.size == size and expr.guard is None

    def _promote(self, base, size, endness, entry, idom, frontiers, order, copies) -> int:
        bits = size * 8
        reachable = set(idom) | {entry}
        promoter = self

        def is_load(expr) -> bool:
            return promoter._is_load(expr, base, size)

        class _Finder(AILBlockViewer):
            def __init__(self):
                super().__init__()
                self.found = False

            def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
                if is_load(expr):
                    self.found = True
                super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

        finder = _Finder()

        def stores_slot(stmt) -> bool:
            return isinstance(stmt, Store) and _const_value(stmt.addr) == base and stmt.size == size

        def loads_slot(stmt) -> bool:
            finder.found = False
            finder.walk_statement(stmt)
            return finder.found

        def_blocks = {n for n in reachable if any(stores_slot(st) for st in n.statements)}
        use_blocks = {n for n in reachable if any(loads_slot(st) for st in n.statements)}
        if not use_blocks or any(copies[n.addr] > 1 for n in def_blocks | use_blocks):
            return 0
        # we place phis at the iterated dominance frontier of the stores
        phi_blocks: set = set()
        work = list(def_blocks)
        while work:
            node = work.pop()
            for df in frontiers.get(node, ()):
                if df not in phi_blocks:
                    phi_blocks.add(df)
                    if df not in def_blocks:
                        work.append(df)
        # A value is `("phi", node)`, `("store", node, idx)`, or None. None is the value of the slot on entry.
        out_value: dict = {}
        load_values: list = []
        for node in order:
            value = ("phi", node) if node in phi_blocks else (out_value[idom[node]] if node is not entry else None)
            for idx, stmt in enumerate(node.statements):
                if loads_slot(stmt):
                    load_values.append((node, idx, value))
                if stores_slot(stmt):
                    value = ("store", node, idx)
            out_value[node] = value
        # we collect the phis that loads depend on, and every operand of these phis must be defined
        needed: set = set()
        work = [v[1] for _, _, v in load_values if v is not None and v[0] == "phi"]
        if any(v is None for _, _, v in load_values):
            return 0
        while work:
            node = work.pop()
            if node in needed:
                continue
            if copies[node.addr] > 1:
                return 0
            needed.add(node)
            for pred in self.graph.predecessors(node):
                if pred not in reachable:
                    continue
                operand = out_value[pred]
                if operand is None:
                    return 0
                if operand[0] == "phi":
                    work.append(operand[1])
        # we name the stored values and the phis
        names: dict = {}

        def new_vvar(tags):
            varid = self._new_vvar_id()
            self.names.add(varid)
            return VirtualVariable(
                self._ail_manager.next_atom(), varid, bits, VirtualVariableCategory.TMP, oident=varid, **tags
            )

        used_stores = {v for _, _, v in load_values if v[0] == "store"}
        for node in needed:
            for pred in self.graph.predecessors(node):
                if pred in reachable and out_value[pred][0] == "store":
                    used_stores.add(out_value[pred])
        for node in needed:
            names[("phi", node)] = new_vvar({"ins_addr": node.addr})
        to_name = []
        for value in used_stores:
            _, node, idx = value
            stmt = node.statements[idx]
            if isinstance(stmt.data, VirtualVariable) and stmt.data.bits == bits:
                names[value] = stmt.data
            else:
                names[value] = new_vvar(stmt.tags)
                to_name.append(value)
        # we replace each load with the name of the value that reaches the load
        count = 0
        by_block: dict = defaultdict(list)
        for node, idx, value in load_values:
            by_block[node].append((idx, names[value]))
        for node, items in by_block.items():
            stmts = list(node.statements)
            for idx, vvar in items:
                stmts[idx] = self._replace_loads(stmts[idx], base, size, vvar)
                count += 1
            node.statements = stmts
        # Store(a, e) -> v = e; Store(a, v)
        for _, node, idx in sorted(to_name, key=lambda v: v[2], reverse=True):
            stmt = node.statements[idx]
            vvar = names[("store", node, idx)]
            stmts = list(node.statements)
            stmts[idx : idx + 1] = [
                Assignment(self._ail_manager.next_atom(), vvar, stmt.data, **stmt.tags),
                Store(stmt.idx, stmt.addr, vvar, stmt.size, stmt.endness, stmt.guard, **stmt.tags),
            ]
            node.statements = stmts
        for node in needed:
            phi = names[("phi", node)]
            src = [
                ((pred.addr, pred.idx), names[out_value[pred]] if pred in reachable else None)
                for pred in self.graph.predecessors(node)
            ]
            stmt = Assignment(
                self._ail_manager.next_atom(),
                phi,
                Phi(self._ail_manager.next_atom(), bits, src, ins_addr=node.addr),
                ins_addr=node.addr,
            )
            node.statements = [stmt, *node.statements]
        self._fold_trivial_phis({names[("phi", node)].varid: node for node in needed})
        return count

    def _fold_trivial_phis(self, phis: dict) -> None:
        """
        Fold a phi whose operands are either one variable `a` or values equal to the phi itself.
        We replace the phi with `a`.
        """
        while phis:
            ctx = VMContext(self.layout)
            for block in self.graph:
                key = (block.addr, block.idx)
                for idx, stmt in enumerate(block.statements):
                    if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                        ctx._stack_defs[stmt.dst.varid] = stmt.src
                        ctx._def_locs[stmt.dst.varid] = (key, idx)
                    elif isinstance(stmt, Assignment) and isinstance(stmt.dst, Tmp):
                        # before stack SSA, stored values still read temporaries
                        ctx._tmp_defs[(key, stmt.dst.tmp_idx)] = (stmt.src, (key, idx))
            normalizer = _Normalizer(ctx)
            folded = None
            for varid, node in phis.items():
                stmt = node.statements[0]
                if not (isinstance(stmt, Assignment) and isinstance(stmt.src, Phi) and stmt.dst.varid == varid):
                    continue
                others = set()
                ok = True
                for _, operand in stmt.src.src_and_vvars:
                    if operand is None:
                        ok = False
                        break
                    try:
                        if normalizer.key(operand, None) == ("V", varid):
                            continue
                    except (_Budget, RecursionError):
                        pass
                    others.add(operand.varid)
                if ok and len(others) == 1:
                    folded = varid, node, next(iter(others))
                    break
            if folded is None:
                return
            varid, node, other = folded
            replacement = next(op for _, op in node.statements[0].src.src_and_vvars if op.varid == other)
            node.statements = node.statements[1:]
            del phis[varid]

            class _Replace(AILBlockRewriter):
                def __init__(self, varid, replacement):
                    # other phis may read the folded phi
                    super().__init__(update_block=False, replace_phi_stmt=True)
                    self._varid = varid
                    self._replacement = replacement

                def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
                    return self._replacement if expr.varid == self._varid else expr

            rewriter = _Replace(varid, replacement)
            for block in self.graph:
                block.statements = [
                    new if (new := rewriter.walk_statement(st, block=block)) is not None else st
                    for st in block.statements
                ]

    def _replace_loads(self, stmt, base, size, vvar):
        promoter = self

        class _Rewriter(AILBlockRewriter):
            def __init__(self):
                super().__init__(update_block=False)

            def _handle_Load(self, expr_idx, expr, stmt_idx, stmt_, block):
                if promoter._is_load(expr, base, size):
                    return vvar
                rebuilt = super()._handle_Load(expr_idx, expr, stmt_idx, stmt_, block)
                return rebuilt if rebuilt is not None else expr

        new_stmt = _Rewriter().walk_statement(stmt)
        return stmt if new_stmt is None else new_stmt


def promote_vm_context_slots(
    graph: networkx.DiGraph,
    layout: VMContextLayout,
    ail_manager,
    new_vvar_id,
    entry_addr: int | None = None,
    named_vvars: set[int] | None = None,
    stack_addresses_only: bool = False,
) -> int:
    """
    Promote private VM-context slots to SSA variables, and return the number of replaced loads.

    :param stack_addresses_only: Only promote slots that always hold a stack address.
    """
    if not layout:
        return 0
    promoter = VMContextSlotPromoter(graph, layout, ail_manager, new_vvar_id, entry_addr, stack_addresses_only)
    count = promoter.run()
    if named_vvars is not None:
        named_vvars |= promoter.names
    return count


def forward_vm_context_stores(
    graph: networkx.DiGraph,
    layout: VMContextLayout,
    ail_manager,
    call_reads: CallGlobalReads | None = None,
    entry_addr: int | None = None,
    new_vvar_id=None,
    named_vvars: set[int] | None = None,
    merge_copies: bool = False,
) -> int:
    """
    Forward VM-context stores to their loads in place, and return the number of replaced loads.

    :param call_reads:  The analysis that bounds the globals a library call may write.
    :param entry_addr:  Address of the entry block. Without it, every block without predecessors is an entry block.
    :param new_vvar_id: A callable that allocates virtual variable IDs for naming stored values that read memory.
    :param named_vvars: The IDs of these names, kept across calls.
    :param merge_copies: Merge a block copy that differs from its siblings after the rewrite into its only predecessor.
    """
    if not layout:
        return 0
    forwarded = VMContextStoreForwarder(
        graph, layout, ail_manager, call_reads, entry_addr, new_vvar_id, named_vvars, merge_copies=merge_copies
    ).run()
    if forwarded:
        l.debug("Forwarded %d VM-context loads in %s.", forwarded, [(hex(a), hex(b)) for a, b in layout.regions])
    return forwarded
