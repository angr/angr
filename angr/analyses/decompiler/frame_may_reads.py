"""
This module finds the definitions of stack variables that a frame read may observe when the frame read is not a use of
the stack variable.

Stack SSA turns every frame access at a known offset into a virtual variable.
A frame slot can still be read without a use of the virtual variable.
A load can read a frame slot through a frame address that stack SSA did not resolve, such as `Load(Load(ctx) + 32)`
where the VM context holds a VM stack pointer, `Load(&v + 4)`, or a load that is wider than its variable.
A callee can read a frame slot through a pointer into the frame.
Dead-store elimination must keep the definitions that these reads may observe.

The analysis of frame addresses is flow-insensitive.
A value is either a frame address at a set of offsets, or a value with a mask of bits that may depend on frame address
bits.
A value with a mask can be a frame address only if its dependent bits from `ADDRESS_BITS` up form a single run and no
other bit there may be set.
We assume that the frame lies above the null region, and that data computed without frame addresses does not equal a
frame address.

Memory holds constant-address cells, frame slots, and the values that the function stores through other pointers.
A callee may store its operands anywhere that the callee can reach, and may copy any value that the callee can reach.
A callee cannot reach a private VM context.

A load reads the bytes at the offsets that its address may have.
A call reads from each frame address that the call may obtain up to the next frame slot whose address the function
takes, or up to the top of the frame.
A backward liveness analysis over frame bytes finds the definitions that reach these reads.

A load from a frame address plus indices that known bits or a value range bound reads every byte between the lowest
and the highest address that the load may have.
A stack variable stands for its definition only where the slot of the stack variable still holds the definition.
Elsewhere the stack variable is an unbounded index.
A read through a frame address at an unknown offset or with an unbounded index may read the whole frame.
By default we only count reads at known or bounded offsets. `unknown_reads` also counts the reads of the whole frame.
"""

from __future__ import annotations

from bisect import bisect_right
from contextlib import contextmanager
from operator import is_

from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    DirtyExpression,
    Insert,
    Load,
    Phi,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    UnaryOpKind,
    VEXCCallExpression,
    VirtualVariable,
)
from angr.ailment.statement import CAS, Assignment, DirtyStatement, Store
from angr.analyses.decompiler.peephole_optimizations.known_bits import block_defs_resolver, known_bits
from angr.utils.ail import BlockDefs, GraphVVarDefs

# a frame address with more frame offsets than this has an unknown offset
MAX_OFFSETS = 16
# no frame address is below 1 << ADDRESS_BITS
ADDRESS_BITS = 12
# we widen a stored value after this number of changes
WIDEN_AFTER = 3


class _Unknown:
    """A frame address at an unknown offset."""

    __slots__ = ()

    def __repr__(self):
        return "UNKNOWN"


UNKNOWN = _Unknown()


def _full(bits: int) -> int:
    return (1 << bits) - 1


def _fill_up(mask: int, bits: int) -> int:
    """Set every bit from the lowest set bit of `mask` up, within `bits`."""
    if not mask:
        return 0
    low = (mask & -mask).bit_length() - 1
    return _full(bits) & ~_full(low)


class Val:
    """
    The frame address information of a value.
    `offsets` is None, a frozenset of frame offsets, or UNKNOWN. It is not None if the value may be a frame address.
    `dep` is the bits that may depend on frame address bits, and `nz` is the bits that may be nonzero.
    `pure` tells whether a value with offsets is always a frame address at these offsets.
    """

    __slots__ = ("dep", "nz", "offsets", "pure")

    def __init__(self, offsets, dep: int, nz: int, pure: bool = False):
        self.offsets = offsets
        self.dep = dep
        self.nz = nz
        self.pure = pure and offsets is not None

    def __eq__(self, other):
        return (
            isinstance(other, Val)
            and self.offsets == other.offsets
            and self.dep == other.dep
            and self.nz == other.nz
            and self.pure == other.pure
        )

    def __hash__(self):
        return hash((self.offsets, self.dep, self.nz, self.pure))

    def __repr__(self):
        return f"Val({self.offsets}, dep={self.dep:#x}, nz={self.nz:#x}, pure={self.pure})"

    def pointer(self):
        """
        Return the frame offsets that this value may point to, UNKNOWN, or None if this value cannot point into the
        frame.
        An address derived from a frame address has dependent bits from ADDRESS_BITS up that form one run, and no other
        bit there may be set.
        """
        if self.offsets is not None:
            return self.offsets
        high = self.dep >> ADDRESS_BITS
        if not high or (self.nz >> ADDRESS_BITS) & ~high or (high + (high & -high)) & high:
            return None
        return UNKNOWN


def _join_offsets(a, b):
    if a is None:
        return b
    if b is None or a is b:
        return a
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    u = a | b
    return UNKNOWN if len(u) > MAX_OFFSETS else u


def join(a: Val | None, b: Val | None) -> Val | None:
    """Join two frame-dependent values. None is a value that does not depend on frame addresses."""
    if a is None:
        return b
    if b is None:
        return a
    return Val(_join_offsets(a.offsets, b.offsets), a.dep | b.dep, a.nz | b.nz, a.pure and b.pure)


def _frame(offsets, bits: int, pure: bool = True) -> Val:
    return Val(offsets, _full(bits), _full(bits), pure)


def _ccall_result_bits(callee: str) -> int | None:
    """Return the bits that a condition-code helper may set, if known."""
    if callee.endswith(("calculate_condition", "calculate_eflags_c", "calculate_rflags_c")):
        return 1
    if callee.endswith(("calculate_eflags_all", "calculate_rflags_all")):
        # CF, PF, AF, ZF, SF, OF
        return 0x8D5
    return None


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value >= 1 << (bits - 1) else value


def _const_int(expr) -> int | None:
    if isinstance(expr, Const) and isinstance(expr.value, int):
        return expr.value
    return None


_FRAME = ("F",)
_LINEAR = frozenset({BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Xor})
# frame addresses cancel out of this value
_INDEPENDENT = object()


def _lin_parts(form, bits: int) -> tuple[dict, int]:
    if form[0] == "lin" and form[1] == bits:
        return dict(form[2]), form[3]
    return {form: 1}, 0


def _mk_lin(bits: int, terms: dict, const: int):
    mask = _full(bits)
    terms = {t: c & mask for t, c in terms.items() if c & mask}
    const &= mask
    if not const and len(terms) == 1:
        ((term, coeff),) = terms.items()
        if coeff == 1:
            return term
    return ("lin", bits, frozenset(terms.items()), const)


def _xor_parts(form, bits: int) -> tuple[set, int]:
    if form[0] == "xor" and form[1] == bits:
        return set(form[2]), form[3]
    if form[0] == "lin" and form[1] == bits and not form[2]:
        return set(), form[3]
    return {form}, 0


def _mk_xor(bits: int, terms: set, const: int):
    if not terms:
        return ("lin", bits, frozenset(), const)
    if not const and len(terms) == 1:
        return next(iter(terms))
    return ("xor", bits, frozenset(terms), const)


class _Linear:
    """
    Compute the normal forms of expressions.
    A chain of Add, Sub and Mul by a constant is a sum of terms with coefficients. A Xor chain is a set of terms.
    We follow the definitions of virtual variables, so terms that cancel drop out.
    Two loads of the same constant address in one block are the same term when no statement between them may write
    the address.
    """

    # deeper definition chains stay opaque terms
    MAX_DEPTH = 32

    def __init__(self, blocks: dict):
        self.blocks = blocks
        # a callback that tells if the slot of a stack vvar holds its definition at a statement
        self.held = lambda vvar, key, idx: False
        self.defs: dict[int, tuple] = {}
        self.tmp_defs: dict[tuple, tuple] = {}
        for key, block in blocks.items():
            for idx, stmt in enumerate(block.statements):
                if isinstance(stmt, Assignment) and not isinstance(stmt.src, Phi):
                    if isinstance(stmt.dst, VirtualVariable):
                        self.defs[stmt.dst.varid] = (stmt.src, key, idx)
                    elif isinstance(stmt.dst, Tmp):
                        self.tmp_defs[(key, stmt.dst.tmp_idx)] = (stmt.src, idx)
        self.memo: dict[int, tuple] = {}
        self._forms: dict = {}
        self._calls = 0
        # maps a term to its `(expression, block key, statement index)`
        self.src: dict[tuple, tuple] = {}
        self._writers: dict = {}
        self._opaque = 0

    def _block_writers(self, key) -> list:
        writers = self._writers.get(key)
        if writers is None:
            writers = []
            for idx, stmt in enumerate(self.blocks[key].statements):
                operands, callees = _summary(stmt)[:2]
                if operands or callees or isinstance(stmt, (CAS, DirtyStatement)):
                    writers.append((idx, None, None))
                elif isinstance(stmt, Store):
                    addr = _const_int(stmt.addr)
                    writers.append((idx, addr, None if addr is None else addr + stmt.size))
            self._writers[key] = writers
        return writers

    def _version(self, key, idx: int, lo: int | None, hi: int | None) -> int:
        """Return the last statement before `idx` that may write `[lo, hi)`, or any memory if `lo` is None, or -1."""
        last = -1
        for w_idx, w_lo, w_hi in self._block_writers(key):
            if w_idx >= idx:
                break
            if w_lo is None or lo is None or (w_lo < hi and lo < w_hi):
                last = w_idx
        return last

    def _term(self, term, expr, key, idx):
        self.src.setdefault(term, (expr, key, idx))
        return term

    def form(self, expr, key, idx: int, depth: int = 0):
        memo_key = (hash(expr), expr.idx, key, idx)
        found = self._forms.get(memo_key)
        if found is None:
            calls = self._calls
            found = self._form(expr, key, idx, depth)
            if self._calls == calls:
                # we do not cache a form that contains a call
                self._forms[memo_key] = found
        return found

    def _form(self, expr, key, idx: int, depth: int):
        bits = expr.bits
        if isinstance(expr, Const):
            if isinstance(expr.value, int):
                return ("lin", bits, frozenset(), expr.value & _full(bits))
        elif isinstance(expr, StackBaseOffset):
            if isinstance(expr.offset, int):
                return _mk_lin(bits, {_FRAME: 1}, expr.offset)
        elif isinstance(expr, UnaryOp):
            if (
                expr.op == UnaryOpKind.Reference
                and isinstance(expr.operand, VirtualVariable)
                and expr.operand.was_stack
            ):
                return _mk_lin(bits, {_FRAME: 1}, expr.operand.stack_offset)
            if expr.op == UnaryOpKind.Neg:
                terms, const = _lin_parts(self.form(expr.operand, key, idx, depth), bits)
                return _mk_lin(bits, {t: -c for t, c in terms.items()}, -const)
            if expr.op == UnaryOpKind.Not:
                terms, const = _xor_parts(self.form(expr.operand, key, idx, depth), bits)
                return _mk_xor(bits, terms, const ^ _full(bits))
        elif isinstance(expr, VirtualVariable):
            found = self.defs.get(expr.varid)
            if found is not None and expr.was_stack and not self.held(expr, key, idx):
                found = None
            if found is not None and depth < self.MAX_DEPTH and found[0].bits == bits:
                cached = self.memo.get(expr.varid)
                if cached is None:
                    cached = self.form(found[0], found[1], found[2], depth + 1)
                    self.memo[expr.varid] = cached
                return cached
            return self._term(("V", expr.varid), expr, key, idx)
        elif isinstance(expr, Tmp):
            found = self.tmp_defs.get((key, expr.tmp_idx))
            if found is not None and found[1] < idx and depth < self.MAX_DEPTH:
                return self.form(found[0], key, found[1], depth + 1)
        elif isinstance(expr, Load):
            addr = _const_int(expr.addr)
            if addr is not None:
                version = self._version(key, idx, addr, addr + expr.size)
                return self._term(("L", key, addr, expr.size, version), expr, key, idx)
            addr_form = self.form(expr.addr, key, idx, depth)
            version = self._version(key, idx, None, None)
            return self._term(("M", key, addr_form, expr.size, version), expr, key, idx)
        elif isinstance(expr, BinaryOp):
            op = expr.op
            if op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
                left, l_const = _lin_parts(self.form(expr.operands[0], key, idx, depth), bits)
                right, r_const = _lin_parts(self.form(expr.operands[1], key, idx, depth), bits)
                sign = 1 if op == BinaryOpKind.Add else -1
                for t, c in right.items():
                    left[t] = left.get(t, 0) + sign * c
                return _mk_lin(bits, left, l_const + sign * r_const)
            if op in {BinaryOpKind.Mul, BinaryOpKind.Shl}:
                scale = _const_int(expr.operands[1])
                other = expr.operands[0]
                if scale is None and op == BinaryOpKind.Mul:
                    scale, other = _const_int(expr.operands[0]), expr.operands[1]
                if scale is not None and (op == BinaryOpKind.Mul or scale < bits):
                    factor = scale if op == BinaryOpKind.Mul else 1 << scale
                    terms, const = _lin_parts(self.form(other, key, idx, depth), bits)
                    return _mk_lin(bits, {t: c * factor for t, c in terms.items()}, const * factor)
            if op == BinaryOpKind.Xor:
                left, l_const = _xor_parts(self.form(expr.operands[0], key, idx, depth), bits)
                right, r_const = _xor_parts(self.form(expr.operands[1], key, idx, depth), bits)
                return _mk_xor(bits, left ^ right, l_const ^ r_const)
        # any other expression becomes a unique term
        if isinstance(expr, (Call, DirtyExpression)):
            self._calls += 1
        self._opaque += 1
        return self._term(("X", self._opaque), expr, key, idx)


class _Nodes:
    """The graph of blocks that GraphVVarDefs reads."""

    __slots__ = ("_blocks", "_preds")

    def __init__(self, blocks: dict, succs: dict | None = None):
        self._blocks = blocks
        self._preds: dict = {id(block): [] for block in blocks.values()}
        for key, dsts in (succs or {}).items():
            for dst in dsts:
                if key in blocks and dst in blocks:
                    self._preds[id(blocks[dst])].append(blocks[key])

    def nodes(self):
        return self._blocks.values()

    def predecessors(self, block):
        return iter(self._preds.get(id(block), ()))


class _TmpsBefore:
    """The Tmp definitions of a block before a statement."""

    __slots__ = ("idx", "key", "linear")

    def __init__(self, linear: _Linear, key, idx: int):
        self.linear = linear
        self.key = key
        self.idx = idx

    def get(self, tmp_idx: int, default=None):
        found = self.linear.tmp_defs.get((self.key, tmp_idx))
        return found[0] if found is not None and found[1] < self.idx else default


def _value_range(expr) -> tuple[int, int] | None:
    """Return the unsigned bounds of an unsigned remainder or quotient by a constant."""
    if isinstance(expr, Convert):
        if expr.to_bits >= expr.from_bits and not expr.is_signed:
            return _value_range(expr.operand)
        return None
    if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.Mod, BinaryOpKind.Div} and not expr.signed:
        c = _const_int(expr.operands[1])
        if c is None or c <= 0:
            return None
        if expr.op == BinaryOpKind.Mod:
            return 0, c - 1
        r = _value_range(expr.operands[0])
        return 0, (_full(expr.operands[0].bits) if r is None else r[1]) // c
    return None


class _FrameValues:
    """
    The flow-insensitive frame address values of SSA variables, block temporaries and memory.
    """

    def __init__(self, blocks: dict, hidden=None, succs: dict | None = None, regs=None):
        self.blocks = blocks
        self.succs = succs
        # The frame registers. With None, we know nothing of a stack variable that an index reads.
        self.regs = regs
        # the constant addresses that no callee can reach
        self.hidden = hidden
        self.vvars: dict[int, Val] = {}
        self.tmps: dict[tuple, Val] = {}
        # maps a constant address to the `(size, value)` of every frame-dependent value stored there
        self.cells: dict[int, list] = {}
        self.cells_value: Val | None = None
        # the joined value of the cells that a callee can reach
        self.visible_value: Val | None = None
        # the frame-dependent values that the function stores through other pointers
        self.stored: Val | None = None
        # the frame-dependent values that a callee may have obtained
        self.escaped: Val | None = None
        # maps a frame offset to the `(size, value)` of every frame-dependent value stored there
        self.slots: dict[int, list] = {}
        # the frame-dependent values that frame slots hold
        self.frame_value: Val | None = None
        # the frame-dependent values stored at unknown frame offsets
        self.frame_opaque: Val | None = None
        self.has_calls = False
        self._changed = False
        self.linear = _Linear(blocks)
        self.linear.held = self._held
        # maps a stack variable version to the `(offset, size)` of its slot
        self._version_slots: dict[int, tuple[int, int]] = {}
        for block in blocks.values():
            for stmt in block.statements:
                dst = _stack_def(stmt)
                if dst is not None:
                    self._version_slots[dst.varid] = (dst.stack_offset, dst.size)
                clobbers = stmt.tags.get("clobber_stack_defs") or ()
                for i in range(0, len(clobbers), 3):
                    self._version_slots[clobbers[i]] = (clobbers[i + 1], clobbers[i + 2] // 8)
        self._changed_vars: list = []
        # These fields record which statements and normal-form terms read a variable, a temporary or memory.
        # We evaluate a statement or a term again when a value that it read changes.
        self._dirty: set = set()
        self._readers: dict = {}
        self._memory_readers: set = set()
        self._term_readers: dict = {}
        self._memory_terms: set = set()
        self._change_log: list = []
        self._memory_changes = 0
        # the variables and temporaries that the current statement read, and whether it read memory
        self._read_names: set = set()
        self._read_memory = False
        self._term_values: dict = {}
        self._memo: dict = {}
        self._changes: dict = {}
        self.order = list(blocks)
        # the index of the statement that we are evaluating in its block
        self.idx = 0
        # the definitions that we use for the known bits of indices
        self._defs: GraphVVarDefs | None = None
        # `_keys` maps a block to its key. `_active` holds the member walks in progress.
        self._keys: dict | None = None
        self._active: set = set()

    # values

    def value(self, expr, key) -> Val | None:
        """Return the frame dependence of `expr` evaluated in block `key`, or None if `expr` has none."""
        kind = expr.pykind
        if kind == _CONST_KIND:
            return None
        if kind == _VVAR_KIND:
            self._read_names.add(expr.varid)
            return self.vvars.get(expr.varid)
        # The memo lives for one statement. We use the structural hash of the expression as the key.
        memo_key = (hash(expr), expr.idx, key, self.idx)
        try:
            return self._memo[memo_key]
        except KeyError:
            pass
        handler = _HANDLERS.get(expr.pykind)
        v = self._opaque(expr, key) if handler is None else handler(self, expr, key)
        self._memo[memo_key] = v
        return v

    def reset_memo(self) -> None:
        self._memo = {}

    def _v_const(self, expr, key):
        return None

    def _v_stack_base_offset(self, expr, key):
        return _frame(frozenset((expr.offset,)) if isinstance(expr.offset, int) else UNKNOWN, expr.bits)

    def _v_vvar(self, expr, key):
        self._read_names.add(expr.varid)
        return self.vvars.get(expr.varid)

    def _v_tmp(self, expr, key):
        self._read_names.add((key, expr.tmp_idx))
        return self.tmps.get((key, expr.tmp_idx))

    def _v_binop(self, expr, key):
        v = self._binop(expr, key)
        if v is not None and expr.op in _LINEAR and v.pointer() is UNKNOWN:
            # the normal form of this pointer may still give an exact offset
            exact = self._exact(expr, key)
            if exact is not None:
                return None if exact is _INDEPENDENT else _frame(exact, expr.bits)
        return v

    def _v_unop(self, expr, key):
        if expr.op == UnaryOpKind.Reference:
            operand = expr.operand
            if isinstance(operand, VirtualVariable):
                return _frame(frozenset((operand.stack_offset,)), expr.bits) if operand.was_stack else None
            return _frame(UNKNOWN, expr.bits)
        v = self.value(expr.operand, key)
        if v is None:
            return None
        if expr.op == UnaryOpKind.Not:
            return Val(None, v.dep, _full(expr.bits))
        return Val(None, _fill_up(v.dep, expr.bits), _full(expr.bits))

    def _v_load(self, expr, key):
        return self.load_value(expr, key)

    def _v_call(self, expr, key):
        self._read_memory = True
        if isinstance(expr.target, str):
            # an intrinsic returns a value from its operands or from the memory that its operands point to
            return self._fit(join(self.callee_visible(), join(self.cells_value, self.frame_value)), expr.bits)
        self._set_has_calls()
        return self._fit(self.escaped, expr.bits)

    def _v_phi(self, expr, key):
        v = None
        for _, vvar in expr.src_and_vvars:
            if vvar is not None:
                self._read_names.add(vvar.varid)
                v = join(v, self.vvars.get(vvar.varid))
        return v

    def _v_ite(self, expr, key):
        t, f = self.value(expr.iftrue, key), self.value(expr.iffalse, key)
        v = join(t, f)
        cond = self.value(expr.cond, key)
        if cond is not None and cond.dep:
            # the condition depends on frame address bits, so every bit where the two values may differ is dependent
            differ = self._nz(expr.iftrue, t) | self._nz(expr.iffalse, f)
            v = join(v, Val(None, differ, differ))
        return v

    def _v_ccall(self, expr, key):
        v = self._opaque(expr, key)
        # a renamed ccall keeps its VEX helper in the `vex_callee` tag
        callee = expr.tags.get("vex_callee", expr.callee) if expr.callee == "_ccall" else expr.callee
        flags = _ccall_result_bits(callee)
        if v is None or flags is None:
            return v
        return Val(None, flags if v.dep else 0, flags)

    def callee_visible(self) -> Val | None:
        """
        Return what a callee may find in the cells that it can reach, and in frame slots if it may hold a frame address.
        """
        v = join(join(self.escaped, self.stored), self.visible_value)
        if v is not None and v.pointer() is not None:
            v = join(v, self.frame_value)
        return v

    def _term_value(self, term) -> Val | None:
        if term == _FRAME:
            return _frame(frozenset((0,)), 64)
        return self._cached(term, self._compute_term_value, term)

    def _cached(self, cache_key, compute, arg):
        """
        Return `compute(arg)`, and cache the result until a value that the computation read changes.
        """
        cached = self._term_values.get(cache_key)
        if cached is not None:
            names, memory, v = cached
            self._read_names |= names
            self._read_memory |= memory
            return v
        outer = self._read_names, self._read_memory, self._memo, self.idx
        self._read_names, self._read_memory, self._memo = set(), False, {}
        log_start, memory_start = len(self._change_log), self._memory_changes
        try:
            v = compute(arg)
            names, memory = self._read_names, self._read_memory
            if not self._changed_since(log_start, memory_start, names, memory):
                self._term_values[cache_key] = (names, memory, v)
                for name in names:
                    self._term_readers.setdefault(name, set()).add(cache_key)
                if memory:
                    self._memory_terms.add(cache_key)
        finally:
            self._read_names, self._read_memory, self._memo, self.idx = outer
        self._read_names |= names
        self._read_memory |= memory
        return v

    def _compute_term_value(self, term) -> Val | None:
        if term[0] in ("lin", "xor"):
            # the term is a sum or a Xor chain at another width
            exact = self._exact_form(term)
            if exact is _INDEPENDENT:
                return None
            return Val(None, _full(term[1]), _full(term[1])) if exact is None else _frame(exact, term[1])
        expr, key, idx = self.linear.src[term]
        self.idx = idx
        return self.value(expr, key)

    def _exact(self, expr, key):
        """
        Return the exact frame offsets of an address from its normal form, `_INDEPENDENT` if frame addresses cancel out
        of the address, or None.
        """
        return self._exact_form(self.linear.form(expr, key, self.idx), expr.bits)

    def _exact_form(self, form, bits: int | None = None):
        if bits is None:
            bits = form[1]
        mask = _full(bits)
        if form[0] == "xor" and form[1] == bits:
            if all(self._term_value(t) is None for t in form[2]):
                return _INDEPENDENT
            return None
        terms, const = _lin_parts(form, bits)
        frame_coeff = 0
        offsets = {const}
        for term, coeff in terms.items():
            if term == _FRAME:
                frame_coeff += coeff
                continue
            v = self._term_value(term)
            if v is None:
                # a frame-independent term leaves the offset unknown
                offsets = None
                continue
            if v.offsets is None or v.offsets is UNKNOWN or not v.pure:
                return None
            frame_coeff += coeff
            if offsets is not None:
                offsets = {(o + coeff * x) & mask for o in offsets for x in v.offsets}
                if len(offsets) > MAX_OFFSETS:
                    return None
        frame_coeff &= mask
        if frame_coeff == 0:
            return _INDEPENDENT
        if frame_coeff == 1 and offsets is not None:
            return frozenset(_signed(o, bits) for o in offsets)
        return None

    def bounded_reads(self, addr, key, size: int) -> list | None:
        """
        Return the `(offset, size)` frame reads of a load of `size` bytes from `addr`, or None.
        `addr` is a frame address plus indices that known bits or a value range bound.
        """
        bits = addr.bits
        terms, const = _lin_parts(self.linear.form(addr, key, self.idx), bits)
        frame_coeff = 0
        offsets = {_signed(const, bits)}
        lo = hi = 0
        # the reads through a stack variable that holds one of several frame addresses
        member_reads = None
        for term, coeff in terms.items():
            coeff = _signed(coeff, bits)
            if term == _FRAME:
                frame_coeff += coeff
                continue
            v = self._term_value(term)
            if v is not None and v.pointer() is not None:
                inexact = v.offsets is None or v.offsets is UNKNOWN or not v.pure
                if inexact or self._term_members(term) is not None:
                    if coeff != 1 or member_reads is not None:
                        return None
                    member_reads = self._member_reads(term, size)
                    if member_reads is None:
                        return None
                    frame_coeff += coeff
                    continue
                frame_coeff += coeff
                offsets = {o + coeff * x for o in offsets for x in v.offsets}
                if len(offsets) > MAX_OFFSETS:
                    return None
                continue
            # the term is not a frame address, so we treat it as an index
            r = self._term_range(term, bits)
            if r is None:
                return None
            a, b = coeff * r[0], coeff * r[1]
            lo, hi = lo + min(a, b), hi + max(a, b)
        mask = _full(bits)
        span = hi - lo
        if frame_coeff & mask != 1 or span >> (bits - 1):
            return None
        if member_reads is not None:
            if len(offsets) != 1:
                return None
            delta = next(iter(offsets)) + lo
            reads = []
            for start, length in member_reads:
                if start + delta + length + span > 1 << (bits - 1):
                    return None
                reads.append((start + delta, length + span))
            return reads
        reads = []
        for o in offsets:
            start = _signed((o + lo) & mask, bits)
            if start + span + size > 1 << (bits - 1):
                # the read wraps around
                return None
            reads.append((start, span + size))
        return reads

    def _term_range(self, term, bits: int) -> tuple[int, int] | None:
        """Return the unsigned bounds of a frame-independent term from its known bits and value range."""
        src = self.linear.src.get(term)
        if src is None:
            return None
        return self._range(*src, bits)

    def _range(self, expr, key, idx: int, bits: int) -> tuple[int, int] | None:
        """Return the unsigned bounds of `expr` evaluated at statement `idx` of block `key`."""
        if expr.bits != bits:
            return None
        members = self._members(expr, key, idx)
        if members is not None:
            # we take the union of the bounds of every value that the slot may hold
            out = None
            with self._visiting(expr, key, idx) as fresh:
                if fresh:
                    for m in members:
                        r = self._range(*m, bits)
                        if r is None:
                            return None
                        out = r if out is None else (min(out[0], r[0]), max(out[1], r[1]))
                    return out
        # a stack variable has the bits of its definition only where its slot still holds the definition
        z, o = self._known_bits(expr, key, idx)
        lo, hi = o, _full(bits) & ~z
        r = _value_range(expr)
        if r is not None:
            lo, hi = max(lo, r[0]), min(hi, r[1])
        return (lo, hi) if lo <= hi else None

    def _known_bits(self, expr, key, idx: int) -> tuple[int, int]:
        """
        Return the known bits of `expr` at statement `idx` of block `key`.
        If the slot of a stack variable that `expr` reads may have been rewritten, the stack variable has the bits
        common to every value that the slot may hold.
        """
        resolver = block_defs_resolver(BlockDefs((), self._graph_defs()), (self.blocks[key], idx), self.regs)

        def resolve(vvar, depth: int):
            if self._unknown_slot(vvar, key, idx):
                return 0, 0
            members = self._members(vvar, key, idx)
            if members is not None:
                with self._visiting(vvar, key, idx) as fresh:
                    if fresh:
                        z, o = -1, -1
                        for m_expr, m_key, m_idx in members:
                            if m_expr.bits != vvar.bits:
                                return 0, 0
                            mz, mo = self._known_bits(m_expr, m_key, m_idx)
                            z, o = z & mz, o & mo
                        mask = _full(vvar.bits)
                        return z & mask, o & mask
            return resolver(vvar, depth)

        return known_bits(expr, resolve, tmps=_TmpsBefore(self.linear, key, idx))

    def _graph_defs(self) -> GraphVVarDefs:
        if self._defs is None:
            self._defs = GraphVVarDefs(_Nodes(self.blocks, self.succs))
        return self._defs

    def _held(self, vvar: VirtualVariable, key, idx: int) -> bool:
        return self.regs is not None and self._graph_defs().stack_read_holds(vvar, self.blocks[key], idx, self.regs)

    def _members(self, expr, key, idx: int) -> list | None:
        """
        Return the `(expression, block key, statement index)` of each value that a stack variable read at statement
        `idx` of block `key` may hold when its slot may have been rewritten.
        The values come from the definition of the stack variable, from each source of its phi, and from each writer of
        the whole slot in between.
        Return None if the slot still holds the definition, if `expr` is not a stack variable, or if the values are
        unknown.
        """
        if not (isinstance(expr, VirtualVariable) and expr.was_stack) or self.regs is None:
            return None
        defs = self._graph_defs()
        block = self.blocks[key]
        if self._keys is None:
            self._keys = {id(b): k for k, b in self.blocks.items()}
        if self._held(expr, key, idx):
            return None
        loc = defs.def_location(expr.varid)
        if loc is not None:
            stmt = loc[0].statements[loc[1]]
            out = [(stmt.src, self._keys[id(loc[0])], loc[1])]
        else:
            phi = defs.phi_sources().get(expr.varid)
            if phi is None:
                return None
            out = []
            for src, end in zip(phi[1], defs.phi_source_ends(expr.varid)):
                if src is None or end is None or id(end[0]) not in self._keys:
                    return None
                if src.varid != expr.varid:
                    # a source that is the phi itself adds no value
                    out.append((src, self._keys[id(end[0])], end[1]))
        writers = defs.stack_slot_writers(expr, block, idx, self.regs, self._may_write_frame)
        if writers is None:
            return None
        for b, i in writers:
            stmt = b.statements[i]
            out.append((stmt.src if isinstance(stmt, Assignment) else stmt.data, self._keys[id(b)], i))
        return out

    def _unknown_slot(self, expr, key, idx: int) -> bool:
        """Check whether a stack variable read at statement `idx` of block `key` may hold an unknown value."""
        return (
            isinstance(expr, VirtualVariable)
            and expr.was_stack
            and self.regs is not None
            and not self._held(expr, key, idx)
            and self._members(expr, key, idx) is None
        )

    def has_unknown_terms(self, addr, key) -> bool:
        """Check whether the normal form of `addr` reads a stack variable whose slot may hold an unknown value."""
        terms, _ = _lin_parts(self.linear.form(addr, key, self.idx), addr.bits)
        for term in terms:
            src = None if term == _FRAME else self.linear.src.get(term)
            if src is not None and self._unknown_slot(*src):
                return True
        return False

    def _may_write_frame(self, block, idx: int, lo: int, hi: int) -> bool:
        """
        Check whether a call or a store through a pointer may write the frame bytes `[lo, hi)`.
        A store writes the frame only through a frame address. A store at known offsets only writes these offsets.
        """
        stmt = block.statements[idx]
        if not isinstance(stmt, Store) or _summary(stmt)[1]:
            return True
        saved = self.idx
        self.idx = idx
        try:
            v = self.value(stmt.addr, self._keys[id(block)])
        finally:
            self.idx = saved
        offsets = None if v is None else v.pointer()
        if offsets is None:
            return False
        if offsets is UNKNOWN or not v.pure:
            return True
        return any(off < hi and lo < off + stmt.size for off in offsets)

    @contextmanager
    def _visiting(self, expr, key, idx: int):
        """Guard the member walks against a slot whose writers read the slot. This yields True on the first visit."""
        k = (expr.varid, key, idx)
        if k in self._active:
            yield False
            return
        self._active.add(k)
        try:
            yield True
        finally:
            self._active.discard(k)

    def _term_members(self, term) -> list | None:
        src = self.linear.src.get(term)
        return None if src is None else self._members(*src)

    def has_member_terms(self, addr, key) -> bool:
        """Check whether the normal form of `addr` reads a stack variable whose slot may hold one of several values."""
        terms, _ = _lin_parts(self.linear.form(addr, key, self.idx), addr.bits)
        return any(term != _FRAME and self._term_members(term) is not None for term in terms)

    def _member_reads(self, term, size: int) -> list | None:
        """
        Return the frame reads through a stack variable that may hold one of several values.
        The result is the union of the reads through each value that is a frame address, or None if unknown.
        """
        src = self.linear.src.get(term)
        if src is None:
            return None
        members = self._members(*src)
        if members is None:
            return None
        reads = []
        saved = self.idx
        with self._visiting(*src) as fresh:
            if not fresh:
                return None
            try:
                for expr, key, idx in members:
                    self.idx = idx
                    v = self.value(expr, key)
                    if v is None or v.pointer() is None:
                        # this value is not a frame address, so no frame read goes through it
                        continue
                    r = self.bounded_reads(expr, key, size)
                    if r is None:
                        return None
                    reads.extend(r)
            finally:
                self.idx = saved
        return reads

    @staticmethod
    def _fit(v: Val | None, bits: int) -> Val | None:
        """Return a value as it reads back at `bits` bits from where it was stored."""
        if v is None:
            return None
        if v.offsets is not None:
            # a read of an address that is narrower than 32 bits keeps no offset
            return _frame(v.offsets, bits, v.pure) if bits >= 32 else Val(None, _full(bits), _full(bits))
        return Val(None, v.dep & _full(bits), v.nz & _full(bits))

    def _opaque(self, expr, key) -> Val | None:
        # any frame-dependent operand may affect every bit
        walker = _Operands(self, key)
        walker.walk_operands(expr)
        if walker.value is None:
            return None
        bits = expr.bits
        return Val(None, _full(bits) if walker.value.dep else 0, _full(bits))

    def _nz(self, expr, v: Val | None) -> int:
        # return the bits of an operand that may be nonzero
        if v is not None:
            return v.nz
        c = _const_int(expr)
        if c is not None:
            return c
        if isinstance(expr, BinaryOp) and expr.op.name.startswith("Cmp"):
            return 1
        if isinstance(expr, Convert) and expr.from_bits == 1 and not expr.is_signed:
            return 1
        if isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.And:
            for operand in expr.operands:
                c = _const_int(operand)
                if c is not None:
                    return c
        return _full(expr.bits)

    def _binop(self, expr: BinaryOp, key) -> Val | None:
        op = expr.op
        a_expr, b_expr = expr.operands
        a = self.value(a_expr, key)
        b = self.value(b_expr, key)
        if a is None and b is None:
            return None
        bits = expr.bits
        full = _full(bits)
        if op.name.startswith("Cmp"):
            return Val(None, 1, 1)
        if op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
            c_b = _const_int(b_expr)
            if a is not None and a.offsets is not None and b is None and c_b is not None:
                delta = _signed(c_b, bits)
                return _frame(_shift(a.offsets, delta if op == BinaryOpKind.Add else -delta), bits, a.pure)
            c_a = _const_int(a_expr)
            if op == BinaryOpKind.Add and b is not None and b.offsets is not None and a is None and c_a is not None:
                return _frame(_shift(b.offsets, _signed(c_a, bits)), bits, b.pure)
            if (
                op == BinaryOpKind.Sub
                and a is not None
                and b is not None
                and a.offsets is not None
                and b.offsets is not None
            ):
                # The distance between two frame addresses is a constant when both offsets are known.
                if a.pure and b.pure and a.offsets is not UNKNOWN and b.offsets is not UNKNOWN:
                    return None
                return Val(None, full, full)
        na, nb = self._nz(a_expr, a), self._nz(b_expr, b)
        da = a.dep if a is not None else 0
        db = b.dep if b is not None else 0
        if op == BinaryOpKind.And:
            return Val(None, (da & nb) | (db & na), na & nb)
        if op in {BinaryOpKind.Or, BinaryOpKind.Xor}:
            return Val(None, da | db, na | nb)
        if op in {BinaryOpKind.Add, BinaryOpKind.Sub}:
            # carries spread the frame-dependent bits upwards
            dep = da | db
            nz = _full(min((na | nb).bit_length() + 1, bits)) if op == BinaryOpKind.Add else full
            return Val(None, _fill_up(dep, bits) & _full(min(dep.bit_length() + 1, bits)), nz)
        if op == BinaryOpKind.Mul:
            c = _const_int(b_expr) if b is None else _const_int(a_expr) if a is None else None
            if c is not None:
                other_n, other_d = (na, da) if b is None else (nb, db)
                if other_n == 1:
                    # a truth value times a constant
                    return Val(None, c & full if other_d else 0, c & full)
                if c and c & (c - 1) == 0:
                    shift = c.bit_length() - 1
                    return Val(None, (other_d << shift) & full, (other_n << shift) & full)
            return Val(None, _fill_up(da | db, bits), full)
        if op in {BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Sar}:
            amount = _const_int(b_expr)
            if amount is not None and db == 0:
                if op == BinaryOpKind.Shl:
                    return Val(None, (da << amount) & full, (na << amount) & full)
                if op == BinaryOpKind.Shr or not (na >> (bits - 1)) & 1:
                    return Val(None, da >> amount, na >> amount)
            if op == BinaryOpKind.Shr:
                # the result is never more than the shifted value
                span = _full(na.bit_length())
                return Val(None, span, span)
            return Val(None, full, full)
        if op in {BinaryOpKind.Div, BinaryOpKind.Mod} and not expr.signed:
            span = _full(na.bit_length() if op == BinaryOpKind.Div else min(na.bit_length(), nb.bit_length()))
            return Val(None, span, span)
        return Val(None, full, full)

    def _convert(self, expr: Convert, key) -> Val | None:
        v = self.value(expr.operand, key)
        if v is None:
            return None
        to_bits, from_bits = expr.to_bits, expr.from_bits
        if to_bits >= from_bits:
            if v.offsets is not None:
                return _frame(v.offsets, to_bits, v.pure)
            if expr.is_signed and (v.nz >> (from_bits - 1)) & 1:
                ext = _full(to_bits) & ~_full(from_bits)
                return Val(None, v.dep | (ext if (v.dep >> (from_bits - 1)) & 1 else 0), v.nz | ext)
            return Val(None, v.dep, v.nz)
        # a truncated address no longer has a known offset
        mask = _full(to_bits)
        return Val(None, v.dep & mask, v.nz & mask)

    def _insert(self, expr, key) -> Val | None:
        base = self.value(expr.base, key)
        value = self.value(expr.value, key)
        if base is None and value is None:
            return None
        bits = expr.bits
        offset = _const_int(expr.offset)
        if offset is None or expr.endness != "Iend_LE":
            return Val(None, _full(bits), _full(bits))
        field = (_full(expr.value.bits) << (offset * 8)) & _full(bits)
        base_dep = base.dep if base is not None else 0
        base_nz = base.nz if base is not None else _full(bits)
        value_dep = value.dep if value is not None else 0
        value_nz = value.nz if value is not None else _full(expr.value.bits)
        return Val(
            None,
            (base_dep & ~field) | ((value_dep << (offset * 8)) & field),
            (base_nz & ~field) | ((value_nz << (offset * 8)) & field),
        )

    def load_value(self, load: Load, key) -> Val | None:
        self._read_memory = True
        bits = load.bits
        addr = _const_int(load.addr)
        if addr is not None:
            # a callee cannot reach a hidden cell
            v = self.stored if self.hidden is not None and self.hidden(addr) else join(self.stored, self.escaped)
            return join(self._fit(v, bits), self._read_cells(self.cells, addr, load.size))
        av = self.value(load.addr, key)
        pointer = None if av is None else av.pointer()
        if pointer is None:
            # the address does not point into the frame
            return self._fit(join(join(self.stored, self.escaped), self.cells_value), bits)
        if pointer is UNKNOWN:
            return self._fit(join(join(self.stored, self.escaped), join(self.cells_value, self.frame_value)), bits)
        v = self._fit(join(self.escaped, self.frame_opaque), bits)
        for offset in pointer:
            v = join(v, self._read_cells(self.slots, offset, load.size))
        return v

    def _read_cells(self, table: dict, addr: int, size: int) -> Val | None:
        v = None
        for cell_addr, entries in table.items():
            for cell_size, value in entries:
                if cell_addr < addr + size and addr < cell_addr + cell_size:
                    v = join(v, self._cell_bits(value, cell_size, cell_addr - addr, size))
        return v

    def _cell_bits(self, value: Val, size: int, delta: int, load_size: int) -> Val:
        # return the bits that a little-endian load reads of a value stored `delta` bytes above the loaded address
        if delta == 0 and size == load_size:
            return value
        bits = load_size * 8
        dep, nz = (_full(size * 8), _full(size * 8)) if value.offsets is not None else (value.dep, value.nz)
        if delta >= 0:
            dep, nz = dep << (8 * delta), nz << (8 * delta)
        else:
            dep, nz = dep >> (-8 * delta), nz >> (-8 * delta)
        return Val(None, dep & _full(bits), nz & _full(bits))

    # fixpoint

    def _widened(self, k, old: Val | None, new: Val) -> Val:
        # After a few changes we widen the value. Carries then fill all the bits that the value may have.
        # Offsets that keep growing become unknown.
        if old is None:
            return new
        count = self._changes[k] = self._changes.get(k, 0) + 1
        if count < WIDEN_AFTER:
            return new
        offsets = new.offsets
        if offsets is not None and offsets is not UNKNOWN and old.offsets is not None and offsets != old.offsets:
            offsets = UNKNOWN
        return Val(offsets, _fill_up(new.dep, new.nz.bit_length()), new.nz, new.pure)

    def _update(self, table: dict, k, v: Val | None) -> None:
        if v is None:
            return
        old = table.get(k)
        new = join(old, v)
        if new != old:
            table[k] = self._widened((id(table), k), old, new)
            self._changed_vars.append(k)
            self._change_log.append(k)
            readers = self._readers.pop(k, None)
            if readers:
                self._dirty |= readers
            for term in self._term_readers.pop(k, ()):
                self._term_values.pop(term, None)

    def _add_to(self, attr: str, v: Val | None) -> None:
        if v is None:
            return
        old = getattr(self, attr)
        new = join(old, v)
        if new != old:
            setattr(self, attr, self._widened(attr, old, new))
            self._memory_changed()

    def _put(self, table: dict, addr: int, size: int, data_v: Val) -> None:
        entries = table.setdefault(addr, [])
        for i, (s, value) in enumerate(entries):
            if s == size:
                new = join(value, data_v)
                if new != value:
                    entries[i] = (s, self._widened((id(table), addr, size), value, new))
                    self._memory_changed()
                return
        entries.append((size, data_v))
        self._memory_changed()

    def _memory_changed(self) -> None:
        self._changed = True
        self._invalidate_memory_readers()

    def _invalidate_memory_readers(self) -> None:
        self._memory_changes += 1
        self._dirty |= self._memory_readers
        self._memory_readers = set()
        for term in self._memory_terms:
            self._term_values.pop(term, None)
        self._memory_terms = set()

    def _set_has_calls(self) -> None:
        if not self.has_calls:
            # the return value of a call depends on `has_calls`, so we invalidate the memory readers
            self.has_calls = True
            self._invalidate_memory_readers()

    def _changed_since(self, log_start: int, memory_start: int, names: set, memory: bool) -> bool:
        """Check whether a value that was read since a point has changed since that point."""
        if memory and self._memory_changes != memory_start:
            return True
        return any(name in names for name in self._change_log[log_start:])

    def _store(self, addr_expr, data_v: Val | None, size: int, key) -> None:
        if data_v is None:
            return
        addr = _const_int(addr_expr)
        if addr is not None:
            self._put(self.cells, addr, size, data_v)
            self._add_to("cells_value", data_v)
            if self.hidden is None or not self.hidden(addr):
                self._add_to("visible_value", data_v)
            return
        av = self.value(addr_expr, key)
        pointer = None if av is None else av.pointer()
        if pointer is None:
            self._add_to("stored", data_v)
            return
        self._add_to("frame_value", data_v)
        if pointer is UNKNOWN:
            self._add_to("frame_opaque", data_v)
            self._add_to("stored", data_v)
            return
        for offset in pointer:
            self._put(self.slots, offset, size, data_v)

    def solve(self) -> None:
        # we evaluate a statement again only after a variable, a temporary or memory that the statement read changes
        evaluated: set = set()
        while True:
            self._changed = False
            self._changed_vars = []
            self._change_log = []
            for key in self.order:
                for idx, stmt in enumerate(self.blocks[key].statements):
                    loc = (key, idx)
                    if loc in evaluated and loc not in self._dirty:
                        continue
                    evaluated.add(loc)
                    self._dirty.discard(loc)
                    self.idx = idx
                    self._memo = {}
                    self._read_names = set()
                    self._read_memory = False
                    log_start, memory_start = len(self._change_log), self._memory_changes
                    self._visit(stmt, key)
                    names, memory = self._read_names, self._read_memory
                    for name in names:
                        self._readers.setdefault(name, set()).add(loc)
                    if memory:
                        self._memory_readers.add(loc)
                    if self._changed_since(log_start, memory_start, names, memory):
                        self._dirty.add(loc)
            if self.has_calls:
                # a callee may copy any value that it can reach
                self._add_to("escaped", self.callee_visible())
            if not self._changed and not self._changed_vars:
                break

    def _visit(self, stmt, key) -> None:
        if isinstance(stmt, Assignment):
            v = self.value(stmt.src, key)
            dst = stmt.dst
            if isinstance(dst, VirtualVariable):
                self._update(self.vvars, dst.varid, v)
                if dst.was_stack and v is not None and not isinstance(stmt.src, Phi):
                    self._add_to("frame_value", v)
                    self._put(self.slots, dst.stack_offset, dst.size, v)
            elif isinstance(dst, Tmp):
                self._update(self.tmps, (key, dst.tmp_idx), v)
            else:
                self._add_to("stored", v)
        elif isinstance(stmt, Store):
            self._store(stmt.addr, self.value(stmt.data, key), stmt.size, key)
        elif isinstance(stmt, CAS):
            for data in (stmt.data_lo, stmt.data_hi):
                if data is not None:
                    self._store(stmt.addr, self.value(data, key), stmt.data_lo.size, key)
        # a callee may store its operands anywhere
        operands, callees = _summary(stmt)[:2]
        if callees:
            self._set_has_calls()
        for operand in operands:
            self._add_to("escaped", self.value(operand, key))
        clobbers = stmt.tags.get("clobber_stack_defs")
        if clobbers:
            self._clobber_versions(stmt, clobbers, key)

    def _clobber_versions(self, stmt, clobbers, key) -> None:
        """
        Update the stack variable versions that a statement defines when the statement may write their slots.
        The statement is a call that gets the address of a slot, or a store at an unresolved frame offset.
        Each version holds what the versions that it ends held, or what the statement wrote.
        """
        if isinstance(stmt, Store):
            written = self.value(stmt.data, key)
        else:
            # a callee may store any value that it can reach
            self._read_memory = True
            written = self.callee_visible()
        ended = stmt.tags.get("clobber_stack_reads") or ()
        for i in range(0, len(clobbers), 3):
            varid, offset, bits = clobbers[i : i + 3]
            held = None
            for old in ended:
                slot = self._version_slots.get(old)
                if slot is not None and slot[0] < offset + bits // 8 and offset < slot[0] + slot[1]:
                    self._read_names.add(old)
                    held = join(held, self.vvars.get(old))
            v = join(held, written)
            if held is not None and written is not None and v.offsets is UNKNOWN and held.offsets is not UNKNOWN:
                # The frame addresses that the slot held stay known.
                # A read through the slot reads these frame addresses.
                v = Val(held.offsets, v.dep, v.nz)
            self._update(self.vvars, varid, v)


_CONST_KIND = int(Const._kind)
_VVAR_KIND = int(VirtualVariable._kind)

# maps an expression kind to its handler
_HANDLERS = {
    kind: handler
    for marker, handler in (
        (Const, _FrameValues._v_const),
        (StackBaseOffset, _FrameValues._v_stack_base_offset),
        (VirtualVariable, _FrameValues._v_vvar),
        (Tmp, _FrameValues._v_tmp),
        (BinaryOp, _FrameValues._v_binop),
        (UnaryOp, _FrameValues._v_unop),
        (Convert, _FrameValues._convert),
        (Load, _FrameValues._v_load),
        (Call, _FrameValues._v_call),
        (Phi, _FrameValues._v_phi),
        (ITE, _FrameValues._v_ite),
        (Insert, _FrameValues._insert),
        (VEXCCallExpression, _FrameValues._v_ccall),
    )
    # Call also matches macros, and we keep macros opaque
    for kind in ((int(marker._kind),) if marker is Call else marker._match_kind_ints)
}


class _Operands(AILBlockViewer):
    """Join the values of the immediate operands of an expression."""

    def __init__(self, values: _FrameValues, key):
        super().__init__()
        self.values = values
        self.key = key
        self.value: Val | None = None
        self._top_expr = None

    def walk_operands(self, expr) -> None:
        self._top_expr = expr
        self._handle_expr(0, expr, 0, None, None)

    def _handle_expr(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr is self._top_expr:
            self._top_expr = None
            return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)
        self.value = join(self.value, self.values.value(expr, self.key))
        return None


class _Summary(AILBlockViewer):
    """
    Collect what the analysis needs from a statement in one walk.
    The summary has the operands of calls and dirty helpers, whether the statement calls code other than intrinsics,
    the sites where the statement may read memory, and the frame offsets whose address the statement takes.
    """

    def __init__(self):
        super().__init__()
        self.operands: list = []
        self.callees = 0
        self.sites: list = []
        self.taken: set[int] = set()
        # StackBaseOffset is not among the walker's default expression handlers
        self.expr_handlers[StackBaseOffset] = self._handle_StackBaseOffset

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self.sites.append((expr.addr, expr.size))
        if isinstance(expr.addr, StackBaseOffset):
            # this load accesses the slot and does not take its address
            return
        super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Store(self, stmt_idx, stmt, block):
        if isinstance(stmt.addr, StackBaseOffset):
            self._handle_expr(1, stmt.data, stmt_idx, stmt, block)
            if stmt.guard is not None:
                self._handle_expr(2, stmt.guard, stmt_idx, stmt, block)
            return
        super()._handle_Store(stmt_idx, stmt, block)

    def _handle_StackBaseOffset(self, expr_idx, expr, stmt_idx, stmt, block):
        if isinstance(expr.offset, int):
            self.taken.add(expr.offset)

    def _handle_CAS(self, stmt_idx, stmt, block):
        self.sites.append((stmt.addr, stmt.data_lo.size))
        super()._handle_CAS(stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        operands = list(expr.args or ())
        if not isinstance(expr.target, str):
            operands.append(expr.target)
            self.operands.append(expr.target)
            self.callees += 1
        self.operands.extend(expr.args or ())
        # an intrinsic only accesses its operands
        self.sites.append((tuple(operands), not isinstance(expr.target, str)))
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_DirtyExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.operands.extend(expr.operands)
        self.callees += 1
        self.sites.append((tuple(expr.operands), True))
        super()._handle_DirtyExpression(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        operand = expr.operand
        if expr.op == UnaryOpKind.Reference and isinstance(operand, VirtualVariable):
            if operand.was_stack:
                self.taken.add(operand.stack_offset)
            return
        super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)


# maps the ID of a statement to the statement and the summary of the statement
_SUMMARIES: dict[int, tuple] = {}
_MAX_SUMMARIES = 1 << 18


def _summary(stmt) -> tuple:
    key = id(stmt)
    found = _SUMMARIES.get(key)
    if found is not None and found[0] is stmt:
        return found[1]
    walker = _Summary()
    walker.walk_statement(stmt)
    summary = (
        tuple(walker.operands),
        bool(walker.callees) or isinstance(stmt, DirtyStatement),
        tuple(walker.sites),
        frozenset(walker.taken),
    )
    if len(_SUMMARIES) >= _MAX_SUMMARIES:
        _SUMMARIES.clear()
    # the entry keeps the statement alive, so no other statement gets its ID
    _SUMMARIES[key] = (stmt, summary)
    return summary


class _Reads:
    """
    Collect the frame reads of a statement that are not uses of a stack variable, from the read sites of its summary.
    """

    def __init__(self, values: _FrameValues, key):
        self.values = values
        self.key = key
        # The `(offset, size)` of each exact read. An `(offset, None)` entry reads the object at the offset.
        self.reads: list[tuple[int, int | None]] = []
        self.all = False

    def _read(self, v: Val | None, size: int | None, addr=None) -> None:
        if addr is not None and size is not None and self.values.has_unknown_terms(addr, self.key):
            # the slot may hold an unknown address, so the read may read the whole frame
            self.all = True
        if addr is not None and size is not None and self.values.has_member_terms(addr, self.key):
            # the stack variable may hold one of several values
            bounded = self.values.bounded_reads(addr, self.key, size)
            if bounded is None:
                self.all = True
            else:
                self.reads.extend(bounded)
            return
        offsets = None if v is None else v.pointer()
        if offsets is None:
            return
        if offsets is UNKNOWN:
            bounded = None if addr is None else self.values.bounded_reads(addr, self.key, size)
            if bounded is None:
                self.all = True
            else:
                self.reads.extend(bounded)
        else:
            self.reads.extend((o, size) for o in offsets)

    def read_sites(self, sites) -> None:
        values = self.values
        for site, extra in sites:
            if isinstance(site, tuple):
                # a callee may also use the frame addresses that memory holds
                v = values.callee_visible() if extra else None
                for operand in site:
                    v = join(v, values.value(operand, self.key))
                self._read(v, None)
            else:
                self._read(values.value(site, self.key), extra, site)


def _shift(offsets, delta: int):
    if offsets is UNKNOWN:
        return offsets
    return frozenset(o + delta for o in offsets)


def _reverse_post_order(blocks: dict, succs: dict) -> list:
    has_pred = {succ for ss in succs.values() for succ in ss}
    roots = [key for key in blocks if key not in has_pred] + list(blocks)
    seen: set = set()
    post: list = []
    for root in roots:
        if root in seen:
            continue
        seen.add(root)
        stack = [(root, iter(succs.get(root, ())))]
        while stack:
            node, it = stack[-1]
            for succ in it:
                if succ in blocks and succ not in seen:
                    seen.add(succ)
                    stack.append((succ, iter(succs.get(succ, ()))))
                    break
            else:
                stack.pop()
                post.append(node)
    return post[::-1]


def _stack_def(stmt):
    if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_stack:
        return stmt.dst
    return None


# the input and the result of the latest `frame_read_vvars_for` call
_last_call: tuple | None = None


def _snapshot(blocks: dict) -> list:
    # the snapshot keeps the order of the blocks and the statements of each block
    return [(key, tuple(block.statements)) for key, block in blocks.items()]


def _same_snapshot(a: list, b: list) -> bool:
    # statements are immutable, so we compare them by identity
    return len(a) == len(b) and all(
        ka == kb and len(sa) == len(sb) and all(map(is_, sa, sb)) for (ka, sa), (kb, sb) in zip(a, b)
    )


def frame_read_vvars_for(blocks: dict, succs: dict, layout=None, context_private=None, regs=None) -> set[int]:
    """
    Run `frame_read_vvars` with the region of a VM context that callees cannot reach.
    The region is `layout.in_region` when `context_private()` says that the context is private.
    We return the previous result when the blocks, the edges, the layout and the registers are the same as in the
    last call.
    """
    global _last_call  # pylint:disable=global-statement
    last = _last_call
    snapshot = _snapshot(blocks)
    if (
        last is not None
        and last[2] is layout
        and last[1] == succs
        and last[4] == regs
        and _same_snapshot(last[0], snapshot)
    ):
        return set(last[3])
    hidden = layout.in_region if layout and context_private is not None and context_private() else None
    result = frame_read_vvars(blocks, succs, hidden, regs=regs)
    _last_call = (snapshot, succs, layout, frozenset(result), regs)
    return result


def _frame_reads(blocks: dict, succs: dict, hidden, unknown_reads: bool, regs, locs=None) -> dict:
    """
    Return the frame reads of each statement that are not uses of a stack variable. When `locs` is given, we only
    return the reads of the statements in `locs`.
    The result maps `(block key, statement index)` to `(reads all of the frame, [(offset, size or None)])`.
    """
    values = _FrameValues(blocks, hidden, succs, regs)
    values.order = _reverse_post_order(blocks, succs)
    values.solve()

    reads_at: dict = {}
    taken: set[int] = set()
    for key, block in blocks.items():
        for stmt_idx, stmt in enumerate(block.statements):
            summary = _summary(stmt)
            taken |= summary[3]
            if not summary[2] or (locs is not None and (key, stmt_idx) not in locs):
                continue
            values.idx = stmt_idx
            values.reset_memo()
            reads = _Reads(values, key)
            reads.read_sites(summary[2])
            if not unknown_reads:
                reads.all = False
            if reads.all or reads.reads:
                reads_at[(key, stmt_idx)] = (reads.all, reads.reads)

    # a stack object that a callee gets ends below the next frame slot whose address the function takes
    starts = sorted(taken)
    for loc, (read_all, reads) in reads_at.items():
        bounded = []
        for off, size in reads:
            if size is None:
                end = starts[bisect_right(starts, off)] if bisect_right(starts, off) < len(starts) else None
                if end is not None:
                    size = end - off
            bounded.append((off, size))
        reads_at[loc] = (read_all, bounded)
    return reads_at


def frame_reads_at(blocks: dict, succs: dict, locs, hidden=None, regs: tuple[int, ...] | None = None) -> dict:
    """
    Return the frame reads of the statements at `locs`, which are `(block key, statement index)` pairs.
    A read at an unknown frame offset reads all of the frame.
    The result maps a location to `(reads all of the frame, [(offset, size or None)])`. A size of None means up to
    the end of the frame.
    """
    return _frame_reads(blocks, succs, hidden, True, regs, locs=set(locs))


def frame_read_vvars(
    blocks: dict, succs: dict, hidden=None, unknown_reads: bool = False, regs: tuple[int, ...] | None = None
) -> set[int]:
    """
    Find the stack variables whose definition reaches a frame read that is not a use of a stack variable.

    :param blocks:  A dict from block keys to blocks.
    :param succs:   A dict from block keys to successor block keys.
    :param hidden:  A predicate that tells whether no callee can reach a constant address, or None.
    :param unknown_reads: Also count reads through pointers into the frame at unknown offsets.
    :param regs:    The registers that hold frame addresses.
    :return:        The IDs of the stack variables to keep.
    """
    defs = [d for block in blocks.values() for d in map(_stack_def, block.statements) if d is not None]
    if not defs:
        return set()
    reads_at = _frame_reads(blocks, succs, hidden, unknown_reads, regs)
    if not reads_at:
        return set()

    # we track frame bytes in segments between the boundaries of every interval involved
    points = {p for d in defs for p in (d.stack_offset, d.stack_offset + d.size)}
    for _, reads in reads_at.values():
        for off, size in reads:
            points.add(off)
            if size is not None:
                points.add(off + size)
    points = sorted(points)
    index = {p: i for i, p in enumerate(points)}
    lo, hi = points[0], points[-1]

    def mask(start: int, end: int) -> int:
        start, end = max(start, lo), min(end, hi)
        if start >= end:
            return 0
        return ((1 << (index[end] - index[start])) - 1) << index[start]

    everything = mask(lo, hi)
    gen: dict = {}
    for loc, (read_all, reads) in reads_at.items():
        if read_all:
            gen[loc] = everything
            continue
        m = 0
        for off, size in reads:
            m |= mask(off, hi if size is None else off + size)
        if m:
            gen[loc] = m

    preds: dict = {key: [] for key in blocks}
    for key, ss in succs.items():
        for succ in ss:
            if succ in preds and key in blocks:
                preds[succ].append(key)

    kept: set[int] = set()

    def transfer(key, live: int, final: bool) -> int:
        block = blocks[key]
        for stmt_idx in range(len(block.statements) - 1, -1, -1):
            stmt = block.statements[stmt_idx]
            dst = _stack_def(stmt)
            if dst is not None:
                written = mask(dst.stack_offset, dst.stack_offset + dst.size)
                if final and live & written:
                    kept.add(dst.varid)
                if not isinstance(stmt.src, Phi):
                    # a phi passes the earlier definitions through
                    live &= ~written
            live |= gen.get((key, stmt_idx), 0)
        return live

    def live_out(key) -> int:
        out = 0
        for succ in succs.get(key, ()):
            out |= live_in.get(succ, 0)
        return out

    live_in = dict.fromkeys(blocks, 0)
    worklist = list(blocks)
    in_worklist = set(worklist)
    while worklist:
        key = worklist.pop()
        in_worklist.discard(key)
        new_in = transfer(key, live_out(key), False)
        if new_in != live_in[key]:
            live_in[key] = new_in
            for pred in preds[key]:
                if pred not in in_worklist:
                    worklist.append(pred)
                    in_worklist.add(pred)
    for key in blocks:
        transfer(key, live_out(key), True)
    return kept
