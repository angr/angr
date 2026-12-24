from __future__ import annotations

from angr.ailment import AILBlockViewer
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Expression,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
)
from angr.utils.ail_float import FLOAT_FLAGGED_OPS

from .base import PeepholeOptimizationExprBase, skip_side_effects
from .bool_scaled_mask import _int_const, _log2
from .known_bits import block_defs_resolver, frame_regs, known_bits


class _FlagConsumerFinder(AILBlockViewer):
    """Check whether an expression uses a boolean as an integer, for example `zext(b)` or `w & 1`."""

    def __init__(self):
        super().__init__()
        self.found = False

    def _handle_Convert(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.from_bits == 1 and expr.to_bits > 1:
            self.found = True
        return super()._handle_Convert(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.op == BinaryOpKind.And and expr.bits > 1 and any(_int_const(o) == 1 for o in expr.operands):
            self.found = True
        return super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)


class _StackVVarCollector(AILBlockViewer):
    """Collect the stack variables that an expression reads."""

    def __init__(self):
        super().__init__()
        self.vvars: list[VirtualVariable] = []

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.was_stack:
            self.vvars.append(expr)


def _pure_vvars(expr: Expression, out: list[VirtualVariable]) -> bool:
    # collect the variables of an expression that only consists of variables, constants and operators
    if isinstance(expr, Const):
        return True
    if isinstance(expr, VirtualVariable):
        out.append(expr)
        return True
    if isinstance(expr, (UnaryOp, Convert)):
        return _pure_vvars(expr.operand, out)
    if isinstance(expr, BinaryOp):
        return _pure_vvars(expr.operands[0], out) and _pure_vvars(expr.operands[1], out)
    if isinstance(expr, ITE):
        return all(_pure_vvars(e, out) for e in (expr.cond, expr.iftrue, expr.iffalse))
    return False


class VVarDefReader:
    """
    Read the definition of a variable when the definition has the same value at the read.
    We only follow a stack variable when no call may write its slot between its definition and the read.
    """

    __slots__ = ("defs", "frame_regs", "local")

    def __init__(self, block_defs, regs: tuple[int, ...] | None):
        self.defs = None if block_defs is None else block_defs.all_defs
        # the current definitions in the block that we are rewriting
        self.local = {} if block_defs is None else block_defs.vvars
        self.frame_regs = regs

    def stable(self, vvar: VirtualVariable, use) -> bool:
        """Check whether `vvar` still holds the value of its definition at `use`, a block and a statement index."""
        if self.defs is not None and self.defs.redefined(vvar.varid):
            return False
        if not vvar.was_stack:
            return True
        if self.defs is None or self.frame_regs is None or use is None:
            return False
        return not self.defs.stack_read_clobbered(vvar, use[0], use[1], self.frame_regs)

    def movable(self, expr: Expression, use) -> bool:
        """Check whether `expr`, which is taken from a definition, has the same value when evaluated at `use`."""
        vvars: list[VirtualVariable] = []
        return _pure_vvars(expr, vvars) and all(self.stable(v, use) for v in vvars)

    def read(self, vvar: VirtualVariable, use):
        """Get the definition of `vvar` and its location from the whole-graph definitions, or None."""
        if self.defs is None or not self.stable(vvar, use):
            return None
        src = self.defs.get(vvar.varid)
        if src is None or src.bits != vvar.bits:
            return None
        return src, self.defs.def_location(vvar.varid)

    def read_local(self, vvar: VirtualVariable, use) -> Expression | None:
        """
        Get the definition of `vvar` read at `use` when the definition is in the block that we are rewriting.
        """
        if not self.stable(vvar, use):
            return None
        src = self.local.get(vvar.varid)
        return src if src is not None and src.bits == vvar.bits else None


class _BitReader:
    """
    Read bit `k` of an expression as a 1-bit expression.
    The reader follows masks, merges, complements, constant shifts, extensions and the definitions of virtual
    variables. The reader returns None for anything else.
    """

    __slots__ = ("defs", "frame_regs", "hops", "manager", "path", "resolver", "root_use", "tags", "use")

    def __init__(self, manager, block_defs, tags, frame_regs, use):
        self.manager = manager
        self.defs = block_defs.all_defs
        # The registers that hold frame addresses. We do not follow stack variables when it is None.
        self.frame_regs = frame_regs
        # The block and the statement index where the followed variable is read. It is None when unknown.
        self.use = use
        # the location where we evaluate the result
        self.root_use = use
        self.resolver = block_defs_resolver(block_defs, use, frame_regs)
        self.tags = tags
        self.hops = 0
        self.path: set[int] = set()

    def _const(self, value: int) -> Const:
        return Const(self.manager.next_atom(), value & 1, 1, **self.tags)

    def _not(self, b: Expression) -> Expression:
        if isinstance(b, Const):
            return self._const(1 - b.value_int)
        if isinstance(b, UnaryOp) and b.op == UnaryOpKind.Not:
            return b.operand
        return UnaryOp(self.manager.next_atom(), UnaryOpKind.Not, b, bits=1, **self.tags)

    def _join(self, op: BinaryOpKind, a: Expression, b: Expression) -> Expression:
        # `op` is LogicalAnd, LogicalOr or CmpNE, and CmpNE is the xor of two 1-bit values
        for x, y in ((a, b), (b, a)):
            if isinstance(x, Const):
                one = x.value_int & 1
                if op == BinaryOpKind.LogicalAnd:
                    return y if one else x
                if op == BinaryOpKind.LogicalOr:
                    return x if one else y
                return self._not(y) if one else y
        if a.likes(b):
            return self._const(0) if op == BinaryOpKind.CmpNE else a
        return BinaryOp(self.manager.next_atom(), op, [a, b], False, bits=1, **self.tags)

    def _known_bits(self, expr: Expression) -> tuple[int, int]:
        # we compute the known bits at the read that we are following
        self.resolver.use = self.use
        return known_bits(expr, self.resolver)

    def _known(self, expr: Expression, k: int) -> Expression | None:
        z, o = self._known_bits(expr)
        if (z >> k) & 1:
            return self._const(0)
        if (o >> k) & 1:
            return self._const(1)
        return None

    def _clobberable(self, vvar: VirtualVariable) -> bool:
        # the SSA version of a stack slot does not reflect a call that writes the slot through an escaped frame address
        if not vvar.was_stack:
            return False
        if self.frame_regs is None or self.use is None:
            return True
        return self.defs.stack_read_clobbered(vvar, self.use[0], self.use[1], self.frame_regs)

    def bit(self, expr: Expression, k: int) -> Expression | None:
        if not 0 <= k < expr.bits:
            return None
        if isinstance(expr, Const):
            v = _int_const(expr)
            return None if v is None else self._const(v >> k)
        if expr.bits == 1:
            return self._flag(expr)
        r = self._bit(expr, k)
        return r if r is not None else self._known(expr, k)

    def _flag(self, expr: Expression) -> Expression | None:
        # A boolean can be a bit of a word, such as a truncation or a one-bit zero test.
        # We read the bit of the word and never copy the boolean.
        if isinstance(expr, Convert):
            if expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
                return None
            return self.bit(expr.operand, 0)
        if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Not:
            r = self._flag(expr.operand)
            return None if r is None else self._not(r)
        if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE}:
            op0, op1 = expr.operands
            if isinstance(op0, Const):
                op0, op1 = op1, op0
            if _int_const(op1) == 0 and op0.bits > 1:
                z, _ = self._known_bits(op0)
                maybe = ~z & ((1 << op0.bits) - 1)
                j = _log2(maybe)
                if j is not None:
                    r = self.bit(op0, j)
                    if r is None:
                        return None
                    return r if expr.op == BinaryOpKind.CmpNE else self._not(r)
        return expr if self._copyable(expr) else None

    def _copyable(self, expr: Expression) -> bool:
        # We evaluate a boolean taken from a definition at the root read.
        # The stack variables of the boolean must hold the same values there as at the definition.
        if not self.path:
            return True
        collector = _StackVVarCollector()
        collector.walk_expression(expr)
        if not collector.vvars:
            return True
        if self.frame_regs is None or self.root_use is None:
            return False
        return not any(
            self.defs.redefined(v.varid)
            or self.defs.stack_read_clobbered(v, self.root_use[0], self.root_use[1], self.frame_regs)
            for v in collector.vvars
        )

    def _bit(self, expr: Expression, k: int) -> Expression | None:
        if isinstance(expr, VirtualVariable):
            if expr.varid in self.path or self._clobberable(expr):
                return None
            src = self.defs.get(expr.varid)
            if src is None or src.bits != expr.bits:
                return None
            self.path.add(expr.varid)
            self.hops += 1
            use, self.use = self.use, self.defs.def_location(expr.varid)
            r = self.bit(src, k)
            self.use = use
            self.path.discard(expr.varid)
            return r
        if isinstance(expr, UnaryOp):
            if expr.op != UnaryOpKind.BitwiseNeg or expr.operand.bits != expr.bits:
                return None
            r = self.bit(expr.operand, k)
            return None if r is None else self._not(r)
        if isinstance(expr, Convert):
            if expr.from_type != Convert.TYPE_INT or expr.to_type != Convert.TYPE_INT:
                return None
            if k < expr.from_bits:
                return self.bit(expr.operand, k)
            return self.bit(expr.operand, expr.from_bits - 1) if expr.is_signed else self._const(0)
        if isinstance(expr, ITE):
            if expr.cond.bits != 1:
                return None
            t, f = self.bit(expr.iftrue, k), self.bit(expr.iffalse, k)
            if not isinstance(t, Const) or not isinstance(f, Const):
                return None
            if t.value_int == f.value_int:
                return t
            c = self._flag(expr.cond)
            if c is None:
                return None
            return c if t.value_int else self._not(c)
        if not isinstance(expr, BinaryOp) or expr.op in FLOAT_FLAGGED_OPS or expr.vector_count:
            return None
        op0, op1 = expr.operands
        op = expr.op
        if op in {BinaryOpKind.Shl, BinaryOpKind.Shr, BinaryOpKind.Sar, BinaryOpKind.Mul}:
            if op0.bits != expr.bits:
                return None
            if op == BinaryOpKind.Mul:
                j = _log2(_int_const(op1))
                if j is None:
                    op0, j = op1, _log2(_int_const(op0))
            else:
                j = _int_const(op1)
            if j is None or j < 0 or op0.bits != expr.bits:
                return None
            if op in {BinaryOpKind.Shl, BinaryOpKind.Mul}:
                return self.bit(op0, k - j) if k >= j else self._const(0)
            if k + j < expr.bits:
                return self.bit(op0, k + j)
            return self.bit(op0, expr.bits - 1) if op == BinaryOpKind.Sar else self._const(0)
        if op0.bits != expr.bits or op1.bits != expr.bits:
            return None
        if op == BinaryOpKind.Add:
            # a sum of words that share no possibly-set bit equals the OR of the words
            z0, _ = self._known_bits(op0)
            z1, _ = self._known_bits(op1)
            if (z0 | z1) != (1 << expr.bits) - 1:
                return None
            op = BinaryOpKind.Or
        join = {
            BinaryOpKind.And: BinaryOpKind.LogicalAnd,
            BinaryOpKind.Or: BinaryOpKind.LogicalOr,
            BinaryOpKind.Xor: BinaryOpKind.CmpNE,
        }.get(op)
        if join is None:
            return None
        a = self.bit(op0, k)
        if a is None:
            return None
        if isinstance(a, Const) and op != BinaryOpKind.Xor and a.value_int == (op == BinaryOpKind.Or):
            return a
        b = self.bit(op1, k)
        if b is None:
            return None
        return self._join(join, a, b)


class FlagsWordBitThroughVVar(PeepholeOptimizationExprBase):
    """
    Rewrite `v & (1 << k)` to `zext(b) << k` when bit `k` of `v` is a boolean `b` that we can read out of the
    definitions of the variables in `v`.
    The definitions can be flags words, masked copies of flags words such as `w & 0x8d5`, merges of two words such as
    `w1 & M | w2 & ~M`, and complements.
    This optimization only copies the boolean to the test.
    We rewrite a test of several flags at once, such as `(v & 0x41) == 0`, to the disjunction of the booleans or its
    negation.
    """

    __slots__ = ()

    NAME = "v & (1 << k) => the flag bit k of v's flags-word definition"
    expr_classes = (BinaryOp,)

    def _mask_test(self, expr: BinaryOp, block_defs, use) -> Expression | None:
        # Handle `(v & M) == 0` and `(v & M) != 0` where `M` has several bits.
        # The test becomes the disjunction of the flags when every bit of `M` is a flag.
        op0, op1 = expr.operands
        if isinstance(op0, Const):
            op0, op1 = op1, op0
        if _int_const(op1) != 0 or not isinstance(op0, BinaryOp) or op0.op != BinaryOpKind.And:
            return None
        word, mask_expr = op0.operands
        if isinstance(word, Const):
            word, mask_expr = mask_expr, word
        mask = _int_const(mask_expr)
        if mask is None or word.bits != op0.bits:
            return None
        mask &= (1 << op0.bits) - 1
        if mask == 0 or _log2(mask) is not None:
            return None

        reader = _BitReader(self.manager, block_defs, expr.tags, frame_regs(self), use)
        any_flag: Expression | None = None
        flags = 0
        for k in range(op0.bits):
            if not (mask >> k) & 1:
                continue
            b = reader.bit(word, k)
            if b is None:
                return None
            finder = _FlagConsumerFinder()
            finder.walk_expression(b)
            if finder.found:
                return None
            flags += not isinstance(b, Const)
            any_flag = b if any_flag is None else reader._join(BinaryOpKind.LogicalOr, any_flag, b)
        if any_flag is None or reader.hops == 0 or flags < 2:
            # the single-bit case handles a single flag behind the mask
            return None
        r = any_flag if expr.op == BinaryOpKind.CmpNE else reader._not(any_flag)
        if expr.bits != 1:
            r = Convert(self.manager.next_atom(), 1, expr.bits, False, r, **expr.tags)
        return r

    @skip_side_effects
    def optimize(self, expr: BinaryOp, *, block_defs=None, block=None, stmt_idx=None, **kwargs):
        if expr.op in FLOAT_FLAGGED_OPS or block_defs is None or block_defs.all_defs is None:
            return None
        if expr.op in {BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE}:
            use = None if block is None or stmt_idx is None else (block, stmt_idx)
            return self._mask_test(expr, block_defs, use)
        if expr.op != BinaryOpKind.And:
            return None
        op0, op1 = expr.operands
        if isinstance(op0, Const):
            op0, op1 = op1, op0
        k = _log2(_int_const(op1))
        if k is None or op0.bits != expr.bits or k >= expr.bits:
            return None

        use = None if block is None or stmt_idx is None else (block, stmt_idx)
        reader = _BitReader(self.manager, block_defs, expr.tags, frame_regs(self), use)
        b = reader.bit(op0, k)
        if b is None or reader.hops == 0:
            # we leave an inline word to the other flag peepholes
            return None
        finder = _FlagConsumerFinder()
        finder.walk_expression(b)
        if finder.found:
            # we do not copy a flag that is computed from another flag, such as in adc/sbb chains
            return None

        conv = Convert(self.manager.next_atom(), 1, expr.bits, False, b, **expr.tags)
        if k == 0:
            return conv
        return BinaryOp(
            expr.idx,
            BinaryOpKind.Mul,
            [conv, Const(self.manager.next_atom(), 1 << k, expr.bits)],
            False,
            bits=expr.bits,
            **expr.tags,
        )
