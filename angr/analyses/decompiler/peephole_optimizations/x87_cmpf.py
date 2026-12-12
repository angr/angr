from __future__ import annotations

from collections.abc import Mapping
from typing import NamedTuple

from angr.ailment.expression import (
    ITE,
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Expression,
    Extract,
    Insert,
    Load,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
)
from angr.ailment.utils import is_lsb_extract, is_lsb_overwrite
from angr.analyses.decompiler.x87_fsw import (
    LoadResolver,
    const_is_nan,
    evaluate_over_fsw,
    fold_fp_logic,
    fsw_predicate,
    store_forwarder,
)
from angr.rustylib.ailment import expr_has_fp_source  # pylint:disable=import-error
from angr.utils.ail import BlockDefs

from .base import PeepholeOptimizationExprBase

_GUARD_CHAIN_OPS = frozenset({BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.LogicalAnd, BinaryOpKind.LogicalOr})
_FP_COMPARISONS = frozenset(
    {
        BinaryOpKind.CmpEQF,
        BinaryOpKind.CmpNEF,
        BinaryOpKind.CmpLTF,
        BinaryOpKind.CmpLEF,
        BinaryOpKind.CmpGTF,
        BinaryOpKind.CmpGEF,
    }
)


class _FswContext(NamedTuple):
    """Block context for evaluating status-word tests: Tmp definitions and earlier stores."""

    tmp_defs: dict[int, Expression]
    load_resolver: LoadResolver | None


_NO_DEFS = BlockDefs()


class X87CmpF(PeepholeOptimizationExprBase):
    """
    Simplifies x87 CmpF status word bit extractions into readable comparison operators.

    x87 CmpF returns a 32-bit status word:
      0x00 = GT, 0x01 = LT, 0x40 = EQ, 0x45 = Unordered

    GCC emits bit manipulation patterns to extract the comparison result. This peephole
    matches those patterns and replaces them with CmpGT, CmpLE, or CmpEQ.
    """

    __slots__ = ()

    NAME = "Simplifying CmpF on x87"
    # False to leave status word tests to X87StatusWordSimplifier and only fold float comparisons and NaN tests
    STATUS_WORD = True
    expr_classes = (BinaryOp, Convert, ITE, UnaryOp)
    expr_ops = (
        *_GUARD_CHAIN_OPS,
        BinaryOpKind.CmpUN,
        BinaryOpKind.CmpEQ,
        BinaryOpKind.CmpNE,
        UnaryOpKind.IsNaN,
        UnaryOpKind.Not,
    )

    def optimize(
        self,
        expr: BinaryOp | Convert | ITE | UnaryOp,
        *,
        stmt_idx: int | None = None,
        block=None,
        block_defs: BlockDefs | None = None,
        vvar_defs: Mapping[int, Expression] | None = None,
        block_loads: set[int] | None = None,
        **kwargs,
    ):
        """
        :param vvar_defs:   The VirtualVariable definitions to see through, in place of the definitions of the block.
        :param block_loads: The AIL indices (`idx`) of the Loads in the block. Only these Loads are resolved to earlier
                            stores of the block; `vvar_defs` may hold Loads of other blocks.
        """
        r = self._optimize_expr(expr, stmt_idx, block, block_defs, vvar_defs, block_loads)
        if r is None or r.bits == expr.bits:
            return r
        if r.bits != 1:
            return None
        # a predicate in place of a wider test, e.g., of an 8-bit setcc value
        if isinstance(r, Const):
            return Const(r.idx, r.value, expr.bits, **r.tags)
        return Convert(self.manager.next_atom(), 1, expr.bits, False, r, **expr.tags)

    def _optimize_expr(
        self,
        expr: BinaryOp | Convert | ITE | UnaryOp,
        stmt_idx: int | None,
        block,
        block_defs: BlockDefs | None,
        vvar_defs: Mapping[int, Expression] | None,
        block_loads: set[int] | None,
    ) -> Expression | None:
        if not self.STATUS_WORD:
            # X87StatusWordSimplifier has handled the definitions, so we only look at the expression itself
            if not expr_has_fp_source(expr):
                return None
            block, block_defs, vvar_defs = None, _NO_DEFS, None
        # the definition maps let the matchers see through Tmp/VVar indirections
        defs = BlockDefs.of(block, block_defs)
        vd = defs.vvars if vvar_defs is None else vvar_defs
        if isinstance(expr, UnaryOp):
            # IsNaN(const) once a constant operand has been propagated in
            if expr.op == UnaryOpKind.IsNaN and isinstance(expr.operand, Const):
                return Const(expr.idx, 1 if const_is_nan(expr.operand) else 0, expr.bits, **expr.tags)
            if expr.op == UnaryOpKind.Not:
                return fold_fp_logic(expr, self.manager, vd, defs.tmps)
            return None
        load_resolver = None
        if block is not None and stmt_idx is not None:
            load_resolver = store_forwarder(block.statements, stmt_idx, defs.stmt_has_call)
            if block_loads is not None:
                forward = load_resolver

                def load_resolver(load: Load) -> Expression | None:
                    return forward(load) if load.idx is not None and load.idx in block_loads else None

        if isinstance(expr, Convert):
            if not self.STATUS_WORD or expr.to_bits != 1 or expr.from_type != Convert.TYPE_INT:
                return None
            # a truncation to a boolean, e.g., of an NZCV value shifted to its tested bit
            table = evaluate_over_fsw([expr], vd, load_resolver, defs.tmps, fp_compare_leaves=True)
            if table is None:
                return None
            true_set = table.true_set(lambda vals: vals[0] == 1)
            return fsw_predicate(table, true_set, expr.idx, self.manager, 1, expr.tags.copy())
        if isinstance(expr, ITE):
            r = self._optimize_ite(expr, vd)
            return r if r is not None else fold_fp_logic(expr, self.manager, vd, defs.tmps)
        return self._optimize_binop(expr, vd, _FswContext(defs.tmps, load_resolver))

    @staticmethod
    def _resolve(expr, vvar_defs: Mapping[int, Expression], depth: int = 3):
        """Resolve VirtualVariable references through their definitions."""
        while depth > 0 and isinstance(expr, VirtualVariable) and expr.varid in vvar_defs:
            expr = vvar_defs[expr.varid]
            depth -= 1
        return expr

    def _optimize_ite(self, expr: ITE, vvar_defs: Mapping[int, Expression] | None = None):
        # Pattern: ITE((CmpF & 0x45) >> 6 & 1 == 0, 0, !((CmpF & 0x45) >> 2 & 1))
        # This is GCC's IEEE 754 equality: true iff equal AND not unordered.
        # Match condition: bit6_expr == 0
        cond = expr.cond
        if not (isinstance(expr.iftrue, Const) and expr.iftrue.value == 0):
            return None
        if isinstance(cond, BinaryOp) and cond.op == BinaryOpKind.CmpNEF:
            # the two bit tests were already folded: ITE(a != b, 0, !(isnan(a) || isnan(b)))
            a, b = cond.operands
            if self._is_ordered_check(expr.iffalse, a, b, vvar_defs if vvar_defs is not None else {}):
                return self._ordered_eq(expr, a, b)
            return None
        if not (
            isinstance(cond, BinaryOp)
            and cond.op == BinaryOpKind.CmpEQ
            and isinstance(cond.operands[1], Const)
            and cond.operands[1].value == 0
        ):
            return None

        # Match condition operand: (CmpF & 0x45) >> 6 & 1
        # The operand may be wrapped in Extract(8@0) from narrowing Convert peeling.
        cond_operand = cond.operands[0]
        if isinstance(cond_operand, Extract) and is_lsb_extract(cond_operand):
            cond_operand = cond_operand.base
        bit6_cmpf = self._match_bit_extraction(cond_operand, mask=0x45, shift=6)
        if bit6_cmpf is None:
            return None

        # Match iffalse: Conv(1I->32I, (CmpF & 0x45) >> 2 & 1 == 0)
        # or Insert(0, 0, ...) (AMD64 O0 zero-extension of 8-bit setnp result)
        # or directly: (CmpF & 0x45) >> 2 & 1 == 0
        iffalse = expr.iffalse
        # Peel through Convert (widening or narrowing) and Insert(0, 0, ...)
        # wrappers.  AMD64 O0 can produce Conv(64->32, Insert(0, 0, Conv(1->8, ...))).
        for _ in range(4):
            if isinstance(iffalse, Convert):
                iffalse = iffalse.operand
            elif isinstance(iffalse, Insert) and is_lsb_overwrite(iffalse):
                iffalse = iffalse.value
            elif isinstance(iffalse, Extract) and is_lsb_extract(iffalse):
                iffalse = iffalse.base
            else:
                break

        # iffalse should be: ((CmpF & 0x45) >> 2 & 1) == 0
        if not (
            isinstance(iffalse, BinaryOp)
            and iffalse.op == BinaryOpKind.CmpEQ
            and isinstance(iffalse.operands[1], Const)
            and iffalse.operands[1].value == 0
        ):
            return None

        bit2_cmpf = self._match_bit_extraction(iffalse.operands[0], mask=0x45, shift=2)
        if bit2_cmpf is None:
            # AMD64 ccall rewriter produces (CmpF & 0x45 & 4) instead of (CmpF & 0x45) >> 2 & 1
            bit2_cmpf = self._match_double_masked_cmpf(iffalse.operands[0], outer_mask=0x4, inner_mask=0x45)
        if bit2_cmpf is None:
            return None

        # Both must reference the same CmpF operands
        if not (bit6_cmpf[0].likes(bit2_cmpf[0]) and bit6_cmpf[1].likes(bit2_cmpf[1])):
            return None

        return self._ordered_eq(expr, *bit6_cmpf)

    def _ordered_eq(self, expr: ITE, a: Expression, b: Expression) -> Expression:
        """a == b, zero-extended to the width of the ITE that it replaces."""
        if expr.bits == 1:
            return BinaryOp(expr.idx, BinaryOpKind.CmpEQF, [a, b], False, bits=1, **expr.tags)
        cmp = BinaryOp(self.manager.next_atom(), BinaryOpKind.CmpEQF, [a, b], False, bits=1, **expr.tags)
        return Convert(expr.idx, 1, expr.bits, False, cmp, **expr.tags)

    @staticmethod
    def _is_ordered_check(expr, a, b, vvar_defs: Mapping[int, Expression]) -> bool:
        """Match !isunordered(a, b) (or !isnan(a) when a and b are the same) through value-preserving wrappers."""
        for _ in range(6):
            expr = X87CmpF._resolve(expr, vvar_defs)
            if isinstance(expr, Convert):
                expr = expr.operand
            elif isinstance(expr, Insert) and is_lsb_overwrite(expr):
                expr = expr.value
            elif isinstance(expr, Extract) and is_lsb_extract(expr):
                expr = expr.base
            elif (
                isinstance(expr, BinaryOp)
                and expr.op == BinaryOpKind.And
                and isinstance(expr.operands[1], Const)
                and expr.operands[1].value == 1
            ):
                expr = expr.operands[0]
            else:
                break
        if not (isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Not):
            return False
        inner = X87CmpF._resolve(expr.operand, vvar_defs)
        if isinstance(inner, BinaryOp) and inner.op == BinaryOpKind.CmpUN:
            return inner.operands[0].likes(a) and inner.operands[1].likes(b)
        if isinstance(inner, UnaryOp) and inner.op == UnaryOpKind.IsNaN:
            return inner.operand.likes(a) or inner.operand.likes(b)
        return False

    def _optimize_binop(
        self, expr: BinaryOp, vvar_defs: Mapping[int, Expression] | None = None, ctx: _FswContext | None = None
    ):
        vd = vvar_defs if vvar_defs is not None else {}
        if expr.op in _GUARD_CHAIN_OPS:
            if (r := self._drop_redundant_unordered_guards(expr)) is not None:
                return r
            if (r := fold_fp_logic(expr, self.manager, vd, ctx.tmp_defs if ctx is not None else None)) is not None:
                return r
        if expr.op == BinaryOpKind.CmpUN:
            if expr.operands[0].likes(expr.operands[1]):
                # isunordered(x, x) -> isnan(x) once both operands resolved to the same value
                return UnaryOp(expr.idx, UnaryOpKind.IsNaN, expr.operands[0], bits=expr.bits, **expr.tags)
            # isunordered(const, x) -> isnan(x) once a constant operand has been propagated in
            consts = [isinstance(op, Const) and not const_is_nan(op) for op in expr.operands]
            if all(consts):
                return Const(expr.idx, 0, expr.bits, **expr.tags)
            if any(consts):
                other = expr.operands[0] if consts[1] else expr.operands[1]
                return UnaryOp(expr.idx, UnaryOpKind.IsNaN, other, bits=expr.bits, **expr.tags)
            return None
        if not self.STATUS_WORD:
            return None
        # Pattern 1: ((CmpF(a,b) & 0x45 | (CmpF(a,b) & 0x45) >> 6) & 1) == 1
        #   This tests "NOT GT" (i.e., LE including unordered).
        #   == 1 -> CmpLE,  == 0 / != 1 -> CmpGT
        if expr.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE) and isinstance(expr.operands[1], Const):
            const_val = expr.operands[1].value
            inner = expr.operands[0]
            cmpf_operands = self._match_not_gt_pattern(inner, vd)
            if cmpf_operands is not None and all(hasattr(op, "bits") and op.bits for op in cmpf_operands):
                is_le = (expr.op == BinaryOpKind.CmpEQ and const_val == 1) or (
                    expr.op == BinaryOpKind.CmpNE and const_val == 0
                )
                is_gt = (expr.op == BinaryOpKind.CmpEQ and const_val == 0) or (
                    expr.op == BinaryOpKind.CmpNE and const_val == 1
                )
                if is_le:
                    return BinaryOp(expr.idx, BinaryOpKind.CmpLEF, list(cmpf_operands), False, **expr.tags)
                if is_gt:
                    return BinaryOp(expr.idx, BinaryOpKind.CmpGTF, list(cmpf_operands), False, **expr.tags)

        # Pattern 2: (CmpF(a,b) & 0x45) == 0  ->  CmpGT
        # Pattern 3: (CmpF(a,b) & 0x45) != 0  ->  CmpLE
        if (
            expr.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE)
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == 0
        ):
            cmpf_operands = self._match_masked_cmpf(expr.operands[0], 0x45, vd)
            if cmpf_operands is not None:
                if expr.op == BinaryOpKind.CmpEQ:
                    return BinaryOp(expr.idx, BinaryOpKind.CmpGTF, list(cmpf_operands), False, **expr.tags)
                return BinaryOp(expr.idx, BinaryOpKind.CmpLEF, list(cmpf_operands), False, **expr.tags)

        # Pattern 4: (CmpF(a,b) & 0x45) == 0x40  ->  CmpEQ
        # Pattern 5: (CmpF(a,b) & 0x45) != 0x40  ->  CmpNE
        if (
            expr.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE)
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == 0x40
        ):
            cmpf_operands = self._match_masked_cmpf(expr.operands[0], 0x45, vd)
            if cmpf_operands is not None:
                op = BinaryOpKind.CmpEQF if expr.op == BinaryOpKind.CmpEQ else BinaryOpKind.CmpNEF
                return BinaryOp(expr.idx, op, list(cmpf_operands), False, **expr.tags)

        return self._optimize_by_evaluation(expr, vd, ctx or _FswContext({}, None))

    def _optimize_by_evaluation(
        self, expr: BinaryOp, vvar_defs: Mapping[int, Expression], ctx: _FswContext
    ) -> Expression | None:
        """
        Evaluate the expression for each CmpF or fxam outcome (sees through fnstsw/sahf bit shuffling) and rebuild it
        as a comparison or classification test when it is a test against a constant or a 0/1-valued bit test.
        """
        if expr.op in (BinaryOpKind.CmpEQ, BinaryOpKind.CmpNE):
            if not (isinstance(expr.operands[1], Const) and isinstance(expr.operands[1].value, int)):
                return None
            table = evaluate_over_fsw(
                [expr.operands[0]], vvar_defs, ctx.load_resolver, ctx.tmp_defs, fp_compare_leaves=True
            )
            if table is None:
                return None
            const_val = expr.operands[1].value
            true_set = table.true_set(lambda vals: (vals[0] == const_val) == (expr.op == BinaryOpKind.CmpEQ))
            return fsw_predicate(table, true_set, expr.idx, self.manager, expr.bits, expr.tags.copy())

        if (
            expr.op == BinaryOpKind.And
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value in (1, 4, 0x40)
        ):
            table = evaluate_over_fsw([expr], vvar_defs, ctx.load_resolver, ctx.tmp_defs, fp_compare_leaves=True)
            if table is None or any(vals[0] not in (0, 1) for vals in table.values.values()):
                return None
            true_set = table.true_set(lambda vals: vals[0] == 1)
            return fsw_predicate(table, true_set, expr.idx, self.manager, expr.bits, expr.tags.copy())

        return None

    def _drop_redundant_unordered_guards(self, expr: BinaryOp) -> Expression | None:
        """
        A comparison is already false (==, <, <=, >, >=) or true (!=) when unordered, so an ordered/unordered guard on
        the same operands is redundant: (a == b) & !isunordered(a, b) -> a == b, (a != b) | isunordered(a, b) -> a != b.
        """
        is_and = expr.op in (BinaryOpKind.And, BinaryOpKind.LogicalAnd)
        terms = self._flatten(expr)
        cmp_pairs: list[tuple[Expression, Expression]] = []
        # (term index, x, y); y is None for a single-operand NaN test
        guards: list[tuple[int, Expression, Expression | None]] = []
        for i, term in enumerate(terms):
            core = self._peel_bool_convert(term)
            negated = isinstance(core, UnaryOp) and core.op == UnaryOpKind.Not
            inner = core.operand if isinstance(core, UnaryOp) and negated else core
            if isinstance(inner, UnaryOp) and inner.op == UnaryOpKind.IsNaN:
                if negated == is_and:
                    guards.append((i, inner.operand, None))
                continue
            if not isinstance(inner, BinaryOp):
                continue
            a, b = inner.operands
            if inner.op == BinaryOpKind.CmpUN or (
                inner.op in (BinaryOpKind.CmpEQF, BinaryOpKind.CmpNEF) and a.likes(b)
            ):
                # isunordered(a, b); a != a is isnan(a), a == a is !isnan(a)
                tests_nan = (inner.op != BinaryOpKind.CmpEQF) != negated
                if tests_nan != is_and:
                    guards.append((i, a, None if a.likes(b) else b))
                continue
            if inner.op not in _FP_COMPARISONS:
                continue
            true_if_unordered = (inner.op == BinaryOpKind.CmpNEF) != negated
            if true_if_unordered != is_and:
                cmp_pairs.append((a, b))
        if not cmp_pairs or not guards:
            return None

        dropped: set[int] = set()
        for a, b in cmp_pairs:
            for i, x, y in guards:
                if y is not None and ((x.likes(a) and y.likes(b)) or (x.likes(b) and y.likes(a))):
                    dropped.add(i)
            # isnan(a) alone covers the pair when b cannot be NaN, else together with isnan(b)
            nan_a = [i for i, x, y in guards if y is None and x.likes(a)]
            nan_b = [i for i, x, y in guards if y is None and x.likes(b)]
            if nan_a and (nan_b or self._is_ordered_const(b)):
                dropped.update(nan_a + nan_b)
            elif nan_b and self._is_ordered_const(a):
                dropped.update(nan_b)
        if not dropped:
            return None
        kept = [term for i, term in enumerate(terms) if i not in dropped]
        result = kept[0]
        for term in kept[1:]:
            result = BinaryOp(self.manager.next_atom(), expr.op, [result, term], False, bits=expr.bits, **expr.tags)
        return result if result.bits == expr.bits else None

    @staticmethod
    def _flatten(expr: BinaryOp) -> list[Expression]:
        """The operands of a chain of expr's operator."""
        terms: list[Expression] = []
        stack: list[Expression] = [expr]
        while stack:
            node = stack.pop()
            if isinstance(node, BinaryOp) and node.op == expr.op and node.bits == expr.bits:
                stack.extend(reversed(node.operands))
            else:
                terms.append(node)
        return terms

    @staticmethod
    def _peel_bool_convert(expr: Expression) -> Expression:
        return expr.operand if isinstance(expr, Convert) and expr.from_bits == 1 else expr

    @staticmethod
    def _is_ordered_const(expr: Expression) -> bool:
        """A non-NaN constant, possibly behind an FP widening."""
        while isinstance(expr, Convert) and expr.from_type == Convert.TYPE_FP and expr.to_type == Convert.TYPE_FP:
            expr = expr.operand
        return isinstance(expr, Const) and not const_is_nan(expr)

    @staticmethod
    def _match_not_gt_pattern(expr, vvar_defs: Mapping[int, Expression] | None = None):
        """
        Match: (CmpF(a,b) & 0x45 | (CmpF(a,b) & 0x45) >> 6) & 1

        Returns the CmpF operands (a, b) if matched, else None.
        """
        vd = vvar_defs if vvar_defs is not None else {}
        _r = X87CmpF._resolve
        # Outer: And(..., 1)
        if not (
            isinstance(expr, BinaryOp)
            and expr.op == BinaryOpKind.And
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == 1
        ):
            return None

        or_expr = _r(expr.operands[0], vd)
        # Or(masked, Shr(masked, 6))
        if not (isinstance(or_expr, BinaryOp) and or_expr.op == BinaryOpKind.Or):
            return None

        masked = _r(or_expr.operands[0], vd)
        shifted = _r(or_expr.operands[1], vd)

        # Try both orderings: Or(masked, shifted) and Or(shifted, masked)
        result = X87CmpF._match_masked_and_shifted(masked, shifted, vd)
        if result is None:
            result = X87CmpF._match_masked_and_shifted(shifted, masked, vd)
        if result is None:
            return None

        cmpf_ops_left, cmpf_ops_right = result

        # Both sides must reference the same CmpF operands
        if not (cmpf_ops_left[0].likes(cmpf_ops_right[0]) and cmpf_ops_left[1].likes(cmpf_ops_right[1])):
            return None

        return cmpf_ops_left

    @staticmethod
    def _match_masked_and_shifted(masked, shifted, vvar_defs: Mapping[int, Expression] | None = None):
        """Match (CmpF & 0x45) as masked and Shr(CmpF & 0x45, 6) as shifted.

        The shifted operand may be wrapped in a Convert (truncation) on AMD64.
        Returns (cmpf_ops_masked, cmpf_ops_shifted) or None.
        """
        vd = vvar_defs if vvar_defs is not None else {}
        cmpf_ops_masked = X87CmpF._match_masked_cmpf(masked, 0x45, vd)
        if cmpf_ops_masked is None:
            return None

        # Unwrap Convert if present (e.g. 32->8 truncation on AMD64)
        if isinstance(shifted, Convert):
            shifted = X87CmpF._resolve(shifted.operand, vd)
        if not (
            isinstance(shifted, BinaryOp)
            and shifted.op == BinaryOpKind.Shr
            and isinstance(shifted.operands[1], Const)
            and shifted.operands[1].value == 6
        ):
            return None

        cmpf_ops_shifted = X87CmpF._match_masked_cmpf(shifted.operands[0], 0x45, vd)
        if cmpf_ops_shifted is None:
            return None

        return cmpf_ops_masked, cmpf_ops_shifted

    @staticmethod
    def _match_masked_cmpf(expr, mask, vvar_defs: Mapping[int, Expression] | None = None):
        """
        Match: CmpF(a, b) & mask

        The expression may be wrapped in a Convert (truncation) on AMD64.
        Returns (a, b) if matched, else None.
        """
        vd = vvar_defs if vvar_defs is not None else {}
        expr = X87CmpF._resolve(expr, vd)
        # Unwrap Convert (widening or narrowing -- CmpF is 32-bit but may be
        # sign/zero-extended to 64-bit on AMD64 or truncated to 8-bit)
        if isinstance(expr, Convert):
            expr = X87CmpF._resolve(expr.operand, vd)
        if not (
            isinstance(expr, BinaryOp)
            and expr.op == BinaryOpKind.And
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == mask
        ):
            return None

        cmpf = X87CmpF._resolve(expr.operands[0], vd)
        if isinstance(cmpf, BinaryOp) and cmpf.op == BinaryOpKind.CmpF:
            return cmpf.operands

        return None

    @staticmethod
    def _match_bit_extraction(expr, mask, shift):
        """
        Match: (CmpF(a, b) & mask) >> shift & 1

        Returns the CmpF operands (a, b) if matched, else None.
        """
        # Outer: And(..., 1)
        if not (
            isinstance(expr, BinaryOp)
            and expr.op == BinaryOpKind.And
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == 1
        ):
            return None

        shifted = expr.operands[0]
        # Shr(CmpF & mask, shift)
        if not (
            isinstance(shifted, BinaryOp)
            and shifted.op == BinaryOpKind.Shr
            and isinstance(shifted.operands[1], Const)
            and shifted.operands[1].value == shift
        ):
            return None

        return X87CmpF._match_masked_cmpf(shifted.operands[0], mask)

    @staticmethod
    def _match_double_masked_cmpf(expr, outer_mask, inner_mask):
        """
        Match: (CmpF(a, b) & inner_mask) & outer_mask

        This is the AMD64 ccall-rewritten form of the bit extraction
        that i386 expresses as (CmpF & inner_mask) >> shift & 1.
        Returns (a, b) if matched, else None.
        """
        if not (
            isinstance(expr, BinaryOp)
            and expr.op == BinaryOpKind.And
            and isinstance(expr.operands[1], Const)
            and expr.operands[1].value == outer_mask
        ):
            return None
        return X87CmpF._match_masked_cmpf(expr.operands[0], inner_mask)


class X87FpLogicFold(X87CmpF):
    """
    Folds boolean combinations of float comparisons and NaN tests of one operand pair into one comparison, e.g.,
    `a < b || isunordered(a, b)` into `a < b`. Only looks at the expression itself: X87StatusWordSimplifier rewrites
    the status word tests and the combinations it can see through definitions.
    """

    __slots__ = ()

    NAME = "Folding float comparisons and NaN tests"
    STATUS_WORD = False
    expr_classes = (BinaryOp, ITE, UnaryOp)
    expr_ops = (*_GUARD_CHAIN_OPS, BinaryOpKind.CmpUN, UnaryOpKind.IsNaN, UnaryOpKind.Not)
