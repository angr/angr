from __future__ import annotations

import hashlib
import logging
from collections.abc import Generator
from typing import cast, overload

from angr import claripy
from angr.claripy.annotation import RegionAnnotation, StridedIntervalAnnotation
from angr.claripy.ast import BV, FP, Base, Bool
from angr.claripy.errors import ClaripyError, ClaripyOperationError
from angr.errors import AngrError

log = logging.getLogger(__name__)

# maps each commutative operation to an n-ary constructor that can rebuild it
commutative_operations = {
    "__and__": claripy.And,
    "__or__": claripy.Or,
    "__xor__": claripy.xor,
    "__add__": claripy.Add,
    "__mul__": claripy.Mul,
    "And": claripy.And,
    "Or": claripy.Or,
    "Xor": claripy.xor,
}


class BalancerError(AngrError):
    """
    Base class for balancer errors.
    """


class BalancerUnsatError(BalancerError):
    """
    Exception raised when the balancer determines the constraints are unsatisfiable.
    """


class Balancer:
    """
    The Balancer is an equation redistributor. The idea is to take an AST and rebalance it to, for example, isolate
    unknown terms on one side of an inequality.
    """

    def __init__(self, c: Bool):
        self._truisms: list[Bool] = []
        self._ast_hash_map: dict[int, BV] = {}
        self._lower_bounds: dict[int, int] = {}
        self._upper_bounds: dict[int, int] = {}
        # A dict of AST hashes -> wrapping intervals from bounds that were moved across an addition or a subtraction
        self._wrapping_bounds: dict[int, list[tuple[int, int]]] = {}

        self.sat = True
        try:
            self._doit(c)
        except BalancerUnsatError:
            self.bounds = {}
            self.sat = False
        except ClaripyError:
            log.debug("Backend error in balancer.", exc_info=True)

    @property
    def compat_ret(self) -> tuple[bool, list[tuple[BV, BV]]]:
        return (self.sat, self.replacements)

    def _replacements_iter(self) -> Generator[tuple[BV, BV]]:
        all_keys = set(self._lower_bounds.keys()) | set(self._upper_bounds.keys()) | set(self._wrapping_bounds.keys())
        # callers apply replacements one by one; an inner expression replaced first no longer matches inside the
        # outer one, so yield outer expressions first (AST hashes change per process, so never rely on set order)
        digests: dict[int, bytes] = {}
        for k in sorted(
            all_keys,
            key=lambda k: (-self._ast_hash_map[k].depth, self._structural_digest(self._ast_hash_map[k], digests)),
        ):
            ast = self._ast_hash_map[k]
            max_int = (1 << len(ast)) - 1
            min_int = 0
            mn = self._lower_bounds.get(k, min_int) & max_int
            mx = self._upper_bounds.get(k, max_int) & max_int
            bounded = ast
            if k in self._lower_bounds or k in self._upper_bounds:
                bound_si = claripy.BVS("bound", len(ast)).annotate(StridedIntervalAnnotation(1, mn, mx))
                log.debug("Yielding bound %s for %s.", bound_si, ast)
                bounded = bounded.intersection(bound_si)
            for lo, hi in self._wrapping_bounds.get(k, ()):
                bound_si = claripy.BVS("bound", len(ast)).annotate(StridedIntervalAnnotation(1, lo, hi))
                log.debug("Yielding wrapping bound %s for %s.", bound_si, ast)
                bounded = bounded.intersection(bound_si)
            if ast.op == "Reverse":
                yield (cast(BV, ast.args[0]), bounded.reversed)
            else:
                yield (ast, bounded)
                if ast.op == "Extract" and k not in self._wrapping_bounds and self._keeps_high_bits(ast):
                    # The bound only holds for the low bits of the inner value, and the high bits can be any value
                    high, _, inner = cast(tuple[int, int, BV], ast.args)
                    yield (inner, claripy.Concat(inner[len(inner) - 1 : high + 1], bounded))
                    if inner.op == "LShR" and inner.args[1].op == "BVV":
                        # The bound is on a bit field in the middle of the shifted value, e.g., `bt ecx, 2`
                        shifted, shift = cast(tuple[BV, BV], inner.args)
                        lsb = cast(int, shift.args[0])
                        msb = lsb + high
                        if lsb > 0 and msb < len(shifted) - 1:
                            yield (
                                shifted,
                                claripy.Concat(shifted[len(shifted) - 1 : msb + 1], bounded, shifted[lsb - 1 : 0]),
                            )

    def _add_lower_bound(self, o: BV, b: int) -> None:
        if o.hash() in self._lower_bounds:
            old_b = self._lower_bounds[o.hash()]
            b = max(b, old_b)

        self._lower_bounds[o.hash()] = b
        self._ast_hash_map[o.hash()] = o

    def _add_upper_bound(self, o: BV, b: int) -> None:
        if o.hash() in self._upper_bounds:
            old_b = self._upper_bounds[o.hash()]
            b = min(b, old_b)

        self._upper_bounds[o.hash()] = b
        self._ast_hash_map[o.hash()] = o

    @property
    def replacements(self) -> list[tuple[BV, BV]]:
        return list(self._replacements_iter())

    #
    # AST helper functions
    #

    @staticmethod
    def _keeps_high_bits(a: BV) -> bool:
        """
        Test if a bound on the low bits of a value says nothing about the high bits of the value. We assume that the
        high 32 bits of a 64-bit register are zero when the low 32 bits are compared, because compilers index jump
        tables with the 64-bit register after they check the 32-bit register.

        :param a:   The Extract expression that is bounded.
        :return:    True if the high bits can be any value. False otherwise.
        """
        high, low, inner = cast(tuple[int, int, BV], a.args)
        return low == 0 and high < len(inner) - 1 and not (high == 31 and len(inner) == 64)

    @staticmethod
    def _structural_digest(a: Base, digests: dict[int, bytes]) -> bytes:
        """
        Digest the operations, sizes and leaves of an AST, ignoring annotations, to get stable hash for sorting.

        :param a:       The AST to digest.
        :param digests: Digests already computed, keyed by AST hash.
        :return:        The digest.
        """
        stack = [a]
        while stack:
            node = stack[-1]
            key = node.hash()
            if key in digests:
                stack.pop()
                continue
            pending = [arg for arg in node.args if isinstance(arg, Base) and arg.hash() not in digests]
            if pending:
                stack.extend(pending)
                continue
            stack.pop()
            size = len(node) if isinstance(node, (BV, FP)) else None
            args = tuple(digests[arg.hash()] if isinstance(arg, Base) else arg for arg in node.args)
            digests[key] = hashlib.md5(repr((node.op, size, args)).encode()).digest()
        return digests[a.hash()]

    @staticmethod
    def _same_bound_bv(a: BV) -> BV:
        si = claripy.vsa.simplify(a)
        mask = (1 << len(a)) - 1
        mx = Balancer._max(a) & mask
        mn = Balancer._min(a) & mask
        si_anno = si.get_annotation(StridedIntervalAnnotation)
        stride = si_anno.stride if si_anno is not None else 0
        return claripy.BVS("bounds", len(a)).annotate(StridedIntervalAnnotation(stride, mn, mx))

    @staticmethod
    def _min(a: BV, signed=False) -> int:
        a = claripy.vsa.simplify(a)
        if a.has_annotation_type(RegionAnnotation):
            region_annos = a.get_annotations_by_type(RegionAnnotation)
            if len(region_annos) == 1:
                a = next(iter(region_annos)).region_base_addr
            else:
                # unfortunately, this is a real abstract pointer
                # the minimum value will be 0 or MIN_INT
                if signed:
                    return -(1 << (len(a) - 1))
                return 0
        return claripy.vsa.min(a, signed=signed)

    @staticmethod
    def _max(a: BV, signed=False) -> int:
        a = claripy.vsa.simplify(a)
        if a.has_annotation_type(RegionAnnotation):
            region_annos = a.get_annotations_by_type(RegionAnnotation)
            if len(region_annos) == 1:
                a = next(iter(region_annos)).region_base_addr
            else:
                # unfortunately, this is a real abstract pointer
                # the minimum value will be 0 or MIN_INT
                if signed:
                    return (1 << (len(a) - 1)) - 1
                return (1 << len(a)) - 1
        return claripy.vsa.max(a, signed=signed)

    @staticmethod
    def _range(a: BV, signed=False) -> tuple[int, int]:
        return (Balancer._min(a, signed=signed), Balancer._max(a, signed=signed))

    #
    # Truism alignment
    #

    @staticmethod
    def _align_truism(truism: Bool) -> Bool:
        outer_aligned = Balancer._align_ast(truism)
        inner_aligned = Bool(
            outer_aligned.op, (Balancer._align_ast(cast(BV, outer_aligned.args[0])), *outer_aligned.args[1:])
        )

        if not claripy.vsa.identical(inner_aligned, truism):
            log.critical(
                "ERROR: the balancer is messing up an AST. This must be looked into. "
                "Please submit the binary and script to the angr project, if possible. "
                "Outer op is %s and inner op is %s.",
                truism.op,
                cast(BV, truism.args[0]).op,
            )
            return truism

        return cast(Bool, inner_aligned)

    @overload
    @staticmethod
    def _align_ast(a: Bool) -> Bool: ...

    @overload
    @staticmethod
    def _align_ast(a: BV) -> BV: ...

    @staticmethod
    def _align_ast(a: Bool | BV) -> Bool | BV:
        """
        Aligns the AST so that the argument with the highest cardinality is on the left.

        :return: a new AST.
        """

        try:
            if isinstance(a, BV):
                return Balancer._align_bv(a)
            if (
                isinstance(a, Bool)
                and len(a.args) == 2
                and cast(Bool, a.args[1]).cardinality > cast(Bool, a.args[0]).cardinality
            ):
                return Balancer._reverse_comparison(a)
            return a
        except BalancerError:
            return a

    @staticmethod
    def _reverse_comparison(a: Bool) -> Bool:
        lhs, rhs = cast(tuple[BV, BV], a.args)
        match a.op:
            case "__eq__":
                return rhs == lhs
            case "__ne__":
                return rhs != lhs
            case "ULT":
                return claripy.UGT(rhs, lhs)
            case "ULE":
                return claripy.UGE(rhs, lhs)
            case "UGT":
                return claripy.ULT(rhs, lhs)
            case "UGE":
                return claripy.ULE(rhs, lhs)
            case "SLT":
                return claripy.SGT(rhs, lhs)
            case "SLE":
                return claripy.SGE(rhs, lhs)
            case "SGT":
                return claripy.SLT(rhs, lhs)
            case "SGE":
                return claripy.SLE(rhs, lhs)
            case _:
                raise BalancerError(f"unable to reverse comparison {a.op}")

    @staticmethod
    def _align_bv(a: BV) -> BV:
        if a.op in commutative_operations:
            return commutative_operations[a.op](*sorted(cast(tuple[BV, ...], a.args), key=lambda v: -v.cardinality))

        match a.op:
            case "__sub__":
                return Balancer._align_sub(a)
            case _:
                return a

    @staticmethod
    def _align_sub(a: BV) -> BV:
        args = cast(tuple[BV, ...], a.args)

        cardinalities = [v.cardinality for v in args]
        if max(cardinalities) == cardinalities[0]:
            return a
        adjusted = tuple(-v for v in args[1:]) + args[:1]
        return claripy.Add(*sorted(adjusted, key=lambda v: -v.cardinality))

    #
    # Find bounds
    #

    def _doit(self, c: Bool) -> None:
        """
        This function processes the list of truisms and finds bounds for ASTs.
        """
        self._truisms.append(claripy.excavate_ite(c))

        processed_truisms = set()
        identified_assumptions = set()

        while len(self._truisms):
            truism = self._truisms.pop()

            if truism in processed_truisms:
                continue

            unpacked_truisms = Balancer._unpack_truisms(truism)
            if claripy.vsa.is_false(truism):
                raise BalancerUnsatError

            processed_truisms.add(truism)
            if len(unpacked_truisms):
                self._truisms.extend(t for t in unpacked_truisms if not claripy.vsa.is_true(t))
                continue

            if not Balancer._handleable_truism(truism):
                continue

            truism = Balancer._adjust_truism(truism)

            assumptions = Balancer._get_assumptions(truism)
            if truism not in identified_assumptions and len(assumptions):
                log.debug("Queued assumptions %s for truism %s.", assumptions, truism)
                self._truisms.extend(assumptions)
                identified_assumptions.update(assumptions)

            if truism.op in Balancer.comparison_info and cast(BV, truism.args[1]).cardinality > 1:
                # both sides are multi-valued: the right-hand side is bounded by the left-hand side too
                self._truisms.append(Balancer._reverse_comparison(truism))

            log.debug("Processing truism %s", truism)
            balanced_truism = self._balance(truism)
            log.debug("... handling")
            self._handle(balanced_truism)

    @staticmethod
    def _handleable_truism(t: Bool) -> bool:
        """
        Checks whether we can handle this truism. The truism should already be aligned.
        """
        if len(t.args) < 2:
            log.debug("can't do anything with an unop bool")
            return False
        lhs = cast(BV, t.args[0])
        rhs = cast(BV, t.args[1])
        if lhs.cardinality > 1 and rhs.cardinality > 1 and t.op not in Balancer.comparison_info:
            log.debug("can't do anything because we have multiple multivalued guys")
            return False
        if t.op == "If":
            log.debug("can't handle If")
            return False
        return True

    @staticmethod
    def _adjust_truism(t: Bool) -> Bool:
        """
        Swap the operands of the truism if the unknown variable is on the right side and the concrete value is on the
        left side.
        """
        lhs, rhs = cast(tuple[BV, BV], t.args)
        if lhs.cardinality == 1 and rhs.cardinality > 1:
            return Balancer._reverse_comparison(t)
        return t

    #
    # Assumptions management
    #

    @staticmethod
    def _get_assumptions(t: Bool) -> list[Bool]:
        """
        Given a constraint, _get_assumptions() returns a set of constraints that are implicitly
        assumed to be true. For example, `x <= 10` would return `x >= 0`.
        """
        lhs = cast(BV, t.args[0])

        if t.op in ("ULE", "ULT"):
            return [lhs >= 0]
        if t.op in ("UGE", "UGT"):
            return [lhs <= 2 ** len(lhs) - 1]
        if t.op in ("SLE", "SLT"):
            return [claripy.SGE(lhs, -(1 << (len(lhs) - 1)))]
        if t.op in ("SGE", "SGT"):
            return [claripy.SLE(lhs, (1 << (len(lhs) - 1)) - 1)]
        return []

    #
    # Truism extractor
    #

    @staticmethod
    def _unpack_truisms(c: Bool) -> set[Bool]:
        """
        Given a constraint, _unpack_truisms() returns a set of constraints that must be True for
        this constraint to be True.
        """
        match c.op:
            case "And":
                return Balancer._unpack_truisms_and(c)
            case "Not":
                return Balancer._unpack_truisms_not(c)
            case "Or":
                return Balancer._unpack_truisms_or(c)
            case _:
                return set()

    @staticmethod
    def _unpack_truisms_and(c: Bool) -> set[Bool]:
        return set.union(*[Balancer._unpack_truisms(a) for a in cast(tuple[Bool, ...], c.args)])

    @staticmethod
    def _unpack_truisms_not(c: Bool) -> set[Bool]:
        arg = cast(Bool, c.args[0])
        if arg.op == "And":
            return Balancer._unpack_truisms(claripy.Or(*[claripy.Not(a) for a in arg.args]))
        if arg.op == "Or":
            return Balancer._unpack_truisms(claripy.And(*[claripy.Not(a) for a in arg.args]))
        return set()

    @staticmethod
    def _unpack_truisms_or(c: Bool) -> set[Bool]:
        args = cast(tuple[Bool, ...], c.args)
        vals = [claripy.vsa.is_false(v) for v in args]
        if all(vals):
            raise BalancerUnsatError
        if vals.count(False) == 1:
            return Balancer._unpack_truisms(args[vals.index(False)])
        return set()

    #
    # Simplification routines
    #

    def _balance(self, truism: Bool) -> Bool:
        if truism.op in Balancer.comparison_info and len(truism.args) == 2 and isinstance(truism.args[0], Base):
            # We bound the left-hand side using the end of the right-hand side that decides the comparison
            op, rhs = Balancer._deciding_bound(truism.op, cast(BV, truism.args[1]))
            truism = Bool(op, (truism.args[0], rhs))

        while True:
            log.debug("Balancing %s", truism)

            # can't balance single-arg bools (Not) for now
            if len(truism.args) == 1:
                return truism

            if not isinstance(truism.args[0], Base):
                return truism

            try:
                inner_aligned = Balancer._align_truism(truism)
                inner_lhs = cast(BV, inner_aligned.args[0])
                inner_rhs = cast(BV, inner_aligned.args[1])
                if inner_rhs.cardinality > 1:
                    if inner_aligned.op not in Balancer.comparison_info:
                        log.debug("can't do anything because we have multiple multivalued guys")
                        return truism
                    # only the range of the right-hand side matters for a comparison; use a plain interval so that
                    # the handlers below can push the bound through the left-hand side
                    inner_rhs = Balancer._same_bound_bv(inner_rhs)
                    inner_aligned = Bool(inner_aligned.op, (inner_lhs, inner_rhs))

                match inner_lhs.op:
                    case "Reverse":
                        balanced = Balancer._balance_reverse(inner_aligned)
                    case "__add__":
                        balanced = self._balance_moved(inner_aligned, Balancer._balance_add(inner_aligned))
                    case "__sub__":
                        balanced = self._balance_moved(inner_aligned, Balancer._balance_sub(inner_aligned))
                    case "ZeroExt":
                        balanced = Balancer._balance_zeroext(inner_aligned)
                    case "SignExt":
                        balanced = Balancer._balance_signext(inner_aligned)
                    case "Extract":
                        balanced = self._balance_extract(inner_aligned)
                    case "__and__":
                        balanced = Balancer._balance_and(inner_aligned)
                    case "Concat":
                        balanced = Balancer._balance_concat(inner_aligned)
                    case "__lshift__":
                        balanced = Balancer._balance_lshift(inner_aligned)
                    case "LShR":
                        balanced = Balancer._balance_lshr(inner_aligned)
                    case "If":
                        balanced = self._balance_if(inner_aligned)
                    case _:
                        log.debug("Balance handler %s not implemented.", truism.args[0].op)
                        return truism

                if balanced is inner_aligned:
                    return balanced
                truism = balanced
                continue
            except BalancerError:
                log.warning("Balance handler for operation %s raised exception.", truism.args[0].op)
                return truism

    @staticmethod
    def _balance_reverse(truism: Bool) -> Bool:
        if truism.op in ["__eq__", "__ne__"]:
            inner = cast(BV, cast(BV, truism.args[0]).args[0])
            rhs_reversed = cast(BV, truism.args[1]).reversed
            return inner == rhs_reversed if truism.op == "__eq__" else inner != rhs_reversed
        return truism

    @staticmethod
    def _balance_add(truism: Bool) -> Bool:
        if len(truism.args) != 2:
            return truism
        lhs, old_rhs = cast(tuple[BV, BV], truism.args)
        lhs_args = cast(tuple[BV, ...], lhs.args)
        if all(a.concrete for a in lhs_args):
            # the old logic
            new_lhs = lhs_args[0]
            other_adds = lhs_args[1:]
        else:
            new_lhs = tuple(a for a in lhs_args if a.symbolic)
            if not new_lhs:
                return truism
            new_lhs = new_lhs[0] if len(new_lhs) == 1 else claripy.Add(*new_lhs)
            other_adds = tuple(a for a in lhs_args if a.concrete)
            if not other_adds:
                return truism
        new_rhs = claripy.Sub(old_rhs, *other_adds)
        return Bool(truism.op, (new_lhs, new_rhs))

    def _balance_moved(self, truism: Bool, moved: Bool) -> Bool:
        """
        Bound the left-hand side of a comparison after the constants of an addition or a subtraction were moved to the
        right-hand side.

        `x + c <= k` holds for every x in [-c, k - c], and this interval may wrap.
        We turn an interval that does not wrap into two unsigned comparisons that bound x. We only balance the two
        comparisons further if the original comparison was unsigned, because the handlers of the inner operations do
        not support bounds from signed comparisons.
        We record an interval that wraps for x and do not balance it further.

        :param truism:  The comparison before the move.
        :param moved:   The comparison after the move, or `truism` if nothing was moved.
        :return:        The comparison to balance next.
        """
        info = Balancer.comparison_info.get(truism.op)
        if moved is truism or info is None:
            return moved
        is_lt, is_equal, is_unsigned = info
        old_rhs = cast(BV, truism.args[1])
        if not is_equal or old_rhs.cardinality != 1:
            # `_deciding_bound` did not produce a single inclusive bound
            return truism
        new_lhs, new_rhs = cast(tuple[BV, BV], moved.args)
        if new_rhs.cardinality != 1:
            return truism

        size = len(new_lhs)
        mask = (1 << size) - 1
        end = claripy.vsa.eval(new_rhs, 1)[0] & mask
        # The constant that was moved
        delta = (end - claripy.vsa.eval(old_rhs, 1)[0]) & mask
        # The other end is the lowest value or the highest value of the old left-hand side after the same move
        if is_lt:
            lowest = 0 if is_unsigned else 1 << (size - 1)
            lo, hi = (lowest + delta) & mask, end
        else:
            highest = mask if is_unsigned else (1 << (size - 1)) - 1
            lo, hi = end, (highest + delta) & mask
        if (hi + 1) & mask == lo:
            # The interval holds every value
            return claripy.true()
        if lo > hi:
            self._wrapping_bounds.setdefault(new_lhs.hash(), []).append((lo, hi))
            self._ast_hash_map[new_lhs.hash()] = new_lhs
            return claripy.true()

        lower = claripy.UGE(new_lhs, claripy.BVV(lo, size))
        upper = claripy.ULE(new_lhs, claripy.BVV(hi, size))
        # We bound the left-hand side itself before balancing its operands
        self._handle(lower)
        self._handle(upper)
        if not is_unsigned:
            return claripy.true()
        self._truisms.append(lower)
        return upper

    _NON_STRICT = {"ULT": "ULE", "UGT": "UGE", "SLT": "SLE", "SGT": "SGE"}

    @staticmethod
    def _deciding_bound(op: str, rhs: BV) -> tuple[str, BV]:
        """
        Make a comparison inclusive and reduce its right-hand side to a single value, so that `_balance_moved` can
        move a constant across the comparison.

        We use the maximum of the right-hand side for a less-than comparison and the minimum of the right-hand side
        for a greater-than comparison.

        :return: The operator and the right-hand side to use.
        """
        info = Balancer.comparison_info.get(op)
        if info is None:
            return op, rhs
        is_lt, is_equal, is_unsigned = info
        if is_equal and rhs.cardinality <= 1:
            return op, rhs
        size = len(rhs)
        if is_lt:
            v = Balancer._max(rhs, signed=not is_unsigned)
            lowest = 0 if is_unsigned else -(1 << (size - 1))
            if not is_equal:
                if v == lowest:
                    # No value is below the lowest value
                    return op, rhs
                v -= 1
        else:
            v = Balancer._min(rhs, signed=not is_unsigned)
            highest = (1 << size) - 1 if is_unsigned else (1 << (size - 1)) - 1
            if not is_equal:
                if v == highest:
                    return op, rhs
                v += 1
        return Balancer._NON_STRICT.get(op, op), claripy.BVV(v & ((1 << size) - 1), size)

    @staticmethod
    def _balance_sub(truism: Bool) -> Bool:
        if len(truism.args) != 2:
            return truism
        old_lhs = cast(BV, truism.args[0])
        new_lhs = cast(BV, old_lhs.args[0])
        old_rhs = cast(BV, truism.args[1])
        other_adds = cast(tuple[BV, ...], old_lhs.args[1:])
        if any(a.cardinality > 1 for a in other_adds):
            # we bound the difference when a subtrahend has more than one value
            return truism
        new_rhs = claripy.Add(old_rhs, *other_adds)
        return Bool(truism.op, (new_lhs, new_rhs))

    @staticmethod
    def _balance_zeroext(truism: Bool) -> Bool:
        orig_lhs = cast(BV, truism.args[0])
        orig_rhs = cast(BV, truism.args[1])

        num_zeroes, inner = cast(tuple[int, BV], orig_lhs.args)
        other_side = orig_rhs[len(orig_rhs) - 1 : len(orig_rhs) - num_zeroes]

        if claripy.vsa.is_true(other_side == 0):
            # We can safely eliminate this layer of ZeroExt
            new_args = (inner, orig_rhs[len(orig_rhs) - num_zeroes - 1 : 0])
            return Bool(truism.op, new_args)

        return truism

    @staticmethod
    def _balance_signext(truism: Bool) -> Bool:
        orig_lhs = cast(BV, truism.args[0])
        orig_rhs = cast(BV, truism.args[1])

        num_zeroes = cast(int, orig_lhs.args[0])
        left_side = orig_lhs[len(orig_rhs) - 1 : len(orig_rhs) - num_zeroes]
        other_side = orig_rhs[len(orig_rhs) - 1 : len(orig_rhs) - num_zeroes]

        # TODO: what if this is a set value, but *not* the same as other_side
        if claripy.vsa.identical(left_side, other_side):
            # We can safely eliminate this layer of ZeroExt
            new_args = (orig_lhs.args[1], orig_rhs[len(orig_rhs) - num_zeroes - 1 : 0])
            return Bool(truism.op, new_args)

        return truism

    def _balance_extract(self, truism: Bool) -> Bool:
        lhs = cast(BV, truism.args[0])
        high, low, inner = cast(tuple[int, int, BV], lhs.args)
        inner_size = len(inner)
        rhs = cast(BV, truism.args[1])

        left_msb: BV | None
        left_msb_zero: bool | None

        if high < inner_size - 1:
            left_msb = inner[inner_size - 1 : high + 1]
            left_msb_zero = claripy.vsa.is_true(left_msb == 0)
        else:
            left_msb = None
            left_msb_zero = None

        left_lsb: BV | None
        left_lsb_zero: bool | None

        if low > 0:
            left_lsb = inner[high - 1 : 0]
            left_lsb_zero = claripy.vsa.is_true(left_lsb == 0)
        else:
            left_lsb = None
            left_lsb_zero = None

        if left_msb_zero and low == 0 and inner.op == "LShR" and rhs.op == "BVV":
            # The interval of the shifted value loses the bound on a single bit, so we also bound the bit field
            self._handle(truism)

        if left_msb_zero and left_lsb_zero:
            new_left = inner
            new_right = claripy.Concat(
                claripy.BVV(0, len(cast(BV, left_msb))), rhs, claripy.BVV(0, len(cast(BV, left_lsb)))
            )
            return Bool(truism.op, (new_left, new_right))
        if left_msb_zero:
            new_left = inner
            new_right = claripy.Concat(claripy.BVV(0, len(cast(BV, left_msb))), rhs)
            return Bool(truism.op, (new_left, new_right))
        if left_lsb_zero:
            new_left = inner
            new_right = claripy.Concat(rhs, claripy.BVV(0, len(cast(BV, left_lsb))))
            return Bool(truism.op, (new_left, new_right))
        if (
            low == 0
            and rhs.op == "BVV"
            and truism.op not in {"SGE", "SLE", "SGT", "SLT"}
            and not self._keeps_high_bits(lhs)
        ):
            # single-valued rhs value with an unsigned operator
            if left_msb is not None:
                # The bound on the inner value below assumes zero high bits, so we also bound the truncated value
                self._handle(truism)
            # Eliminate Extract on lhs and zero-extend the value on rhs
            new_left = inner
            new_right = claripy.ZeroExt(inner.size() - rhs.size(), rhs)
            return Bool(truism.op, (new_left, new_right))

        return truism

    @staticmethod
    def _balance_and(truism: Bool) -> Bool:
        lhs = cast(BV, truism.args[0])
        if len(lhs.args) != 2:
            return truism
        op0, op1 = cast(tuple[BV, BV], lhs.args)

        if op1.op == "BVV":
            # if all low bits of right are 1 and all high bits of right are 0, then this is equivalent to Extract()
            v = cast(int, op1.args[0])
            low_ones = 0
            while v != 0:
                if v & 1 == 0:
                    # not all high bits are 0. abort
                    return truism
                low_ones += 1
                v >>= 1
            if low_ones == 0:
                # this should probably never happen
                new_left = claripy.BVV(0, op0.size())
                return Bool(truism.op, (new_left, truism.args[1]))

            if op0.op == "ZeroExt" and cast(int, op0.args[0]) + low_ones == op0.size():
                # ZeroExt(56, a) & 0xff == a  if a.size() == 8
                # we can safely remove __and__
                new_left = op0
                return Bool(truism.op, (new_left, truism.args[1]))

        return truism

    @staticmethod
    def _balance_concat(truism: Bool) -> Bool:
        lhs = cast(BV, truism.args[0])
        rhs = cast(BV, truism.args[1])
        size = len(lhs)
        left_msb = cast(BV, lhs.args[0])
        right_msb = rhs[size - 1 : size - len(left_msb)]

        if claripy.vsa.is_true(left_msb == 0) and claripy.vsa.is_true(right_msb == 0):
            # we can cut these guys off!
            lhs_args = cast(tuple[BV, ...], lhs.args)
            remaining_left = claripy.Concat(*lhs_args[1:])
            remaining_right = rhs[size - len(left_msb) - 1 : 0]
            return Bool(truism.op, (remaining_left, remaining_right))
        # TODO: handle non-zero single-valued cases
        return truism

    @staticmethod
    def _balance_lshift(truism: Bool) -> Bool:
        lhs = cast(BV, truism.args[0])
        rhs = cast(BV, truism.args[1])
        shift_amount_expr = cast(BV, lhs.args[1])
        expr = cast(BV, lhs.args[0])

        shift_amount_values = claripy.vsa.eval(shift_amount_expr, 2)
        if len(shift_amount_values) != 1:
            return truism
        shift_amount = shift_amount_values[0]

        rhs_lower = claripy.Extract(shift_amount - 1, 0, rhs)
        rhs_lower_values = claripy.vsa.eval(rhs_lower, 2)
        if len(rhs_lower_values) == 1 and rhs_lower_values[0] == 0:
            # we can remove the __lshift__

            return Bool(truism.op, (expr, rhs >> shift_amount))

        return truism

    @staticmethod
    def _balance_lshr(truism: Bool) -> Bool:
        lhs = cast(BV, truism.args[0])
        rhs = cast(BV, truism.args[1])
        expr, shift_amount_expr = cast(tuple[BV, BV], lhs.args)

        shift_amount_values = claripy.vsa.eval(shift_amount_expr, 2)
        if len(shift_amount_values) != 1 or rhs.cardinality != 1:
            return truism
        shift_amount = shift_amount_values[0]
        c = claripy.vsa.eval(rhs, 1)[0]

        size = len(expr)
        max_int = (1 << size) - 1
        # LShR(expr, k) == c  <=>  expr in [c << k, ((c + 1) << k) - 1]
        lo = (c << shift_amount) & max_int
        hi = min(((c + 1) << shift_amount) - 1, max_int)

        match truism.op:
            case "__eq__":
                bound = claripy.BVS("bound", size).annotate(StridedIntervalAnnotation(1, lo, hi))
                return expr == bound
            case "__ne__":
                if c == 0 and hi < max_int:
                    return claripy.UGE(expr, claripy.BVV(hi + 1, size))
                return truism
            case "ULT":
                return claripy.ULT(expr, claripy.BVV(lo, size))
            case "ULE":
                return claripy.ULE(expr, claripy.BVV(hi, size))
            case "UGT":
                return claripy.UGT(expr, claripy.BVV(hi, size))
            case "UGE":
                return claripy.UGE(expr, claripy.BVV(lo, size))
            case _:
                return truism

    def _balance_if(self, truism: Bool) -> Bool:
        lhs = cast(BV, truism.args[0])
        condition, true_expr, false_expr = cast(tuple[Bool, BV, BV], lhs.args)

        try:
            true_condition = getattr(true_expr, truism.op)(truism.args[1])
            false_condition = getattr(false_expr, truism.op)(truism.args[1])
        except ClaripyOperationError:
            # the condition was probably a Not (TODO)
            return truism

        can_true = claripy.vsa.has_true(true_condition)
        can_false = claripy.vsa.has_true(false_condition)
        must_true = claripy.vsa.is_true(true_condition)
        must_false = claripy.vsa.is_true(false_condition)

        if can_true and can_false:
            # always satisfiable
            return truism
        if not (can_true or can_false):
            # neither are satisfiable. This truism is fucked
            raise BalancerUnsatError
        if must_true or (can_true and not can_false):
            # it will always be true
            self._truisms.append(condition)
            return Bool(truism.op, (true_expr, truism.args[1]))
        if must_false or (can_false and not can_true):
            # it will always be false
            self._truisms.append(~condition)
            return Bool(truism.op, (false_expr, truism.args[1]))
        raise BalancerError("unhandled If balancing case")

    #
    # Constraint handlers
    #

    def _handle(self, truism: Bool) -> None:
        log.debug("Handling %s", truism)

        if claripy.vsa.is_false(truism):
            raise BalancerUnsatError
        if truism.op in {"BoolV", "BoolS"} or cast(Base, truism.args[0]).cardinality == 1:
            # we are down to single-cardinality arguments, so our work is not
            # necessary
            return

        match truism.op:
            case "__eq__":
                self._handle_eq(truism)
            case "__ne__":
                self._handle_ne(truism)
            case "If":
                self._handle_if(truism)
            case "ULT" | "ULE" | "UGT" | "UGE" | "SLT" | "SLE" | "SGT" | "SGE":
                self._handle_comparison(truism)
            case _:
                log.debug("No handler for operation %s", truism.op)

    comparison_info = {
        "ULT": (True, False, True),
        "ULE": (True, True, True),
        "UGT": (False, False, True),
        "UGE": (False, True, True),
        "SLT": (True, False, False),
        "SLE": (True, True, False),
        "SGT": (False, False, False),
        "SGE": (False, True, False),
    }

    def _handle_comparison(self, truism: Bool) -> None:
        """
        Handles all comparisons.
        """

        is_lt, is_equal, is_unsigned = self.comparison_info[truism.op]
        lhs, rhs = cast(tuple[BV, BV], truism.args)

        size = len(lhs)
        int_max = 2**size - 1 if is_unsigned else 2 ** (size - 1) - 1
        int_min = -(2 ** (size - 1))

        left_min = Balancer._min(lhs, signed=not is_unsigned)
        left_max = Balancer._max(lhs, signed=not is_unsigned)
        right_min = Balancer._min(rhs, signed=not is_unsigned)
        right_max = Balancer._max(rhs, signed=not is_unsigned)

        bound_max = right_max if is_equal else (right_max - 1 if is_lt else right_max + 1)
        bound_min = right_min if is_equal else (right_min - 1 if is_lt else right_min + 1)

        if is_lt and bound_max < int_min:
            # if the bound max is negative and we're unsigned less than, we're fucked
            raise BalancerUnsatError
        if not is_lt and bound_min > int_max:
            # if the bound min is too big, we're fucked
            raise BalancerUnsatError

        current_min = int_min
        current_max = int_max

        if is_lt:
            current_max = min(int_max, left_max, bound_max)
            self._add_upper_bound(lhs, current_max)
        else:
            current_min = max(int_min, left_min, bound_min)
            self._add_lower_bound(lhs, current_min)

    def _handle_eq(self, truism: Bool) -> None:
        lhs, rhs = cast(tuple[BV, BV], truism.args)
        if rhs.cardinality != 1:
            common = Balancer._same_bound_bv(lhs.intersection(rhs))
            mn, mx = Balancer._range(common)
            self._add_upper_bound(lhs, mx)
            self._add_upper_bound(rhs, mx)
            self._add_lower_bound(lhs, mn)
            self._add_lower_bound(rhs, mn)
        else:
            mn, mx = Balancer._range(rhs)
            self._add_upper_bound(lhs, mx)
            self._add_lower_bound(lhs, mn)

    def _handle_ne(self, truism: Bool) -> None:
        lhs, rhs = cast(tuple[BV, BV], truism.args)
        if rhs.cardinality == 1:
            val = claripy.vsa.eval(rhs, 1)[0]
            max_int = claripy.BVV((1 << len(lhs)) - 1, len(lhs)).args[0]

            if val == 0:
                self._add_lower_bound(lhs, val + 1)
            elif val in (max_int, val - 1):
                self._add_upper_bound(lhs, max_int - 1)

    def _handle_if(self, truism: Bool) -> None:
        condition, true_expr, false_expr = cast(tuple[Bool, BV, BV], truism.args)
        if claripy.vsa.is_false(false_expr):
            self._truisms.append(condition)
        elif claripy.vsa.is_false(true_expr):
            self._truisms.append(claripy.Not(condition))


def constraint_to_si(expr: Bool) -> tuple[bool, list[tuple[BV, BV]]]:
    """
    Convert a constraint to SI if possible.

    :param expr:
    :return:
    """

    return Balancer(expr).compat_ret
