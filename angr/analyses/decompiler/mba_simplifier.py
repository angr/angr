from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from angr import claripy

from angr.ailment.expression import (
    BinaryOp,
    Const,
    Convert,
    Expression,
    Load,
    Register,
    StackBaseOffset,
    UnaryOp,
    VirtualVariable,
)

if TYPE_CHECKING:
    from angr.ailment.manager import Manager

l = logging.getLogger(name=__name__)

#: Operators that an MBA expression is built from.
_BOOLEAN_BINOPS = frozenset({"And", "Or", "Xor"})
_ARITH_BINOPS = frozenset({"Add", "Sub", "Mul"})
_BOOLEAN_UNOPS = frozenset({"BitwiseNeg", "Not"})
_ARITH_UNOPS = frozenset({"Neg"})

#: Expressions that we treat as the inputs of an MBA expression.
_LEAF_TYPES = (VirtualVariable, Register, Load, StackBaseOffset, Convert)

#: The maximum number of variables in an MBA expression.
MAX_VARS = 6
#: The maximum number of nodes in an MBA expression.
MAX_NODES = 64


class _Unsupported(Exception):
    """The subtree contains an expression that is not a part of an MBA expression."""


class MBATemplateSimplifier:
    """
    Recognize mixed boolean-arithmetic expressions and replace them with the expressions that they compute.

    We translate the subtree into claripy with one symbolic variable for each distinct leaf.
    We compare the signature of the subtree against the signature of each candidate template. The signature of an
    expression is the list of its values on every assignment of the leaves to all-zeroes and all-ones.
    We only rewrite the subtree after the solver proves that the matching template is equivalent to the subtree.
    """

    def __init__(self, ail_manager: Manager | None = None, max_vars: int = MAX_VARS):
        self._ail_manager = ail_manager
        self._max_vars = max_vars
        self.simplified = 0
        self.candidates = 0
        self.verified_away = 0

    #
    # translation
    #

    @staticmethod
    def _is_leaf(expr) -> bool:
        return isinstance(expr, _LEAF_TYPES)

    def _collect(self, expr, leaves: dict[str, Expression], depth: int = 0) -> int:
        """Count the nodes of an MBA subtree and record its leaves. Raise `_Unsupported` on failure."""
        if depth > 64:
            raise _Unsupported
        if isinstance(expr, Const):
            return 1
        if self._is_leaf(expr):
            leaves.setdefault(str(expr), expr)
            return 1
        if isinstance(expr, BinaryOp):
            if expr.op not in _BOOLEAN_BINOPS and expr.op not in _ARITH_BINOPS:
                raise _Unsupported
            return 1 + sum(self._collect(o, leaves, depth + 1) for o in expr.operands)
        if isinstance(expr, UnaryOp):
            if expr.op not in _BOOLEAN_UNOPS and expr.op not in _ARITH_UNOPS:
                raise _Unsupported
            return 1 + self._collect(expr.operand, leaves, depth + 1)
        raise _Unsupported

    def _to_claripy(self, expr, env: dict[str, claripy.ast.BV], bits: int):
        if isinstance(expr, Const):
            return claripy.BVV(expr.value & ((1 << bits) - 1), bits)
        if self._is_leaf(expr):
            return env[str(expr)]
        if isinstance(expr, BinaryOp):
            a, b = (self._to_claripy(o, env, bits) for o in expr.operands)
            return {
                "And": lambda: a & b,
                "Or": lambda: a | b,
                "Xor": lambda: a ^ b,
                "Add": lambda: a + b,
                "Sub": lambda: a - b,
                "Mul": lambda: a * b,
            }[expr.op]()
        if isinstance(expr, UnaryOp):
            inner = self._to_claripy(expr.operand, env, bits)
            return ~inner if expr.op in _BOOLEAN_UNOPS else -inner
        raise _Unsupported

    #
    # templates
    #

    @staticmethod
    def _templates(names: list[str]):
        """
        Return the candidate templates as pairs of a label and a builder over the leaf variables.
        The cheapest template comes first.
        """
        out: list[tuple[str, object]] = []
        if len(names) >= 1:
            out += [
                ("x", lambda v: v[0]),
                ("~x", lambda v: ~v[0]),
                ("-x", lambda v: -v[0]),
            ]
        if len(names) >= 2:
            out += [
                ("x + y", lambda v: v[0] + v[1]),
                ("x - y", lambda v: v[0] - v[1]),
                ("y - x", lambda v: v[1] - v[0]),
                ("x ^ y", lambda v: v[0] ^ v[1]),
                ("x & y", lambda v: v[0] & v[1]),
                ("x | y", lambda v: v[0] | v[1]),
                ("~(x ^ y)", lambda v: ~(v[0] ^ v[1])),
                ("-(x + y)", lambda v: -(v[0] + v[1])),
            ]
        if len(names) >= 3:
            out += [
                ("x + y + z", lambda v: v[0] + v[1] + v[2]),
                ("x ^ y ^ z", lambda v: v[0] ^ v[1] ^ v[2]),
                ("(x ^ y) + z", lambda v: (v[0] ^ v[1]) + v[2]),
                ("(x & y) | z", lambda v: (v[0] & v[1]) | v[2]),
            ]
        return out

    @staticmethod
    def _signature(fn, variables, bits: int) -> tuple[int, ...] | None:
        """Return the values of `fn` on every assignment of the variables to all-zeroes and all-ones."""
        n = len(variables)
        mask = (1 << bits) - 1
        out = []
        for pattern in range(1 << n):
            concrete = [claripy.BVV(mask if (pattern >> i) & 1 else 0, bits) for i in range(n)]
            try:
                value = fn(concrete)
            except Exception:  # pylint:disable=broad-except
                return None
            if value.op != "BVV":
                return None
            out.append(value.args[0])
        return tuple(out)

    #
    # entry point
    #

    def simplify(self, expr: Expression) -> Expression | None:
        """Return a simpler equivalent of an MBA expression, or None if we do not simplify the expression."""
        bits = getattr(expr, "bits", None)
        if not bits:
            return None

        leaves: dict[str, Expression] = {}
        try:
            nodes = self._collect(expr, leaves, 0)
        except _Unsupported:
            return None
        if not leaves or len(leaves) > self._max_vars or nodes > MAX_NODES:
            return None
        # we only rewrite an expression that has more operators than a template
        if nodes < 5:
            return None
        if any(getattr(leaf, "bits", None) != bits for leaf in leaves.values()):
            # we do not rewrite an expression whose leaves have different widths
            return None

        names = list(leaves)
        env = {name: claripy.BVS(f"mba_{i}", bits, explicit_name=True) for i, name in enumerate(names)}
        variables = [env[name] for name in names]
        try:
            target = self._to_claripy(expr, env, bits)
        except (_Unsupported, KeyError):
            return None

        self.candidates += 1
        def evaluate_target(concrete):
            return self._to_claripy(expr, dict(zip(names, concrete)), bits)

        target_signature = self._signature(evaluate_target, variables, bits)
        if target_signature is None:
            return None

        for label, builder in self._templates(names):
            if self._signature(builder, variables, bits) != target_signature:
                continue
            candidate = builder(variables)
            if not self._equivalent(target, candidate):
                # the signatures agree but the solver finds that the expressions differ
                self.verified_away += 1
                continue
            rebuilt = self._to_ail(label, [leaves[n] for n in names], bits, expr)
            if rebuilt is not None:
                self.simplified += 1
                l.debug("MBA: %s => %s", expr, rebuilt)
                return rebuilt
        return None

    @staticmethod
    def _equivalent(a, b) -> bool:
        solver = claripy.Solver()
        solver.add(a != b)
        try:
            return not solver.satisfiable()
        except Exception:  # pylint:disable=broad-except
            return False

    def _to_ail(self, label: str, operands: list[Expression], bits: int, original: Expression):
        """Build the AIL form of a matched template."""
        if self._ail_manager is None:
            return None
        idx = self._ail_manager.next_atom
        tags = original.tags

        def binop(op, a, b):
            return BinaryOp(idx(), op, [a, b], False, bits=bits, **tags)

        def unop(op, a):
            return UnaryOp(idx(), op, a, **tags)

        x = operands[0]
        y = operands[1] if len(operands) > 1 else None
        z = operands[2] if len(operands) > 2 else None
        table = {
            "x": lambda: x,
            "~x": lambda: unop("BitwiseNeg", x),
            "-x": lambda: unop("Neg", x),
            "x + y": lambda: binop("Add", x, y),
            "x - y": lambda: binop("Sub", x, y),
            "y - x": lambda: binop("Sub", y, x),
            "x ^ y": lambda: binop("Xor", x, y),
            "x & y": lambda: binop("And", x, y),
            "x | y": lambda: binop("Or", x, y),
            "~(x ^ y)": lambda: unop("BitwiseNeg", binop("Xor", x, y)),
            "-(x + y)": lambda: unop("Neg", binop("Add", x, y)),
            "x + y + z": lambda: binop("Add", binop("Add", x, y), z),
            "x ^ y ^ z": lambda: binop("Xor", binop("Xor", x, y), z),
            "(x ^ y) + z": lambda: binop("Add", binop("Xor", x, y), z),
            "(x & y) | z": lambda: binop("Or", binop("And", x, y), z),
        }
        builder = table.get(label)
        return builder() if builder is not None else None


#: The number of random probes that we add to a signature.
_PROBE_VECTORS = 6
#: The maximum cost of a synthesized expression, as computed by `_cost_of`.
_MAX_SYNTH_SIZE = 9
#: The cost of a boolean operator. An arithmetic operator costs 1.
#: This pass removes mixed boolean-arithmetic, so boolean operators cost more. We only accept a candidate when
#: the candidate is cheaper than the expression that it replaces.
_BOOLEAN_COST = 3
#: The maximum number of variables in an expression that we synthesize.
_MAX_SYNTH_VARS = 3


class LinearMBASolver:
    """
    Synthesize the simplest expression that matches the behavior of an MBA expression.

    We enumerate expressions over the leaves of the subtree from the smallest one, and we keep one expression for each
    distinct signature. The signature of an expression is the list of its values on the all-zeroes and all-ones
    assignments and on a few random probes.
    The first candidate whose signature matches the target is the smallest expression that behaves like the target.

    We only return a candidate after the solver confirms that the candidate is equivalent to the target.
    """

    def __init__(self, ail_manager: Manager | None = None, max_size: int = _MAX_SYNTH_SIZE):
        self._ail_manager = ail_manager
        self._max_size = max_size
        self.attempted = 0
        self.synthesized = 0
        self.proof_rejected = 0
        self._helper = MBATemplateSimplifier(ail_manager=ail_manager)

    @staticmethod
    def _cost_of(expr, depth: int = 0) -> int:
        """Compute the cost of an expression. Boolean operators cost more than arithmetic operators."""
        if depth > 64:
            return 1 << 20
        if isinstance(expr, BinaryOp):
            own = _BOOLEAN_COST if expr.op in _BOOLEAN_BINOPS else 1
            return own + sum(LinearMBASolver._cost_of(o, depth + 1) for o in expr.operands)
        if isinstance(expr, UnaryOp):
            own = _BOOLEAN_COST if expr.op in _BOOLEAN_UNOPS else 1
            return own + LinearMBASolver._cost_of(expr.operand, depth + 1)
        return 1

    @staticmethod
    def _probe_points(n: int, bits: int) -> list[list[int]]:
        mask = (1 << bits) - 1
        points = []
        for pattern in range(1 << n):
            points.append([mask if (pattern >> i) & 1 else 0 for i in range(n)])
        # the pseudo-random probes are the same on every run
        state = 0x9E3779B97F4A7C15
        for _ in range(_PROBE_VECTORS):
            row = []
            for _ in range(n):
                state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
                row.append(state & mask)
            points.append(row)
        return points

    def _signature_of(self, evaluate, points) -> tuple[int, ...] | None:
        out = []
        for row in points:
            try:
                value = evaluate(row)
            except Exception:  # pylint:disable=broad-except
                return None
            out.append(value)
        return tuple(out)

    def synthesize(self, expr: Expression):
        """Return the smallest expression that is equivalent to `expr`, or None."""
        if self._ail_manager is None:
            return None
        bits = getattr(expr, "bits", None)
        if not bits:
            return None

        leaves: dict[str, Expression] = {}
        try:
            nodes = self._helper._collect(expr, leaves, 0)  # pylint:disable=protected-access
        except _Unsupported:
            return None
        n = len(leaves)
        if not n or n > _MAX_SYNTH_VARS or nodes < 3 or nodes > MAX_NODES:
            return None
        # we only search for an expression that is strictly cheaper than `expr`
        budget = min(self._max_size, self._cost_of(expr) - 1)
        if budget < 1:
            return None
        if any(getattr(leaf, "bits", None) != bits for leaf in leaves.values()):
            return None

        names = list(leaves)
        points = self._probe_points(n, bits)
        mask = (1 << bits) - 1

        def evaluate_target(row):
            env = {name: claripy.BVV(row[i], bits) for i, name in enumerate(names)}
            value = self._helper._to_claripy(expr, env, bits)  # pylint:disable=protected-access
            if value.op != "BVV":
                raise _Unsupported
            return value.args[0]

        self.attempted += 1
        target = self._signature_of(evaluate_target, points)
        if target is None:
            return None

        found = self._search(names, leaves, points, bits, mask, target, budget)
        if found is None:
            return None
        if not self._proves_equivalent(expr, found, names, leaves, bits):
            self.proof_rejected += 1
            return None
        self.synthesized += 1
        return found

    def _search(self, names, leaves, points, bits, mask, target, budget):
        """Enumerate expressions from the smallest one and keep one for each signature."""
        idx = self._ail_manager.next_atom

        def sig(values):
            return tuple(v & mask for v in values)

        # size 1 covers the leaves and the constants 0, 1 and 2
        pool: dict[tuple[int, ...], tuple[int, object]] = {}
        for i, name in enumerate(names):
            pool.setdefault(sig([row[i] for row in points]), (1, leaves[name]))
        for value in (0, 1, 2):
            pool.setdefault(sig([value] * len(points)), (1, Const(idx(), value & mask, bits)))

        by_size: dict[int, list[tuple[tuple[int, ...], object]]] = {1: [(k, e) for k, (_, e) in pool.items()]}

        def record(signature, size, builder):
            if signature in pool:
                return
            pool[signature] = (size, builder)
            by_size.setdefault(size, []).append((signature, builder))
            if signature == target:
                raise _Found(builder)

        try:
            if sig(target) in pool:
                return pool[target][1]
            for size in range(2, budget + 1):
                # unary operators
                for prev_sig, prev in by_size.get(size - _BOOLEAN_COST, []):
                    record(sig([(~v) for v in prev_sig]), size, UnaryOp(idx(), "BitwiseNeg", prev))
                for prev_sig, prev in by_size.get(size - 1, []):
                    record(sig([(-v) for v in prev_sig]), size, UnaryOp(idx(), "Neg", prev))
                # binary operators, where we split the budget between the two operands
                for op, fn, own in (
                    ("Add", lambda a, b: a + b, 1),
                    ("Sub", lambda a, b: a - b, 1),
                    ("And", lambda a, b: a & b, _BOOLEAN_COST),
                    ("Or", lambda a, b: a | b, _BOOLEAN_COST),
                    ("Xor", lambda a, b: a ^ b, _BOOLEAN_COST),
                ):
                    for left_size in range(1, size - own):
                        right_size = size - own - left_size
                        for ls, le in by_size.get(left_size, []):
                            for rs, re in by_size.get(right_size, []):
                                record(
                                    sig([fn(a, b) for a, b in zip(ls, rs)]),
                                    size,
                                    BinaryOp(idx(), op, [le, re], False, bits=bits),
                                )
        except _Found as hit:
            return hit.expression
        return None

    def _proves_equivalent(self, original, candidate, names, leaves, bits) -> bool:
        env = {name: claripy.BVS(f"mba_{i}", bits, explicit_name=True) for i, name in enumerate(names)}
        try:
            a = self._helper._to_claripy(original, env, bits)  # pylint:disable=protected-access
            b = self._helper._to_claripy(candidate, env, bits)  # pylint:disable=protected-access
        except (_Unsupported, KeyError):
            return False
        solver = claripy.Solver()
        solver.add(a != b)
        try:
            return not solver.satisfiable()
        except Exception:  # pylint:disable=broad-except
            return False


class _Found(Exception):
    def __init__(self, expression):
        super().__init__()
        self.expression = expression
