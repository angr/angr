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
