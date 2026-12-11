from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from angr import claripy
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Convert,
    Expression,
    Extract,
    Insert,
    Load,
    Register,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
)
from angr.ailment.statement import Assignment

if TYPE_CHECKING:
    from angr.ailment.manager import Manager

l = logging.getLogger(name=__name__)

#: Operators that an MBA expression is built from.
_BOOLEAN_BINOPS = frozenset({BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor})
_ARITH_BINOPS = frozenset({BinaryOpKind.Add, BinaryOpKind.Sub, BinaryOpKind.Mul})
_BOOLEAN_UNOPS = frozenset({UnaryOpKind.BitwiseNeg, UnaryOpKind.Not})
_ARITH_UNOPS = frozenset({UnaryOpKind.Neg})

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
                BinaryOpKind.And: lambda: a & b,
                BinaryOpKind.Or: lambda: a | b,
                BinaryOpKind.Xor: lambda: a ^ b,
                BinaryOpKind.Add: lambda: a + b,
                BinaryOpKind.Sub: lambda: a - b,
                BinaryOpKind.Mul: lambda: a * b,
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
            "~x": lambda: unop(UnaryOpKind.BitwiseNeg, x),
            "-x": lambda: unop(UnaryOpKind.Neg, x),
            "x + y": lambda: binop(BinaryOpKind.Add, x, y),
            "x - y": lambda: binop(BinaryOpKind.Sub, x, y),
            "y - x": lambda: binop(BinaryOpKind.Sub, y, x),
            "x ^ y": lambda: binop(BinaryOpKind.Xor, x, y),
            "x & y": lambda: binop(BinaryOpKind.And, x, y),
            "x | y": lambda: binop(BinaryOpKind.Or, x, y),
            "~(x ^ y)": lambda: unop(UnaryOpKind.BitwiseNeg, binop(BinaryOpKind.Xor, x, y)),
            "-(x + y)": lambda: unop(UnaryOpKind.Neg, binop(BinaryOpKind.Add, x, y)),
            "x + y + z": lambda: binop(BinaryOpKind.Add, binop(BinaryOpKind.Add, x, y), z),
            "x ^ y ^ z": lambda: binop(BinaryOpKind.Xor, binop(BinaryOpKind.Xor, x, y), z),
            "(x ^ y) + z": lambda: binop(BinaryOpKind.Add, binop(BinaryOpKind.Xor, x, y), z),
            "(x & y) | z": lambda: binop(BinaryOpKind.Or, binop(BinaryOpKind.And, x, y), z),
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
                    record(sig([(~v) for v in prev_sig]), size, UnaryOp(idx(), UnaryOpKind.BitwiseNeg, prev))
                for prev_sig, prev in by_size.get(size - 1, []):
                    record(sig([(-v) for v in prev_sig]), size, UnaryOp(idx(), UnaryOpKind.Neg, prev))
                # binary operators, where we split the budget between the two operands
                for op, fn, own in (
                    (BinaryOpKind.Add, lambda a, b: a + b, 1),
                    (BinaryOpKind.Sub, lambda a, b: a - b, 1),
                    (BinaryOpKind.And, lambda a, b: a & b, _BOOLEAN_COST),
                    (BinaryOpKind.Or, lambda a, b: a | b, _BOOLEAN_COST),
                    (BinaryOpKind.Xor, lambda a, b: a ^ b, _BOOLEAN_COST),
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


#: The largest input space that we enumerate exhaustively, which is two bytes or one 16-bit value.
MAX_INPUT_SPACE = 1 << 16
#: The number of points in the signature that the search uses as the key.
SEARCH_SIGNATURE_POINTS = 64

#: The number of points that we sample when the input space is too large to enumerate.
SAMPLE_POINTS = 512

#: The maximum number of inputs that a value may depend on.
MAX_COMPOSED_INPUTS = 2


_RUNAWAY = frozenset({"<runaway>"})


_MISSING = object()


class ComposedMBASimplifier:
    """
    Simplify an MBA-obfuscated value by composing the definitions of the value.

    The VM spreads a computation over a chain of statements. Each statement does 8-bit arithmetic on one byte lane of a
    wider register.
    We walk the definition chain to find the inputs of the value. Then we evaluate the chain concretely once for each
    point of the input space.
    """

    def __init__(self, ail_graph, ail_manager: Manager | None = None, max_inputs: int = MAX_COMPOSED_INPUTS):
        self._ail_manager = ail_manager
        self.max_inputs = max_inputs
        self._defs: dict[int, Expression] = {}
        for block in ail_graph:
            for stmt in block.statements or []:
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    self._defs[stmt.dst.varid] = stmt.src
        self.characterized = 0
        self.simplified = 0
        self._last_points: list[dict[str, int]] = []
        self.narrowed = False
        self._char_cache: dict[str, object] = {}
        self._simplify_cache: dict[str, object] = {}
        self.cache_hits = 0
        self._input_memo: dict[int, frozenset[str] | None] = {}
        self._input_widths: dict[str, int] = {}
        self._input_exprs: dict[str, Expression] = {}

    #
    # composition
    #

    def _as_input(self, expr) -> tuple[str, int] | None:
        """
        Check whether an expression is an atomic input, and return its name and its width.

        A byte lane reads a wide register through `Extract(reg, 8bits@k)`. We take the extracted byte as the input, and
        we do not take the whole register.
        """
        if isinstance(expr, VirtualVariable):
            if expr.varid not in self._defs:
                return str(expr), expr.bits
            return None
        if isinstance(expr, Extract):
            base = expr.base
            if isinstance(base, VirtualVariable) and base.varid not in self._defs:
                return str(expr), expr.bits
            return None
        if self._children(expr) is None:
            return str(expr)[:64], getattr(expr, "bits", None) or 64
        return None

    def _inputs_of(self, expr, seen: frozenset[int], depth: int = 0) -> set[str] | None:
        """Collect the leaves that a value depends on by following definitions. Return None on failure."""
        if depth > 400:
            return None
        if isinstance(expr, Const):
            return set()
        atomic = self._as_input(expr)
        if atomic is not None:
            self._input_widths[atomic[0]] = atomic[1]
            self._input_exprs[atomic[0]] = expr
            return {atomic[0]}
        if isinstance(expr, VirtualVariable):
            if expr.varid in self._defs and expr.varid not in seen:
                cached = self._input_memo.get(expr.varid)
                if cached is not None:
                    return set(cached) if cached is not _RUNAWAY else None
                got = self._inputs_of(self._defs[expr.varid], seen | {expr.varid}, depth + 1)
                self._input_memo[expr.varid] = _RUNAWAY if got is None else frozenset(got)
                return got
            return {str(expr)}
        children = self._children(expr)
        if children is None:
            return {str(expr)[:64]}  # an opaque expression such as a load, a call, or a phi
        out: set[str] = set()
        for child in children:
            got = self._inputs_of(child, seen, depth + 1)
            if got is None:
                return None
            out |= got
            if len(out) > self.max_inputs:
                return None
        return out

    @staticmethod
    def _children(expr):
        if isinstance(expr, BinaryOp):
            return list(expr.operands)
        if isinstance(expr, (UnaryOp, Convert)):
            return [expr.operand]
        if isinstance(expr, Extract):
            return [expr.base]
        if isinstance(expr, Insert):
            return [expr.base, expr.value]
        return None

    def evaluate(self, expr, assignment: dict[str, int], cache: dict, depth: int = 0) -> int:
        """Return the value of `expr` under a concrete assignment of the inputs."""
        if depth > 400:
            raise _Unsupported
        bits = getattr(expr, "bits", None) or 64
        mask = (1 << bits) - 1

        if isinstance(expr, Const):
            return expr.value & mask
        atomic = self._as_input(expr)
        if atomic is not None:
            if atomic[0] not in assignment:
                raise _Unsupported
            return assignment[atomic[0]] & mask
        if isinstance(expr, VirtualVariable):
            key = str(expr)
            if expr.varid in self._defs:
                hit = cache.get(expr.varid)
                if hit is None:
                    hit = self.evaluate(self._defs[expr.varid], assignment, cache, depth + 1)
                    cache[expr.varid] = hit
                return hit & mask
            if key not in assignment:
                raise _Unsupported
            return assignment[key] & mask
        if isinstance(expr, BinaryOp):
            a = self.evaluate(expr.operands[0], assignment, cache, depth + 1)
            b = self.evaluate(expr.operands[1], assignment, cache, depth + 1)
            op = expr.op
            if op == BinaryOpKind.Add:
                return (a + b) & mask
            if op == BinaryOpKind.Sub:
                return (a - b) & mask
            if op == BinaryOpKind.Mul:
                return (a * b) & mask
            if op == BinaryOpKind.And:
                return a & b & mask
            if op == BinaryOpKind.Or:
                return (a | b) & mask
            if op == BinaryOpKind.Xor:
                return (a ^ b) & mask
            if op == BinaryOpKind.Shl:
                return (a << (b & 0xFF)) & mask
            if op == BinaryOpKind.Shr:
                return (a >> (b & 0xFF)) & mask
            raise _Unsupported
        if isinstance(expr, UnaryOp):
            inner = self.evaluate(expr.operand, assignment, cache, depth + 1)
            if expr.op in _BOOLEAN_UNOPS:
                return (~inner) & mask
            if expr.op in _ARITH_UNOPS:
                return (-inner) & mask
            raise _Unsupported
        if isinstance(expr, Convert):
            inner = self.evaluate(expr.operand, assignment, cache, depth + 1)
            return inner & mask
        if isinstance(expr, Extract):
            base = self.evaluate(expr.base, assignment, cache, depth + 1)
            shift = self._byte_offset(expr) * 8
            return (base >> shift) & mask
        if isinstance(expr, Insert):
            base = self.evaluate(expr.base, assignment, cache, depth + 1)
            value = self.evaluate(expr.value, assignment, cache, depth + 1)
            width = getattr(expr.value, "bits", 8)
            shift = self._byte_offset(expr) * 8
            field = ((1 << width) - 1) << shift
            return ((base & ~field) | ((value << shift) & field)) & mask
        raise _Unsupported

    @staticmethod
    def _byte_offset(expr) -> int:
        offset = expr.offset
        if isinstance(offset, Const):
            return offset.value
        raise _Unsupported

    #
    # entry point
    #

    def characterize(self, expr) -> tuple[list[str], list[int], int] | None:
        """Return the inputs of a value and the complete table of the value over them, or None."""
        key = str(expr)
        cached = self._char_cache.get(key, _MISSING)
        if cached is not _MISSING:
            self.cache_hits += 1
            got, self._last_points, self.narrowed = cached
            return got
        got = self._characterize_uncached(expr)
        self._char_cache[key] = (got, self._last_points, self.narrowed)
        return got

    def _characterize_uncached(self, expr) -> tuple[list[str], list[int], int] | None:
        bits = getattr(expr, "bits", None)
        if not bits:
            return None
        inputs = self._inputs_of(expr, frozenset())
        if not inputs or len(inputs) > self.max_inputs:
            return None

        names = sorted(inputs)
        widths = [self._input_widths.get(name) for name in names]
        if any(w is None for w in widths):
            return None
        widths = [self._effective_width(expr, names, widths, i) for i in range(len(names))]
        self.narrowed = any(w < self._input_widths[n] for n, w in zip(names, widths))
        space = 1
        for w in widths:
            space *= 1 << w
            if space > MAX_INPUT_SPACE:
                space = None
                break

        if space is not None:
            points = []
            for point in range(space):
                assignment, rest = {}, point
                for name, width in zip(names, widths):
                    assignment[name] = rest & ((1 << width) - 1)
                    rest >>= width
                points.append(assignment)
        else:
            # We cannot enumerate an input that is too wide. We sample the input, and the result is not a
            # proof.
            points = []
            state = 0x9E3779B97F4A7C15
            for _ in range(SAMPLE_POINTS):
                assignment = {}
                for name, width in zip(names, widths):
                    state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
                    assignment[name] = state & ((1 << width) - 1)
                points.append(assignment)

        table = []
        for assignment in points:
            try:
                table.append(self.evaluate(expr, assignment, {}))
            except (_Unsupported, RecursionError):
                return None
        self.characterized += 1
        self._last_points = points
        return names, table, space if space is not None else -len(points)

    def _effective_width(self, expr, names, widths, index: int) -> int:
        """
        Return the number of bits of an input that reach the result.

        A byte lane often takes one input from a 64-bit register and only uses the low byte of the input.
        We find the width by sampling, so the caller sets `narrowed` to record that the enumeration relies on this
        assumption.
        """
        width = widths[index]
        out_bits = getattr(expr, "bits", 8) or 8
        if width <= out_bits:
            return width
        low_mask = (1 << out_bits) - 1
        state = 0x2545F4914F6CDD1D
        for low in (0x00, 0x01, 0x5A, 0x7F, 0xFF):
            baseline = None
            for _ in range(8):
                state = (state * 6364136223846793005 + 1442695040888963407) & 0xFFFFFFFFFFFFFFFF
                high = state & ~low_mask & ((1 << width) - 1)
                assignment = {}
                for j, name in enumerate(names):
                    assignment[name] = (high | (low & low_mask)) if j == index else (0x3C & ((1 << widths[j]) - 1))
                try:
                    value = self.evaluate(expr, assignment, {})
                except (_Unsupported, RecursionError):
                    return width
                if baseline is None:
                    baseline = value
                elif value != baseline:
                    return width
        return out_bits

    @staticmethod
    def _width_of(name: str) -> int | None:
        """Return the bit width of an input, which we parse from its printed form such as `vvar_15180{s-16|1b}`."""
        if "|" not in name or "b}" not in name:
            return None
        try:
            return int(name.split("|")[-1].split("b}")[0]) * 8
        except ValueError:
            return None

    #
    # synthesis from composed behaviour
    #

    def _composed_cost(self, expr, seen: frozenset[int] = frozenset(), depth: int = 0, cap: int = 4096) -> int:
        """Compute the cost of the whole definition chain of a value."""
        if depth > 400:
            return cap
        if isinstance(expr, Const):
            return 1
        if isinstance(expr, VirtualVariable):
            if expr.varid in self._defs and expr.varid not in seen:
                return min(cap, 1 + self._composed_cost(self._defs[expr.varid], seen | {expr.varid}, depth + 1, cap))
            return 1
        own = 1
        if (isinstance(expr, BinaryOp) and expr.op in _BOOLEAN_BINOPS) or (
            isinstance(expr, UnaryOp) and expr.op in _BOOLEAN_UNOPS
        ):
            own = _BOOLEAN_COST
        children = self._children(expr)
        if not children:
            return own
        total = own
        for child in children:
            total += self._composed_cost(child, seen, depth + 1, cap)
            if total >= cap:
                return cap
        return total

    def simplify(self, expr, max_cost: int = 9):
        """A cached wrapper of `_simplify_uncached`."""
        key = (str(expr), max_cost)
        cached = self._simplify_cache.get(key, _MISSING)
        if cached is _MISSING:
            cached = self._simplify_uncached(expr, max_cost)
            self._simplify_cache[key] = cached
        else:
            self.cache_hits += 1
        if cached is None:
            return None
        # each use needs its own atom indices, so we return a copy
        if self._ail_manager is not None:
            try:
                return cached.deep_copy(self._ail_manager)
            except Exception:  # pylint:disable=broad-except
                return cached
        return cached

    def _simplify_uncached(self, expr, max_cost: int = 9):
        """
        Return the simplest expression that behaves like this value, or None.

        We run the same enumeration as LinearMBASolver on the composed behavior of the value.

        We only accept a candidate when we enumerated the input space exhaustively. We return None when we only sampled
        the input space.
        """
        if self._ail_manager is None:
            return None
        got = self.characterize(expr)
        if got is None:
            return None
        names, table, space = got
        if space <= 0:
            # we sampled the input space, so a match is not a proof
            return None
        points = self._last_points
        bits = getattr(expr, "bits", None) or 8
        mask = (1 << bits) - 1
        full_target = tuple(v & mask for v in table)

        # We use a subsample of the table as the key of the search. We check each match against every point
        # before we accept the match.
        stride = max(1, len(full_target) // SEARCH_SIGNATURE_POINTS)
        probe_idx = list(range(0, len(full_target), stride))[:SEARCH_SIGNATURE_POINTS]
        target = tuple(full_target[i] for i in probe_idx)

        def confirmed(candidate) -> bool:
            """Check that a candidate agrees with the target on every point."""
            try:
                for i, value in enumerate(full_target):
                    if self.evaluate(candidate, points[i], {}) & mask != value:
                        return False
            except (_Unsupported, RecursionError):
                return False
            return True

        # we replace the whole definition chain of the value, so we use the cost of the chain
        original_cost = self._composed_cost(expr)
        budget = min(max_cost, original_cost - 1)
        if budget < 1:
            return None

        idx = self._ail_manager.next_atom
        pool: dict[tuple[int, ...], tuple[int, object]] = {}
        by_cost: dict[int, list[tuple[tuple[int, ...], object]]] = {}

        def add(signature, cost, builder):
            if signature in pool:
                return False
            pool[signature] = (cost, builder)
            by_cost.setdefault(cost, []).append((signature, builder))
            return signature == target and confirmed(builder)

        for name in names:
            source = self._input_exprs.get(name)
            if source is None:
                return None
            if add(tuple(points[i][name] & mask for i in probe_idx), 1, source):
                self.simplified += 1
                return source
        for value in (0, 1, 2):
            if add(tuple(value & mask for _ in probe_idx), 1, Const(idx(), value & mask, bits)):
                self.simplified += 1
                return Const(idx(), value & mask, bits)

        for cost in range(2, budget + 1):
            for prev_sig, prev in list(by_cost.get(cost - 1, [])):
                built = UnaryOp(idx(), UnaryOpKind.Neg, prev)
                if add(tuple((-v) & mask for v in prev_sig), cost, built):
                    self.simplified += 1
                    return built
            for prev_sig, prev in list(by_cost.get(cost - _BOOLEAN_COST, [])):
                built = UnaryOp(idx(), UnaryOpKind.BitwiseNeg, prev)
                if add(tuple((~v) & mask for v in prev_sig), cost, built):
                    self.simplified += 1
                    return built
            for op, fn, own in (
                (BinaryOpKind.Add, lambda a, b: a + b, 1),
                (BinaryOpKind.Sub, lambda a, b: a - b, 1),
                (BinaryOpKind.And, lambda a, b: a & b, _BOOLEAN_COST),
                (BinaryOpKind.Or, lambda a, b: a | b, _BOOLEAN_COST),
                (BinaryOpKind.Xor, lambda a, b: a ^ b, _BOOLEAN_COST),
            ):
                for left in range(1, cost - own):
                    right = cost - own - left
                    for ls, le in list(by_cost.get(left, [])):
                        for rs, re in list(by_cost.get(right, [])):
                            built = BinaryOp(idx(), op, [le, re], False, bits=bits)
                            if add(tuple(fn(a, b) & mask for a, b in zip(ls, rs)), cost, built):
                                self.simplified += 1
                                return built
        return None
