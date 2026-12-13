"""Simplify pure decisions after lifting all paths, independently of the output language."""

from __future__ import annotations

from .lifter import Branch
from .values import MASK, Expr, binary, invert, is_op, lookup, part


def _terms(expr, op):
    if is_op(expr, op):
        yield from _terms(expr.left, op)
        yield from _terms(expr.right, op)
    else:
        yield expr


def _domain(expr, variables):
    """Compile a single-byte term into a function over its full finite domain."""
    if isinstance(expr, int):
        return lambda _: expr
    if not isinstance(expr, Expr):
        return None
    if expr.op == "byte":
        variables.add(expr)
        return lambda byte: byte
    if expr.op in {"lane&", "lane^", "lane|"}:
        expr = Expr(expr.op[-1], expr.left, expr.right)
    if expr.op in {"signed", "sign", "invert", "not", "carry", "part"}:
        x = _domain(expr.left, variables)
        if x is None:
            return None
        if expr.op == "part":
            return lambda byte: part(x(byte), *expr.pair)
        if expr.op == "carry":
            return lambda byte: x(byte) >> 16
        return lambda byte: lookup(expr.op, x(byte))
    if expr.op == "choice":
        test = _domain(expr.left, variables)
        no, yes = (_domain(value, variables) for value in expr.pair)
        if test and yes and no:
            return lambda byte: yes(byte) if test(byte) else no(byte)
    if expr.op in {"sum", "bool&", "bool|"}:
        expr = Expr("+" if expr.op == "sum" else expr.op[-1], expr.left, expr.right)
    if expr.op in {"^", "|", "&", "+", "-", "==", "!=", "<"}:
        x, y = _domain(expr.left, variables), _domain(expr.right, variables)
        if x and y:
            return lambda byte: binary(expr.op, x(byte), y(byte))
    return None


def _byte_tests(terms):
    """Partition a zero reduction by input byte, leaving coupled terms intact.

    Each independent term is evaluated over the complete byte domain. A
    repeated index intersects its constraints. Only adjacent singletons
    from the same buffer version can be combined into literal comparisons.
    """
    accepted = {}
    remaining = []
    for term in terms:
        variables = set()
        evaluate = _domain(term, variables)
        if not evaluate or len(variables) != 1:
            remaining.append(_comparison(Expr("==", term, 0)))
            continue
        byte = variables.pop()
        options, originals = accepted.setdefault(byte, (range(256), []))
        originals.append(term)
        options = [n for n in options if evaluate(n) == 0]
        if not options:
            return [0]
        accepted[byte] = options, originals

    checks = []
    for byte in sorted(accepted, key=lambda v: (v.left, v.right)):
        options, originals = accepted[byte]
        if len(options) == 1:
            if checks:
                match checks[-1]:
                    case Expr("bytes", Expr("byte", name, int() as start) as first, bytes() as prefix) if (
                        name == byte.left and start + len(prefix) == byte.right
                    ):
                        checks[-1] = Expr("bytes", first, prefix + bytes(options))
                        continue
            checks.append(Expr("bytes", byte, bytes(options)))
        elif len(options) >= 4 and options[-1] - options[0] + 1 == len(options):
            if len(options) != 256:
                checks.append(Expr("range", byte, (options[0], options[-1])))
        elif len(options) <= 8:
            checks.append(Expr("in", byte, bytes(options)))
        elif len(options) >= 248:
            checks.append(Expr("not", Expr("in", byte, bytes(n for n in range(256) if n not in options))))
        else:
            remaining.extend(_comparison(Expr("==", term, 0)) for term in originals)
    return checks + remaining or [1]


def _zero_terms(test):
    """Express pure equalities as zero tests, preserving AND vs OR polarity."""
    if is_op(test, "not"):
        return (test.left,)
    if is_op(test, "choice", "sign", "bool|", "<"):
        return (invert(test),)
    if is_op(test, "!="):
        comparison = _comparison(test)
        if is_op(comparison.left, "byte", "signed") and isinstance(comparison.right, int):
            return (invert(comparison),)
    if not is_op(test, "=="):
        return None
    test = _comparison(test)
    left, right = test.left, test.right
    if is_op(left, "length"):
        return None
    if right == 0:
        return tuple(_terms(left, "|"))
    if isinstance(right, int):
        return (binary("^", left, right),)
    return None


def _conjunction(tests) -> list[int | Expr]:
    """Combine byte tests across pure guards sharing a failure path."""
    terms, checks = [], []
    for test in tests:
        for clause in _terms(test, "bool&"):
            zero = _zero_terms(clause)
            if zero is None:
                checks.append(_comparison(clause))
            else:
                terms.extend(zero)
    if terms:
        checks.extend(_byte_tests(terms))
    if 0 in checks:
        return [0]
    return [x for x in checks if x != 1] or [1]


def _comparison(test):
    if not is_op(test, "==", "!="):
        return test
    left, right = test.left, test.right
    while is_op(left, "+", "^") and isinstance(left.right, int) and isinstance(right, int):
        right = ((right - left.right) if left.op == "+" else (right ^ left.right)) & MASK
        left = left.left
    if is_op(left, "-", "^", "lane^") and right == 0:
        left, right = left.left, left.right
    if is_op(left, "signed") and is_op(right, "signed") and isinstance(right.left, Expr):
        left, right = left.left, right.left
    if is_op(left, "strcmp") and right == 0:
        left, right = left.left, left.right
    return Expr(test.op, left, right)


def _common_exit(body):
    """Find one shared, observable tail even when the last statement is a branch."""
    if not body:
        return None
    last = body[-1]
    if not isinstance(last, Branch):
        return last if last.op == "exit" and len(body) > 1 else None
    yes = _common_exit(last.yes)
    return yes if yes and yes == _common_exit(last.no) else None


def _without_exit(body):
    last = body[-1]
    if isinstance(last, Branch):
        return (*body[:-1], Branch(last.addr, last.test, _without_exit(last.yes), _without_exit(last.no)))
    return body[:-1]


def _guarded_exit(branch):
    """Pull a shared continuation past a nested, terminating guard.

    The prefix can include I/O and must stay inside the outer condition.
    Both copies of the continuation must match, including their origins.
    """
    for prefix, shared, test in (
        (branch.yes, branch.no, branch.test),
        (branch.no, branch.yes, invert(branch.test)),
    ):
        if len(prefix) < 2 or not isinstance(prefix[-1], Branch) or not shared:
            continue
        inner = prefix[-1]
        if inner.no == shared:
            guard, stop = inner.test, inner.yes
        elif inner.yes == shared:
            guard, stop = invert(inner.test), inner.no
        else:
            continue
        if isinstance(guard, Expr) and stop and getattr(stop[-1], "op", None) == "exit":
            return [_comparison(test)], (*prefix[:-1], Branch(inner.addr, guard, stop, ())), (), shared, [branch]
    return None


def decision(branch):
    """Merge consecutive guards with the same alternative and factor a shared tail."""
    if not branch.no:
        return [_comparison(branch.test)], branch.yes, (), (), [branch]
    if (guard := _guarded_exit(branch)) is not None:
        return guard
    tests = []
    origins = []
    yes, no = (branch,), None
    while len(yes) == 1 and isinstance(yes[0], Branch):
        node = yes[0]
        positive = node.yes
        negative = node.no
        test = node.test
        if no is None:
            if (len(negative) == 1 and isinstance(negative[0], Branch)) or (
                not (len(positive) == 1 and isinstance(positive[0], Branch)) and is_op(test, "!=", "not")
            ):
                positive, negative, test = negative, positive, invert(test)
        elif positive == no:
            positive, negative, test = negative, positive, invert(test)
        elif negative != no:
            break
        tests.append(test)
        origins.append(node)
        yes, no = positive, negative
    assert no is not None
    tests = _conjunction(tests)
    if len(tests) == 1 and is_op(tests[0], "not") and is_op(tests[0].left, "in"):
        tests, yes, no = [tests[0].left], no, yes
    # A full-buffer equality is justified only by a matching length
    # *on the same input version*. Otherwise retain the slice boundary.
    for i, test in enumerate(tests):
        match test:
            case Expr("bytes", Expr("byte", str() as name, 0), bytes() as expected):
                length = Expr("==", Expr("length", name), len(expected))
                if length in tests and 0 not in expected:
                    tests[i] = Expr("exact", name, expected)
                    tests.remove(length)
                    break
    suffix = ()
    common_exit = _common_exit(yes)
    if common_exit and common_exit == _common_exit(no):
        yes, no = _without_exit(yes), _without_exit(no)
        suffix = (common_exit,)
    while len(yes) > 1 and len(no) > 1 and yes[-1] == no[-1]:
        suffix = (yes[-1], *suffix)
        yes, no = yes[:-1], no[:-1]
    return tests, yes, no, suffix, origins
