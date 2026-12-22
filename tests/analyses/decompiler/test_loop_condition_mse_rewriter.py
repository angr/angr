#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import os
import random
import re
import unittest

from angr.ailment import BinaryOpKind, Block, Manager, UnaryOpKind
from angr.ailment.expression import (
    BinaryOp,
    Const,
    Expression,
    MultiStatementExpression,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment
from angr.analyses import Decompiler
from angr.analyses.decompiler.optimization_passes.loop_condition_mse_rewriter import (
    LoopConditionMSEWalker,
    has_multistmtexpr,
)
from angr.analyses.decompiler.sequence_walker import SequenceWalker
from angr.analyses.decompiler.structurer_nodes import (
    BreakNode,
    ConditionalBreakNode,
    ConditionNode,
    ContinueNode,
    LoopNode,
    SequenceNode,
)
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")

X, Y, N, K = 1, 2, 3, 4
FUEL = 40


class _Break(Exception):
    pass


class _Continue(Exception):
    pass


class _OutOfFuel(Exception):
    pass


class _Interpreter:
    """
    Run a structured node tree and record every assignment that is executed.
    """

    def __init__(self, env: dict[int, int]):
        self.env = dict(env)
        self.trace: list[tuple[int, int]] = []
        self.fuel = FUEL

    def eval(self, expr: Expression) -> int:
        if isinstance(expr, Const):
            return expr.value
        if isinstance(expr, VirtualVariable):
            return self.env[expr.varid]
        if isinstance(expr, MultiStatementExpression):
            for stmt in expr.stmts:
                self.exec(stmt)
            return self.eval(expr.expr)
        if isinstance(expr, UnaryOp):
            assert expr.op == UnaryOpKind.Not
            return int(not self.eval(expr.operand))
        assert isinstance(expr, BinaryOp)
        if expr.op == BinaryOpKind.LogicalAnd:
            return int(bool(self.eval(expr.operands[0]) and self.eval(expr.operands[1])))
        if expr.op == BinaryOpKind.LogicalOr:
            return int(bool(self.eval(expr.operands[0]) or self.eval(expr.operands[1])))
        lhs, rhs = self.eval(expr.operands[0]), self.eval(expr.operands[1])
        return {
            BinaryOpKind.Add: lhs + rhs,
            BinaryOpKind.Sub: lhs - rhs,
            BinaryOpKind.CmpLT: int(lhs < rhs),
            BinaryOpKind.CmpGE: int(lhs >= rhs),
            BinaryOpKind.CmpEQ: int(lhs == rhs),
            BinaryOpKind.CmpNE: int(lhs != rhs),
        }[expr.op]

    def exec(self, stmt):
        assert isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable)
        value = self.eval(stmt.src)
        self.env[stmt.dst.varid] = value
        self.trace.append((stmt.dst.varid, value))

    def run(self, node):
        if isinstance(node, Block):
            for stmt in node.statements:
                self.exec(stmt)
        elif isinstance(node, SequenceNode):
            for child in node.nodes:
                self.run(child)
        elif isinstance(node, ConditionNode):
            if self.eval(node.condition):
                self.run(node.true_node)
            elif node.false_node is not None:
                self.run(node.false_node)
        elif isinstance(node, ConditionalBreakNode):
            if self.eval(node.condition):
                raise _Break
        elif isinstance(node, BreakNode):
            raise _Break
        elif isinstance(node, ContinueNode):
            raise _Continue
        elif isinstance(node, LoopNode):
            self._run_loop(node)
        else:
            raise TypeError(type(node))

    def _run_loop(self, loop: LoopNode):
        if loop.initializer is not None:
            self.exec(loop.initializer)
        first = True
        while True:
            self.fuel -= 1
            if self.fuel < 0:
                raise _OutOfFuel
            if loop.sort != "do-while":
                if not first and loop.iterator is not None:
                    self.exec(loop.iterator)
                if loop.condition is not None and not self.eval(loop.condition):
                    break
            first = False
            try:
                if loop.sequence_node is not None:
                    self.run(loop.sequence_node)
            except _Break:
                break
            except _Continue:
                pass
            if loop.sort == "do-while" and not self.eval(loop.condition):
                break


def _execute(seq, env) -> tuple[list[tuple[int, int]], dict[int, int], bool]:
    interp = _Interpreter(env)
    try:
        interp.run(seq)
    except _OutOfFuel:
        return interp.trace, interp.env, False
    return interp.trace, interp.env, True


class _LoopCollector(SequenceWalker):
    def __init__(self):
        super().__init__(handlers={LoopNode: self._handle_Loop})
        self.loops: list[LoopNode] = []

    def _handle_Loop(self, node: LoopNode, **kwargs):
        self.loops.append(node)
        return super()._handle_Loop(node, **kwargs)


class _Builder:
    """
    Build small AIL expressions, statements and nodes.
    """

    def __init__(self):
        self.m = Manager()

    def var(self, varid: int) -> Expression:
        return VirtualVariable(self.m.next_atom(), varid, 32, VirtualVariableCategory.REGISTER, oident=varid * 4)

    def const(self, value: int) -> Expression:
        return Const(self.m.next_atom(), value, 32)

    def binop(self, op: BinaryOpKind, lhs: Expression, rhs: Expression) -> Expression:
        return BinaryOp(self.m.next_atom(), op, [lhs, rhs], False, bits=32)

    def cmp(self, op: BinaryOpKind, varid: int, value: int) -> Expression:
        return BinaryOp(self.m.next_atom(), op, [self.var(varid), self.const(value)], False, bits=1)

    def and_(self, lhs: Expression, rhs: Expression) -> Expression:
        return BinaryOp(self.m.next_atom(), BinaryOpKind.LogicalAnd, [lhs, rhs], False, bits=1)

    def or_(self, lhs: Expression, rhs: Expression) -> Expression:
        return BinaryOp(self.m.next_atom(), BinaryOpKind.LogicalOr, [lhs, rhs], False, bits=1)

    def not_(self, operand: Expression) -> Expression:
        return UnaryOp(self.m.next_atom(), UnaryOpKind.Not, operand, bits=1)

    def add(self, varid: int, delta: int):
        src = self.binop(BinaryOpKind.Add, self.var(varid), self.const(delta))
        return Assignment(self.m.next_atom(), self.var(varid), src, ins_addr=0x1000 + self.m.next_atom())

    def mse(self, stmts: list, expr: Expression) -> Expression:
        return MultiStatementExpression(self.m.next_atom(), stmts, expr, ins_addr=0x2000)

    def block(self, *stmts) -> Block:
        return Block(0x3000 + self.m.next_atom(), 1, statements=list(stmts))

    def body(self, with_continue: bool) -> SequenceNode:
        nodes: list = [self.block(self.add(N, 1))]
        if with_continue:
            nodes.append(ConditionNode(0x400, None, self.cmp(BinaryOpKind.CmpLT, X, 3), ContinueNode(0x404, 0x500)))
        nodes.append(self.block(self.add(K, 2)))
        return SequenceNode(0x100, nodes=nodes)

    def loop(self, sort: str, cond: Expression, with_continue: bool = False) -> tuple[SequenceNode, LoopNode]:
        loop = LoopNode(
            sort,
            cond,
            self.body(with_continue),
            addr=0x100,
            iterator=self.add(K, 1) if sort == "for" else None,
        )
        return SequenceNode(0x50, nodes=[loop, self.block(self.add(K, 100))]), loop


ENVS = [{X: x, Y: y, N: 0, K: 0} for x, y in itertools.product(range(-1, 7), range(-2, 5))]


def _check_equivalent(make, expect_rewritten: bool = True) -> LoopNode:
    """
    Build the same loop twice, rewrite one of them, and run both of them on every environment.
    """

    original, _ = make(_Builder())
    builder = _Builder()
    rewritten, loop = make(builder)
    old_condition = loop.condition
    walker = LoopConditionMSEWalker(builder.m)
    walker.walk(rewritten)

    assert walker.changed is expect_rewritten
    if expect_rewritten:
        assert all(lp.condition is None or not has_multistmtexpr(lp.condition) for lp in _loops(rewritten))
    else:
        assert loop.condition is old_condition

    terminated = 0
    for env in ENVS:
        r0 = _execute(original, env)
        r1 = _execute(rewritten, env)
        assert r0 == r1, env
        terminated += r0[2]
    # the comparison is only meaningful if most of the runs leave the loop
    assert terminated > len(ENVS) // 2
    return loop


def _loops(seq) -> list[LoopNode]:
    collector = _LoopCollector()
    collector.walk(seq)
    return collector.loops


class TestLoopConditionMSERewriter(unittest.TestCase):
    def test_dowhile_and_chain(self):
        # do { ... } while (y != 0 && (y -= 1, x += 1, x < 5))
        def make(b: _Builder):
            cond = b.and_(
                b.cmp(BinaryOpKind.CmpNE, Y, 0), b.mse([b.add(Y, -1), b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5))
            )
            return b.loop("do-while", cond)

        loop = _check_equivalent(make)
        assert loop.sort == "do-while"
        assert isinstance(loop.condition, BinaryOp) and loop.condition.op == BinaryOpKind.CmpLT
        tail = loop.sequence_node.nodes[-2:]
        assert isinstance(tail[0], ConditionalBreakNode)
        assert isinstance(tail[0].condition, BinaryOp) and tail[0].condition.op == BinaryOpKind.CmpEQ
        assert isinstance(tail[1], Block) and len(tail[1].statements) == 2

    def test_dowhile_bare_mse(self):
        # do { ... } while ((x += 1, x < 5))
        def make(b: _Builder):
            return b.loop("do-while", b.mse([b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5)))

        loop = _check_equivalent(make)
        assert loop.sort == "do-while"
        assert isinstance(loop.sequence_node.nodes[-1], Block)
        assert not any(isinstance(node, BreakNode) for node in loop.sequence_node.nodes)

    def test_dowhile_empty_body(self):
        # do { } while ((x += 1, x < 5))
        def make(b: _Builder):
            loop = LoopNode("do-while", b.mse([b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5)), None, addr=0x100)
            return SequenceNode(0x50, nodes=[loop]), loop

        loop = _check_equivalent(make)
        assert len(loop.sequence_node.nodes) == 1

    def test_dowhile_or_chain(self):
        # do { ... } while (y < 1 || (x += 1, x < 5))
        def make(b: _Builder):
            cond = b.or_(
                b.cmp(BinaryOpKind.CmpLT, Y, 1), b.mse([b.add(X, 1), b.add(Y, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5))
            )
            return b.loop("do-while", cond)

        loop = _check_equivalent(make)
        # the statements only run when the left operand is false, so the last check cannot stay in the loop condition
        assert loop.sort == "while" and loop.condition is None
        guard = loop.sequence_node.nodes[-1]
        assert isinstance(guard, ConditionNode) and guard.false_node is None
        assert isinstance(guard.condition, BinaryOp) and guard.condition.op == BinaryOpKind.CmpGE

    def test_dowhile_with_continue_is_untouched(self):
        def make(b: _Builder):
            cond = b.and_(
                b.cmp(BinaryOpKind.CmpNE, Y, 0), b.mse([b.add(Y, -1), b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5))
            )
            return b.loop("do-while", cond, with_continue=True)

        loop = _check_equivalent(make, expect_rewritten=False)
        assert loop.sort == "do-while" and len(loop.sequence_node.nodes) == 3

    def test_dowhile_with_continue_in_inner_loop(self):
        # the continue statement belongs to the inner while loop
        def make(b: _Builder):
            inner_body = SequenceNode(
                0x600,
                nodes=[
                    b.block(b.add(N, 1)),
                    ConditionNode(0x604, None, b.cmp(BinaryOpKind.CmpLT, N, 4), ContinueNode(0x608, 0x600)),
                    b.block(b.add(K, 1)),
                ],
            )
            inner = LoopNode("while", b.cmp(BinaryOpKind.CmpLT, N, 6), inner_body, addr=0x600)
            cond = b.mse([b.add(X, 1), b.add(N, -5)], b.cmp(BinaryOpKind.CmpLT, X, 5))
            loop = LoopNode("do-while", cond, SequenceNode(0x100, nodes=[inner]), addr=0x100)
            return SequenceNode(0x50, nodes=[loop]), loop

        _check_equivalent(make)

    def test_while_and_chain_with_continue(self):
        # while (y != 0 && (y -= 1, x += 1, x < 5)) { ...; if (x < 3) continue; ... }
        def make(b: _Builder):
            cond = b.and_(
                b.cmp(BinaryOpKind.CmpNE, Y, 0), b.mse([b.add(Y, -1), b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5))
            )
            return b.loop("while", cond, with_continue=True)

        loop = _check_equivalent(make)
        assert loop.sort == "while"
        assert isinstance(loop.condition, BinaryOp) and loop.condition.op == BinaryOpKind.CmpNE
        head = loop.sequence_node.nodes[:2]
        assert isinstance(head[0], Block) and len(head[0].statements) == 2
        assert isinstance(head[1], ConditionalBreakNode)

    def test_while_bare_mse(self):
        def make(b: _Builder):
            return b.loop("while", b.mse([b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5)), with_continue=True)

        loop = _check_equivalent(make)
        assert loop.sort == "while" and loop.condition is None

    def test_for_loop_with_continue(self):
        # for (; y != 0 && (y -= 1, x < 5); k += 1) { ...; if (x < 3) continue; ... }
        def make(b: _Builder):
            cond = b.and_(
                b.cmp(BinaryOpKind.CmpNE, Y, 0), b.mse([b.add(Y, -1), b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5))
            )
            return b.loop("for", cond, with_continue=True)

        loop = _check_equivalent(make)
        assert loop.sort == "for" and loop.iterator is not None
        assert isinstance(loop.condition, BinaryOp) and loop.condition.op == BinaryOpKind.CmpNE

    def test_for_loop_bare_mse(self):
        def make(b: _Builder):
            return b.loop("for", b.mse([b.add(X, 1)], b.cmp(BinaryOpKind.CmpLT, X, 5)), with_continue=True)

        loop = _check_equivalent(make)
        assert loop.sort == "for" and loop.condition is None and loop.iterator is not None

    def test_negation(self):
        # !(y < 1 || (x += 1, x >= 5)) runs the statements only when y >= 1
        for sort in ("do-while", "while", "for"):

            def make(b: _Builder, sort=sort):
                cond = b.not_(
                    b.or_(
                        b.cmp(BinaryOpKind.CmpLT, Y, 1),
                        b.mse([b.add(X, 1), b.add(Y, -1)], b.cmp(BinaryOpKind.CmpGE, X, 5)),
                    )
                )
                return b.loop(sort, cond)

            loop = _check_equivalent(make)
            assert loop.sort == sort

    def test_nested_chain(self):
        # y != 0 && (x < 2 || (x += 1, (y -= 1, y != 1) && x < 6))
        for sort in ("do-while", "while", "for"):

            def make(b: _Builder, sort=sort):
                inner = b.and_(b.mse([b.add(Y, -1)], b.cmp(BinaryOpKind.CmpNE, Y, 1)), b.cmp(BinaryOpKind.CmpLT, X, 6))
                cond = b.and_(
                    b.cmp(BinaryOpKind.CmpNE, Y, 0), b.or_(b.cmp(BinaryOpKind.CmpLT, X, 2), b.mse([b.add(X, 1)], inner))
                )
                return b.loop(sort, cond)

            _check_equivalent(make)

    def test_unsupported_conditions_are_untouched(self):
        # (y != 0 && (x += 1, x < 5)) || y < -1 needs the value of the left operand after its statements ran
        def make_or(b: _Builder):
            lhs = b.and_(
                b.cmp(BinaryOpKind.CmpNE, Y, 0), b.mse([b.add(X, 1), b.add(Y, -1)], b.cmp(BinaryOpKind.CmpLT, X, 5))
            )
            return b.loop("do-while", b.or_(lhs, b.cmp(BinaryOpKind.CmpLT, Y, -1)))

        _check_equivalent(make_or, expect_rewritten=False)

        # 5 != (x += 1, x)
        def make_operand(b: _Builder):
            cond = b.binop(BinaryOpKind.CmpNE, b.const(5), b.mse([b.add(X, 1)], b.var(X)))
            return b.loop("while", cond)

        _check_equivalent(make_operand, expect_rewritten=False)

    def test_random_conditions(self):
        rng = random.Random(0)

        def leaf(b: _Builder, r: random.Random) -> Expression:
            return b.cmp(
                r.choice([BinaryOpKind.CmpLT, BinaryOpKind.CmpNE, BinaryOpKind.CmpGE]),
                r.choice([X, Y]),
                r.randrange(0, 6),
            )

        def gen(b: _Builder, r: random.Random, depth: int) -> Expression:
            kind = r.randrange(6) if depth else 5
            if kind == 0:
                return b.and_(gen(b, r, depth - 1), gen(b, r, depth - 1))
            if kind == 1:
                return b.or_(gen(b, r, depth - 1), gen(b, r, depth - 1))
            if kind == 2:
                return b.not_(gen(b, r, depth - 1))
            if kind in {3, 4}:
                stmts = [b.add(r.choice([X, Y]), r.choice([-1, 1])) for _ in range(r.randrange(1, 3))]
                return b.mse(stmts, gen(b, r, depth - 1))
            return leaf(b, r)

        rewritten = 0
        for _ in range(150):
            seed = rng.randrange(1 << 30)
            sort = rng.choice(["do-while", "while", "for"])
            with_continue = rng.random() < 0.4

            def make(b: _Builder, seed=seed, sort=sort, with_continue=with_continue):
                return b.loop(sort, gen(b, random.Random(seed), 3), with_continue=with_continue)

            original, loop0 = make(_Builder())
            builder = _Builder()
            new, loop1 = make(builder)
            had_mse = has_multistmtexpr(loop0.condition)
            walker = LoopConditionMSEWalker(builder.m)
            walker.walk(new)
            assert not walker.changed or had_mse
            if walker.changed:
                rewritten += 1
                assert loop1.condition is None or not has_multistmtexpr(loop1.condition)
            for env in ENVS[::3]:
                assert _execute(original, env) == _execute(new, env), (seed, sort, with_continue, env)
        assert rewritten > 40

    def test_repne_scasb_loops(self):
        # MSVC inlines strlen as repne scasb, which used to be decompiled as
        #   do { v8 = v7; } while (v6 && (v6 -= 1, v7 = v8 + 1, *v8));
        bin_path = os.path.join(
            test_location, "i386", "windows", "9f2ef84bde1e4ef445708cc5a605a09226363d502b1f5b5bf4a1cfc6dd5fc41e"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x401D60, expand_call_tree=False, run_ccc=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[0x401D60], cfg=cfg)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        t = dec.codegen.text

        assert dec.seq_node is not None
        loops = _loops(dec.seq_node)
        assert loops
        assert all(loop.condition is None or not has_multistmtexpr(loop.condition) for loop in loops)

        strlen_loops = re.findall(
            r"do\s*\{\s*(v\d+) = (v\d+);\s*if \(!(v\d+)\)\s*break;\s*\3 -= 1;\s*\2 = \1 \+ 1;\s*\} while \(\*\1\);", t
        )
        assert len(strlen_loops) == 3
        assert re.search(r"while \([^;{}]*, ", t) is None

    def test_dowhile_latch_statement(self):
        # the loop at 0x40165c used to be decompiled as do { ... } while (v2 && (v0 += 1, v0 != 0x9fffff));
        bin_path = os.path.join(test_location, "x86_64", "1after909")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x4012EB, expand_call_tree=False, run_ccc=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x4012EB, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        t = dec.codegen.text

        assert dec.seq_node is not None
        assert all(loop.condition is None or not has_multistmtexpr(loop.condition) for loop in _loops(dec.seq_node))
        assert re.search(r"if \(!(v\d+)\)\s*break;\s*(v\d+) \+= 1;\s*\} while \(\2 != 0x9fffff\);", t) is not None


if __name__ == "__main__":
    unittest.main()
