#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest

import angr
from angr.ailment import BinaryOpKind, ExpressionKind, UnaryOpKind
from angr.ailment.block import Block
from angr.ailment.expression import BinaryOp, Const, UnaryOp, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment
from angr.analyses.decompiler.block_simplifier import PeepholeOptimizationBundle
from angr.analyses.decompiler.peephole_drivers import _PeepholeExprsWalker, peephole_optimize_exprs
from angr.analyses.decompiler.peephole_optimizations import (
    EXPR_OPTS,
    ARMCmpF,
    RewriteMipsGpLoads,
)
from angr.analyses.decompiler.peephole_optimizations.base import PeepholeOptimizationExprBase


class _RecordingOptimizer(PeepholeOptimizationExprBase):
    __slots__ = ("calls",)

    expr_classes = (BinaryOp, UnaryOp)

    def __init__(self, calls: list[tuple[str, BinaryOpKind | UnaryOpKind]]):
        super().__init__(None, None, Manager())
        self.calls = calls

    def optimize(self, expr, **kwargs):
        self.calls.append((type(self).__name__, expr.op))


class _AnyOperator(_RecordingOptimizer):
    __slots__ = ()


class _AddAndNot(_RecordingOptimizer):
    __slots__ = ()

    expr_ops = (BinaryOpKind.Add, UnaryOpKind.Not)


class _SubOnly(_RecordingOptimizer):
    __slots__ = ()

    expr_ops = (BinaryOpKind.Sub,)


class _AnyOperatorLast(_RecordingOptimizer):
    __slots__ = ()


class TestPeepholeExprDispatch(unittest.TestCase):
    def test_index_of_registered_optimizers(self):
        opts = [cls(None, None, Manager()) for cls in EXPR_OPTS]
        walker = _PeepholeExprsWalker(expr_opts=opts)

        for kind, expr_cls, op_cls in (
            (ExpressionKind.BinaryOp, BinaryOp, BinaryOpKind),
            (ExpressionKind.UnaryOp, UnaryOp, UnaryOpKind),
        ):
            kind_opts = [opt for opt in opts if expr_cls in opt.expr_classes]
            assert walker.expr_opts_by_kind[kind] == kind_opts
            by_op = walker.expr_opts_by_kind_and_op[kind]

            # every optimizer is offered each operator that it declares
            for opt in kind_opts:
                for op in opt.expr_ops or ():
                    if isinstance(op, op_cls):
                        assert opt in by_op[op]

            undeclared = [opt for opt in kind_opts if opt.expr_ops is None]
            assert undeclared
            assert by_op[None] == undeclared
            for op, op_opts in by_op.items():
                # an optimizer without `expr_ops` is offered every operator
                assert all(opt in op_opts for opt in undeclared)
                # the order of optimizers stays the registration order
                assert op_opts == [opt for opt in kind_opts if opt.expr_ops is None or op in opt.expr_ops]

    def test_walker_dispatches_by_operator(self):
        calls: list[tuple[str, BinaryOpKind | UnaryOpKind]] = []
        opts = [_AnyOperator(calls), _AddAndNot(calls), _SubOnly(calls), _AnyOperatorLast(calls)]

        def vvar(varid: int) -> VirtualVariable:
            return VirtualVariable(varid, varid, 32, VirtualVariableCategory.REGISTER, oident=varid * 8)

        add = BinaryOp(10, BinaryOpKind.Add, [vvar(1), vvar(2)], False, bits=32)
        sub = BinaryOp(11, BinaryOpKind.Sub, [add, Const(12, 1, 32)], False, bits=32)
        mul = BinaryOp(13, BinaryOpKind.Mul, [sub, vvar(3)], False, bits=32)
        not_ = UnaryOp(14, UnaryOpKind.Not, mul, bits=32)
        neg = UnaryOp(15, UnaryOpKind.Neg, not_, bits=32)
        block = Block(0x400000, 4, statements=[Assignment(16, vvar(4), neg, ins_addr=0x400000)])

        assert peephole_optimize_exprs(block, opts) is False
        assert calls == [
            ("_AnyOperator", BinaryOpKind.Add),
            ("_AddAndNot", BinaryOpKind.Add),
            ("_AnyOperatorLast", BinaryOpKind.Add),
            ("_AnyOperator", BinaryOpKind.Sub),
            ("_SubOnly", BinaryOpKind.Sub),
            ("_AnyOperatorLast", BinaryOpKind.Sub),
            ("_AnyOperator", BinaryOpKind.Mul),
            ("_AnyOperatorLast", BinaryOpKind.Mul),
            ("_AnyOperator", UnaryOpKind.Not),
            ("_AddAndNot", UnaryOpKind.Not),
            ("_AnyOperatorLast", UnaryOpKind.Not),
            ("_AnyOperator", UnaryOpKind.Neg),
            ("_AnyOperatorLast", UnaryOpKind.Neg),
        ]

    def test_bundle_drops_optimizers_of_other_architectures(self):
        expected = {
            "AMD64": (False, False),
            "ARMEL": (True, False),
            "MIPS32": (False, True),
        }
        for arch, (has_arm, has_mips) in expected.items():
            proj = angr.load_shellcode(b"\x00\x00\x00\x00", arch)
            bundle = PeepholeOptimizationBundle(proj, proj.kb, Manager())
            opt_classes = [type(opt) for opt in bundle.expr_opts]
            assert (ARMCmpF in opt_classes) is has_arm
            assert (RewriteMipsGpLoads in opt_classes) is has_mips
            others = [cls for cls in EXPR_OPTS if cls not in (ARMCmpF, RewriteMipsGpLoads)]
            assert [cls for cls in opt_classes if cls not in (ARMCmpF, RewriteMipsGpLoads)] == others


if __name__ == "__main__":
    unittest.main()
