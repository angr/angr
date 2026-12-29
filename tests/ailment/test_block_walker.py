from __future__ import annotations

import gc
import itertools
import random
import weakref
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from angr.ailment import AILBlockRewriter, AILBlockViewer, AILBlockWalker, Block, block_walker
from angr.ailment.block_walker import _ExprHandled, _kind_of
from angr.ailment.expression import (
    ITE,
    Array,
    BinaryOp,
    BinaryOpKind,
    Call,
    ComboRegister,
    Const,
    Convert,
    DirtyExpression,
    Expression,
    Extract,
    FunctionLikeMacro,
    Insert,
    IRegister,
    Load,
    MultiStatementExpression,
    Register,
    Reinterpret,
    RustEnum,
    Struct,
    Symbol,
    UnaryOp,
    UnaryOpKind,
    VEXCCallExpression,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import (
    CAS,
    Assignment,
    ConditionalJump,
    DirtyStatement,
    IncompleteSwitchCaseHeadStatement,
    Jump,
    Return,
    SideEffectStatement,
    Statement,
    Store,
    WeakAssignment,
)
from angr.analyses.decompiler.block_simplifier import BlockSimplifier
from angr.analyses.decompiler.peephole_drivers import peephole_optimize_exprs
from angr.analyses.decompiler.peephole_optimizations.base import PeepholeOptimizationExprBase
from angr.analyses.decompiler.region_simplifiers.expr_folding import (
    ExpressionUseFinder,
    MultiStatementExpressionAssignmentFinder,
)
from angr.analyses.decompiler.utils import peephole_optimize_expr
from angr.code_location import AILCodeLocation
from angr.utils.ail import HasExprWalker


class RecordingWalker(AILBlockWalker[None, None, list[str]]):
    """Record visited expression and statement class names."""

    def __init__(self):
        super().__init__()
        self.seen = []

    def _top(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        del expr_idx, stmt_idx, stmt, block
        kind = getattr(expr, "kind", None)
        self.seen.append(kind.name if kind is not None else type(expr).__name__)

    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None):
        del stmt_idx, block
        kind = getattr(stmt, "kind", None)
        self.seen.append(kind.name if kind is not None else type(stmt).__name__)

    def _handle_block_end(self, stmt_results: list[None], block: Block):
        del stmt_results, block
        return self.seen


class ConstIncrementingRewriter(AILBlockRewriter):
    """Rewrite integer constants with value 1 to value 2."""

    def _handle_Const(self, expr_idx: int, expr: Const, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if expr.value == 1:
            return Const(expr.idx, 2, expr.bits, **expr.tags)
        return super()._handle_Const(expr_idx, expr, stmt_idx, stmt, block)


def test_block_walker_visits_rust_ail_expression_children():
    reg0 = Register(0, 16, 64)
    reg1 = Register(1, 24, 64)
    combo = ComboRegister(2, [reg0, reg1])
    struct = Struct(3, "Pair", OrderedDict([(0, combo)]), OrderedDict([("value", 0)]), 128)
    enum = RustEnum(4, "Ok", [struct], 128)
    array = Array(5, [enum], 128)
    macro = FunctionLikeMacro(6, "format", [array], bits=128)
    dst = VirtualVariable(7, 1, 128, VirtualVariableCategory.REGISTER, 16)
    block = Block(0x400000, 0, statements=[Assignment(8, dst, macro)])

    seen = RecordingWalker().walk(block)

    assert "FunctionLikeMacro" in seen
    assert "Array" in seen
    assert "RustEnum" in seen
    assert "Struct" in seen
    assert "ComboRegister" in seen
    assert seen.count("Register") == 2


def test_block_rewriter_rebuilds_rust_ail_expression_containers():
    old_const = Const(0, 1, 32)
    struct = Struct(1, "One", OrderedDict([(0, old_const)]), OrderedDict([("value", 0)]), 32)
    enum = RustEnum(2, "Some", [struct], 32)
    array = Array(3, [enum], 32)
    macro = FunctionLikeMacro(4, "dbg", [array], bits=32)
    dst = VirtualVariable(5, 2, 32, VirtualVariableCategory.REGISTER, 16)
    block = Block(0x400010, 0, statements=[Assignment(6, dst, macro)])

    new_block = ConstIncrementingRewriter(update_block=False).walk(block)
    old_stmt = block.statements[0]
    new_stmt = new_block.statements[0]
    assert isinstance(old_stmt, Assignment)
    assert isinstance(new_stmt, Assignment)

    new_macro = new_stmt.src
    assert isinstance(new_macro, FunctionLikeMacro)
    new_array = new_macro.args[0]
    assert isinstance(new_array, Array)
    new_enum = new_array.elements[0]
    assert isinstance(new_enum, RustEnum)
    new_struct = new_enum.fields[0]
    assert isinstance(new_struct, Struct)

    assert old_stmt.src.likes(macro)
    assert not new_macro.likes(macro)
    assert not new_array.likes(array)
    assert not new_enum.likes(enum)
    assert not new_struct.likes(struct)
    assert new_struct.fields[0].value == 2


def _switch_head() -> tuple[VirtualVariable, Statement]:
    vvar = VirtualVariable(0, 7, 32, VirtualVariableCategory.REGISTER, 16)
    switch_variable = BinaryOp(2, BinaryOpKind.Add, [vvar, Const(1, 1, 32)], False, bits=32)
    return vvar, IncompleteSwitchCaseHeadStatement(3, switch_variable, [], ins_addr=0x400020)


def test_block_viewer_visits_the_variable_of_a_switch_head():
    vvar, head = _switch_head()
    seen = []
    viewer = AILBlockViewer()
    viewer.expr_handlers[VirtualVariable] = lambda expr_idx, expr, stmt_idx, stmt, block: seen.append(expr)
    viewer.walk(Block(0x400020, 0, statements=[head]))
    assert seen == [vvar]

    assert "VirtualVariable" in RecordingWalker().walk(Block(0x400020, 0, statements=[head]))


def test_block_rewriter_rebuilds_a_switch_head():
    _, head = _switch_head()
    new_block = ConstIncrementingRewriter(update_block=False).walk(Block(0x400020, 0, statements=[head]))
    new_head = new_block.statements[0]
    assert isinstance(new_head, IncompleteSwitchCaseHeadStatement)
    assert new_head.switch_variable.operands[1].value == 2
    assert new_head.case_addrs == [] and new_head.tags["ins_addr"] == 0x400020
    assert head.switch_variable.operands[1].value == 1


def test_replacing_the_variable_of_a_switch_head():
    vvar, head = _switch_head()
    load_like = BinaryOp(11, BinaryOpKind.Mul, [Register(10, 16, 32), Const(12, 4, 32)], False, bits=32)

    replaced, new_head = head.replace(vvar, load_like)
    assert replaced
    assert new_head.switch_variable.operands[0].likes(load_like)
    # the depth of a switch head follows its variable
    assert head.depth == 2 and new_head.depth == 3
    assert head.replace(Register(13, 24, 32), load_like) == (False, head)

    # the propagator replaces expressions through replace_and_build
    block = Block(0x400020, 0, statements=[head])
    loc = AILCodeLocation(0x400020, 0, 0)
    changed, new_block = BlockSimplifier.replace_and_build(block, {loc: {vvar: load_like}}, Manager())
    assert changed
    assert new_block.statements[0].switch_variable.operands[0].likes(load_like)

    # the depth limit applies to a switch head
    deep = BinaryOp(14, BinaryOpKind.Add, [load_like, Const(15, 8, 32)], False, bits=32)
    rejections = []
    changed, _ = BlockSimplifier.replace_and_build(
        block, {loc: {vvar: deep}}, Manager(), max_expr_depth=3, limit_rejections=rejections
    )
    assert not changed and rejections == [(loc, vvar)]


def _add_block() -> Block:
    dst = VirtualVariable(3, 1, 32, VirtualVariableCategory.REGISTER, 16)
    src = BinaryOp(2, BinaryOpKind.Add, [Const(0, 1, 32), Const(1, 2, 32)])
    return Block(0x400020, 0, statements=[Assignment(4, dst, src)])


def test_block_walker_handler_overrides_keep_defaults():
    seen = []
    viewer = AILBlockViewer()
    viewer.expr_handlers[Const] = lambda expr_idx, expr, stmt_idx, stmt, block: seen.append(expr.value)

    viewer.walk(_add_block())

    # the default BinaryOp handler still recurses into the operands
    assert seen == [1, 2]


def test_block_walker_handler_table_replaces_defaults():
    seen = []
    viewer = AILBlockViewer(expr_handlers={Const: lambda expr_idx, expr, stmt_idx, stmt, block: seen.append(expr)})

    viewer.walk(_add_block())

    # BinaryOp has no handler in the passed table, so its operands are not visited
    assert not seen


def test_block_walker_with_overrides_is_freed_without_gc():
    gc_enabled = gc.isenabled()
    gc.disable()
    try:
        viewer = AILBlockViewer()
        viewer.expr_handlers[Const] = lambda expr_idx, expr, stmt_idx, stmt, block: None
        viewer.walk(_add_block())
        ref = weakref.ref(viewer)
        del viewer
        assert ref() is None
    finally:
        if gc_enabled:
            gc.enable()


# Deeper than the interpreter's recursion limit allows a recursive walk to go
DEEP = 1500
# A rewrite that changes every level of a chain dispatches each level again, which costs time that grows faster than
# the square of the depth however the chain is walked, so these tests use shallower chains; still too deep for a
# recursive walk
REWRITE_DEEP = 400
# A nesting that no walk reaches: with this as `_EXPR_WORKLIST_MIN_NESTING`, every expression is walked recursively
RECURSIVE = 1_000_000


def _with_min_nesting(min_nesting: int, func, *args):
    """Call func with the walkers using the explicit stack once this many `_handle_expr` calls are running."""
    saved = block_walker._EXPR_WORKLIST_MIN_NESTING
    block_walker._EXPR_WORKLIST_MIN_NESTING = min_nesting
    try:
        return func(*args)
    finally:
        block_walker._EXPR_WORKLIST_MIN_NESTING = saved


def _vvar(idx: int, varid: int) -> VirtualVariable:
    return VirtualVariable(idx, varid, 32, VirtualVariableCategory.REGISTER, 16)


def _deep_add_chain(depth: int, value: int = 1) -> Expression:
    """((((c + c) + c) + c) ...), with the constant indices in walk order"""
    expr = Const(0, value, 32)
    for level in range(1, depth + 1):
        expr = BinaryOp(2 * level, BinaryOpKind.Add, [expr, Const(2 * level - 1, value, 32)], False, bits=32)
    return expr


def _deep_mse_chain(depth: int) -> Expression:
    """BinaryOp and MultiStatementExpression nest each other, like the conditions that region structuring builds"""
    expr = Const(0, 1, 32)
    for level in range(depth):
        idx = 1 + 5 * level
        stmt = Assignment(idx, _vvar(idx + 1, 100 + level), Const(idx + 2, 1, 32))
        mse = MultiStatementExpression(idx + 3, [stmt], expr)
        expr = BinaryOp(idx + 4, BinaryOpKind.Add, [mse, _vvar(idx + 5, level % 3)], False, bits=32)
    return expr


def _deep_convert_add_chain(depth: int) -> Expression:
    """Convert and BinaryOp nest each other, like the arithmetic on narrower registers that a long block builds"""
    expr = Const(0, 1, 32)
    for level in range(depth):
        idx = 1 + 3 * level
        add = BinaryOp(idx + 1, BinaryOpKind.Add, [expr, Const(idx, 1, 32)], False, bits=32)
        expr = Convert(idx + 2, 32, 32, False, add)
    return expr


def _deep_one_child_chain(depth: int) -> Expression:
    """UnaryOp, Convert, Reinterpret, Load and ITE nest each other, with no BinaryOp along the chain"""
    expr = Const(0, 1, 32)
    for level in range(depth):
        idx = 1 + 3 * level
        kind = level % 5
        if kind == 0:
            expr = UnaryOp(idx, UnaryOpKind.Neg, expr, bits=32)
        elif kind == 1:
            expr = Convert(idx, 32, 32, False, expr)
        elif kind == 2:
            expr = Reinterpret(idx, 32, "I", 32, "F", expr)
        elif kind == 3:
            expr = Load(idx, expr, 4, "Iend_LE")
        else:
            expr = ITE(idx, Const(idx + 1, 1, 32), Const(idx + 2, 1, 32), expr)
    return expr


def _spine(expr: Expression) -> list[Any]:
    """the expressions along the spine of a deep chain: operand 0, the inner expression, the operand, the address, or
    the false branch"""
    out = []
    while True:
        out.append(expr)
        if isinstance(expr, BinaryOp):
            expr = expr.operands[0]
        elif isinstance(expr, MultiStatementExpression):
            expr = expr.expr
        elif isinstance(expr, (UnaryOp, Convert, Reinterpret)):
            expr = expr.operand
        elif isinstance(expr, Load):
            expr = expr.addr
        elif isinstance(expr, ITE):
            expr = expr.iffalse
        else:
            return out


class _Builder:
    """Hand out expression indices in order, and remember the constants made"""

    def __init__(self, value: int):
        self.value = value
        self._idx = itertools.count(1)
        self.consts = []

    def idx(self) -> int:
        return next(self._idx)

    def const(self, value: int | None = None) -> Const:
        const = Const(self.idx(), self.value if value is None else value, 32)
        self.consts.append(const.idx)
        return const

    def vvar(self, varid: int) -> VirtualVariable:
        return _vvar(self.idx(), varid)


def _deep_call_arg_chain(b: _Builder, depth: int) -> Expression:
    """the result of each call is an argument of the next, through an addition"""
    expr = b.const()
    for _ in range(depth):
        call = Call(b.idx(), Symbol(0, "f"), [expr, b.const()], bits=32)
        expr = BinaryOp(b.idx(), BinaryOpKind.Add, [call, b.vvar(1)], False, bits=32)
    return expr


def _deep_nested_call_chain(b: _Builder, depth: int) -> Expression:
    """each call is the first argument of the next"""
    expr = b.vvar(1)
    for _ in range(depth):
        expr = Call(b.idx(), Symbol(0, "f"), [expr, b.const()], bits=32)
    return expr


def _deep_call_target_chain(b: _Builder, depth: int) -> Expression:
    """each call is the target of the next"""
    expr = b.vvar(1)
    for _ in range(depth):
        expr = Call(b.idx(), expr, [b.const()], bits=32)
    return expr


def _deep_extract_chain(b: _Builder, depth: int) -> Expression:
    """each Extract takes its bits from the level below"""
    expr = b.vvar(1)
    for _ in range(depth):
        extract = Extract(b.idx(), 32, expr, b.const(0), "Iend_LE")
        expr = Convert(
            b.idx(), 32, 32, False, BinaryOp(b.idx(), BinaryOpKind.Add, [extract, b.const()], False, bits=32)
        )
    return expr


def _deep_insert_chain(b: _Builder, depth: int) -> Expression:
    """each Insert inserts the level below"""
    expr = b.vvar(1)
    for _ in range(depth):
        expr = Insert(b.idx(), b.const(), b.const(0), expr, "Iend_LE")
    return expr


def _deep_vex_ccall_chain(b: _Builder, depth: int) -> Expression:
    expr = b.vvar(1)
    for _ in range(depth):
        expr = VEXCCallExpression(b.idx(), "calc", [expr, b.const()], 32)
    return expr


def _deep_dirty_chain(b: _Builder, depth: int) -> Expression:
    """the level below is an operand of a DirtyExpression, or its guard"""
    expr = b.vvar(1)
    for level in range(depth):
        if level % 2:
            expr = DirtyExpression(b.idx(), "helper", [b.const(), expr], bits=32)
        else:
            expr = DirtyExpression(b.idx(), "helper", [b.const()], guard=expr, bits=32)
    return expr


def _deep_iregister_chain(b: _Builder, depth: int) -> Expression:
    expr = b.vvar(1)
    for _ in range(depth):
        expr = IRegister(b.idx(), BinaryOp(b.idx(), BinaryOpKind.Add, [expr, b.const()], False, bits=32), 32)
    return expr


def _deep_container_chain(b: _Builder, depth: int) -> Expression:
    """Struct, RustEnum, Array and FunctionLikeMacro nest each other"""
    expr = b.const()
    for level in range(depth):
        kind = level % 4
        if kind == 0:
            expr = Struct(b.idx(), "S", OrderedDict([(0, expr)]), OrderedDict([("f", 0)]), 32)
        elif kind == 1:
            expr = RustEnum(b.idx(), "Some", [expr], 32)
        elif kind == 2:
            expr = Array(b.idx(), [b.const(), expr], 32)
        else:
            expr = FunctionLikeMacro(b.idx(), "m", [expr], bits=32)
    return expr


def _deep_mse_statement_chain(b: _Builder, depth: int) -> Expression:
    """MultiStatementExpressions nest each other through their statements"""
    expr = b.const()
    for level in range(depth):
        kind = level % 5
        if kind == 0:
            stmt = Assignment(b.idx(), b.vvar(3), expr)
        elif kind == 1:
            stmt = Store(b.idx(), b.vvar(4), expr, 4, "Iend_LE")
        elif kind == 2:
            stmt = SideEffectStatement(
                b.idx(), Call(b.idx(), Symbol(0, "g"), [expr, b.const()], bits=32), ret_expr=b.vvar(11)
            )
        elif kind == 3:
            stmt = ConditionalJump(b.idx(), expr, b.const(0x400000), b.const(0x400010))
        else:
            stmt = Return(b.idx(), [expr])
        expr = MultiStatementExpression(b.idx(), [stmt], b.vvar(5))
    return expr


# Chains that are deep through every kind of child that the explicit-stack walk takes apart, besides the ones above
_DEEP_SHAPES = (
    _deep_call_arg_chain,
    _deep_nested_call_chain,
    _deep_call_target_chain,
    _deep_extract_chain,
    _deep_insert_chain,
    _deep_vex_ccall_chain,
    _deep_dirty_chain,
    _deep_iregister_chain,
    _deep_container_chain,
    _deep_mse_statement_chain,
)


def test_block_viewer_walks_a_deep_binary_chain_in_order():
    expr = _deep_add_chain(DEEP)
    seen = []
    viewer = AILBlockViewer()
    viewer.expr_handlers[Const] = lambda expr_idx, e, stmt_idx, stmt, block: seen.append(e.idx)

    viewer.walk_expression(expr)

    assert seen == [0] + [2 * level - 1 for level in range(1, DEEP + 1)]


def test_block_walker_visits_a_deep_binary_chain_in_order():
    seen = RecordingWalker().walk(Block(0x400000, 0, statements=[Assignment(1, _vvar(2, 1), _deep_add_chain(DEEP))]))
    expected = ["Const"] + ["Const", "BinaryOp"] * DEEP
    assert seen[1 : 2 + 2 * DEEP] == expected


def test_block_rewriter_rewrites_a_deep_binary_chain():
    expr = _deep_add_chain(REWRITE_DEEP)

    new_expr = ConstIncrementingRewriter().walk_expression(expr)

    spine = _spine(new_expr)
    assert len(spine) == REWRITE_DEEP + 1
    assert all(e.operands[1].value == 2 for e in spine[:-1]) and spine[-1].value == 2
    assert new_expr.depth == expr.depth
    # the input is left alone
    assert all(e.operands[1].value == 1 for e in _spine(expr)[:-1])


def test_block_rewriter_rewrites_a_deep_binary_and_multi_statement_chain():
    expr = _deep_mse_chain(REWRITE_DEEP)

    new_expr = ConstIncrementingRewriter().walk_expression(expr)

    spine = _spine(new_expr)
    msestmts = [e.stmts[0] for e in spine if isinstance(e, MultiStatementExpression)]
    assert len(msestmts) == REWRITE_DEEP
    assert all(stmt.src.value == 2 for stmt in msestmts)
    assert spine[-1].value == 2


def test_block_viewer_walks_a_deep_one_child_chain_in_order():
    expr = _deep_one_child_chain(DEEP)
    seen = []
    viewer = AILBlockViewer()
    viewer.expr_handlers[Const] = lambda expr_idx, e, stmt_idx, stmt, block: seen.append(e.idx)

    viewer.walk_expression(expr)

    ite_consts = [[1 + 3 * level + 1, 1 + 3 * level + 2] for level in reversed(range(DEEP)) if level % 5 == 4]
    assert seen == [idx for pair in ite_consts for idx in pair] + [0]


def test_block_walker_visits_a_deep_convert_chain_in_order():
    seen = RecordingWalker().walk(
        Block(0x400000, 0, statements=[Assignment(1, _vvar(2, 1), _deep_convert_add_chain(DEEP))])
    )
    expected = ["Const"] + ["Const", "BinaryOp", "Convert"] * DEEP
    assert seen[1 : 2 + 3 * DEEP] == expected


def test_block_rewriter_rewrites_a_deep_chain_of_one_child_expressions():
    for chain in (_deep_convert_add_chain, _deep_one_child_chain):
        expr = chain(REWRITE_DEEP)

        new_expr = ConstIncrementingRewriter().walk_expression(expr)

        old_spine, new_spine = _spine(expr), _spine(new_expr)
        assert [e.kind for e in new_spine] == [e.kind for e in old_spine]
        assert new_spine[-1].value == 2
        for e in new_spine:
            if isinstance(e, BinaryOp):
                assert e.operands[1].value == 2
            elif isinstance(e, ITE):
                assert all(isinstance(c, Const) and c.value == 2 for c in (e.cond, e.iftrue))
        assert new_expr.depth == expr.depth
        # the input is left alone
        assert old_spine[-1].value == 1


def test_walkers_visit_every_constant_of_a_chain_deep_through_any_kind_of_child():
    for chain in _DEEP_SHAPES:
        b = _Builder(1)
        expr = chain(b, DEEP)
        block = Block(0x400000, 0, statements=[Assignment(0, _vvar(1_000_000, 1), expr)])

        seen = []
        viewer = AILBlockViewer()
        viewer.expr_handlers[Const] = lambda expr_idx, e, stmt_idx, stmt, block, seen=seen: seen.append(e.idx)
        viewer.walk_expression(expr)
        assert sorted(seen) == b.consts, chain.__name__

        assert RecordingWalker().walk(block).count("Const") == len(b.consts), chain.__name__

        # nothing to rewrite: the block is handed back
        assert AILBlockRewriter(update_block=False).walk(block) is block, chain.__name__


def test_block_rewriter_rewrites_a_chain_deep_through_any_kind_of_child():
    for chain in _DEEP_SHAPES:
        expr = chain(_Builder(1), REWRITE_DEEP)

        new_expr = ConstIncrementingRewriter().walk_expression(expr)

        # the same chain, built with every constant 1 made 2
        assert new_expr == chain(_Builder(2), REWRITE_DEEP), chain.__name__
        # the input is left alone
        assert expr == chain(_Builder(1), REWRITE_DEEP), chain.__name__


def test_explicit_stack_rewrite_of_every_kind_of_child_matches_the_recursive_one():
    for chain in _DEEP_SHAPES:
        expr = chain(_Builder(1), 50)
        expected = chain(_Builder(2), 50)
        for min_nesting in (RECURSIVE, 0):
            new_expr = _with_min_nesting(min_nesting, ConstIncrementingRewriter().walk_expression, expr)
            assert new_expr == expected, (chain.__name__, min_nesting)


def test_the_deep_tests_are_too_deep_for_a_recursive_walk():
    chains = [_deep_add_chain, _deep_mse_chain, _deep_convert_add_chain, _deep_one_child_chain]
    chains += [lambda depth, chain=chain: chain(_Builder(1), depth) for chain in _DEEP_SHAPES]
    for i, chain in enumerate(chains):
        for name, walk, depth in (
            ("viewer", lambda expr: AILBlockViewer().walk_expression(expr), DEEP),
            ("rewriter", lambda expr: ConstIncrementingRewriter().walk_expression(expr), REWRITE_DEEP),
        ):
            try:
                _with_min_nesting(RECURSIVE, walk, chain(depth))
            except RecursionError:
                pass
            else:
                raise AssertionError(f"a recursive {name} walked chain {i} at depth {depth}")


def test_block_rewriter_hands_back_a_deep_chain_it_does_not_change():
    expr = _deep_mse_chain(DEEP)
    block = Block(0x400000, 0, statements=[Assignment(0, _vvar(1, 1), expr)])

    new_block = AILBlockRewriter(update_block=False).walk(block)

    assert new_block is block


def test_a_walker_is_reusable_after_a_handler_raises_in_a_deep_walk():
    class Failing(AILBlockViewer):
        def _handle_Const(self, expr_idx, expr, stmt_idx, stmt, block):
            if expr.idx == 501:
                raise ValueError("handler failed")
            return super()._handle_Const(expr_idx, expr, stmt_idx, stmt, block)

    viewer = Failing()
    try:
        viewer.walk_expression(_deep_add_chain(DEEP))
    except ValueError:
        pass
    else:
        raise AssertionError("the handler did not raise")
    assert viewer._expr_nesting == 0

    viewer.walk_expression(_deep_add_chain(100))


if TYPE_CHECKING:
    _TracerBase = AILBlockWalker
else:
    _TracerBase = object


class _HookedTracer(_TracerBase):
    """Record the hooks and handlers that a walk reaches, in order, and the statement each expression is walked in"""

    rewrites: bool

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.trace = []
        self.deep_walks = 0

    def _enter_expr(self, expr_idx, expr, stmt_idx, stmt, block):
        self.trace.append(("enter", expr_idx, expr.idx, stmt_idx, None if stmt is None else stmt.idx, block is None))
        if isinstance(expr, VirtualVariable) and expr.varid == 2:
            # handled here: neither dispatched nor walked
            return _ExprHandled(Const(expr.idx, 7, expr.bits) if self.rewrites else None)
        if isinstance(expr, Const) and expr.value == 5:
            # dispatched in its place
            return Const(expr.idx, 6, expr.bits)
        return expr

    def _leave_expr(self, expr_idx, expr, result, stmt_idx, stmt, block):
        self.trace.append(("leave", expr_idx, expr.idx, str(result)))
        return result

    def _handle_Const(self, expr_idx, expr, stmt_idx, stmt, block) -> Any:
        self.trace.append(("const", expr_idx, expr.idx, expr.value))
        if self.rewrites and expr.value == 1:
            return Const(expr.idx, 2, expr.bits, **expr.tags)
        return super()._handle_Const(expr_idx, expr, stmt_idx, stmt, block)

    def _walk_deep_expr(self, expr_idx, expr, stmt_idx, stmt, block):
        self.deep_walks += 1
        return super()._walk_deep_expr(expr_idx, expr, stmt_idx, stmt, block)


class _StatementTracer(_HookedTracer):
    """Record the statements too; a class that overrides `_handle_stmt` walks statements recursively"""

    def _handle_stmt(self, stmt_idx, stmt, block):
        self.trace.append(("stmt", stmt_idx, stmt.idx))
        return super()._handle_stmt(stmt_idx, stmt, block)


class _TracingViewer(_StatementTracer, AILBlockViewer):
    rewrites = False


class _TracingWalker(_StatementTracer, AILBlockWalker[str, None, None]):
    rewrites = False

    def _top(self, expr_idx, expr, stmt_idx, stmt, block):
        self.trace.append(("top", expr_idx, expr.idx))
        return str(expr.idx)

    def _stmt_top(self, stmt_idx, stmt, block):
        return None

    def _handle_block_end(self, stmt_results, block):
        return None


class _TracingRewriter(_StatementTracer, AILBlockRewriter):
    rewrites = True

    def __init__(self):
        super().__init__(update_block=False)

    def _handle_MultiStatementExpression_stmts(self, expr, block):
        stmts, changed = super()._handle_MultiStatementExpression_stmts(expr, block)
        # drop the assignments to vvar 9: a MultiStatementExpression left without statements becomes its inner
        # expression, which the rewriter dispatches again
        kept = [
            s
            for s in stmts
            if not (isinstance(s, Assignment) and isinstance(s.dst, VirtualVariable) and s.dst.varid == 9)
        ]
        return kept, changed or len(kept) != len(stmts)

    def _rebuild_MultiStatementExpression(self, expr, new_statements, stmts_changed, expr_in, new_expr):
        if not new_statements:
            return new_expr
        return super()._rebuild_MultiStatementExpression(expr, new_statements, stmts_changed, expr_in, new_expr)


class _HookedViewer(_HookedTracer, AILBlockViewer):
    rewrites = False


class _HookedWalker(_HookedTracer, AILBlockWalker[str, str, list[str]]):
    rewrites = False

    def _top(self, expr_idx, expr, stmt_idx, stmt, block):
        self.trace.append(("top", expr_idx, expr.idx))
        return str(expr.idx)

    def _stmt_top(self, stmt_idx, stmt, block):
        self.trace.append(("stmt top", stmt_idx, stmt.idx))
        return str(stmt.idx)

    def _handle_block_end(self, stmt_results, block):
        return stmt_results


class _HookedRewriter(_HookedTracer, AILBlockRewriter):
    rewrites = True

    def __init__(self):
        super().__init__(update_block=False)


_TRACERS = (_TracingViewer, _TracingWalker, _TracingRewriter, _HookedViewer, _HookedWalker, _HookedRewriter)


def _random_deep_expr(rng: random.Random, depth: int) -> Expression:
    """A chain of expressions of every kind that the explicit-stack walk takes apart, deep through any of their children
    and through the statements of MultiStatementExpressions, with small random subtrees hanging off it"""
    counter = itertools.count(1)

    def idx():
        return next(counter)

    def leaf():
        if rng.random() < 0.5:
            return Const(idx(), rng.choice([0, 1, 1, 2, 5]), 32)
        return _vvar(idx(), rng.choice([1, 2, 3]))

    def small(levels):
        if levels == 0 or rng.random() < 0.4:
            return leaf()
        return BinaryOp(idx(), BinaryOpKind.Xor, [small(levels - 1), small(levels - 1)], False, bits=32)

    def place(expr, others):
        """others, with expr among them at a random position"""
        out = list(others)
        out.insert(rng.randrange(len(out) + 1), expr)
        return out

    def statement(expr) -> Statement:
        """a statement of a random kind with expr in it"""
        kind = rng.randrange(9)
        if kind == 0:
            return Assignment(idx(), _vvar(idx(), rng.choice([8, 9])), expr)
        if kind == 1:
            return WeakAssignment(idx(), _vvar(idx(), 10), expr)
        if kind == 2:
            addr, data = place(expr, [small(1)])
            return Store(idx(), addr, data, 4, "Iend_LE", guard=small(1) if rng.random() < 0.3 else None)
        if kind == 3:
            call = Call(idx(), Symbol(0, "g"), place(expr, [small(1)]), bits=32)
            return SideEffectStatement(idx(), call, ret_expr=_vvar(idx(), 11) if rng.random() < 0.5 else None)
        if kind == 4:
            cond, true_target, false_target = place(expr, [Const(idx(), 0x400000, 32), Const(idx(), 0x400010, 32)])
            return ConditionalJump(idx(), cond, true_target, false_target)
        if kind == 5:
            return Return(idx(), place(expr, [small(1)]))
        if kind == 6:
            return Jump(idx(), expr)
        if kind == 7:
            return DirtyStatement(idx(), DirtyExpression(idx(), "helper", place(expr, [small(1)]), bits=32))
        addr, data = place(expr, [small(1)])
        return CAS(idx(), addr, data, None, small(1), None, _vvar(idx(), 12), None, "Iend_LE")

    expr = leaf()
    for _ in range(depth):
        kind = rng.randrange(18)
        if kind < 2:
            expr = BinaryOp(idx(), BinaryOpKind.Add, place(expr, [small(2)]), False, bits=32)
        elif kind == 2:
            # deep through the expression of a MultiStatementExpression
            stmts: list[Statement] = [Assignment(idx(), _vvar(idx(), rng.choice([8, 9])), small(1))]
            if rng.random() < 0.3:
                stmts.append(statement(small(1)))
            expr = MultiStatementExpression(idx(), stmts, expr)
        elif kind == 3:
            # deep through one of its statements
            stmts = place(statement(expr), [statement(small(1))] if rng.random() < 0.3 else [])
            expr = MultiStatementExpression(idx(), stmts, small(1))
        elif kind == 4:
            expr = UnaryOp(idx(), UnaryOpKind.Neg, expr, bits=32)
        elif kind == 5:
            expr = Convert(idx(), 32, 32, False, expr)
        elif kind == 6:
            expr = Reinterpret(idx(), 32, "I", 32, "F", expr)
        elif kind == 7:
            expr = Convert(idx(), 32, 32, False, Load(idx(), expr, 4, "Iend_LE"))
        elif kind == 8:
            expr = ITE(idx(), *place(expr, [small(1), small(1)]))
        elif kind == 9:
            target = Symbol(0, "f") if rng.random() < 0.5 else small(1)
            expr = Call(idx(), target, place(expr, [small(1)] if rng.random() < 0.5 else []), bits=32)
        elif kind == 10:
            expr = Call(idx(), expr, [small(1)] if rng.random() < 0.5 else None, bits=32)
        elif kind == 11:
            expr = Extract(idx(), 32, *place(expr, [small(1)]), "Iend_LE")
        elif kind == 12:
            expr = Insert(idx(), *place(expr, [small(1), small(1)]), "Iend_LE")
        elif kind == 13:
            expr = VEXCCallExpression(idx(), "calc", place(expr, [small(1)]), 32)
        elif kind == 14:
            if rng.random() < 0.5:
                expr = DirtyExpression(idx(), "helper", place(expr, [small(1)]), bits=32)
            else:
                expr = DirtyExpression(idx(), "helper", [small(1)], guard=expr, bits=32)
        elif kind == 15:
            expr = IRegister(idx(), expr, 32)
        elif kind == 16:
            fields = place(expr, [small(1)])
            if rng.random() < 0.5:
                offsets = OrderedDict((f"f{i}", 4 * i) for i in range(len(fields)))
                expr = Struct(idx(), "S", OrderedDict((4 * i, f) for i, f in enumerate(fields)), offsets, 64)
            else:
                expr = RustEnum(idx(), "Some", fields, 64)
        elif rng.random() < 0.5:
            expr = Array(idx(), place(expr, [small(1)]), 64)
        else:
            expr = FunctionLikeMacro(idx(), "m", place(expr, [small(1)]), bits=32)
    return expr


def _walk_traced(walker_cls, block, min_nesting):
    def walk():
        walker = walker_cls()
        result = walker.walk(block)
        return walker, result

    return _with_min_nesting(min_nesting, walk)


def test_explicit_stack_walk_matches_the_recursive_walk():
    # statements are walked on the explicit stack only by the classes that do not override `_handle_stmt`
    assert not _TracingViewer._worklist_stmt_funcs_by_kind
    assert _kind_of(Store) in _HookedViewer._worklist_stmt_funcs_by_kind

    for seed in range(12):
        expr = _random_deep_expr(random.Random(seed), 60)
        block = Block(0x400000, 0, statements=[Assignment(0, _vvar(999_999, 1), expr)])
        for walker_cls in _TRACERS:
            recursive, recursive_result = _walk_traced(walker_cls, block, RECURSIVE)
            assert recursive.deep_walks == 0
            # 0: every expression on the explicit stack; 3: some levels recursive, the ones below them on the stack
            for min_nesting in (0, 3):
                stack, stack_result = _walk_traced(walker_cls, block, min_nesting)
                assert stack.deep_walks > 0
                assert stack.trace == recursive.trace, (seed, walker_cls.__name__, min_nesting)
                if issubclass(walker_cls, AILBlockRewriter):
                    assert str(stack_result.statements[0]) == str(recursive_result.statements[0])
                    assert stack_result.statements[0] == recursive_result.statements[0]
                else:
                    assert stack_result == recursive_result


def test_explicit_stack_rewrite_stops_redispatching_where_the_recursive_one_does():
    class Counting(AILBlockRewriter):
        def _handle_Const(self, expr_idx, expr, stmt_idx, stmt, block):
            # never settles
            return Const(expr.idx, expr.value + 1, expr.bits)

    expr = BinaryOp(
        3, BinaryOpKind.Add, [BinaryOp(2, BinaryOpKind.Add, [Const(0, 0, 32), Const(1, 0, 32)]), Const(4, 0, 32)]
    )
    results = [_with_min_nesting(n, lambda: str(Counting().walk_expression(expr))) for n in (RECURSIVE, 0)]
    assert results[0] == results[1]


def test_expression_hooks_see_every_expression_of_a_deep_chain():
    expr = _deep_mse_chain(DEEP)
    walker = _TracingViewer()

    walker.walk_expression(expr)

    entered = [entry for entry in walker.trace if entry[0] == "enter"]
    left = [entry for entry in walker.trace if entry[0] == "leave"]
    # every expression is entered, the statements' too; the vvars with varid 2 are handled by the hook and not left
    assert len(entered) == 1 + 5 * DEEP
    assert len(left) == len(entered) - DEEP // 3


def test_handle_expr_override_turns_the_explicit_stack_off():
    class Overriding(AILBlockViewer):
        def __init__(self):
            super().__init__()
            self.seen = 0

        def _handle_expr(self, expr_idx, expr, stmt_idx, stmt, block):
            self.seen += 1
            return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)

    assert not Overriding._worklist_funcs_by_kind
    walker = Overriding()
    walker.walk_expression(_deep_add_chain(100))
    assert walker.seen == 1 + 2 * 100


def test_handler_override_keeps_its_kind_off_the_explicit_stack():
    class BinaryOpCounter(AILBlockViewer):
        def __init__(self):
            super().__init__()
            self.seen = 0

        def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
            self.seen += 1
            return super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)

    assert _kind_of(BinaryOp) not in BinaryOpCounter._worklist_funcs_by_kind
    assert _kind_of(MultiStatementExpression) in BinaryOpCounter._worklist_funcs_by_kind
    walker = BinaryOpCounter()
    walker.walk_expression(_deep_add_chain(100))
    assert walker.seen == 100


def test_instance_handler_override_sees_every_expression_of_a_deep_chain():
    seen = []
    viewer = AILBlockViewer()

    def handle_binop(expr_idx, expr, stmt_idx, stmt, block):
        seen.append(expr.idx)
        return AILBlockViewer._handle_BinaryOp(viewer, expr_idx, expr, stmt_idx, stmt, block)

    viewer.expr_handlers[BinaryOp] = handle_binop
    viewer.walk_expression(_deep_add_chain(100))

    assert seen == list(range(200, 0, -2))


class _ZeroToOne(PeepholeOptimizationExprBase):
    __slots__ = ()
    NAME = "zero to one"
    expr_classes = (Const,)

    def optimize(self, expr, **kwargs):
        if expr.value == 0:
            return Const(expr.idx, 1, expr.bits, **expr.tags)
        return None


def test_peephole_optimize_expr_handles_a_deep_chain():
    new_expr = peephole_optimize_expr(_deep_mse_chain(DEEP), [_ZeroToOne(None, None, Manager())])
    assert len(_spine(new_expr)) == 2 * DEEP + 1

    new_expr = peephole_optimize_expr(_deep_add_chain(REWRITE_DEEP, value=0), [_ZeroToOne(None, None, Manager())])
    spine = _spine(new_expr)
    assert all(e.operands[1].value == 1 for e in spine[:-1]) and spine[-1].value == 1

    new_expr = peephole_optimize_expr(
        _deep_call_arg_chain(_Builder(0), REWRITE_DEEP), [_ZeroToOne(None, None, Manager())]
    )
    assert new_expr == _deep_call_arg_chain(_Builder(1), REWRITE_DEEP)


def test_peephole_optimize_exprs_handles_a_deep_chain():
    block = Block(0x400000, 0, statements=[Assignment(0, _vvar(1, 1), _deep_add_chain(REWRITE_DEEP, value=0))])

    assert peephole_optimize_exprs(block, [_ZeroToOne(None, None, Manager())])

    stmt = block.statements[0]
    assert isinstance(stmt, Assignment)
    spine = _spine(stmt.src)
    assert all(e.operands[1].value == 1 for e in spine[:-1]) and spine[-1].value == 1


def test_expression_folding_walkers_handle_a_deep_chain():
    expr = _deep_mse_chain(DEEP)
    block = Block(0x400000, 0, statements=[Assignment(0, _vvar(1_000_000, 1), expr)])

    finder = ExpressionUseFinder()
    finder.walk(block)
    assert set(finder.uses) == {0, 1, 2}

    assigned = []
    MultiStatementExpressionAssignmentFinder(lambda stmt_idx, stmt, block: assigned.append(stmt.dst.varid)).walk(block)
    assert sorted(assigned) == list(range(100, 100 + DEEP))

    finder = ExpressionUseFinder()
    finder.walk(
        Block(0x400000, 0, statements=[Assignment(0, _vvar(1_000_000, 2), _deep_call_arg_chain(_Builder(1), DEEP))])
    )
    assert set(finder.uses) == {1}


def test_has_expr_walker_handles_a_deep_chain():
    for chain in _DEEP_SHAPES:
        expr = chain(_Builder(1), DEEP)
        assert not _with_hasexpr(expr, _vvar(0, 99)), chain.__name__
    # the innermost expression of a call chain is found
    assert _with_hasexpr(_deep_nested_call_chain(_Builder(1), DEEP), _vvar(1, 1))


def _with_hasexpr(expr: Expression, needle: Expression) -> bool:
    walker = HasExprWalker({needle})
    walker.walk_expression(expr)
    return walker.contains_exprs
