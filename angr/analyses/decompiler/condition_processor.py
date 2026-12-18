from __future__ import annotations

import logging
import operator
import struct
from collections import OrderedDict, defaultdict
from collections.abc import Callable, Generator, Iterable
from typing import TYPE_CHECKING, Any

import networkx

from angr import ailment, claripy
from angr.ailment.expression import BinaryOpKind, StringLiteral, UnaryOpKind
from angr.block import Block, BlockNode
from angr.errors import AngrRuntimeError
from angr.utils.ail import is_head_controlled_loop_block
from angr.utils.graph import GraphUtils, dfs_preorder_nodes, dominates, inverted_idoms

from .peephole_optimizations import (
    InvertNegatedLogicalConjunctionsAndDisjunctions,
    RemoveRedundantNots,
    X87FpLogicFold,
)
from .region_overlay import RegionOverlay
from .structurer_nodes import (
    BreakNode,
    CascadingConditionNode,
    CodeNode,
    ConditionalBreakNode,
    ConditionNode,
    ContinueNode,
    EmptyBlockNotice,
    IncompleteSwitchCaseNode,
    LoopNode,
    MultiNode,
    SequenceNode,
    SwitchCaseNode,
)
from .utils import peephole_optimize_expr, peephole_optimize_expr_shallow
from .variable_map import variable_map_of

if TYPE_CHECKING:
    from angr.ailment import Manager
    from angr.sim_variable import SimVariable

l = logging.getLogger(__name__)


class AILExprIdAnnotation(claripy.Annotation):
    """
    An annotation that we use to annotate BVVs so that they are differentiable between other BVVs with the same value
    and size. We keep floating-point constants and integer constants with the same bit pattern apart, so that each
    one maps back to its own AIL constant.
    """

    eliminatable = True
    relocatable = False

    def __init__(self, is_float: bool = False):
        self.is_float = is_float

    def __hash__(self):
        return 2 if self.is_float else 1

    def __eq__(self, other):
        return isinstance(other, AILExprIdAnnotation) and other.is_float == self.is_float


#
# Util methods and mapping used during AIL AST to claripy AST conversion
#


def _op_with_unified_size(op, conv: Callable, operand0, operand1, ins_addr: int, ail_manager: Manager):
    # ensure operand1 is of the same size as operand0
    if isinstance(operand1, ailment.Expr.Const) and isinstance(operand1.value, int):
        # amazing - we do the easy thing here
        return op(conv(operand0, nobool=True, ins_addr=ins_addr), operand1.value)
    if operand1.bits == operand0.bits:
        return op(conv(operand0, nobool=True, ins_addr=ins_addr), conv(operand1, nobool=True, ins_addr=ins_addr))
    # extension (or, for a shift amount wider than the value, truncation) is required
    operand1 = ailment.Expr.Convert(ail_manager.next_atom(), operand1.bits, operand0.bits, False, operand1)
    return op(conv(operand0, nobool=True, ins_addr=ins_addr), conv(operand1, nobool=True, ins_addr=ins_addr))


def _dummy_bvs(condition, condition_mapping, name_suffix="", must_bool=False):
    if must_bool:
        var = claripy.BoolS(f"ailexpr_{condition!r}{name_suffix}", explicit_name=True)
    else:
        var = claripy.BVS(f"ailexpr_{condition!r}{name_suffix}", condition.bits, explicit_name=True)
    condition_mapping[var.args[0]] = condition
    return var


def _dummy_bools(condition, condition_mapping, name_suffix=""):
    var = claripy.BoolS(f"ailexpr_{condition!r}{name_suffix}", explicit_name=True)
    condition_mapping[var.args[0]] = condition
    return var


_BITWISE_OPS = frozenset({BinaryOpKind.And, BinaryOpKind.Or, BinaryOpKind.Xor})
# the widths claripy has a floating-point sort for
_FP_BITS = frozenset({32, 64})


def _fp_ast_from_ail_expr(
    expr: ailment.Expr.Expression,
    conv: Callable[..., claripy.ast.Bool | claripy.ast.Bits],
    condition_mapping: dict[Any, Any],
    ins_addr: int,
) -> claripy.ast.FP | None:
    """
    Convert an AIL expression that holds a floating-point value to a claripy FP AST, or return None if claripy has no
    floating-point sort of its width (an x87 long double).
    """
    if expr.bits not in _FP_BITS:
        return None
    if isinstance(expr, ailment.Expr.BinaryOp) and expr.op in _BITWISE_OPS:
        # bit operations on an FP operand (fabs as x & 0x7fff...) stay opaque: claripy would simplify them into
        # extracts and concatenations
        bv = _dummy_bvs(expr, condition_mapping)
    else:
        bv = conv(expr, nobool=True, ins_addr=ins_addr)
    if not isinstance(bv, claripy.ast.BV) or bv.size() not in _FP_BITS:
        return None
    if bv.op == "fpToIEEEBV":
        return bv.args[0]
    fp = bv.raw_to_fp()
    if isinstance(expr, ailment.Expr.Const):
        fp = claripy.simplify(fp)
        if expr.idx is not None:
            # we do not want to lose track of this constant when it has idx
            fp = fp.annotate(AILExprIdAnnotation(is_float=isinstance(expr.value, float)))
            condition_mapping[fp] = expr
    return fp


def _fp_cmp(
    op: Callable[[claripy.ast.FP, claripy.ast.FP], claripy.ast.Bool],
) -> Callable[..., claripy.ast.Bool]:
    """
    Build a lambda that converts an AIL floating-point comparison to a claripy floating-point comparison. A
    comparison that claripy cannot express (operands of a width it has no sort for, or of two different formats)
    stays opaque.
    """

    def _cmp(
        expr: ailment.Expr.BinaryOp,
        conv: Callable[..., claripy.ast.Bool | claripy.ast.Bits],
        condition_mapping: dict[Any, Any],
        ins_addr: int,
        *args: Any,  # pylint:disable=unused-argument
    ) -> claripy.ast.Bool:
        operand0 = _fp_ast_from_ail_expr(expr.operands[0], conv, condition_mapping, ins_addr)
        operand1 = _fp_ast_from_ail_expr(expr.operands[1], conv, condition_mapping, ins_addr)
        if operand0 is None or operand1 is None or operand0.size() != operand1.size():
            return _dummy_bools(expr, condition_mapping)
        return op(operand0, operand1)

    return _cmp


def _fp_neg(
    expr: ailment.Expr.UnaryOp,
    conv: Callable[..., claripy.ast.Bool | claripy.ast.Bits],
    condition_mapping: dict[Any, Any],
    ins_addr: int,
    *args: Any,  # pylint:disable=unused-argument
) -> claripy.ast.BV:
    """
    Convert an AIL floating-point negation to the bit pattern of a claripy floating-point negation.
    """
    operand = _fp_ast_from_ail_expr(expr.operand, conv, condition_mapping, ins_addr)
    if operand is None:
        return _dummy_bvs(expr, condition_mapping)
    return claripy.fpNeg(operand).raw_to_bv()


def _cmp_with_unified_size(op: Callable) -> Callable:
    """
    Build a comparison lambda whose operands are brought to the same width first. An AIL comparison can end up with
    operands that convert to bit-vectors of different widths (an ill-formed expression from an earlier pass); claripy
    refuses to compare those, and a decompilation should not die on a condition.
    """

    def _cmp(expr, conv: Callable, m, ins_addr: int, *args):  # pylint:disable=unused-argument
        operand0 = conv(expr.operands[0], nobool=True, ins_addr=ins_addr)
        operand1 = conv(expr.operands[1], nobool=True, ins_addr=ins_addr)
        if isinstance(operand0, claripy.ast.BV) and isinstance(operand1, claripy.ast.BV):
            size0, size1 = operand0.size(), operand1.size()
            if size1 < size0:
                operand1 = claripy.ZeroExt(size0 - size1, operand1)
            elif size1 > size0:
                operand1 = operand1[size0 - 1 : 0]
        return op(operand0, operand1)

    return _cmp


def _ail2claripy_dummy(expr, _, m, *args):
    return _dummy_bvs(expr, m)


_ail2claripy_op_mapping: dict[UnaryOpKind | BinaryOpKind, Callable[..., Any]] = {
    BinaryOpKind.LogicalAnd: lambda expr, conv, _, ia, *args: claripy.And(
        conv(expr.operands[0], ins_addr=ia), conv(expr.operands[1], ins_addr=ia)
    ),
    BinaryOpKind.LogicalOr: lambda expr, conv, _, ia, *args: claripy.Or(
        conv(expr.operands[0], ins_addr=ia), conv(expr.operands[1], ins_addr=ia)
    ),
    BinaryOpKind.CmpEQ: _cmp_with_unified_size(operator.eq),
    BinaryOpKind.CmpNE: _cmp_with_unified_size(operator.ne),
    BinaryOpKind.CmpLE: _cmp_with_unified_size(operator.le),
    BinaryOpKind.CmpLT: _cmp_with_unified_size(operator.lt),
    BinaryOpKind.CmpGE: _cmp_with_unified_size(operator.ge),
    BinaryOpKind.CmpGT: _cmp_with_unified_size(operator.gt),
    BinaryOpKind.CmpEQF: _fp_cmp(claripy.fpEQ),
    BinaryOpKind.CmpNEF: _fp_cmp(lambda a, b: claripy.Not(claripy.fpEQ(a, b))),
    BinaryOpKind.CmpLEF: _fp_cmp(claripy.fpLEQ),
    BinaryOpKind.CmpLTF: _fp_cmp(claripy.fpLT),
    BinaryOpKind.CmpGEF: _fp_cmp(claripy.fpGEQ),
    BinaryOpKind.CmpGTF: _fp_cmp(claripy.fpGT),
    BinaryOpKind.CasCmpEQ: _cmp_with_unified_size(operator.eq),
    BinaryOpKind.CasCmpNE: _cmp_with_unified_size(operator.ne),
    BinaryOpKind.Add: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.add, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Sub: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.sub, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Mul: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.mul, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Div: lambda expr, conv, _, ia, *args: (claripy.SDiv if expr.signed else operator.floordiv)(
        conv(expr.operands[0], nobool=True, ins_addr=ia), conv(expr.operands[1], nobool=True, ins_addr=ia)
    ),
    BinaryOpKind.Mod: lambda expr, conv, _, ia, *args: (claripy.SMod if expr.signed else operator.mod)(
        conv(expr.operands[0], nobool=True, ins_addr=ia), conv(expr.operands[1], nobool=True, ins_addr=ia)
    ),
    UnaryOpKind.Not: lambda expr, conv, _, ia, *args: claripy.Not(conv(expr.operand, ins_addr=ia)),
    UnaryOpKind.Neg: lambda expr, conv, _, ia, *args: -conv(expr.operand, ins_addr=ia),
    UnaryOpKind.NegF: _fp_neg,
    UnaryOpKind.BitwiseNeg: lambda expr, conv, _, ia, *args: ~conv(expr.operand, ins_addr=ia),
    BinaryOpKind.Xor: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.xor, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.And: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.and_, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Or: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.or_, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Shr: lambda expr, conv, _, ia, am: _op_with_unified_size(
        claripy.LShR, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Shl: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.lshift, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Sar: lambda expr, conv, _, ia, am: _op_with_unified_size(
        operator.rshift, conv, expr.operands[0], expr.operands[1], ia, am
    ),
    BinaryOpKind.Concat: lambda expr, conv, _, ia, *args: claripy.Concat(
        *[conv(operand, ins_addr=ia) for operand in expr.operands]
    ),
    # There are no corresponding claripy operations for the following operations
    BinaryOpKind.CmpF: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.AddF: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.SubF: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.MulF: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.DivF: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.Mull: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.Rol: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.Ror: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.LogicalXor: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.Carry: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.SCarry: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.SBorrow: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.ExpCmpNE: lambda expr, _, m, *args: _dummy_bools(expr, m),
    BinaryOpKind.CmpUN: lambda expr, _, m, *args: _dummy_bools(expr, m),
    UnaryOpKind.IsNaN: lambda expr, _, m, *args: _dummy_bools(expr, m),
    UnaryOpKind.SignBit: lambda expr, _, m, *args: _dummy_bools(expr, m),
    UnaryOpKind.MovMskPD: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    UnaryOpKind.MovMskPS: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    UnaryOpKind.IsInf: lambda expr, _, m, *args: _dummy_bools(expr, m),
    UnaryOpKind.IsFinite: lambda expr, _, m, *args: _dummy_bools(expr, m),
    UnaryOpKind.IsNormal: lambda expr, _, m, *args: _dummy_bools(expr, m),
    BinaryOpKind.CmpORD: lambda expr, _, m, *args: _dummy_bvs(expr, m),  # in case CmpORDRewriter fails
    BinaryOpKind.CmpEQV: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    UnaryOpKind.GetMSBs: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.ShlNV: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.ShrNV: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.RolNV: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.RorNV: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.InterleaveLOV: lambda expr, _, m, *args: _dummy_bvs(expr, m),
    BinaryOpKind.InterleaveHIV: lambda expr, _, m, *args: _dummy_bvs(expr, m),
}
# signed operations whose semantics differ from the unsigned ones
_ail2claripy_signed_op_mapping: dict[BinaryOpKind, Callable[..., Any]] = {
    BinaryOpKind.CmpLE: _cmp_with_unified_size(claripy.SLE),
    BinaryOpKind.CmpLT: _cmp_with_unified_size(claripy.SLT),
    BinaryOpKind.CmpGE: _cmp_with_unified_size(claripy.SGE),
    BinaryOpKind.CmpGT: _cmp_with_unified_size(claripy.SGT),
}

#
# The ConditionProcessor class
#


class _CachedTranslation:
    """
    One cached AIL -> claripy translation: the result plus the _condition_mapping / _ast2annotations entries it wrote.
    """

    __slots__ = ("ast2annotations", "condition", "condition_mapping", "leaf_variables", "result")

    def __init__(
        self,
        condition,
        result,
        condition_mapping: dict,
        ast2annotations: dict,
        leaf_variables: list[tuple[Any, SimVariable | None]],
    ):
        self.condition = condition
        self.result = result
        self.condition_mapping = condition_mapping
        self.ast2annotations = ast2annotations
        # the variable each Load/Register/VirtualVariable leaf resolved to when the translation was made
        self.leaf_variables = leaf_variables


class ConditionProcessor:
    """
    Convert between claripy AST and AIL expressions. Also calculates reaching conditions of all nodes on a graph.
    """

    def __init__(self, arch, ail_manager: Manager, condition_mapping=None):
        self.arch = arch
        self.ail_manager = ail_manager
        self._condition_mapping: dict[str, Any] = {} if condition_mapping is None else condition_mapping
        self.jump_table_conds: dict[int, set] = defaultdict(set)
        self.reaching_conditions = {}
        self.guarding_conditions = {}
        self.edge_conditions: dict[tuple[Any, Any], claripy.ast.Bool] = {}
        self._ast2annotations = {}
        # claripy hash -> converted (and peephole-optimized) AIL expression; live only during one outermost
        # conversion or one remove_claripy_bool_asts() traversal (leaf conversions depend on the current mapping)
        self._conversion_memo: dict[int, Any] | None = None
        # simplify_condition() results by AST hash; the same conditions recur across the graphs a pass probes
        self._simplified_conditions: dict[int, claripy.ast.Bool] = {}

        self._peephole_expr_optimizations = [
            cls(None, None, self.ail_manager)
            for cls in [InvertNegatedLogicalConjunctionsAndDisjunctions, RemoveRedundantNots, X87FpLogicFold]
        ]

        # AIL -> claripy translations by (condition, flags); the structurability probes of a pass share this processor
        # and translate the same conditions over and over. See claripy_ast_from_ail_condition().
        self._ail2claripy_cache: dict[tuple[Any, bool, bool, int], _CachedTranslation] = {}
        self._ail2claripy_depth = 0
        self._ail2claripy_leaf_variables: list[tuple[Any, SimVariable | None]] | None = None
        self.ail2claripy_cache_hits = 0
        self.ail2claripy_cache_misses = 0

    def clear(self):
        self._condition_mapping = {}
        self.jump_table_conds = defaultdict(set)
        self.reaching_conditions = {}
        self.guarding_conditions = {}
        self.edge_conditions = {}
        self._ast2annotations = {}
        self._conversion_memo = None
        self._simplified_conditions = {}

    def have_opposite_edge_conditions(self, graph: networkx.DiGraph, src, dst0, dst1) -> bool:
        """
        Check if the edge conditions of two edges (src, dst0) and (src, dst1) are opposite to each other. Try to avoid
        condition translation if possible.
        """

        if isinstance(src, SequenceNode) and src.nodes and isinstance(src.nodes[-1], ConditionNode):
            cond_node = src.nodes[-1]
            if (
                isinstance(cond_node.true_node, ailment.Block)
                and isinstance(cond_node.false_node, ailment.Block)
                and cond_node.true_node.statements
                and cond_node.false_node.statements
            ):
                last_stmt_true = self.get_last_statement(cond_node.true_node)
                last_stmt_false = self.get_last_statement(cond_node.false_node)
                if (
                    isinstance(last_stmt_true, ailment.Stmt.Jump)
                    and isinstance(last_stmt_false, ailment.Stmt.Jump)
                    and isinstance(last_stmt_true.target, ailment.Expr.Const)
                    and isinstance(last_stmt_false.target, ailment.Expr.Const)
                ):
                    return {last_stmt_true.target.value, last_stmt_false.target.value} == {dst0.addr, dst1.addr}

        if src in graph and graph.out_degree[src] == 2 and graph.has_edge(src, dst0) and graph.has_edge(src, dst1):
            # sometimes the last statement is the conditional jump. sometimes it's the first statement of the block
            if isinstance(src, ailment.Block) and src.statements and is_head_controlled_loop_block(src):
                last_stmt = next(
                    iter(stmt for stmt in src.statements[:-1] if isinstance(stmt, ailment.Stmt.ConditionalJump)), None
                )
                assert last_stmt is not None
            else:
                try:
                    last_stmt = self.get_last_statement(src)
                except EmptyBlockNotice:
                    last_stmt = None

            if isinstance(last_stmt, ailment.Stmt.ConditionalJump):
                return True

        # fallback
        edge_cond_left = self.recover_edge_condition(graph, src, dst0)
        edge_cond_right = self.recover_edge_condition(graph, src, dst1)
        cond = claripy.Not(edge_cond_left) == edge_cond_right
        return claripy.is_true(claripy.simplify(cond))  # type: ignore

    def recover_edge_condition(self, graph: networkx.DiGraph, src, dst):
        def _check_condnode_and_get_condition(cond_node: ConditionNode) -> claripy.ast.Bool | None:
            for cond_block, negate in [(cond_node.true_node, False), (cond_node.false_node, True)]:
                if isinstance(cond_block, ailment.Block) and cond_block.statements:
                    last_stmt = self.get_last_statement(cond_block)
                    if (
                        isinstance(last_stmt, ailment.Stmt.Jump)
                        and isinstance(last_stmt.target, ailment.Expr.Const)
                        and last_stmt.target.value == dst.addr
                    ):
                        return claripy.Not(cond_node.condition) if negate else cond_node.condition
            return None

        if isinstance(src, SequenceNode) and src.nodes and isinstance(src.nodes[-1], ConditionNode):
            predicate = _check_condnode_and_get_condition(src.nodes[-1])
            if predicate is not None:
                return predicate
        if isinstance(src, ConditionNode):
            predicate = _check_condnode_and_get_condition(src)
            if predicate is not None:
                return predicate

        edge = src, dst
        edge_data = graph.get_edge_data(*edge)
        edge_type = edge_data.get("type", "transition") if edge_data is not None else "transition"
        try:
            predicate = self._extract_predicate(src, dst, edge_type)
        except EmptyBlockNotice:
            # catch empty block notice - although this should not really happen
            predicate = claripy.true()
        return predicate

    def recover_edge_conditions(self, region, graph=None) -> dict:
        edge_conditions = {}
        # traverse the graph to recover the condition for each edge
        graph = graph or region.graph
        for src in graph.nodes():
            nodes = list(graph[src])
            if len(nodes) >= 1:
                for dst in nodes:
                    predicate = self.recover_edge_condition(graph, src, dst)
                    edge_conditions[(src, dst)] = predicate

        return edge_conditions

    def recover_reaching_conditions(
        self,
        region,
        graph=None,
        with_successors=False,
        case_entry_to_switch_head: dict[int, int] | None = None,
        simplify_conditions: bool = True,
        with_guarding_conditions: bool = True,
        targets: Iterable | None = None,
    ):
        """
        Recover the reaching conditions for each block in an acyclic graph. Note that we assume the graph that's passed
        in is acyclic.

        Edge conditions are stored in self.edge_conditions. Guarding conditions are only needed by structurers that
        consume them (Dream, DuplicationReverter); pass with_guarding_conditions=False to skip computing them.

        :param targets: When given, only the reaching conditions of these nodes and their ancestors are recovered;
                        other nodes are absent from self.reaching_conditions. Guarding conditions are unaffected.
        """

        def _strictly_postdominates(inv_idoms, node_a, node_b):
            """
            Does node A strictly post-dominate node B on the graph?
            """
            return dominates(inv_idoms, node_a, node_b)

        edge_conditions = self.recover_edge_conditions(region, graph=graph)

        if graph:
            _g = graph
            head = next(node for node in graph.nodes if graph.in_degree(node) == 0)
        else:
            if with_successors and region.graph_with_successors is not None:
                _g = region.graph_with_successors
            else:
                _g = region.graph
            head = region.head

        # special handling for jump table entries - do not allow crossing between cases
        if case_entry_to_switch_head:
            _g = self._remove_crossing_edges_between_cases(_g, case_entry_to_switch_head)

        inverted_graph, idoms = inverted_idoms(_g)

        wanted: set | None = None
        if targets is not None:
            wanted = set()
            for target in targets:
                wanted.add(target)
                wanted |= networkx.ancestors(_g, target)

        reaching_conditions = {}
        # recover the reaching condition for each node
        sorted_nodes = GraphUtils.quasi_topological_sort_nodes(_g)
        terminating_nodes = []
        for node in sorted_nodes:
            if wanted is not None and node not in wanted:
                continue
            # create special conditions for all nodes that are jump table entries
            if case_entry_to_switch_head and node.addr in case_entry_to_switch_head:
                jump_target_var = self.create_jump_target_var(case_entry_to_switch_head[node.addr])
                cond = jump_target_var == claripy.BVV(node.addr, self.arch.bits)
                reaching_conditions[node] = cond
                self.jump_table_conds[case_entry_to_switch_head[node.addr]].add(cond)
                continue

            preds = _g.predecessors(node)
            reaching_condition = None

            out_degree = _g.out_degree(node)
            if out_degree == 0:
                terminating_nodes.append(node)

            if node is head:
                # the head is always reachable
                reaching_condition = claripy.true()
            elif idoms is not None and _strictly_postdominates(idoms, node, head):
                # the node that post dominates the head is always reachable
                reaching_conditions[node] = claripy.true()
            else:
                for pred in preds:
                    edge = (pred, node)
                    pred_condition = reaching_conditions.get(pred, claripy.true())
                    edge_condition = edge_conditions.get(edge, claripy.true())

                    if reaching_condition is None:
                        reaching_condition = claripy.And(pred_condition, edge_condition)
                    else:
                        reaching_condition = claripy.Or(claripy.And(pred_condition, edge_condition), reaching_condition)

            if reaching_condition is not None:
                reaching_conditions[node] = (
                    self.simplify_condition_cached(reaching_condition) if simplify_conditions else reaching_condition
                )

        self.reaching_conditions = reaching_conditions
        self.edge_conditions = edge_conditions
        if not with_guarding_conditions:
            self.guarding_conditions = {}
            return

        # My hypothesis: for nodes where two paths come together *and* those that cannot be further structured into
        # another if-else construct (we take the short-cut by testing if the operator is an "Or" after running our
        # condition simplifiers previously), we are better off using their "guarding conditions" instead of their
        # reaching conditions for if-else. see my super long chatlog with rhelmot on 5/14/2021.
        guarding_conditions = {}
        for the_node in sorted_nodes:
            if _g.in_degree(the_node) != 2:
                continue
            # the graph slice from the region head to this node is the set of nodes that reach it; inverted_graph is
            # _g reversed (plus a dummy sink without in-edges), so a DFS on it from the_node collects exactly that set
            slice_nodes = dfs_preorder_nodes(inverted_graph, the_node)
            slice_set = set(slice_nodes)
            # successors of slice nodes outside the slice cannot reach the_node: these are the diverging paths. the
            # slice is visited in the order of a networkx subgraph view so the set below (and the Or built from it)
            # keeps its historical order
            nodes_do_not_reach_the_node = set()
            slice_iter = slice_set if 2 * len(slice_set) < len(_g) else (n for n in _g if n in slice_set)
            for node_ in slice_iter:
                if node_ is the_node:
                    continue
                for succ in _g.successors(node_):
                    if succ not in slice_set:
                        nodes_do_not_reach_the_node.add(succ)

            diverging_conditions = []

            for node_ in nodes_do_not_reach_the_node:
                preds_ = list(_g.predecessors(node_))
                for pred_ in preds_:
                    if pred_ in nodes_do_not_reach_the_node:
                        continue
                    # this predecessor is the diverging node!
                    edge_ = pred_, node_
                    edge_condition = edge_conditions.get(edge_, None)
                    if edge_condition is not None:
                        diverging_conditions.append(edge_condition)

            if diverging_conditions:
                # the negation of the union of diverging conditions is the guarding condition for this node
                cond = claripy.Or(*map(claripy.Not, diverging_conditions))  # pylint:disable=bad-builtin
                guarding_conditions[the_node] = cond

        self.guarding_conditions = guarding_conditions

    def remove_claripy_bool_asts(self, node):
        # Convert claripy Bool ASTs to AIL expressions

        if self._conversion_memo is not None:
            return self._remove_claripy_bool_asts(node)
        self._conversion_memo = {}
        try:
            return self._remove_claripy_bool_asts(node)
        finally:
            self._conversion_memo = None

    def _remove_claripy_bool_asts(self, node):
        if isinstance(node, SequenceNode):
            new_nodes = []
            for n in node.nodes:
                new_node = self._remove_claripy_bool_asts(n)
                new_nodes.append(new_node)
            return SequenceNode(node.addr, new_nodes)

        if isinstance(node, MultiNode):
            new_nodes = []
            for n in node.nodes:
                new_node = self._remove_claripy_bool_asts(n)
                new_nodes.append(new_node)
            return MultiNode(nodes=new_nodes)

        if isinstance(node, CodeNode):
            return CodeNode(
                self._remove_claripy_bool_asts(node.node),
                (None if node.reaching_condition is None else self.convert_claripy_bool_ast(node.reaching_condition)),
            )

        if isinstance(node, ConditionalBreakNode):
            return ConditionalBreakNode(
                node.addr,
                self.convert_claripy_bool_ast(node.condition),
                node.target,
            )

        if isinstance(node, ConditionNode):
            return ConditionNode(
                node.addr,
                (None if node.reaching_condition is None else self.convert_claripy_bool_ast(node.reaching_condition)),
                self.convert_claripy_bool_ast(node.condition),
                self._remove_claripy_bool_asts(node.true_node),
                self._remove_claripy_bool_asts(node.false_node),
            )

        if isinstance(node, CascadingConditionNode):
            cond_and_nodes = []
            for cond, child_node in node.condition_and_nodes:
                cond_and_nodes.append(
                    (
                        self.convert_claripy_bool_ast(cond),
                        self._remove_claripy_bool_asts(child_node),
                    )
                )
            else_node = None if node.else_node is None else self._remove_claripy_bool_asts(node.else_node)
            return CascadingConditionNode(
                node.addr,
                cond_and_nodes,
                else_node=else_node,
            )

        if isinstance(node, LoopNode):
            result = node.copy()
            result.condition = self.convert_claripy_bool_ast(node.condition) if node.condition is not None else None
            result.sequence_node = self._remove_claripy_bool_asts(node.sequence_node)
            return result

        if isinstance(node, SwitchCaseNode):
            return SwitchCaseNode(
                self.convert_claripy_bool_ast(node.switch_expr),
                OrderedDict((idx, self._remove_claripy_bool_asts(case_node)) for idx, case_node in node.cases.items()),
                self._remove_claripy_bool_asts(node.default_node),
                addr=node.addr,
            )

        if isinstance(node, IncompleteSwitchCaseNode):
            return IncompleteSwitchCaseNode(
                node.addr,
                self._remove_claripy_bool_asts(node.head),
                [self._remove_claripy_bool_asts(case) for case in node.cases],
            )

        return node

    @classmethod
    def get_last_statement(cls, block):
        """
        This is the buggy version of get_last_statements, because, you know, there can always be more than one last
        statement due to the existence of branching statements (like, If-then-else). All methods using
        get_last_statement() should switch to get_last_statements() and properly handle multiple last statements.
        """
        if type(block) is SequenceNode:
            if block.nodes:
                return cls.get_last_statement(block.nodes[-1])
            raise EmptyBlockNotice
        if type(block) is CodeNode:
            return cls.get_last_statement(block.node)
        if type(block) is ailment.Block:
            if not block.statements:
                raise EmptyBlockNotice
            return block.statements[-1]
        if type(block) is Block:
            raise NotImplementedError
        if type(block) is BlockNode:
            raise NotImplementedError
        if type(block) is MultiNode:
            # get the last node
            for the_block in reversed(block.nodes):
                try:
                    return cls.get_last_statement(the_block)
                except EmptyBlockNotice:
                    continue
            raise EmptyBlockNotice
        if type(block) is LoopNode:
            return cls.get_last_statement(block.sequence_node)
        if type(block) is ConditionalBreakNode:
            return None
        if type(block) is ConditionNode:
            s = None
            if block.true_node:
                try:
                    s = cls.get_last_statement(block.true_node)
                except EmptyBlockNotice:
                    s = None
            if s is None and block.false_node:
                s = cls.get_last_statement(block.false_node)
            return s
        if type(block) is CascadingConditionNode:
            s = None
            if block.else_node is not None:
                s = cls.get_last_statement(block.else_node)
            else:
                for _, node in reversed(block.condition_and_nodes):
                    s = cls.get_last_statement(node)
                    if s is not None:
                        break
            return s
        if type(block) is BreakNode:
            return None
        if type(block) is ContinueNode:
            return None
        if type(block) is SwitchCaseNode:
            return None
        if type(block) is IncompleteSwitchCaseNode:
            return None
        if isinstance(block, RegionOverlay):
            # normally this should not happen. however, we have test cases that trigger this case.
            return None

        raise NotImplementedError

    @classmethod
    def get_last_statements(
        cls, block
    ) -> list[ailment.Stmt.Statement | ConditionalBreakNode | BreakNode | ContinueNode | None]:
        if type(block) is SequenceNode:
            for last_node in reversed(block.nodes):
                try:
                    return cls.get_last_statements(last_node)
                except EmptyBlockNotice:
                    # the node is empty. try the next one
                    continue

            raise EmptyBlockNotice

        if type(block) is CodeNode:
            return cls.get_last_statements(block.node)
        if type(block) is ailment.Block:
            if not block.statements:
                raise EmptyBlockNotice
            return [block.statements[-1]]
        if type(block) is Block:
            raise NotImplementedError
        if type(block) is BlockNode:
            raise NotImplementedError
        if type(block) is MultiNode:
            # get the last node
            for the_block in reversed(block.nodes):
                try:
                    return cls.get_last_statements(the_block)
                except EmptyBlockNotice:
                    continue
            raise EmptyBlockNotice
        if type(block) is LoopNode:
            if block.sequence_node is None:
                raise EmptyBlockNotice
            return cls.get_last_statements(block.sequence_node)
        if type(block) is ConditionalBreakNode:
            return [block]
        if type(block) is ConditionNode:
            s = []
            if block.true_node:
                try:
                    last_stmts = cls.get_last_statements(block.true_node)
                    s.extend(last_stmts)
                except EmptyBlockNotice:
                    pass
            else:
                s.append(None)
            if block.false_node:
                last_stmts = cls.get_last_statements(block.false_node)
                s.extend(last_stmts)
            else:
                s.append(None)
            return s
        if type(block) is CascadingConditionNode:
            s = []
            if block.else_node is not None:
                try:
                    last_stmts = cls.get_last_statements(block.else_node)
                    s.extend(last_stmts)
                except EmptyBlockNotice:
                    pass
            else:
                s.append(None)
            for _, node in block.condition_and_nodes:
                last_stmts = cls.get_last_statements(node)
                s.extend(last_stmts)
            return s
        if type(block) is BreakNode:
            return [block]
        if type(block) is ContinueNode:
            return [block]
        if type(block) is SwitchCaseNode:
            s = []
            for case in block.cases.values():
                s.extend(cls.get_last_statements(case))
            if block.default_node is not None:
                s.extend(cls.get_last_statements(block.default_node))
            else:
                s.append(None)
            return s
        if type(block) is IncompleteSwitchCaseNode:
            s = []
            for case in block.cases:
                s.extend(cls.get_last_statements(case))
            return s
        if isinstance(block, RegionOverlay):
            # normally this should not happen. however, we have test cases that trigger this case.
            return []

        raise NotImplementedError

    #
    # Path predicate
    #

    EXC_COUNTER = 1000

    def _extract_predicate(self, src_block, dst_block, edge_type) -> claripy.ast.Bool:
        if edge_type == "exception":
            # TODO: THIS IS ABSOLUTELY A HACK. AT THIS MOMENT YOU SHOULD NOT ATTEMPT TO MAKE SENSE OF EXCEPTION EDGES.
            self.EXC_COUNTER += 1
            return self.claripy_ast_from_ail_condition(
                ailment.Expr.BinaryOp(
                    self.ail_manager.next_atom(),
                    ailment.Expr.BinaryOpKind.CmpEQ,
                    (
                        ailment.Expr.Register(self.ail_manager.next_atom(), self.EXC_COUNTER, 64),
                        ailment.Expr.Const(self.ail_manager.next_atom(), self.EXC_COUNTER, 64),
                    ),
                    False,
                ),
                ins_addr=dst_block.addr,
            )

        if type(src_block) is ConditionalBreakNode:
            # at this point ConditionalBreakNode stores a claripy AST
            bool_var = src_block.condition
            if src_block.target == dst_block.addr:
                return bool_var
            return claripy.Not(bool_var)

        if isinstance(src_block, RegionOverlay):
            return claripy.true()

        # sometimes the last statement is the conditional jump. sometimes it's the first statement of the block
        if isinstance(src_block, ailment.Block) and src_block.statements and is_head_controlled_loop_block(src_block):
            last_stmt = next(
                iter(stmt for stmt in src_block.statements[:-1] if isinstance(stmt, ailment.Stmt.ConditionalJump)), None
            )
            assert last_stmt is not None
        else:
            last_stmt = self.get_last_statement(src_block)

        if last_stmt is None:
            return claripy.true()
        if isinstance(last_stmt, ailment.Stmt.Jump):
            if isinstance(last_stmt.target, ailment.Expr.Const):
                return claripy.true()
            # indirect jump
            target_ast = self.claripy_ast_from_ail_condition(last_stmt.target, ins_addr=last_stmt.tags["ins_addr"])
            return target_ast == dst_block.addr
        if isinstance(last_stmt, ailment.Stmt.ConditionalJump):
            bool_var = self.claripy_ast_from_ail_condition(
                last_stmt.condition, must_bool=True, ins_addr=last_stmt.tags["ins_addr"]
            )
            assert isinstance(bool_var, claripy.ast.Bool)
            if isinstance(last_stmt.true_target, ailment.Expr.Const) and last_stmt.true_target.value == dst_block.addr:
                return bool_var
            return claripy.Not(bool_var)

        return claripy.true()

    #
    # Expression conversion
    #

    def _convert_extract(self, hi, lo, expr, tags):
        # ailment does not support Extract. We translate Extract(hi, lo, expr) to a
        # logical right shift by `lo` (dropping the low bits) followed by a Convert
        # that truncates to the extracted width.
        converted = self.convert_claripy_bool_ast(expr)
        if lo != 0:
            converted = ailment.Expr.BinaryOp(
                self.ail_manager.next_atom(),
                ailment.Expr.BinaryOpKind.Shr,
                (
                    converted,
                    ailment.Expr.Const(self.ail_manager.next_atom(), lo, expr.size(), **tags),
                ),
                False,
                **tags,
            )
        return ailment.Expr.Convert(
            self.ail_manager.next_atom(),
            expr.size(),
            hi - lo + 1,
            False,
            converted,
            **tags,
        )

    def convert_claripy_bool_ast(self, cond):
        """
        Convert recovered reaching conditions from claripy ASTs to ailment Expressions.

        Within one outermost conversion (or one remove_claripy_bool_asts() traversal) subtrees are memoized by claripy
        hash, so a shared subtree is converted once. The memo does not outlive the call: a leaf converts to whatever
        AIL expression _condition_mapping currently holds, and later translations may replace that entry with an
        equivalent expression of a different idx, which codegen types differently.

        Peephole rules are applied bottom-up as nodes are built: children are already optimized when their parent is
        converted, so only the new node needs checking, and the subtree is re-walked only when a rule rewrites it.
        """

        if not isinstance(cond, claripy.ast.Base):
            return cond
        if self._conversion_memo is not None:
            return self._convert_claripy_bool_ast(cond)
        self._conversion_memo = {}
        try:
            return self._convert_claripy_bool_ast(cond)
        finally:
            self._conversion_memo = None

    def _convert_claripy_bool_ast(self, cond):
        assert self._conversion_memo is not None
        key = cond.hash()
        r = self._conversion_memo.get(key)
        if r is None:
            r = self.convert_claripy_bool_ast_core(cond)
            optimized = peephole_optimize_expr_shallow(r, self._peephole_expr_optimizations)
            if optimized is not r:
                r = peephole_optimize_expr(optimized, self._peephole_expr_optimizations)
            self._conversion_memo[key] = r
        return r

    def convert_claripy_bool_ast_core(self, cond):
        if isinstance(cond, ailment.Expr.Expression):
            return cond

        if cond.op in {"BoolS", "BoolV"} and claripy.is_true(claripy.simplify(cond)):
            return ailment.Expr.Const(self.ail_manager.next_atom(), True, 1)
        if cond in self._condition_mapping:
            return self._condition_mapping[cond]
        if cond.op in {"BVS", "BoolS"} and cond.args[0] in self._condition_mapping:
            return self._condition_mapping[cond.args[0]]

        def _binary_op_reduce(op: BinaryOpKind, args, tags, signed=False):
            r = None
            for arg in args:
                if r is None:
                    r = self.convert_claripy_bool_ast(arg)
                else:
                    r = ailment.Expr.BinaryOp(
                        self.ail_manager.next_atom(),
                        op,
                        (r, self.convert_claripy_bool_ast(arg)),
                        signed,
                        **tags,
                    )
            return r

        def _unary_op_reduce(op: UnaryOpKind, arg, tags):
            r = self.convert_claripy_bool_ast(arg)
            # TODO: Keep track of tags
            return ailment.Expr.UnaryOp(self.ail_manager.next_atom(), op, r, **tags)

        def _cmp_reduce(op: BinaryOpKind, cond_, tags):
            # A bit test like `(base & 0b100) != 0` is canonicalized by clarirs into
            # `Extract(hi, lo, base) != 0`. Lowering that extract literally yields `(base >> lo) & mask`;
            # re-express the comparison against zero as the in-place mask `base & (mask << lo)` instead so
            # it reads like the original `base & C`. This is only valid because comparing to zero makes it
            # a boolean test (the shifted-down and in-place forms differ in value but not in truthiness).
            # `lo == 0` extracts already lower to a clean `base & mask` and are left alone.
            for ext, other in (cond_.args, cond_.args[::-1]):
                if (
                    ext.op == "Extract" and other.op == "BVV" and other.args[0] == 0 and ext.args[1] != 0  # lo
                ):
                    hi, lo, base = ext.args
                    mask = ((1 << (hi - lo + 1)) - 1) << lo
                    base_ail = self.convert_claripy_bool_ast(base)
                    masked = ailment.Expr.BinaryOp(
                        self.ail_manager.next_atom(),
                        ailment.Expr.BinaryOpKind.And,
                        (base_ail, ailment.Expr.Const(self.ail_manager.next_atom(), mask, base.size(), **tags)),
                        False,
                        **tags,
                    )
                    return ailment.Expr.BinaryOp(
                        self.ail_manager.next_atom(),
                        op,
                        (masked, ailment.Expr.Const(self.ail_manager.next_atom(), 0, base.size(), **tags)),
                        False,
                        **tags,
                    )
            return _binary_op_reduce(op, cond_.args, tags)

        def _not(cond_: claripy.ast.Bool, tags: dict[str, Any]) -> ailment.Expr.Expression:
            # claripy has no floating-point inequality
            if cond_.args[0].op == "fpEQ":
                return _binary_op_reduce(BinaryOpKind.CmpNEF, cond_.args[0].args, tags)
            return _unary_op_reduce(UnaryOpKind.Not, cond_.args[0], tags)

        _mapping = {
            "Not": _not,
            "fpEQ": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpEQF, cond_.args, tags),
            "fpLT": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLTF, cond_.args, tags),
            "fpLEQ": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLEF, cond_.args, tags),
            "fpGT": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGTF, cond_.args, tags),
            "fpGEQ": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGEF, cond_.args, tags),
            "fpNeg": lambda cond_, tags: _unary_op_reduce(UnaryOpKind.NegF, cond_.args[0], tags),
            "fpToIEEEBV": lambda cond_, tags: self.convert_claripy_bool_ast(cond_.args[0]),
            "bvToFP": lambda cond_, tags: self.convert_claripy_bool_ast(cond_.args[0]),
            "FPV": lambda cond_, tags: ailment.Expr.Const(
                self.ail_manager.next_atom(), cond_.args[0], cond_.size(), **tags
            ),
            "__neg__": lambda cond_, tags: _unary_op_reduce(UnaryOpKind.Neg, cond_.args[0], tags),
            "__invert__": lambda cond_, tags: _unary_op_reduce(UnaryOpKind.BitwiseNeg, cond_.args[0], tags),
            "And": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.LogicalAnd, cond_.args, tags),
            "Or": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.LogicalOr, cond_.args, tags),
            "__le__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLE, cond_.args, tags, signed=True),
            "SLE": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLE, cond_.args, tags, signed=True),
            "__lt__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLT, cond_.args, tags, signed=True),
            "SLT": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLT, cond_.args, tags, signed=True),
            "UGT": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGT, cond_.args, tags),
            "UGE": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGE, cond_.args, tags),
            "__gt__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGT, cond_.args, tags, signed=True),
            "__ge__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGE, cond_.args, tags, signed=True),
            "SGT": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGT, cond_.args, tags, signed=True),
            "SGE": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpGE, cond_.args, tags, signed=True),
            "ULT": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLT, cond_.args, tags),
            "ULE": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.CmpLE, cond_.args, tags),
            "__eq__": lambda cond_, tags: _cmp_reduce(BinaryOpKind.CmpEQ, cond_, tags),
            "__ne__": lambda cond_, tags: _cmp_reduce(BinaryOpKind.CmpNE, cond_, tags),
            "__add__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Add, cond_.args, tags, signed=False),
            "__sub__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Sub, cond_.args, tags),
            "__mul__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Mul, cond_.args, tags),
            "__xor__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Xor, cond_.args, tags),
            "__or__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Or, cond_.args, tags, signed=False),
            "__and__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.And, cond_.args, tags),
            "__lshift__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Shl, cond_.args, tags),
            "__rshift__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Sar, cond_.args, tags),
            "__floordiv__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Div, cond_.args, tags),
            "__mod__": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Mod, cond_.args, tags),
            "SDiv": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Div, cond_.args, tags, signed=True),
            "SMod": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Mod, cond_.args, tags, signed=True),
            "LShR": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Shr, cond_.args, tags),
            "BVV": lambda cond_, tags: ailment.Expr.Const(
                self.ail_manager.next_atom(), cond_.args[0], cond_.size(), **tags
            ),
            "BoolV": lambda cond_, tags: (
                ailment.Expr.Const(self.ail_manager.next_atom(), True, 1, **tags)
                if cond_.args[0] is True
                else ailment.Expr.Const(self.ail_manager.next_atom(), False, 1, **tags)
            ),
            "Extract": lambda cond_, tags: self._convert_extract(*cond_.args, tags),
            "ZeroExt": lambda cond_, tags: _binary_op_reduce(
                BinaryOpKind.Concat, [claripy.BVV(0, cond_.args[0]), cond_.args[1]], tags
            ),
            "Concat": lambda cond_, tags: _binary_op_reduce(BinaryOpKind.Concat, cond_.args, tags),
        }

        if cond.op in _mapping:
            if cond in self._ast2annotations:
                cond_tags = self._ast2annotations[cond]
            elif not isinstance(cond, claripy.ast.FP) and claripy.Not(cond) in self._ast2annotations:
                cond_tags = self._ast2annotations[claripy.Not(cond)]
            else:
                cond_tags = {}
            return _mapping[cond.op](cond, cond_tags)
        raise NotImplementedError(
            f"Condition variable {cond} has an unsupported operator {cond.op}. Consider implementing."
        )

    def claripy_ast_from_ail_condition(
        self, condition, *, nobool: bool = False, must_bool: bool = False, ins_addr: int = 0
    ) -> claripy.ast.Bool | claripy.ast.Bits:
        """
        Translate an AIL condition into a claripy AST, interning the leaves into _condition_mapping and the operator
        tags into _ast2annotations for convert_claripy_bool_ast().

        Outermost translations are cached for the life of this processor. A translation only depends on the condition
        (AIL equality is structural and idx-aware), the flags, ins_addr and the variables its leaves resolve to, so a
        hit requires the leaves to still resolve to the same variables, and a translation that minted new AIL atoms is
        never cached. On a hit the mapping and annotation entries the original translation wrote are written again.
        """
        if self._ail2claripy_depth or isinstance(condition, (claripy.ast.Bits, claripy.ast.Bool)):  # pylint:disable=isinstance-second-argument-not-valid-type
            return self._claripy_ast_from_ail_condition(
                condition, nobool=nobool, must_bool=must_bool, ins_addr=ins_addr
            )

        key = (condition, nobool, must_bool, ins_addr)
        entry = self._ail2claripy_cache.get(key)
        # AIL equality ignores tags; the annotations carry them, so equal tags are part of the hit condition
        if (
            entry is not None
            and entry.condition.tags == condition.tags
            and (
                not entry.leaf_variables
                or all(
                    variable_map_of(self.ail_manager).variable(leaf) is variable
                    for leaf, variable in entry.leaf_variables
                )
            )
        ):
            self.ail2claripy_cache_hits += 1
            self._condition_mapping.update(entry.condition_mapping)
            self._ast2annotations.update(entry.ast2annotations)
            return entry.result

        self.ail2claripy_cache_misses += 1
        result, condition_mapping, ast2annotations, leaf_variables, minted_atoms = self._translate_recording(
            condition, nobool, must_bool, ins_addr
        )
        if not minted_atoms:
            self._ail2claripy_cache[key] = _CachedTranslation(
                condition, result, condition_mapping, ast2annotations, leaf_variables
            )
        return result

    def _translate_recording(
        self, condition, nobool: bool, must_bool: bool, ins_addr: int
    ) -> tuple[claripy.ast.Bool | claripy.ast.Bits, dict, dict, list[tuple[Any, SimVariable | None]], bool]:
        """
        Run one outermost translation with the mapping and annotation dicts swapped out, so the entries it writes and
        the variables its leaves resolve to can be recorded; the entries are merged back afterwards (also when the
        translation raises).
        """
        condition_mapping, ast2annotations = self._condition_mapping, self._ast2annotations
        self._condition_mapping, self._ast2annotations = {}, {}
        leaf_variables: list[tuple[Any, SimVariable | None]] = []
        self._ail2claripy_leaf_variables = leaf_variables
        atom_ctr = self.ail_manager.atom_ctr
        self._ail2claripy_depth = 1
        try:
            result = self._claripy_ast_from_ail_condition(
                condition, nobool=nobool, must_bool=must_bool, ins_addr=ins_addr
            )
        finally:
            self._ail2claripy_depth = 0
            self._ail2claripy_leaf_variables = None
            new_condition_mapping, new_ast2annotations = self._condition_mapping, self._ast2annotations
            self._condition_mapping, self._ast2annotations = condition_mapping, ast2annotations
            condition_mapping.update(new_condition_mapping)
            ast2annotations.update(new_ast2annotations)
        return (
            result,
            new_condition_mapping,
            new_ast2annotations,
            leaf_variables,
            self.ail_manager.atom_ctr != atom_ctr,
        )

    def _claripy_ast_from_ail_condition(
        self, condition, *, nobool: bool = False, must_bool: bool = False, ins_addr: int = 0
    ) -> claripy.ast.Bool | claripy.ast.Bits:
        # Unpack a condition all the way to the leaves
        if isinstance(condition, (claripy.ast.Bits, claripy.ast.Bool)):  # pylint:disable=isinstance-second-argument-not-valid-type
            return condition

        if isinstance(
            condition,
            (ailment.Expr.VEXCCallExpression, ailment.Expr.BasePointerOffset, ailment.Expr.ITE, StringLiteral),
        ):
            return _dummy_bvs(condition, self._condition_mapping, must_bool=must_bool)
        if isinstance(condition, (ailment.Expr.Call, ailment.Expr.FunctionLikeMacro)):
            return _dummy_bvs(
                condition,
                self._condition_mapping,
                name_suffix=hex(condition.tags.get("ins_addr", 0)),
                must_bool=must_bool,
            )
        if isinstance(condition, (ailment.Expr.Load, ailment.Expr.Register, ailment.Expr.VirtualVariable)):
            if isinstance(condition, ailment.Expr.VirtualVariable):
                # SSA: the same vvar holds the same value at every instruction
                ins_addr = 0
            # does it have a variable associated?
            condition_var = variable_map_of(self.ail_manager).variable(condition)
            if self._ail2claripy_leaf_variables is not None:
                self._ail2claripy_leaf_variables.append((condition, condition_var))
            if condition_var is not None:
                if condition.bits == 1:
                    var = claripy.BoolS(
                        f"ailexpr_{condition!r}-{condition_var.ident}-{ins_addr:x}",
                        explicit_name=True,
                    )
                else:
                    var = claripy.BVS(
                        f"ailexpr_{condition!r}-{condition_var.ident}-{ins_addr:x}",
                        condition.bits,
                        explicit_name=True,
                    )
            else:
                if condition.bits == 1:
                    var = claripy.BoolS(f"ailexpr_{condition!r}-{condition.idx}-{ins_addr:x}", explicit_name=True)
                else:
                    var = claripy.BVS(
                        f"ailexpr_{condition!r}-{condition.idx}-{ins_addr:x}", condition.bits, explicit_name=True
                    )
            self._condition_mapping[var.args[0]] = condition
            return var
        if isinstance(condition, ailment.expression.Extract):
            var_ = self.claripy_ast_from_ail_condition(condition.base, ins_addr=ins_addr)
            offset_expr = (
                self.claripy_ast_from_ail_condition(condition.offset, ins_addr=ins_addr).args[0]
                if not isinstance(condition.offset, ailment.expression.Const)
                else condition.offset.value
            )
            var = claripy.BVS(
                f"ailexpr_Extract({condition.bits}, {condition.endness}, {offset_expr}, {var_.hash()})",
                condition.bits,
                explicit_name=True,
            )
            self._condition_mapping[var.args[0]] = condition
            return var
        if isinstance(condition, ailment.expression.Insert):
            var_ = self.claripy_ast_from_ail_condition(condition.base, ins_addr=ins_addr)
            value = self.claripy_ast_from_ail_condition(condition.value, ins_addr=ins_addr)
            offset_expr = (
                self.claripy_ast_from_ail_condition(condition.offset, ins_addr=ins_addr).args[0]
                if not isinstance(condition.offset, ailment.expression.Const)
                else condition.offset.value
            )
            var = claripy.BVS(
                f"ailexpr_Insert({offset_expr}, {value.hash()}, {var_.hash()})", condition.bits, explicit_name=True
            )
            self._condition_mapping[var.args[0]] = condition
            return var
        if isinstance(condition, ailment.Expr.Convert):
            # convert is special. if it generates a 1-bit variable, it should be treated as a BoolS
            if condition.to_bits == 1 and not nobool:
                var_ = self.claripy_ast_from_ail_condition(condition.operands[0], ins_addr=ins_addr)
                name = f"ailcond_Conv({condition.from_bits}->{condition.to_bits}, {var_.hash()})"
                var = claripy.BoolS(name, explicit_name=True)
            else:
                var_ = self.claripy_ast_from_ail_condition(condition.operands[0], ins_addr=ins_addr)
                name = f"ailexpr_Conv({condition.from_bits}->{condition.to_bits}, {var_.hash()})"
                var = claripy.BVS(name, condition.to_bits, explicit_name=True)
            self._condition_mapping[var.args[0]] = condition
            return var
        if isinstance(condition, ailment.Expr.Const):
            val = condition.value
            if isinstance(val, float):
                # represent FP constants by their bit pattern
                if condition.bits == 64:
                    val = struct.unpack("<Q", struct.pack("<d", val))[0]
                elif condition.bits == 32:
                    val = struct.unpack("<I", struct.pack("<f", val))[0]
                else:
                    raise TypeError("BVV value must be a int, bytes, or str")
            var = claripy.BVV(val, condition.bits)
            if condition.idx is not None:
                # we do not want to lose track of this constant when it has idx
                var = var.annotate(AILExprIdAnnotation(is_float=isinstance(condition.value, float)))
                self._condition_mapping[var] = condition
            if isinstance(var, claripy.ast.Bits) and var.size() == 1:
                var = claripy.true() if var.concrete_value == 1 else claripy.false()
            return var
        if isinstance(condition, ailment.Expr.Tmp):
            l.warning("Left-over ailment.Tmp variable %s.", condition)
            if condition.bits == 1:
                var = claripy.BoolS(f"ailtmp_{condition.tmp_idx}", explicit_name=True)
            else:
                var = claripy.BVS(f"ailtmp_{condition.tmp_idx}", condition.bits, explicit_name=True)
            self._condition_mapping[var.args[0]] = condition
            return var
        if isinstance(condition, ailment.Expr.MultiStatementExpression):
            # just cache it
            if condition.bits == 1:
                var = claripy.BoolS(f"mstmtexpr_{hash(condition)}", explicit_name=True)
            else:
                var = claripy.BVS(f"mstmtexpr_{hash(condition)}", condition.bits, explicit_name=True)
            self._condition_mapping[var.args[0]] = condition
            return var

        if not isinstance(
            condition,
            (ailment.Expr.Op, ailment.Expr.Call, ailment.Expr.DirtyExpression, ailment.Expr.VEXCCallExpression),
        ):
            # an atom without an operator (a struct or string literal, a call): keep it opaque
            if condition.bits == 1:
                var = claripy.BoolS(f"ailexpr_opaque_{hash(condition)}", explicit_name=True)
            else:
                var = claripy.BVS(f"ailexpr_opaque_{hash(condition)}", condition.bits, explicit_name=True)
            self._condition_mapping[var.args[0]] = condition
            return var
        lambda_expr = None
        if isinstance(condition, ailment.Expr.BinaryOp):
            if condition.signed:
                # signed operations have their own handlers where signedness changes the semantics
                lambda_expr = _ail2claripy_signed_op_mapping.get(condition.op)
            if lambda_expr is None:
                lambda_expr = _ail2claripy_op_mapping.get(condition.op)
        elif isinstance(condition, ailment.Expr.UnaryOp):
            lambda_expr = _ail2claripy_op_mapping.get(condition.op)
        if lambda_expr is None:
            # fall back to the catch-all option
            if isinstance(condition, (ailment.Expr.UnaryOp, ailment.Expr.BinaryOp)):
                l.debug(
                    "Unsupported AIL expression operation %s. Fall back to the default catch-all dummy option. "
                    "Consider implementing.",
                    condition.op,
                )
            lambda_expr = _ail2claripy_dummy
        try:
            r = lambda_expr(
                condition, self.claripy_ast_from_ail_condition, self._condition_mapping, ins_addr, self.ail_manager
            )
        except ZeroDivisionError:
            # a constant division by zero: keep the expression opaque
            r = NotImplemented

        if isinstance(r, claripy.ast.Bool) and nobool:
            r = claripy.BVS(f"ailexpr_from_bool_{r!r}", 1, explicit_name=True)
            self._condition_mapping[r.args[0]] = condition

        if r is NotImplemented:
            if condition.bits == 1 and not nobool:
                r = claripy.BoolS(f"ailexpr_{condition!r}", explicit_name=True)
            else:
                r = claripy.BVS(f"ailexpr_{condition!r}", condition.bits, explicit_name=True)
            self._condition_mapping[r.args[0]] = condition
        # don't lose tags
        tags = condition.tags
        self._ast2annotations[r] = tags
        if r.op == "fpToIEEEBV":
            # the bit pattern of a floating-point value: the tags are those of the value
            self._ast2annotations[r.args[0]] = tags

        if isinstance(r, claripy.ast.BV) and r.size() == 1 and must_bool:
            # convert to a BoolS
            if r.op == "BVV":
                r = claripy.false() if r.args[0] == 0 else claripy.true()
            else:
                # r.op == "BVS"
                r = claripy.BoolS(f"bool_from_bv1_{r.args[0]}", explicit_name=True)
                self._condition_mapping[r.args[0]] = condition
        return r

    #
    # Expression simplification
    #

    def simplify_condition_cached(self, cond: claripy.ast.Bool) -> claripy.ast.Bool:
        """
        simplify_condition() memoized on this processor; the result only depends on the AST.
        """
        key = cond.hash()
        simplified = self._simplified_conditions.get(key)
        if simplified is None:
            simplified = self.simplify_condition(cond)
            self._simplified_conditions[key] = simplified
        return simplified

    @staticmethod
    def simplify_condition(cond, depth_limit=8, variables_limit=8):
        if cond.depth > depth_limit or len(cond.variables) > variables_limit:
            return cond
        return claripy.minimize_boolean(cond)

    @staticmethod
    def _fold_double_negations(cond):
        # !(!A) ==> A
        # !((!A) && (!B)) ==> A || B
        # !((!A) && B) ==> A || !B
        # !(A || B) ==> (!A && !B)

        if cond.op != "Not":
            return None
        if cond.args[0].op == "Not":
            return cond.args[0]

        if cond.args[0].op == "And" and len(cond.args[0].args) == 2:
            and_0, and_1 = cond.args[0].args
            if and_0.op == "Not" and and_1.op == "Not":
                return claripy.Or(and_0.args[0], and_1.args[0])

            if and_0.op == "Not":  # and_1.op != "Not"
                return claripy.Or(and_0.args[0], ConditionProcessor.simplify_condition(claripy.Not(and_1)))

        if cond.args[0].op == "Or" and len(cond.args[0].args) == 2:
            or_0, or_1 = cond.args[0].args
            return claripy.And(
                ConditionProcessor.simplify_condition(claripy.Not(or_0)),
                ConditionProcessor.simplify_condition(claripy.Not(or_1)),
            )

        return None

    @staticmethod
    def _extract_common_subexpressions(cond):
        def _expr_inside_collection(expr_, coll_) -> bool:
            return any(expr_ is ex_ for ex_ in coll_)

        # (A && B) || (A && C) => A && (B || C)
        if cond.op == "And":
            args = [ConditionProcessor._extract_common_subexpressions(arg) for arg in cond.args]
            if all(arg is None for arg in args):
                return None
            return claripy.And(*((arg if arg is not None else ori_arg) for arg, ori_arg in zip(args, cond.args)))

        if cond.op == "Or":
            args = [ConditionProcessor._extract_common_subexpressions(arg) for arg in cond.args]
            args = [(arg if arg is not None else ori_arg) for arg, ori_arg in zip(args, cond.args)]

            expr_ctrs = defaultdict(int)
            for arg in args:
                if arg.op == "And":
                    for subexpr in arg.args:
                        expr_ctrs[subexpr] += 1
                else:
                    expr_ctrs[arg] += 1

            common_exprs = []
            for expr, ctr in expr_ctrs.items():
                if ctr == len(args):
                    # found a common one
                    common_exprs.append(expr)

            if not common_exprs:
                return claripy.Or(*args)

            new_args = []
            for arg in args:
                if arg.op == "And":
                    new_subexprs = [
                        subexpr for subexpr in arg.args if not _expr_inside_collection(subexpr, common_exprs)
                    ]
                    new_args.append(claripy.And(*new_subexprs))
                elif arg in common_exprs:
                    continue
                else:
                    raise AngrRuntimeError("Unexpected behavior - you should never reach here")

            return claripy.And(*common_exprs, claripy.Or(*new_args))

        return None

    @staticmethod
    def _extract_terms(ast: claripy.ast.Bool) -> Generator[claripy.ast.Bool]:
        if ast.op in ("And", "Or"):
            for arg in ast.args:
                yield from ConditionProcessor._extract_terms(arg)
        elif ast.op == "Not":
            yield from ConditionProcessor._extract_terms(ast.args[0])
        else:
            yield ast

    @staticmethod
    def _replace_term_in_ast(
        ast: claripy.ast.Bool,
        r0: claripy.ast.Bool,
        r0_with: claripy.ast.Bool,
        r1: claripy.ast.Bool,
        r1_with: claripy.ast.Bool,
    ) -> claripy.ast.Bool:
        if ast.op == "And":
            return claripy.And(
                *(ConditionProcessor._replace_term_in_ast(arg, r0, r0_with, r1, r1_with) for arg in ast.args)
            )
        if ast.op == "Or":
            return claripy.Or(
                *(ConditionProcessor._replace_term_in_ast(arg, r0, r0_with, r1, r1_with) for arg in ast.args)
            )
        if ast.op == "Not":
            return claripy.Not(ConditionProcessor._replace_term_in_ast(ast.args[0], r0, r0_with, r1, r1_with))
        if ast is r0:
            return r0_with
        if ast is r1:
            return r1_with
        return ast

    #
    # Graph processing
    #

    @staticmethod
    def _remove_crossing_edges_between_cases(
        graph: networkx.DiGraph, case_entry_to_switch_head: dict[int, int]
    ) -> networkx.DiGraph:
        starting_nodes = {node for node in graph if node.addr in case_entry_to_switch_head}
        if not starting_nodes:
            return graph

        traversed_nodes = set()
        edges_to_remove = set()
        for starting_node in starting_nodes:
            queue = [starting_node]
            while queue:
                src = queue.pop(0)
                traversed_nodes.add(src)
                successors = graph.successors(src)
                for succ in successors:
                    if succ in traversed_nodes:
                        # we should not traverse this node twice
                        if graph.out_degree(succ) > 0:
                            edges_to_remove.add((src, succ))
                        continue
                    if succ in starting_nodes:
                        # we do not want any jump from one node to a starting node
                        edges_to_remove.add((src, succ))
                        continue
                    traversed_nodes.add(src)
                    queue.append(succ)

        if not edges_to_remove:
            return graph

        # make a copy before modifying the graph
        graph = networkx.DiGraph(graph)
        graph.remove_edges_from(edges_to_remove)
        return graph

    #
    # Utils
    #

    def create_jump_target_var(self, jumptable_head_addr: int):
        return claripy.BVS(f"jump_table_{jumptable_head_addr:x}", self.arch.bits, explicit_name=True)
