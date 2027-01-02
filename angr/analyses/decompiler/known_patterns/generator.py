"""PatternGenerator: build a KnownPattern from a decompilation text selection.

This is the inverse of :class:`KnownPatternFinder`. Given a range of the
generated C source (``Decompiler.codegen``) and a target call, it resolves the
selection back to AIL statements/expressions and emits the corresponding DSL
pattern:

- an expression selection (a sub-expression of one statement) becomes a
  :class:`~.dsl.PatternExpr` tree;
- a straight-line statement selection (statements of one basic block)
  becomes a :class:`~.dsl.PStmtSeq`;
- a selection spanning several basic blocks becomes a
  :class:`~.dsl.PGraphPat` (requires the finder's ``ail_graph`` for the block/edge structure).

Text offsets are resolved through the codegen position maps
(``map_pos_to_node`` / ``ailexpr2cnode`` / ``cnode2ailexpr``); the rendered AIL
objects are ``.likes()``-equal to the finder's graph objects, so a generated
pattern re-matches via ``KnownPatternFinder`` on the same ``ail_graph`` (the
round-trip is the acceptance test).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING

from angr.ailment.expression import (
    BinaryOp,
    Call,
    Const,
    Convert,
    Expression,
    Load,
    Phi,
    Reinterpret,
    Symbol,
    UnaryOp,
    VirtualVariable,
)
from angr.ailment.statement import (
    Assignment,
    ConditionalJump,
    Jump,
    Label,
    Return,
    SideEffectStatement,
    Statement,
    Store,
)
from angr.knowledge_plugins.cfg.memory_data import MemoryDataSort

from .dsl import (
    PAny,
    PAnyStmt,
    PAssign,
    PatternExpr,
    PatternStmt,
    PBinOp,
    PBlockPat,
    PCall,
    PCallStmt,
    PCondJump,
    PConst,
    PGraphPat,
    PLoad,
    PPhi,
    PReturn,
    PStmtSeq,
    PStore,
    PUnaryOp,
    PVVar,
)
from .finder import _iter_expr_children, _iter_stmt_subexprs, _stmt_defs, _stmt_uses
from .pattern import KnownPattern, PatternParam
from .symbols import symbol_name_at

if TYPE_CHECKING:
    import networkx

    from angr.ailment import Block

    from .pattern import TypeRef


def stmt_ins_addrs(stmt: Statement) -> set[int]:
    """The instruction addresses a statement and its subexpressions carry."""
    addrs: set[int] = set()
    ins = stmt.tags.get("ins_addr")
    if ins is not None:
        addrs.add(ins)
    for _, expr in _iter_stmt_subexprs(stmt):
        ins = expr.tags.get("ins_addr") if expr.tags else None
        if ins is not None:
            addrs.add(ins)
    return addrs


class PatternGenerationError(Exception):
    """Raised when a selection cannot be turned into a KnownPattern (ambiguous,
    unsupported, or inconsistent with the given arguments)."""


Span = "tuple[int, int]"


def _slug(call_name: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in call_name).strip("_").lower()


class PatternGenerator:
    """Generate a :class:`KnownPattern` from a text selection in
    ``codegen.text``.

    :param codegen:   the ``Decompiler.codegen`` (a ``CStructuredCodeGenerator``).
    :param ail_graph: the graph the generated pattern will be matched against
                      (``Decompiler.ail_graph``). Required for multi-block
                      (control-flow-spanning) selections; optional otherwise.
    """

    def __init__(self, codegen, ail_graph: networkx.DiGraph | None = None):
        self.codegen = codegen
        self.ail_graph = ail_graph
        self._wildcards = 0
        self.text: str = codegen.text
        # id(cnode) -> (min_start, max_end) merged over its text chunks
        self._cnode_span: dict[int, tuple[int, int]] = {}
        for start, elem in codegen.map_pos_to_node.items():
            key = id(elem.obj)
            end = start + elem.length
            if key in self._cnode_span:
                s0, e0 = self._cnode_span[key]
                self._cnode_span[key] = (min(s0, start), max(e0, end))
            else:
                self._cnode_span[key] = (start, end)

    #
    # public helpers
    #

    def vvar_id_at(self, offset: int) -> int | None:
        """The AIL vvar id of the variable rendered at ``offset``, or None."""
        elem = self.codegen.map_pos_to_node.get_element(offset)
        if elem is None:
            return None
        return getattr(elem.obj, "vvar_id", None)

    def offset_of(self, needle: str, start: int = 0) -> int:
        """Convenience: the offset of ``needle`` in the rendered text."""
        return self.text.index(needle, start)

    #
    # span helpers
    #

    def _cnode_of(self, node: Expression) -> object | None:
        cnodes = self.codegen.ailexpr2cnode
        return cnodes.get((node, True, False)) or cnodes.get((node, True, True))

    def _node_span(self, node: Expression, memo: dict[int, tuple[int, int] | None]) -> tuple[int, int] | None:
        """The text extent of an AIL expression node = union of its own wrapper
        span and all descendants' spans (bottom-up; handles synthesized nodes
        that have no direct wrapper)."""
        key = id(node)
        if key in memo:
            return memo[key]
        memo[key] = None  # guard against cycles
        spans: list[tuple[int, int]] = []
        cnode = self._cnode_of(node)
        if cnode is not None and id(cnode) in self._cnode_span:
            spans.append(self._cnode_span[id(cnode)])
        for _, child in _iter_expr_children(node):
            cs = self._node_span(child, memo)
            if cs is not None:
                spans.append(cs)
        result = (min(s for s, _ in spans), max(e for _, e in spans)) if spans else None
        memo[key] = result
        return result

    def _stmt_span(self, stmt: Statement, memo: dict[int, tuple[int, int] | None]) -> tuple[int, int] | None:
        spans = []
        for _, root in _iter_stmt_subexprs(stmt):
            cs = self._node_span(root, memo)
            if cs is not None:
                spans.append(cs)
        return (min(s for s, _ in spans), max(e for _, e in spans)) if spans else None

    #
    # generation entry point
    #

    def generate(
        self,
        start_offset: int,
        end_offset: int,
        call_name: str,
        arg_offsets: Sequence[int],
        *,
        name: str | None = None,
        display_name: str | None = None,
        returnty: TypeRef | None = None,
        param_types: Sequence[TypeRef | None] | None = None,
        const_arg_offsets: Sequence[int] = (),
        arches: tuple[str, ...] | None = None,
        platforms: tuple[str, ...] | None = None,
        binary_guard=None,
        default_enabled: bool = False,
    ) -> KnownPattern:
        if start_offset >= end_offset:
            raise PatternGenerationError("empty selection")

        # resolve the ordered argument vvars from their offsets
        arg_varids: list[int] = []
        for off in arg_offsets:
            vid = self.vvar_id_at(off)
            if vid is None:
                raise PatternGenerationError(f"offset {off} does not point at a variable")
            arg_varids.append(vid)
        if len(set(arg_varids)) != len(arg_varids):
            raise PatternGenerationError("duplicate argument variables in arg_offsets")

        const_promote = {id(c) for c in self._consts_at(const_arg_offsets)}

        # classify: how many graph basic blocks does the selection touch?
        n_blocks = 0
        if self.ail_graph is not None:
            n_blocks = len(self._blocks_for_ins(self._selected_ins_addrs(start_offset, end_offset)))
        if n_blocks >= 2:
            return self._generate_graph(
                start_offset,
                end_offset,
                call_name,
                arg_varids,
                const_promote,
                name,
                display_name,
                returnty,
                param_types,
                arches,
                platforms,
                binary_guard,
                default_enabled,
            )

        rendered_stmts = self._rendered_statements()
        memo: dict[int, tuple[int, int] | None] = {}

        # patternable statements (Assignment/Store) fully inside the selection.
        # Return / side-effect statements are not patternable: a selection that
        # lands on a return's expression is treated as an expression selection.
        selected_stmts = []
        for s in rendered_stmts:
            if not isinstance(s, (Assignment, Store)):
                continue
            sp = self._stmt_span(s, memo)
            if sp is not None and start_offset <= sp[0] and sp[1] <= end_offset:  # pylint:disable=unsubscriptable-object
                selected_stmts.append(s)

        if selected_stmts:
            return self._generate_stmt_seq(
                selected_stmts,
                call_name,
                arg_varids,
                const_promote,
                name,
                display_name,
                returnty,
                param_types,
                arches,
                platforms,
                binary_guard,
                default_enabled,
            )

        # otherwise: a sub-expression selection
        return self._generate_expr(
            start_offset,
            end_offset,
            memo,
            call_name,
            arg_varids,
            const_promote,
            name,
            display_name,
            returnty,
            param_types,
            arches,
            platforms,
            binary_guard,
            default_enabled,
        )

    #
    # rendered-object access
    #

    def _rendered_statements(self) -> list[Statement]:
        seen: dict[int, Statement] = {}
        for ail in self.codegen.cnode2ailexpr.values():
            if isinstance(ail, Statement) and id(ail) not in seen:
                seen[id(ail)] = ail
        return list(seen.values())

    def _rendered_expressions(self) -> list[Expression]:
        seen: dict[int, Expression] = {}
        for ail in self.codegen.cnode2ailexpr.values():
            if isinstance(ail, Expression) and id(ail) not in seen:
                seen[id(ail)] = ail
        return list(seen.values())

    def _consts_at(self, offsets: Sequence[int]) -> list[Const]:
        out = []
        for off in offsets:
            elem = self.codegen.map_pos_to_node.get_element(off)
            ail = self.codegen.cnode2ailexpr.get(elem.obj) if elem is not None else None
            if not isinstance(ail, Const):
                raise PatternGenerationError(f"offset {off} does not point at a constant")
            out.append(ail)
        return out

    #
    # AIL -> DSL recursion
    #

    def _gen_expr(
        self, expr: Expression, capture_of: dict[int, str], const_promote: set[int], *, fuzzy: bool = False
    ) -> PatternExpr:
        """The pattern of ``expr``. In fuzzy mode a variable the selection does not
        capture and a constant that points at a string are wildcards: neither is part
        of what makes the selection an idiom."""
        if isinstance(expr, (Convert, Reinterpret)):
            # mirror the matcher, which skips conversions by default
            return self._gen_expr(expr.operand, capture_of, const_promote, fuzzy=fuzzy)
        if isinstance(expr, VirtualVariable):
            nm = capture_of.get(expr.varid)
            if fuzzy and nm is None:
                return PAny()
            return PVVar(name=nm)
        if isinstance(expr, Const):
            if id(expr) in const_promote:
                return PConst(name=self._extra_name_of(expr))
            if fuzzy and self._is_string_pointer(expr):
                # named, so that the outliner can hand each occurrence's own string to the call
                self._wildcards += 1
                return PAny(name=f"_s{self._wildcards}")
            symbol = self._symbol_of(expr)
            if symbol is not None:
                # the portable spelling: the same global lives elsewhere in every other build
                return PConst(symbol=symbol)
            return PConst(value=expr.value)
        if isinstance(expr, Load):
            return PLoad(addr=self._gen_expr(expr.addr, capture_of, const_promote, fuzzy=fuzzy), size=expr.size)
        if isinstance(expr, BinaryOp):
            return PBinOp(
                expr.op,
                (
                    self._gen_expr(expr.operands[0], capture_of, const_promote, fuzzy=fuzzy),
                    self._gen_expr(expr.operands[1], capture_of, const_promote, fuzzy=fuzzy),
                ),
                signed=expr.signed,
            )
        if isinstance(expr, UnaryOp):
            return PUnaryOp(expr.op, self._gen_expr(expr.operand, capture_of, const_promote, fuzzy=fuzzy))
        if isinstance(expr, Call):
            call = self._gen_call(expr, capture_of, const_promote, fuzzy=fuzzy)
            return call if call is not None else PAny()
        if isinstance(expr, Phi):
            return PPhi()
        return PAny()

    def _gen_call(
        self, call: Call, capture_of: dict[int, str], const_promote: set[int], *, fuzzy: bool = False
    ) -> PCall | None:
        """The PCall of ``call``, or None when the callee has no name to match by."""
        names = self._callee_names(call)
        if not names:
            return None
        args = tuple(self._gen_expr(a, capture_of, const_promote, fuzzy=fuzzy) for a in (call.args or ()))
        return PCall(names, args=args)

    def _callee_names(self, call: Call) -> frozenset[str]:
        target = call.target
        if isinstance(target, Symbol):
            return frozenset((target.name,))
        if not isinstance(target, Const) or not isinstance(target.value, int):
            return frozenset()
        functions = self.codegen.kb.functions
        if not functions.contains_addr(target.value):
            return frozenset()
        func = functions.get_by_addr(target.value)
        names = {n for n in (func.name, func.demangled_name) if n}
        return frozenset(names)

    def _symbol_of(self, const: Const) -> str | None:
        if not isinstance(const.value, int):
            return None
        return symbol_name_at(self.codegen.project.loader, const.value)

    def _is_string_pointer(self, const: Const) -> bool:
        cfg = self.codegen._cfg
        if cfg is None or not isinstance(const.value, int):
            return False
        md = cfg.memory_data.get(const.value)
        return md is not None and md.sort == MemoryDataSort.String

    def _gen_stmt(
        self, stmt: Statement, capture_of: dict[int, str], const_promote: set[int], *, fuzzy: bool = False
    ) -> PatternStmt:
        if isinstance(stmt, Assignment):
            if isinstance(stmt.src, Call):
                call = self._gen_call(stmt.src, capture_of, const_promote, fuzzy=fuzzy)
                if call is None:
                    raise PatternGenerationError("a call with no named callee has no pattern")
                return PCallStmt(call, dst=self._gen_expr(stmt.dst, capture_of, const_promote, fuzzy=fuzzy))
            return PAssign(
                self._gen_expr(stmt.dst, capture_of, const_promote, fuzzy=fuzzy),
                self._gen_expr(stmt.src, capture_of, const_promote, fuzzy=fuzzy),
            )
        if isinstance(stmt, Store):
            return PStore(
                self._gen_expr(stmt.addr, capture_of, const_promote, fuzzy=fuzzy),
                self._gen_expr(stmt.data, capture_of, const_promote, fuzzy=fuzzy),
                size=stmt.size,
            )
        if isinstance(stmt, ConditionalJump):
            return PCondJump(self._gen_expr(stmt.condition, capture_of, const_promote, fuzzy=fuzzy))
        if isinstance(stmt, Return):
            return PReturn(
                tuple(self._gen_expr(e, capture_of, const_promote, fuzzy=fuzzy) for e in (stmt.ret_exprs or ()))
            )
        if isinstance(stmt, SideEffectStatement):
            if isinstance(stmt.expr, Call):
                call = self._gen_call(stmt.expr, capture_of, const_promote, fuzzy=fuzzy)
                if call is not None:
                    return PCallStmt(call)
            raise PatternGenerationError("side-effect statements are not supported in generated patterns")
        raise PatternGenerationError(f"unsupported statement type {type(stmt).__name__}")

    #
    # capture / param plumbing
    #

    _extra_names: dict[int, str]

    def _extra_name_of(self, const: Const) -> str:
        names = getattr(self, "_extra_names", None)
        if names is None:
            names = self._extra_names = {}
        if id(const) not in names:
            names[id(const)] = f"c{len(names)}"
        return names[id(const)]

    @staticmethod
    def _leaf_vvar_ids(expr: Expression) -> list[int]:
        out: list[int] = []
        stack = [expr]
        while stack:
            e = stack.pop()
            if isinstance(e, VirtualVariable):
                out.append(e.varid)
            for _, c in _iter_expr_children(e):
                stack.append(c)
        return out

    @staticmethod
    def _build_captures(input_varids: list[int], arg_varids: list[int]) -> dict[int, str]:
        if set(arg_varids) != set(input_varids):
            raise PatternGenerationError(
                f"argument variables {sorted(arg_varids)} do not match the selection's inputs {sorted(input_varids)}"
            )
        return {vid: f"a{i}" for i, vid in enumerate(arg_varids)}

    def _finish(
        self,
        pattern,
        call_name,
        capture_of,
        arg_varids,
        name,
        display_name,
        returnty,
        param_types,
        arches,
        platforms,
        binary_guard,
        default_enabled,
    ) -> KnownPattern:
        params = tuple(
            PatternParam(
                capture_of[vid],
                type=(param_types[i] if param_types is not None and i < len(param_types) else None),
            )
            for i, vid in enumerate(arg_varids)
        )
        extra_names = getattr(self, "_extra_names", {})
        extra_args = tuple(extra_names.values())
        return KnownPattern(
            name=name or _slug(call_name),
            display_name=display_name or call_name,
            call_name=call_name,
            pattern=pattern,
            params=params,
            returnty=returnty,
            extra_args=extra_args,
            arches=arches,
            platforms=platforms,
            binary_guard=binary_guard,
            default_enabled=default_enabled,
        )

    #
    # expression selection
    #

    def _generate_expr(
        self,
        start,
        end,
        memo,
        call_name,
        arg_varids,
        const_promote,
        name,
        display_name,
        returnty,
        param_types,
        arches,
        platforms,
        binary_guard,
        default_enabled,
    ) -> KnownPattern:
        # the root is the widest rendered expression whose text extent is fully
        # inside the selection (the outermost by containment)
        root = None
        best_width = -1
        for ex in self._rendered_expressions():
            sp = self._node_span(ex, memo)
            if sp is not None and start <= sp[0] and sp[1] <= end:
                width = sp[1] - sp[0]
                if width > best_width:
                    best_width = width
                    root = ex

        # a bare-atom root usually means the real expression was rendered as a
        # struct-field / array access whose structure is not recoverable from the
        # rendered tree; fall back to the enclosing graph statement's value
        if root is None or isinstance(root, (VirtualVariable, Const)):
            g_root = self._enclosing_graph_expr(start, end)
            if g_root is not None:
                root = g_root
        if root is None:
            raise PatternGenerationError("selection does not enclose a whole sub-expression")

        input_varids = self._leaf_vvar_ids(root)
        capture_of = self._build_captures(input_varids, arg_varids)
        pattern = self._gen_expr(root, capture_of, const_promote)
        return self._finish(
            pattern,
            call_name,
            capture_of,
            arg_varids,
            name,
            display_name,
            returnty,
            param_types,
            arches,
            platforms,
            binary_guard,
            default_enabled,
        )

    def _covered_atoms(self, start: int, end: int) -> tuple[set[int], set[int]]:
        """The vvar ids and constant values whose wrappers lie in the selection."""
        varids: set[int] = set()
        consts: set[int] = set()
        for s, elem in self.codegen.map_pos_to_node.items():
            if not (start <= s and s + elem.length <= end):
                continue
            vid = getattr(elem.obj, "vvar_id", None)
            if vid is not None:
                varids.add(vid)
            ail = self.codegen.cnode2ailexpr.get(elem.obj)
            if isinstance(ail, Const) and isinstance(ail.value, int):
                consts.add(ail.value)
        return varids, consts

    def _enclosing_graph_expr(self, start: int, end: int) -> Expression | None:
        """Recover the value expression the selection computes from the finder's
        graph, matched by the atoms the selection covers. Used when the rendered
        tree has lost the structure (struct-field / array-index rendering)."""
        if self.ail_graph is None:
            return None
        varids, _ = self._covered_atoms(start, end)
        if not varids:
            return None
        candidates: list[Expression] = []
        for block in self.ail_graph.nodes:
            for stmt in block.statements:
                for ex in self._primary_exprs(stmt):
                    leaves = set(self._leaf_vvar_ids(ex))
                    if varids <= leaves and not isinstance(ex, (VirtualVariable, Const)):
                        candidates.append(ex)
        if not candidates:
            return None
        # tightest match: fewest extra leaves, then smallest tree
        candidates.sort(key=lambda e: (len(set(self._leaf_vvar_ids(e)) - varids), len(self._leaf_vvar_ids(e))))
        return candidates[0]

    @staticmethod
    def _primary_exprs(stmt: Statement):
        if isinstance(stmt, Return):
            yield from stmt.ret_exprs
        elif isinstance(stmt, Assignment):
            yield stmt.src
        elif isinstance(stmt, Store):
            yield stmt.data
        elif isinstance(stmt, SideEffectStatement):
            yield stmt.expr

    #
    # statement-sequence selection (single block)
    #

    def _generate_stmt_seq(
        self,
        selected_stmts,
        call_name,
        arg_varids,
        const_promote,
        name,
        display_name,
        returnty,
        param_types,
        arches,
        platforms,
        binary_guard,
        default_enabled,
    ) -> KnownPattern:
        # order by text position
        memo: dict[int, tuple[int, int] | None] = {}
        selected_stmts = sorted(selected_stmts, key=lambda s: (self._stmt_span(s, memo) or (0, 0))[0])
        capture_of = self._stmt_captures(selected_stmts, arg_varids)
        stmt_pats = tuple(self._gen_stmt(s, capture_of, const_promote) for s in selected_stmts)
        pattern = stmt_pats[0] if len(stmt_pats) == 1 else PStmtSeq(stmt_pats)
        return self._finish(
            pattern,
            call_name,
            capture_of,
            arg_varids,
            name,
            display_name,
            returnty,
            param_types,
            arches,
            platforms,
            binary_guard,
            default_enabled,
        )

    def _stmt_captures(self, stmts, arg_varids) -> dict[int, str]:
        defs: set[int] = set()
        uses: set[int] = set()
        for s in stmts:
            defs |= _stmt_defs(s)
            uses |= _stmt_uses(s)
        inputs = uses - defs
        capture_of = self._build_captures(list(inputs), arg_varids)
        # interior (defined-and-used) vvars get internal names so repeated uses unify
        for k, vid in enumerate(sorted(defs)):
            capture_of.setdefault(vid, f"_t{k}")
        return capture_of

    #
    # multi-block selection
    #

    def _generate_graph(
        self,
        start,
        end,
        call_name,
        arg_varids,
        const_promote,
        name,
        display_name,
        returnty,
        param_types,
        arches,
        platforms,
        binary_guard,
        default_enabled,
    ) -> KnownPattern:
        if self.ail_graph is None:
            raise PatternGenerationError("multi-block selection requires ail_graph")

        ins_addrs = self._selected_ins_addrs(start, end)
        blocks = self._blocks_for_ins(ins_addrs)
        if len(blocks) < 2:
            raise PatternGenerationError("multi-block generation expected >= 2 blocks")

        # per-block non-label statements
        block_stmts = {b: [s for s in b.statements if not isinstance(s, Label)] for b in blocks}

        # inputs across all selected statements
        defs: set[int] = set()
        uses: set[int] = set()
        for b in blocks:
            for s in block_stmts[b]:
                defs |= _stmt_defs(s)
                uses |= _stmt_uses(s)
        inputs = uses - defs
        capture_of = self._build_captures(list(inputs), arg_varids)
        for k, vid in enumerate(sorted(defs)):
            capture_of.setdefault(vid, f"_t{k}")

        pattern = self._graph_pattern(blocks, block_stmts, capture_of, const_promote, self._gen_stmt)
        return self._finish(
            pattern,
            call_name,
            capture_of,
            arg_varids,
            name,
            display_name,
            returnty,
            param_types,
            arches,
            platforms,
            binary_guard,
            default_enabled,
        )

    def _graph_pattern(
        self,
        blocks: list[Block],
        block_stmts: dict[Block, list[Statement]],
        capture_of: dict[int, str],
        const_promote: set[int],
        render: Callable[[Statement, dict[int, str], set[int]], PatternStmt],
    ) -> PGraphPat:
        """The PGraphPat of ``blocks``: one labeled block each, internal edges between
        them, and an OUT label for every edge that leaves the selection."""
        assert self.ail_graph is not None
        selected = set(blocks)
        # entry = the unique selected block with no selected predecessor
        entries = [b for b in blocks if not any(p in selected for p in self.ail_graph.predecessors(b))]
        if len(entries) != 1:
            raise PatternGenerationError(f"selection has {len(entries)} entry blocks; need exactly one")
        entry = entries[0]

        label_of = {b: f"b{i}" for i, b in enumerate(sorted(blocks))}
        pblocks: dict[str, PBlockPat] = {}
        edges: list[tuple[str, str]] = []
        ext = 0
        for b in blocks:
            lbl = label_of[b]
            seq = PStmtSeq(tuple(render(s, capture_of, const_promote) for s in block_stmts[b]))
            pblocks[lbl] = PBlockPat(lbl, seq)
            for succ in self.ail_graph.successors(b):
                if succ in selected:
                    edges.append((lbl, label_of[succ]))
                else:
                    edges.append((lbl, f"OUT{ext}"))
                    ext += 1
        return PGraphPat(blocks=pblocks, edges=edges, entry=label_of[entry])

    #
    # fuzzy templates
    #

    def generate_pattern(
        self,
        start_offset: int,
        end_offset: int,
        call_name: str,
        *,
        name: str | None = None,
        display_name: str | None = None,
        returnty: TypeRef | None = None,
        param_types: Sequence[TypeRef | None] | None = None,
    ) -> KnownPattern:
        """A pattern for the fuzzy matcher from the statements the selection covers.

        Unlike :meth:`generate`, this asks nothing of the user beyond the span: every
        whole statement inside it becomes a leaf, a statement the DSL cannot express
        becomes a :class:`PAnyStmt` rather than an error, and the call's parameters
        are the variables the statements read without defining, in the order they
        are first read. Constants stay exact; the editor is where they are loosened.
        """
        if start_offset >= end_offset:
            raise PatternGenerationError("empty selection")
        if self.ail_graph is None:
            raise PatternGenerationError("fuzzy generation needs the AIL graph")
        # Selection by instruction address rather than by text span. A variable's C node is
        # shared between its declaration and every use, so a span computed from nodes
        # stretches back to the declaration list; the instruction addresses on the
        # statement and expression chunks do not have that problem.
        ins_addrs = self._body_ins_addrs(start_offset, end_offset)
        if not ins_addrs:
            raise PatternGenerationError("the selection covers no statement")
        self._wildcards = 0
        # the same order the fuzzy matcher's stream uses, so the sequence lines up with it
        from angr.analyses.decompiler.pattern_match.tokenizer import linearize  # pylint:disable=import-outside-toplevel

        entry = next(b for b in self.ail_graph if not any(True for _ in self.ail_graph.predecessors(b)))
        # A statement is selected when it or any of its subexpressions carries a selected
        # instruction address: a propagated constant keeps the address of the instruction
        # that produced it, which is what the text chunk maps to.
        stmts = [
            s
            for b in linearize(self.ail_graph, entry)
            for s in b.statements
            if not isinstance(s, (Label, Jump)) and not s.tags.get("dephi") and stmt_ins_addrs(s) & ins_addrs
        ]
        if not stmts:
            raise PatternGenerationError("the selection covers no statement")
        capture_of, arg_varids = self._auto_captures(stmts)
        # the fuzzy matcher aligns a flat sequence with gaps; block edges would add nothing
        pattern = PStmtSeq(tuple(self._gen_stmt_lenient(s, capture_of, set()) for s in stmts))
        return self._finish(
            pattern,
            call_name,
            capture_of,
            arg_varids,
            name,
            display_name,
            returnty,
            param_types,
            None,
            None,
            None,
            True,
        )

    def _body_ins_addrs(self, start: int, end: int) -> set[int]:
        """Instruction addresses of the statement and expression chunks inside the span."""
        addrs: set[int] = set()
        for pos, elem in self.codegen.map_pos_to_node.items():
            if pos < end and start < pos + elem.length:
                ins = (getattr(elem.obj, "tags", None) or {}).get("ins_addr")
                if ins is not None:
                    addrs.add(ins)
        return addrs

    def generate_pattern_from_statements(
        self,
        stmts: Sequence[Statement],
        call_name: str,
        *,
        name: str | None = None,
        display_name: str | None = None,
        returnty: TypeRef | None = None,
        param_types: Sequence[TypeRef | None] | None = None,
    ) -> KnownPattern:
        """:meth:`generate_pattern` for a caller that already holds the statements, in order."""
        if not stmts:
            raise PatternGenerationError("no statements")
        # the copies SSA destruction adds do not exist where the pattern pass looks for patterns
        stmts = [s for s in stmts if not isinstance(s, (Label, Jump)) and not s.tags.get("dephi")]
        self._wildcards = 0
        capture_of, arg_varids = self._auto_captures(stmts)
        pattern = PStmtSeq(tuple(self._gen_stmt_lenient(s, capture_of, set()) for s in stmts))
        return self._finish(
            pattern,
            call_name,
            capture_of,
            arg_varids,
            name,
            display_name,
            returnty,
            param_types,
            None,
            None,
            None,
            True,
        )

    def _gen_stmt_lenient(self, stmt: Statement, capture_of: dict[int, str], const_promote: set[int]) -> PatternStmt:
        """:meth:`_gen_stmt` in fuzzy mode, with a wildcard statement for what the DSL cannot say."""
        try:
            return self._gen_stmt(stmt, capture_of, const_promote, fuzzy=True)
        except PatternGenerationError:
            return PAnyStmt()

    def _auto_captures(self, stmts: list[Statement]) -> tuple[dict[int, str], list[int]]:
        """Captures for a fuzzy selection: only the variables it defines, so that a later
        use binds to the same one. The inputs are left to the wildcards and the outliner
        derives the call's arguments from liveness."""
        defs: set[int] = set()
        for s in stmts:
            defs |= _stmt_defs(s)
        capture_of = {vid: f"_t{k}" for k, vid in enumerate(sorted(defs))}
        return capture_of, []

    def _selected_ins_addrs(self, start: int, end: int) -> set[int]:
        addrs: set[int] = set()
        for s, elem in self.codegen.map_pos_to_node.items():
            if s < end and start < s + elem.length:
                ins = (getattr(elem.obj, "tags", None) or {}).get("ins_addr")
                if ins is not None:
                    addrs.add(ins)
        for s, elem in self.codegen.map_pos_to_addr.items():
            if s < end and start < s + elem.length:
                ins = (getattr(elem.obj, "tags", None) or {}).get("ins_addr")
                if ins is not None:
                    addrs.add(ins)
        return addrs

    def _blocks_for_ins(self, ins_addrs: set[int]) -> list:
        assert self.ail_graph is not None
        blocks = []
        for b in self.ail_graph.nodes:
            lo = b.addr
            hi = b.addr + (b.original_size or 0)
            if any(lo <= a < hi for a in ins_addrs):
                blocks.append(b)
        return blocks
