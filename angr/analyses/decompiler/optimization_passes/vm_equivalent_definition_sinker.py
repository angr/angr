"""
EquivalentDefinitionSinker and the optimization pass that runs it on devirtualized VM bodies.
"""

from __future__ import annotations

from collections import defaultdict

import networkx as nx

from angr.ailment import Block
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Const,
    Expression,
    Phi,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, Label, Statement
from angr.utils.ssa import get_vvar_deflocs

from .optimization_pass import OptimizationPass, OptimizationPassStage


class _PureExprScanner(AILBlockViewer):
    """
    Collect the virtual variables that an expression reads, and whether the expression reads memory or has side
    effects.
    """

    def __init__(self):
        super().__init__()
        self.vvars: set[int] = set()
        self.impure = False

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        self.vvars.add(expr.varid)

    def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        # taking the address of a variable does not read the variable
        if expr.op == UnaryOpKind.Reference and isinstance(expr.operand, VirtualVariable):
            return None
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_DirtyExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_Phi(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _handle_MultiStatementExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        self.impure = True

    def _top(self, expr_idx, expr, stmt_idx, stmt, block):
        if not isinstance(expr, StackBaseOffset):
            self.impure = True


class _StackReferenceScanner(AILBlockViewer):
    """
    Collect the stack ranges whose addresses appear in the graph. Each range is `(offset, size)`.
    """

    def __init__(self):
        super().__init__()
        self.ranges: set[tuple[int, int]] = set()
        self.refs: dict[int, UnaryOp] = {}

    def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.op == UnaryOpKind.Reference and isinstance(expr.operand, VirtualVariable) and expr.operand.was_stack:
            self.ranges.add((expr.operand.stack_offset, expr.operand.size))
            self.refs.setdefault(expr.operand.stack_offset, expr)
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _top(self, expr_idx, expr, stmt_idx, stmt, block):
        if isinstance(expr, StackBaseOffset):
            self.ranges.add((expr.offset, 1))


class EquivalentDefinitionSinker:
    """
    Sink equivalent definitions of a variable out of the arms of a branch and into the join block.

    In a devirtualized VM body, each arm of a branch ends by resetting the stack pointer of the VM. Each arm computes
    the same address in its own way, such as `iter = &v2.field_10 - 16` in one arm and `iter = &v2` in the other arm.
    These definitions meet in a phi at the join block. When every phi operand holds the same value, we replace the phi
    with one definition of that value. Dead-code elimination removes the definitions in the arms later.

    We compare operands by resolving them through their SSA definitions into `root + offset`. The root is the frame
    base, a constant, or a virtual variable that is not an addition or a subtraction of a constant.
    Operands that do not resolve are equal only if their defining expressions are identical and read no memory.
    """

    MAX_CHAIN_DEPTH = 16
    MAX_CHAIN_LENGTH = 4096

    def __init__(self, graph: nx.DiGraph, entry: Block, manager):
        self._graph = graph
        self._entry = entry
        self._manager = manager
        self._defs: dict[int, tuple[Block, int]] = {}
        self._vvars: dict[int, VirtualVariable] = {}
        self._defs_by_block: defaultdict[tuple[int, int | None], list[tuple[int, VirtualVariable]]] = defaultdict(list)
        # a map from a stack slot offset to a Reference expression of the stack slot
        self._stack_refs: dict[int, UnaryOp] = {}
        self._affine_cache: dict[int, tuple | None] = {}
        self._doms: dict[Block, Block] = {}
        # blocks that may execute more than once
        self._cyclic: set[tuple[int, int | None]] = set()
        self._between_cache: dict[tuple, set[tuple[int, int | None]]] = {}
        self.sunk = 0
        self.replacements: dict[Block, Block] = {}

    def run(self) -> dict[Block, Block]:
        """
        Compute the rewritten blocks and return them as `{old block: new block}`. We do not modify the graph.
        """
        blocks = {(b.addr, b.idx): b for b in self._graph}
        for varid, (vvar, loc) in get_vvar_deflocs(self._graph).items():
            self._defs[varid] = blocks[(loc.block_addr, loc.block_idx)], loc.stmt_idx
            self._vvars[varid] = vvar
            self._defs_by_block[(loc.block_addr, loc.block_idx)].append((loc.stmt_idx, vvar))
        self._doms = nx.immediate_dominators(self._graph, self._entry)
        for scc in nx.strongly_connected_components(self._graph):
            if len(scc) > 1 or any(self._graph.has_edge(b, b) for b in scc):
                self._cyclic |= {(b.addr, b.idx) for b in scc}

        escaped = _StackReferenceScanner()
        for block in self._graph:
            escaped.walk(block)
        self._stack_refs = escaped.refs

        for block in self._graph:
            # a join block in a cycle may merge a value with a later instance of the value, so we skip it
            if block not in self._doms or self._graph.in_degree(block) < 2 or (block.addr, block.idx) in self._cyclic:
                continue
            new_stmts = self._sink_into(block, escaped.ranges)
            if new_stmts is not None:
                self.replacements[block] = block.copy(statements=new_stmts)
        return self.replacements

    def _sink_into(self, block: Block, escaped: set[tuple[int, int]]) -> list[Statement] | None:
        phis = [i for i, stmt in enumerate(block.statements) if isinstance(stmt, Assignment) and stmt.is_phi_assignment]
        if not phis:
            return None

        sunk: dict[int, Assignment] = {}
        for stmt_idx in phis:
            stmt = block.statements[stmt_idx]
            dst = stmt.dst
            if dst.was_stack and any(
                self._overlaps(("stack", dst.stack_offset, dst.size), ("stack", off, size)) for off, size in escaped
            ):
                continue
            value = self._common_value(stmt.src, block)
            if value is not None:
                sunk[stmt_idx] = Assignment(stmt.idx, dst, value, **stmt.tags)
        if not sunk:
            return None

        # phis must stay at the top of the block, and a jump to the block lands on its label, so we put the new
        # definitions after the remaining phis and the label
        insert_at = phis[-1] + 1
        while insert_at < len(block.statements) and isinstance(block.statements[insert_at], Label):
            insert_at += 1
        new_stmts = [s for i, s in enumerate(block.statements[:insert_at]) if i not in sunk]
        new_stmts += [sunk[i] for i in phis if i in sunk]
        new_stmts += block.statements[insert_at:]
        self.sunk += len(sunk)
        return new_stmts

    def _common_value(self, phi: Phi, join: Block) -> Expression | None:
        operands = [vvar for _, vvar in phi.src_and_vvars]
        if len(operands) < 2 or any(v is None or v.bits != phi.bits for v in operands):
            return None

        keys = [self._affine_vvar(v, 0) for v in operands]
        if not (keys[0] is not None and all(k == keys[0] for k in keys[1:])):
            srcs = [self._def_src(v) for v in operands]
            read = self._scan(srcs[0]) if srcs[0] is not None else None
            if not (
                read is not None
                and all(s is not None and s.likes(srcs[0]) for s in srcs[1:])
                and all(self._single_instance(varid) for varid in read | {v.varid for v in operands})
            ):
                return None

        # we prefer a value that is already available at the join block, then the expression of an arm
        for vvar in operands:
            if self._usable_at(vvar, join):
                return vvar
        for vvar in operands:
            src = self._def_src(vvar)
            if src is None or src.bits != phi.bits:
                continue
            read = self._scan(src)
            if read is not None and all(self._usable_at(self._vvars.get(varid), join) for varid in read):
                return src
        if keys[0] is None:
            return None
        # next we try the latest variable on the chain of an operand that the join block may read, then the root
        for vvar in operands:
            cur = vvar
            for _ in range(self.MAX_CHAIN_LENGTH):
                src = self._def_src(cur)
                step = self._vvar_step(src) if src is not None else None
                if step is None:
                    break
                cur = step[0]
                cur_key = self._affine_cache.get(cur.varid)
                if cur_key is None or cur_key[0] != keys[0][0]:
                    break
                if self._usable_at(cur, join):
                    return self._offset_from(cur, (keys[0][1] - cur_key[1]) & ((1 << phi.bits) - 1), phi.bits)
        return self._materialize(keys[0], phi.bits, join)

    def _materialize(self, key: tuple, bits: int, join: Block) -> Expression | None:
        root, off = key
        if root is None:
            return Const(self._manager.next_atom(), off, bits)
        if root == "stack":
            target = off - (1 << bits) if off >> (bits - 1) else off
            # we pick the stack slot that is the closest to the address
            refs = sorted(self._stack_refs.items(), key=lambda kv: (abs(kv[0] - target), kv[0]))
            base = next((ref for _, ref in refs if self._available_at(ref.operand.varid, join)), None)
            if base is None:
                return None
            off = (off - base.operand.stack_offset) & ((1 << bits) - 1)
        else:
            vvar = self._vvars.get(root[1])
            if vvar is None or vvar.bits != bits or not self._usable_at(vvar, join):
                return None
            base = vvar
        return self._offset_from(base, off, bits)

    def _offset_from(self, base: Expression, off: int, bits: int) -> Expression:
        if off == 0:
            return base
        op = BinaryOpKind.Add
        if off >> (bits - 1):
            op, off = BinaryOpKind.Sub, (1 << bits) - off
        return BinaryOp(
            self._manager.next_atom(), op, [base, Const(self._manager.next_atom(), off, bits)], False, bits=bits
        )

    def _usable_at(self, vvar: VirtualVariable | None, join: Block) -> bool:
        """
        Check whether the join block may read `vvar`.
        The definition of `vvar` must dominate the join block, and the location of `vvar` must not be redefined on the
        way to the join block.
        """
        if vvar is None:
            # an argument does not have a definition in the graph
            return True
        if not self._available_at(vvar.varid, join):
            return False
        loc = self._location(vvar)
        if loc is None:
            return True
        def_block, def_idx = self._defs.get(vvar.varid, (self._entry, -1))
        def_key = def_block.addr, def_block.idx
        join_key = join.addr, join.idx

        between = self._blocks_between(def_block, join)
        for block_key, defs in self._defs_by_block.items():
            if block_key == join_key:
                continue
            if block_key == def_key and def_key not in between:
                defs = [(i, v) for i, v in defs if i > def_idx]
            elif block_key not in between:
                continue
            for _, other in defs:
                if other.varid != vvar.varid and self._overlaps(loc, self._location(other)):
                    return False
        return True

    def _blocks_between(self, start: Block, end: Block) -> set[tuple[int, int | None]]:
        """
        Return the blocks on any path from `start` to `end`. Both blocks are excluded unless a cycle passes through
        `start`.
        """
        cache_key = (start.addr, start.idx), (end.addr, end.idx)
        if cache_key in self._between_cache:
            return self._between_cache[cache_key]
        fwd: set[Block] = set()
        stack = [s for s in self._graph.successors(start) if s is not end]
        while stack:
            b = stack.pop()
            if b in fwd or (b.addr, b.idx) == (end.addr, end.idx):
                continue
            fwd.add(b)
            stack.extend(self._graph.successors(b))
        bwd: set[Block] = set()
        stack = list(self._graph.predecessors(end))
        while stack:
            b = stack.pop()
            if b in bwd:
                continue
            bwd.add(b)
            if (b.addr, b.idx) != (start.addr, start.idx):
                stack.extend(self._graph.predecessors(b))
        r = self._between_cache[cache_key] = {(b.addr, b.idx) for b in fwd & bwd}
        return r

    @staticmethod
    def _location(vvar: VirtualVariable | None) -> tuple | None:
        if vvar is None:
            return None
        if vvar.was_stack:
            return "stack", vvar.stack_offset, vvar.size
        if vvar.was_reg:
            return "reg", vvar.reg_offset, vvar.size
        if vvar.was_parameter:
            if vvar.parameter_category == VirtualVariableCategory.STACK:
                return "stack", vvar.parameter_stack_offset, vvar.size
            if vvar.parameter_category == VirtualVariableCategory.REGISTER:
                return "reg", vvar.parameter_reg_offset, vvar.size
        return None

    @staticmethod
    def _overlaps(a: tuple, b: tuple | None) -> bool:
        return b is not None and a[0] == b[0] and a[1] < b[1] + b[2] and b[1] < a[1] + a[2]

    def _available_at(self, varid: int, join: Block) -> bool:
        defloc = self._defs.get(varid)
        if defloc is None:
            # a function argument does not have a definition in the graph
            return True
        def_block = defloc[0]
        return (def_block.addr, def_block.idx) != (join.addr, join.idx) and self._dominates(def_block, join)

    def _dominates(self, a: Block, b: Block) -> bool:
        a_key = a.addr, a.idx
        while b is not None:
            if (b.addr, b.idx) == a_key:
                return True
            idom = self._doms.get(b)
            if idom is None or (idom.addr, idom.idx) == (b.addr, b.idx):
                return False
            b = idom
        return False

    def _def_src(self, vvar: VirtualVariable) -> Expression | None:
        defloc = self._defs.get(vvar.varid)
        if defloc is None:
            return None
        block, stmt_idx = defloc
        stmt = block.statements[stmt_idx]
        if (
            not isinstance(stmt, Assignment)
            or stmt.is_phi_assignment
            or not isinstance(stmt.dst, VirtualVariable)
            or stmt.dst.varid != vvar.varid
        ):
            return None
        return stmt.src

    @staticmethod
    def _scan(expr: Expression) -> set[int] | None:
        """
        Return the virtual variables that a pure expression reads, or None if it is not pure.
        """
        scanner = _PureExprScanner()
        scanner.walk_expression(expr)
        return None if scanner.impure else scanner.vvars

    @staticmethod
    def _vvar_step(src: Expression) -> tuple[VirtualVariable, int] | None:
        """
        Return `(v, c)` if `src` is `v`, `v + c` or `v - c`.
        """
        if isinstance(src, VirtualVariable):
            return src, 0
        if (
            not isinstance(src, BinaryOp)
            or src.op not in {BinaryOpKind.Add, BinaryOpKind.Sub}
            or len(src.operands) != 2
        ):
            return None
        op0, op1 = src.operands
        if isinstance(op0, VirtualVariable) and isinstance(op1, Const) and isinstance(op1.value, int):
            return op0, op1.value if src.op == BinaryOpKind.Add else -op1.value
        if (
            src.op == BinaryOpKind.Add
            and isinstance(op1, VirtualVariable)
            and isinstance(op0, Const)
            and isinstance(op0.value, int)
        ):
            return op1, op0.value
        return None

    def _single_instance(self, varid: int) -> bool:
        """
        Check whether the variable is defined at most once per execution, so that its name stands for one value.
        """
        defloc = self._defs.get(varid)
        return defloc is None or (defloc[0].addr, defloc[0].idx) not in self._cyclic

    def _affine_vvar(self, vvar: VirtualVariable, depth: int) -> tuple | None:
        # VM stack pointers are chains of hundreds of `v_n = v_(n-1) +- 8`, so we walk the chains iteratively
        chain: list[tuple[int, int]] = []
        cur = vvar
        base = None
        while cur.varid not in self._affine_cache:
            if not self._single_instance(cur.varid):
                self._affine_cache[cur.varid] = None
                break
            src = self._def_src(cur)
            if src is None or src.bits != cur.bits or len(chain) >= self.MAX_CHAIN_LENGTH:
                break
            step = self._vvar_step(src)
            if step is None or step[0].bits != cur.bits:
                if depth < self.MAX_CHAIN_DEPTH:
                    base = self._affine(src, depth + 1)
                break
            chain.append((cur.varid, step[1]))
            cur = step[0]
        if cur.varid in self._affine_cache:
            base = self._affine_cache[cur.varid]
        else:
            if base is None:
                base = ("vvar", cur.varid), 0
            self._affine_cache[cur.varid] = base
        if base is None:
            for varid, _ in chain:
                self._affine_cache[varid] = None
            return None
        mask = (1 << vvar.bits) - 1
        root, off = base
        for varid, delta in reversed(chain):
            off = (off + delta) & mask
            self._affine_cache[varid] = root, off
        return self._affine_cache[vvar.varid]

    def _affine(self, expr: Expression, depth: int) -> tuple | None:
        """
        Return `(root, offset)` for an expression whose value is `root + offset`, or None.
        """
        mask = (1 << expr.bits) - 1
        if isinstance(expr, Const):
            return (None, expr.value & mask) if isinstance(expr.value, int) else None
        if isinstance(expr, StackBaseOffset):
            return "stack", expr.offset & mask
        if isinstance(expr, UnaryOp):
            if (
                expr.op == UnaryOpKind.Reference
                and isinstance(expr.operand, VirtualVariable)
                and expr.operand.was_stack
            ):
                return "stack", expr.operand.stack_offset & mask
            return None
        if isinstance(expr, VirtualVariable):
            return self._affine_vvar(expr, depth)
        if isinstance(expr, BinaryOp) and expr.op in {BinaryOpKind.Add, BinaryOpKind.Sub} and len(expr.operands) == 2:
            op0, op1 = expr.operands
            if op0.bits != expr.bits or op1.bits != expr.bits:
                return None
            a = self._affine(op0, depth + 1)
            b = self._affine(op1, depth + 1)
            if a is None or b is None:
                return None
            if expr.op == BinaryOpKind.Add:
                if b[0] is None:
                    return a[0], (a[1] + b[1]) & mask
                if a[0] is None:
                    return b[0], (a[1] + b[1]) & mask
                return None
            if b[0] is None:
                return a[0], (a[1] - b[1]) & mask
            if a[0] == b[0]:
                return None, (a[1] - b[1]) & mask
        return None


class EquivalenceAwareCodeMotionOptimization(OptimizationPass):
    """
    Run EquivalentDefinitionSinker on the function graph.
    """

    ARCHES = None
    PLATFORMS = None
    NAME = "Merge equivalent definitions in sub-scopes"
    STAGE = OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION
    DESCRIPTION = __doc__ or ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.analyze()

    def _check(self):
        return True, None

    def _analyze(self, cache=None):
        entry = next((b for b in self._graph if (b.addr, b.idx) == self.entry_node_addr), None)
        if entry is None:
            return
        for old, new in EquivalentDefinitionSinker(self._graph, entry, self.manager).run().items():
            self._update_block(old, new)
