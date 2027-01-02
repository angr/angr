from __future__ import annotations

from typing import NamedTuple

from angr import sim_type
from angr.ailment import AILBlockViewer, BinaryOpKind, Block, UnaryOpKind
from angr.ailment.expression import BinaryOp, Call, Const, DirtyExpression, Expression, Symbol, UnaryOp, VirtualVariable
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, SideEffectStatement, Statement
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.utils.ssa import get_vvar_uselocs

from .optimization_pass import OptimizationPass, OptimizationPassStage

# The operation that computes the stored value from the loaded value -> the C11 atomic function
_FETCH_OPS = {
    BinaryOpKind.Add: "atomic_fetch_add",
    BinaryOpKind.Sub: "atomic_fetch_sub",
    BinaryOpKind.Or: "atomic_fetch_or",
    BinaryOpKind.And: "atomic_fetch_and",
    BinaryOpKind.Xor: "atomic_fetch_xor",
}
_COMMUTATIVE = {BinaryOpKind.Add, BinaryOpKind.Or, BinaryOpKind.And, BinaryOpKind.Xor}

LOAD_EXCLUSIVE = "__load_exclusive"
STORE_EXCLUSIVE = "__store_exclusive"


class _ExclusiveLoop(NamedTuple):
    block: Block
    loaded: VirtualVariable
    call_name: str
    args: tuple[Expression, Expression]
    exit_target: Const
    exit_idx: int | None


class _VVarFinder(AILBlockViewer):
    """
    Find out whether an expression reads a given virtual variable.
    """

    def __init__(self, varid: int):
        super().__init__()
        self.varid = varid
        self.found = False

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.varid == self.varid:
            self.found = True


def _reads(expr: Expression, varid: int) -> bool:
    finder = _VVarFinder(varid)
    finder.walk_expression(expr)
    return finder.found


class ExclusiveAccessLoopSimplifier(OptimizationPass):
    """
    Collapse load-linked and store-conditional retry loops, such as `ldrex; adds; strex; cmp; bne`, into C11 atomic
    read-modify-write calls such as `atomic_fetch_add(p, 1)` to improve readability. A retry loop only repeats when
    another core writes to the location between the exclusive load and the exclusive store, and the atomic operation
    already describes that.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION
    NAME = "Collapse exclusive-access retry loops into atomic operations"
    DESCRIPTION = (__doc__ or "").strip()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.analyze()

    def _check(self):
        assert self._graph is not None
        loops = [loop for block in self._graph if (loop := self._match(block)) is not None]
        return bool(loops), {"loops": loops}

    def _analyze(self, cache=None):
        if not cache:
            return
        for loop in cache["loops"]:
            self._collapse(loop)

    def _match(self, block: Block) -> _ExclusiveLoop | None:  # pylint:disable=too-many-return-statements
        assert self._graph is not None
        if not block.statements or not self._graph.has_edge(block, block) or self._graph.out_degree(block) != 2:
            return None
        cond_jump = block.statements[-1]
        if not (
            isinstance(cond_jump, ConditionalJump)
            and isinstance(cond_jump.true_target, Const)
            and isinstance(cond_jump.false_target, Const)
        ):
            return None
        stmts = [stmt for stmt in block.statements[:-1] if not isinstance(stmt, Label)]
        if len(stmts) != 2:
            return None
        load, store = stmts
        if not (
            isinstance(load, Assignment)
            and isinstance(load.dst, VirtualVariable)
            and isinstance(load.src, DirtyExpression)
            and load.src.callee == LOAD_EXCLUSIVE
            and isinstance(store, Assignment)
            and isinstance(store.dst, VirtualVariable)
            and isinstance(store.src, DirtyExpression)
            and store.src.callee == STORE_EXCLUSIVE
        ):
            return None
        addr = load.src.operands[0]
        store_addr, data = store.src.operands
        if not store_addr.likes(addr) or _reads(addr, load.dst.varid):
            return None

        # The branch that the loop takes when the exclusive store fails
        status = store.dst.varid
        cond = cond_jump.condition
        if isinstance(cond, VirtualVariable) and cond.varid == status:
            fail_on_true = False
        elif isinstance(cond, UnaryOp) and cond.op == UnaryOpKind.Not:
            if not (isinstance(cond.operand, VirtualVariable) and cond.operand.varid == status):
                return None
            fail_on_true = True
        else:
            return None
        here = block.addr, block.idx
        true_target = cond_jump.true_target.value, cond_jump.true_target_idx
        false_target = cond_jump.false_target.value, cond_jump.false_target_idx
        if (true_target if fail_on_true else false_target) != here or true_target == false_target:
            return None

        uses = get_vvar_uselocs(self._graph)
        if any(loc.addr != block.addr or loc.block_idx != block.idx for _, loc in uses.get(status, [])):
            return None

        loaded = load.dst
        if not _reads(data, loaded.varid):
            call_name, operand = "atomic_exchange", data
        elif isinstance(data, BinaryOp) and data.op in _FETCH_OPS:
            op0, op1 = data.operands
            if isinstance(op0, VirtualVariable) and op0.varid == loaded.varid and not _reads(op1, loaded.varid):
                operand = op1
            elif (
                data.op in _COMMUTATIVE
                and isinstance(op1, VirtualVariable)
                and op1.varid == loaded.varid
                and not _reads(op0, loaded.varid)
            ):
                operand = op0
            else:
                return None
            call_name = _FETCH_OPS[data.op]
        else:
            return None

        if fail_on_true:
            return _ExclusiveLoop(
                block, loaded, call_name, (addr, operand), cond_jump.false_target, cond_jump.false_target_idx
            )
        return _ExclusiveLoop(
            block, loaded, call_name, (addr, operand), cond_jump.true_target, cond_jump.true_target_idx
        )

    def _collapse(self, loop: _ExclusiveLoop) -> None:
        block = loop.block
        load_stmt = next(
            stmt for stmt in block.statements if isinstance(stmt, Assignment) and stmt.dst.likes(loop.loaded)
        )
        bits = loop.loaded.bits
        tags = dict(load_stmt.tags)
        tags["is_prototype_guessed"] = False
        call = Call(self.manager.next_atom(), Symbol(None, loop.call_name), args=list(loop.args), bits=bits, **tags)
        value_ty = sim_type.SimTypeNum(bits, signed=False)
        prototype = sim_type.SimTypeFunction(
            [sim_type.SimTypePointer(value_ty), sim_type.SimTypeNum(loop.args[1].bits, signed=False)], value_ty
        )
        variable_map_of(self.manager).set_prototype(call, prototype.with_arch(self.project.arch))

        uses = get_vvar_uselocs(self._graph)
        statements: list[Statement] = [stmt for stmt in block.statements if isinstance(stmt, Label)]
        if uses.get(loop.loaded.varid):
            statements.append(Assignment(load_stmt.idx, loop.loaded, call, **load_stmt.tags))
        else:
            statements.append(SideEffectStatement(load_stmt.idx, call, **load_stmt.tags))
        last = block.statements[-1]
        statements.append(Jump(last.idx, loop.exit_target, target_idx=loop.exit_idx, **last.tags))
        new_block = Block(block.addr, block.original_size, statements=statements, idx=block.idx)
        self._update_block(block, new_block)
        assert self.out_graph is not None
        if self.out_graph.has_edge(new_block, new_block):
            self.out_graph.remove_edge(new_block, new_block)
