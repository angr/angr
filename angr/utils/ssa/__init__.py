from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import Any, Literal, overload

import archinfo
import networkx

from angr.ailment import Address, Block, Expression, UnaryOpKind
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    ITE,
    BinaryOp,
    Call,
    Const,
    Convert,
    DirtyExpression,
    Extract,
    FunctionLikeMacro,
    Insert,
    Load,
    MultiStatementExpression,
    Phi,
    Reinterpret,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, SideEffectStatement, Statement, Store
from angr.code_location import AILCodeLocation
from angr.knowledge_plugins.key_definitions import atoms
from angr.rustylib.ailment import Statement as _RustStatement  # pylint:disable=import-error,no-name-in-module
from angr.rustylib.ailment import collect_uses_defs as _collect_uses_defs  # pylint:disable=import-error

from .vvar_uses_collector import VVarUsesCollector

DEPHI_VVAR_REG_OFFSET = 4096


@overload
def get_reg_offset_base_and_size(
    reg_offset: int, arch: archinfo.Arch, size: int | None = None, resilient: Literal[True] = True
) -> tuple[int, int]: ...
@overload
def get_reg_offset_base_and_size(
    reg_offset: int, arch: archinfo.Arch, size: int | None = None, resilient: Literal[False] = False
) -> tuple[int, int] | None: ...


def get_reg_offset_base_and_size(
    reg_offset: int, arch: archinfo.Arch, size: int | None = None, resilient: bool = True
) -> tuple[int, int | None] | None:
    """
    Translate a given register offset into the offset of its full register and obtain the size of the full register.

    :param reg_offset:  The offset of the register to translate.
    :param arch:        The corresponding Arch object.
    :param size:        Size of the register to translate. Optional.
    :param resilient:   When set to True, this function will return the provided offset and size for registers that the
                        arch does not know about.
    :return:            A tuple of translated offset and the size of the full register.
    """

    base_reg_and_size = arch.get_base_register(reg_offset, size=size)
    if resilient and base_reg_and_size is None:
        base_reg_and_size = arch.get_base_register(reg_offset, size=None)
        if base_reg_and_size is None:
            # give up
            return reg_offset, size
    return base_reg_and_size


@overload
def get_reg_offset_base(
    reg_offset: int, arch: archinfo.Arch, size: int | None = None, resilient: Literal[True] = True
) -> int: ...
@overload
def get_reg_offset_base(
    reg_offset: int, arch: archinfo.Arch, size: int | None = None, resilient: Literal[False] = False
) -> int | None: ...


def get_reg_offset_base(reg_offset, arch, size=None, resilient=True):
    """
    Translate a given register offset into the offset of its full register.

    :param reg_offset:  The offset of the register to translate.
    :param arch:        The corresponding Arch object.
    :param size:        Size of the register to translate. Optional.
    :param resilient:   When set to True, this function will return the provided offset and size for registers that the
                        arch does not know about.
    :return:            The translated offset of the full register.
    """

    base_reg_and_size = arch.get_base_register(reg_offset, size=size)
    if base_reg_and_size is None:
        return reg_offset if resilient else None
    return base_reg_and_size[0]


def clobber_def_ids(stmt) -> list[int]:
    """
    vvar IDs of the registers that a call statement clobbers and thereby defines. The ``clobber_defs`` tag holds
    ``(varid, reg_offset, bits)`` triples, flattened so that it survives serialization.
    """
    raw = stmt.tags.get("clobber_defs")
    return raw[0::3] if raw else []


def clobber_def_vvars(stmt) -> list[VirtualVariable]:
    """
    The register virtual variables that a call statement defines by clobbering them (see ``clobber_def_ids``).
    """
    raw = stmt.tags.get("clobber_defs")
    if not raw:
        return []
    return [
        VirtualVariable(None, raw[i], raw[i + 2], VirtualVariableCategory.REGISTER, oident=raw[i + 1])
        for i in range(0, len(raw), 3)
    ]


def get_vvar_deflocs(
    blocks, phi_vvars: dict[int, set[int | None]] | None = None
) -> dict[int, tuple[VirtualVariable, AILCodeLocation]]:
    vvar_to_loc: dict[int, tuple[VirtualVariable, AILCodeLocation]] = {}
    _collect_uses_defs(blocks, vvar_deflocs=vvar_to_loc, phi_vvars=phi_vvars)
    return vvar_to_loc


def get_vvar_uselocs(blocks) -> dict[int, list[tuple[VirtualVariable, AILCodeLocation]]]:
    uselocs: dict[int, list[tuple[VirtualVariable, AILCodeLocation]]] = defaultdict(list)
    _collect_uses_defs(blocks, vvar_uselocs=uselocs)
    return uselocs


def get_tmp_deflocs(blocks: Iterable[Block]) -> dict[Address, dict[atoms.Tmp, int]]:
    tmp_to_loc: dict[Address, dict[atoms.Tmp, int]] = defaultdict(dict)
    _collect_uses_defs(blocks, tmp_deflocs=tmp_to_loc)
    return tmp_to_loc


def get_tmp_uselocs(blocks: Iterable[Block]) -> dict[Address, dict[atoms.Tmp, set[tuple[Tmp, int]]]]:
    tmp_to_loc: dict[Address, dict[atoms.Tmp, set[tuple[Tmp, int]]]] = defaultdict(dict)
    _collect_uses_defs(blocks, tmp_uselocs=tmp_to_loc, tmp_mode=1)
    return tmp_to_loc


def get_uses_defs(
    blocks,
    phi_vvars: dict[int, set[int | None]] | None = None,
) -> tuple[
    dict[int, tuple[VirtualVariable, AILCodeLocation]],
    dict[int, list[tuple[VirtualVariable, AILCodeLocation]]],
    dict[Address, dict[atoms.Tmp, int]],
    dict[Address, dict[atoms.Tmp, set[tuple[Tmp, int]]]],
]:
    """Combined ``get_{vvar,tmp}_{def,use}locs``, merged from the per-block lists memoized on each Block.

    Return: ``(vvar_deflocs, vvar_uselocs, tmp_deflocs, tmp_uselocs)`` matching the original four-function shapes.
    """
    vvar_deflocs: dict[int, tuple[VirtualVariable, AILCodeLocation]] = {}
    vvar_uselocs: dict[int, list[tuple[VirtualVariable, AILCodeLocation]]] = defaultdict(list)
    tmp_deflocs: dict[Address, dict[atoms.Tmp, int]] = defaultdict(dict)
    tmp_uselocs: dict[Address, dict[atoms.Tmp, set[tuple[Tmp, int]]]] = defaultdict(dict)
    _collect_uses_defs(
        blocks,
        vvar_deflocs=vvar_deflocs,
        phi_vvars=phi_vvars,
        vvar_uselocs=vvar_uselocs,
        tmp_deflocs=tmp_deflocs,
        tmp_uselocs=tmp_uselocs,
    )
    return vvar_deflocs, vvar_uselocs, tmp_deflocs, tmp_uselocs


def is_const_assignment(stmt: Statement, only_consts: bool = False) -> tuple[bool, Const | StackBaseOffset | None]:
    if isinstance(stmt, Assignment) and (
        isinstance(stmt.src, Const) or (not only_consts and isinstance(stmt.src, StackBaseOffset))
    ):
        return True, stmt.src
    return False, None


class AILBlacklistExprTypeWalker(AILBlockViewer):
    """
    Walks an AIL expression or statement and determines if it does not contain certain types of expressions.
    """

    def __init__(self, blacklist_expr_types: tuple[type, ...], skip_if_contains_vvar: int | None = None):
        super().__init__()
        self.blacklist_expr_types = blacklist_expr_types
        self.has_blacklisted_exprs = False
        self.skip_if_contains_vvar = skip_if_contains_vvar

        self._has_specified_vvar = False

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Any:
        if isinstance(expr, self.blacklist_expr_types):
            if self.skip_if_contains_vvar is None:
                self.has_blacklisted_exprs = True
                return None
            # otherwise we do a more complicated check
            self._has_specified_vvar = False  # we do not support nested blacklisted expr types
            has_blacklisted_exprs = True
            r = super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)
            if self._has_specified_vvar is False:
                # we have seen the vvar that we are looking for! ignore this match
                self.has_blacklisted_exprs = has_blacklisted_exprs
                return None
            self._has_specified_vvar = False
            return r

        return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VirtualVariable(
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        if self.skip_if_contains_vvar is not None and expr.varid == self.skip_if_contains_vvar:
            self._has_specified_vvar = True
        return super()._handle_VirtualVariable(expr_idx, expr, stmt_idx, stmt, block)


class AILWhitelistExprTypeWalker(AILBlockViewer):
    """
    Walks an AIL expression or statement and determines if it is built *only* out of a whitelisted set of expression
    types. ``has_nonwhitelisted_exprs`` is set to True as soon as any expression whose type is not in the whitelist is
    encountered.

    Note that the whitelist must include the operator/container types that the walker recurses through (e.g. BinaryOp,
    UnaryOp), otherwise those nodes would be flagged as non-whitelisted.
    """

    def __init__(self, whitelist_expr_types: tuple[type, ...]):
        super().__init__()
        self.whitelist_expr_types = whitelist_expr_types
        self.has_nonwhitelisted_exprs = False

    def reset(self) -> None:
        self.has_nonwhitelisted_exprs = False

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Any:
        if not isinstance(expr, self.whitelist_expr_types):
            self.has_nonwhitelisted_exprs = True
            # the result is already determined; no need to recurse into this subtree
            return None
        return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)


_CONST_VVAR_OPERATORS: tuple[type, ...] = (
    BinaryOp,
    UnaryOp,
    ITE,
    Extract,
    Insert,
    MultiStatementExpression,
    StackBaseOffset,
    Convert,
    Reinterpret,
)
CONST_VVAR_WHITELIST = (Const, VirtualVariable, *_CONST_VVAR_OPERATORS)
CONST_VVAR_TMP_WHITELIST = (*CONST_VVAR_WHITELIST, Tmp)
CONST_VVAR_LOAD_WHITELIST = (*CONST_VVAR_WHITELIST, Load)
CONST_VVAR_LOAD_DIRTY_WHITELIST = (*CONST_VVAR_WHITELIST, Load, DirtyExpression)


def _check_whitelisted_assignment_src(
    stmt: Statement, whitelist: tuple[type, ...], walker_cached: AILWhitelistExprTypeWalker | None
) -> bool:
    if isinstance(stmt, Assignment):
        if walker_cached is None:
            walker = AILWhitelistExprTypeWalker(whitelist)
        else:
            walker = walker_cached
            walker.reset()
        walker.walk_expression(stmt.src)
        return not walker.has_nonwhitelisted_exprs
    return False


def is_const_and_vvar_assignment(stmt: Statement, walker_cached: AILWhitelistExprTypeWalker | None = None) -> bool:
    return _check_whitelisted_assignment_src(stmt, CONST_VVAR_WHITELIST, walker_cached)


def is_const_vvar_tmp_assignment(stmt: Statement, walker_cached: AILWhitelistExprTypeWalker | None = None) -> bool:
    return _check_whitelisted_assignment_src(stmt, CONST_VVAR_TMP_WHITELIST, walker_cached)


def is_const_vvar_load_assignment(stmt: Statement, walker_cached: AILWhitelistExprTypeWalker | None = None) -> bool:
    return _check_whitelisted_assignment_src(stmt, CONST_VVAR_LOAD_WHITELIST, walker_cached)


def is_const_vvar_load_dirty_assignment(
    stmt: Statement, walker_cached: AILWhitelistExprTypeWalker | None = None
) -> bool:
    return _check_whitelisted_assignment_src(stmt, CONST_VVAR_LOAD_DIRTY_WHITELIST, walker_cached)


def is_phi_assignment(stmt: Statement) -> bool:
    return isinstance(stmt, _RustStatement) and stmt.is_phi_assignment


class _DirtyExprCollector(AILBlockViewer):
    """
    Collects all DirtyExpressions in a statement.
    """

    def __init__(self):
        super().__init__()
        self.dirty_exprs: list[DirtyExpression] = []

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self.dirty_exprs.append(expr)
        return super()._handle_DirtyExpression(expr_idx, expr, stmt_idx, stmt, block)


def get_dirty_exprs(stmt: Statement) -> list[DirtyExpression]:
    collector = _DirtyExprCollector()
    collector.walk_statement(stmt)
    return collector.dirty_exprs


def has_load_expr(stmt: Statement, skip_if_contains_vvar: int | None = None) -> bool:
    walker = AILBlacklistExprTypeWalker((Load,), skip_if_contains_vvar=skip_if_contains_vvar)
    walker.walk_statement(stmt)
    return walker.has_blacklisted_exprs


def remove_phi_sources_of_predecessor(node: Block, pred: Block) -> None:
    """
    Remove the sources that come from ``pred`` from the phis of ``node``, in place, after the edge from ``pred`` to
    ``node`` is removed. A phi with one remaining source becomes a copy.
    """
    for idx in range(len(node.statements)):  # pylint:disable=consider-using-enumerate
        stmt = node.statements[idx]
        if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi) and isinstance(stmt.dst, VirtualVariable):
            new_src_and_vvars = [(src, vvar) for src, vvar in stmt.src.src_and_vvars if src != (pred.addr, pred.idx)]
            if len(new_src_and_vvars) == 1 and new_src_and_vvars[0][1] is not None:
                # a single remaining source is a plain copy, which later propagation can see through
                node.statements[idx] = Assignment(stmt.idx, stmt.dst, new_src_and_vvars[0][1], **stmt.tags, dephi=True)
                continue
            new_phi = Phi(stmt.src.idx, stmt.src.bits, new_src_and_vvars, **stmt.src.tags)
            node.statements[idx] = Assignment(stmt.idx, stmt.dst, new_phi, **stmt.tags)


def phi_assignment_get_src(stmt: Statement) -> Phi | None:
    if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi):
        return stmt.src
    return None


def is_dephi_vvar(vvar: VirtualVariable) -> bool:
    return vvar.varid == DEPHI_VVAR_REG_OFFSET


def has_ite_expr(expr: Expression) -> bool:
    walker = AILBlacklistExprTypeWalker((ITE,))
    walker.walk_expression(expr)
    return walker.has_blacklisted_exprs


def has_ite_stmt(stmt: Statement) -> bool:
    walker = AILBlacklistExprTypeWalker((ITE,))
    walker.walk_statement(stmt)
    return walker.has_blacklisted_exprs


def has_tmp_expr(expr: Expression) -> bool:
    walker = AILBlacklistExprTypeWalker((Tmp,))
    walker.walk_expression(expr)
    return walker.has_blacklisted_exprs


class AILReferenceFinder(AILBlockViewer):
    """
    Walks an AIL expression or statement and finds if it contains references to certain expressions.
    """

    def __init__(self, vvar_id: int):
        super().__init__()
        self.vvar_id = vvar_id
        self.has_references_to_vvar = False

    def _handle_UnaryOp(
        self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Any:
        if (
            expr.op == UnaryOpKind.Reference
            and isinstance(expr.operand, VirtualVariable)
            and expr.operand.varid == self.vvar_id
        ):
            self.has_references_to_vvar = True
            return None
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)


def has_reference_to_vvar(stmt: Statement, vvar_id: int) -> bool:
    walker = AILReferenceFinder(vvar_id)
    walker.walk_statement(stmt)
    return walker.has_references_to_vvar


def stmt_is_simple_call(stmt: Statement) -> Call | None:
    if isinstance(stmt, SideEffectStatement):
        return stmt.expr if isinstance(stmt.expr, Call) else None
    if not isinstance(stmt, Assignment):
        return None
    src = stmt.src
    while True:
        if isinstance(src, Call):
            return src
        if isinstance(src, Convert):
            src = src.operand
        elif isinstance(src, Extract):
            src = src.base
        elif isinstance(src, Insert):
            src = src.value
        else:
            return None


def check_in_between_stmts(
    graph: networkx.DiGraph,
    blocks: dict[tuple[int, int], Block],
    defloc: AILCodeLocation,
    useloc: AILCodeLocation,
    predicate: Callable,
):
    use_block = blocks[(useloc.addr, useloc.block_idx)]
    def_block = blocks[(defloc.addr, defloc.block_idx)]

    # traverse the graph, go from use_block until we reach def_block, and look for Store statements
    seen = {use_block}
    queue = [use_block]
    while queue:
        block = queue.pop(0)

        starting_stmt_idx, ending_stmt_idx = 0, len(block.statements)
        if block is def_block:
            starting_stmt_idx = defloc.stmt_idx + 1
        if block is use_block:
            ending_stmt_idx = useloc.stmt_idx

        for i in range(starting_stmt_idx, ending_stmt_idx):
            if predicate(block.statements[i]):
                return True

        if block is def_block:
            continue

        for pred in graph.predecessors(block):
            if pred not in seen:
                seen.add(pred)
                queue.append(pred)

    return False


def has_store_stmt_in_between_stmts(
    graph: networkx.DiGraph,
    blocks: dict[tuple[int, int], Block],
    defloc: AILCodeLocation,
    useloc: AILCodeLocation,
) -> bool:
    return check_in_between_stmts(graph, blocks, defloc, useloc, lambda stmt: isinstance(stmt, Store))


def has_call_in_between_stmts(
    graph: networkx.DiGraph,
    blocks: dict[tuple[int, int], Block],
    defloc: AILCodeLocation,
    useloc: AILCodeLocation,
    skip_if_contains_vvar: int | None = None,
) -> bool:
    def _contains_call(stmt: Statement) -> bool:
        if isinstance(stmt, SideEffectStatement):
            return True
        # walk the statement and check if there is a call expression
        walker = AILBlacklistExprTypeWalker((Call,), skip_if_contains_vvar=skip_if_contains_vvar)
        walker.walk_statement(stmt)
        return walker.has_blacklisted_exprs

    return check_in_between_stmts(graph, blocks, defloc, useloc, _contains_call)


def has_load_expr_in_between_stmts(
    graph: networkx.DiGraph,
    blocks: dict[tuple[int, int], Block],
    defloc: AILCodeLocation,
    useloc: AILCodeLocation,
    skip_if_contains_vvar: int | None = None,
) -> bool:
    return check_in_between_stmts(
        graph, blocks, defloc, useloc, lambda stmt: has_load_expr(stmt, skip_if_contains_vvar=skip_if_contains_vvar)
    )


def is_vvar_propagatable(vvar: VirtualVariable, def_stmt: Statement, stack_arg_offsets: set[int] | None) -> bool:
    if isinstance(def_stmt, Assignment) and isinstance(def_stmt.src, Insert):
        # do not create huge insert chains
        return False
    if (
        isinstance(def_stmt, Assignment)
        and isinstance(def_stmt.dst, VirtualVariable)
        and def_stmt.dst.varid != vvar.varid
    ):
        # the definition statement is not directly assigning to the vvar; this is probably because the vvar happens to
        # be defined together in def_stmt.src, e.g., `vvar_781 = Reference(vvar_780)` where vvar_780 is first seen at
        # this statement. we cannot propagate vvar_780.
        return False
    if vvar.was_tmp or vvar.was_reg or vvar.was_parameter:
        return True
    if vvar.was_stack and isinstance(def_stmt, Assignment):
        if (
            stack_arg_offsets is not None
            and vvar.stack_offset in stack_arg_offsets
            and not isinstance(def_stmt.src, Phi)
        ):
            return True
        if (
            isinstance(def_stmt.src, VirtualVariable)
            and def_stmt.src.was_stack
            and def_stmt.src.stack_offset == vvar.stack_offset
        ):
            # special case: the following block
            #   ## Block 401e98
            #   00 | 0x401e98 | LABEL_401e98:
            #   01 | 0x401e98 | vvar_227{stack -12} = 𝜙@32b [((4202088, None), vvar_277{stack -12}), ((4202076, None),
            #                   vvar_278{stack -12})]
            #   02 | 0x401ea0 | return Conv(32->64, vvar_227{stack -12});
            # might be simplified to the following block after return duplication
            #   ## Block 401e98.1
            #   00 | 0x401e98 | LABEL_401e98__1:
            #   01 | 0x401e98 | vvar_279{stack -12} = vvar_277{stack -12}
            #   02 | 0x401ea0 | return Conv(32->64, vvar_279{stack -12});
            # in this case, vvar_279 is eliminatable.
            return True
    return False


def is_vvar_eliminatable(vvar: VirtualVariable, def_stmt: Statement | None) -> bool:
    if vvar.was_tmp or vvar.was_reg or vvar.was_parameter:
        return True
    if (  # noqa: SIM103
        vvar.was_stack
        and isinstance(def_stmt, Assignment)
        and isinstance(def_stmt.src, VirtualVariable)
        and def_stmt.src.was_stack
        and def_stmt.src.stack_offset == vvar.stack_offset
    ):
        # special case: the following block
        #   ## Block 401e98
        #   00 | 0x401e98 | LABEL_401e98:
        #   01 | 0x401e98 | vvar_227{stack -12} = 𝜙@32b [((4202088, None), vvar_277{stack -12}), ((4202076, None),
        #                   vvar_278{stack -12})]
        #   02 | 0x401ea0 | return Conv(32->64, vvar_227{stack -12});
        # might be simplified to the following block after return duplication
        #   ## Block 401e98.1
        #   00 | 0x401e98 | LABEL_401e98__1:
        #   01 | 0x401e98 | vvar_279{stack -12} = vvar_277{stack -12}
        #   02 | 0x401ea0 | return Conv(32->64, vvar_279{stack -12});
        # in this case, vvar_279 is eliminatable.
        return True
    return False


class _StackSlotLoadFinder(AILBlockViewer):
    """
    Finds a load from the stack bytes [lo, hi). `get_offset(addr, ins_addr)` gives the stack offset an address names,
    or None.
    """

    def __init__(self, get_offset: Callable[[Expression, int | None], int | None], lo: int, hi: int):
        super().__init__()
        self._get_offset = get_offset
        self._lo = lo
        self._hi = hi
        self.found = False

    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None):
        offset = self._get_offset(expr.addr, stmt.tags.get("ins_addr") if stmt is not None else None)
        if offset is not None and offset < self._hi and self._lo < offset + expr.size:
            self.found = True
        return super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)


def _stack_base_offset(addr: Expression, ins_addr: int | None) -> int | None:  # pylint:disable=unused-argument
    if isinstance(addr, StackBaseOffset) and isinstance(addr.offset, int):
        return addr.offset
    return None


def is_stack_slot_loaded(
    graph: networkx.DiGraph,
    block: Block,
    stmt_idx: int,
    offset: int,
    size: int,
    get_offset: Callable[[Expression, int | None], int | None] | None = None,
) -> bool:
    """
    Whether anything can load what statement `stmt_idx` of `block` stores into the `size` bytes of stack at `offset`:
    a load from those bytes on some path from the store that no other store to the whole slot crosses, whose value can
    matter.

    A load assigned to a virtual variable that nothing uses does not count, unless the assignment also calls something
    or holds a dirty expression: a call's stack arguments are loads too, and they stay whether or not anything uses the
    call's result.

    :param graph:       The function's graph of blocks, in SSA form.
    :param block:       The block of the store.
    :param stmt_idx:    The index of the store in its block.
    :param offset:      The stack offset of the slot.
    :param size:        The size of the slot in bytes.
    :param get_offset:  Gives the stack offset an address names, or None, from the address and the instruction address
                        of its statement. By default, only a StackBaseOffset names one.
    """
    if block not in graph:
        return True
    get_offset = get_offset or _stack_base_offset
    vvar_uses = get_vvar_uselocs(list(graph))
    finder = _StackSlotLoadFinder(get_offset, offset, offset + size)

    def _overwrites_slot(stmt: Statement) -> bool:
        return (
            isinstance(stmt, Store) and stmt.size >= size and get_offset(stmt.addr, stmt.tags.get("ins_addr")) == offset
        )

    def _reaches_load(blk: Block, first: int) -> bool | None:
        # True: a load reads the slot. False: a store overwrites it first. None: neither, so the successors decide.
        for idx in range(first, len(blk.statements)):
            stmt = blk.statements[idx]
            if (
                isinstance(stmt, Assignment)
                and isinstance(stmt.dst, VirtualVariable)
                and stmt.dst.varid not in vvar_uses
            ):
                walker = AILBlacklistExprTypeWalker((Call, FunctionLikeMacro, DirtyExpression))
                walker.walk_expression(stmt.src)
                if not walker.has_blacklisted_exprs:
                    continue
            finder.walk_statement(stmt, block=blk, stmt_idx=idx)
            if finder.found:
                return True
            if _overwrites_slot(stmt):
                return False
        return None

    r = _reaches_load(block, stmt_idx + 1)
    if r is not None:
        return r
    visited: set[Block] = set()
    queue = list(graph.successors(block))
    while queue:
        succ = queue.pop()
        if succ in visited:
            continue
        visited.add(succ)
        r = _reaches_load(succ, 0)
        if r is True:
            return True
        if r is None:
            queue.extend(graph.successors(succ))
    return False


__all__ = (
    "CONST_VVAR_LOAD_DIRTY_WHITELIST",
    "CONST_VVAR_LOAD_WHITELIST",
    "CONST_VVAR_TMP_WHITELIST",
    "CONST_VVAR_WHITELIST",
    "AILWhitelistExprTypeWalker",
    "VVarUsesCollector",
    "check_in_between_stmts",
    "clobber_def_ids",
    "clobber_def_vvars",
    "get_tmp_deflocs",
    "get_tmp_uselocs",
    "get_vvar_deflocs",
    "get_vvar_uselocs",
    "has_call_in_between_stmts",
    "has_ite_expr",
    "has_load_expr_in_between_stmts",
    "has_store_stmt_in_between_stmts",
    "is_const_and_vvar_assignment",
    "is_const_assignment",
    "is_const_vvar_load_assignment",
    "is_const_vvar_load_dirty_assignment",
    "is_phi_assignment",
    "is_stack_slot_loaded",
    "is_vvar_eliminatable",
    "phi_assignment_get_src",
)
