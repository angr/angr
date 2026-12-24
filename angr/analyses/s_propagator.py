from __future__ import annotations

import contextlib
import threading
from collections import defaultdict
from collections.abc import Mapping
from typing import TYPE_CHECKING

import networkx

from angr.ailment.block import Block
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    FLOAT_OPS,
    ITE,
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Expression,
    Insert,
    Load,
    Phi,
    Reinterpret,
    StackBaseOffset,
    Tmp,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import CAS, Assignment, ConditionalJump, Jump, Return, SideEffectStatement, Statement, Store
from angr.analyses.analysis import Analysis, register_analysis
from angr.code_location import AILCodeLocation
from angr.knowledge_plugins.functions import Function
from angr.rustylib.ailment import UsesDefs  # pylint:disable=import-error
from angr.utils.ail import dirty_has_side_effects, has_call
from angr.utils.ssa import (
    CONST_VVAR_LOAD_DIRTY_WHITELIST,
    CONST_VVAR_LOAD_WHITELIST,
    CONST_VVAR_TMP_WHITELIST,
    CONST_VVAR_WHITELIST,
    AILWhitelistExprTypeWalker,
    get_dirty_exprs,
    has_ite_expr,
    has_ite_stmt,
    has_reference_to_vvar,
    has_store_stmt_in_between_stmts,
    has_tmp_expr,
    is_const_and_vvar_assignment,
    is_const_assignment,
    is_const_vvar_load_assignment,
    is_const_vvar_load_dirty_assignment,
    is_const_vvar_tmp_assignment,
    is_phi_assignment,
    is_stack_address_expr,
    is_vvar_propagatable,
)

if TYPE_CHECKING:
    from angr.project import Project

# The cache of reusable AILBlockWalker instances, which are used by is_const_*(). The cache dict itself is
# owned by the corresponding Decompiler instance (so it is released when the Decompiler is gone). This thread-local
# points at the active Decompiler's walker cache for the duration of its run, which allows all SPropagator instances
# created during the same decompilation run share walkers.
# Make sure all walkers added to this cache are properly reset before using.
_tls = threading.local()


@contextlib.contextmanager
def sprop_cache_scope(cache: dict[tuple[type, ...], AILWhitelistExprTypeWalker]):
    """
    Install ``cache`` as the active AILBlockWalker cache for the current thread.
    """
    prev = getattr(_tls, "walker_cache", None)
    _tls.walker_cache = cache
    try:
        yield
    finally:
        _tls.walker_cache = prev


def _whitelist_walker(whitelist: tuple[type, ...]) -> AILWhitelistExprTypeWalker:
    cache = getattr(_tls, "walker_cache", None)
    if cache is None:
        # no active Decompiler scope (e.g. standalone SPropagator use); fall back to a throwaway walker
        return AILWhitelistExprTypeWalker(whitelist)
    walker = cache.get(whitelist)
    if walker is None:
        walker = AILWhitelistExprTypeWalker(whitelist)
        cache[whitelist] = walker
    return walker


_INF = float("inf")

# flag computations that the ccall rewriters emit as calls, which do not access memory
_FLAG_HELPER_CALLS = frozenset({"__CFADD__", "__OFADD__", "__OFSUB__", "__OFUMUL__", "__OFSMUL__", "__readeflags"})

# functions whose result points into the heap or is NULL, and never points into a global object
_ALLOCATOR_CALLS = frozenset(
    {
        "malloc",
        "calloc",
        "realloc",
        "reallocarray",
        "strdup",
        "strndup",
        "xmalloc",
        "xzalloc",
        "xcalloc",
        "xrealloc",
        "xnmalloc",
        "xnrealloc",
        "x2realloc",
        "x2nrealloc",
        "xcharalloc",
        "xmemdup",
        "xstrdup",
        "xstrndup",
        "ximalloc",
        "xicalloc",
        "xirealloc",
        "_Znwm",
        "_Znam",
        "_Znwj",
        "_Znaj",
    }
)


def _frame_addr(expr: Expression, sp_offsets: tuple[int, ...], sbo_vvars: Mapping[int, int] | None = None):
    """
    Return `(offset, base)` when `expr` is an address into the frame, and None otherwise.
    `offset` is None when the offset is not a known constant.
    `base` is the frame offset that the address is indexed from, or None when the base is unknown.
    """
    if isinstance(expr, StackBaseOffset):
        return expr.offset, expr.offset
    if isinstance(expr, Convert):
        return _frame_addr(expr.operand, sp_offsets, sbo_vvars)
    if isinstance(expr, UnaryOp):
        if expr.op == UnaryOpKind.Reference and isinstance(expr.operand, VirtualVariable) and expr.operand.was_stack:
            return expr.operand.stack_offset, expr.operand.stack_offset
        return None
    if isinstance(expr, VirtualVariable):
        if expr.was_reg and expr.reg_offset in sp_offsets:
            return None, None
        if sbo_vvars is not None and expr.varid in sbo_vvars:
            off = sbo_vvars[expr.varid]
            return off, off
        return None
    if isinstance(expr, BinaryOp) and expr.op in (BinaryOpKind.Add, BinaryOpKind.Sub):
        op0, op1 = expr.operands
        a0 = _frame_addr(op0, sp_offsets, sbo_vvars)
        if a0 is not None:
            if isinstance(op1, Const) and isinstance(op1.value, int) and a0[0] is not None:
                delta = op1.value if expr.op == BinaryOpKind.Add else -op1.value
                if op1.value >= 1 << (op1.bits - 1):
                    delta = delta - (1 << op1.bits) if expr.op == BinaryOpKind.Add else delta + (1 << op1.bits)
                return a0[0] + delta, a0[1]
            return None, a0[1]
        if expr.op == BinaryOpKind.Add:
            a1 = _frame_addr(op1, sp_offsets, sbo_vvars)
            if a1 is not None:
                if isinstance(op0, Const) and isinstance(op0.value, int) and a1[0] is not None:
                    delta = op0.value - (1 << op0.bits) if op0.value >= 1 << (op0.bits - 1) else op0.value
                    return a1[0] + delta, a1[1]
                return None, a1[1]
    return None


def _addr_region(addr: tuple[int | None, int | None], size: int | None) -> tuple[float, float]:
    """
    Return the frame bytes that an access or an escaped address may touch. `size` is None for an escaped address.
    An escaped address reaches up to the end of its object, and no object crosses the frame base.
    """
    offset, base = addr
    if offset is not None:
        if size is not None:
            return offset, offset + size
        return (offset, 0) if offset < 0 else (offset, _INF)
    if base is None:
        return -_INF, _INF
    return (-_INF, 0) if base < 0 else (0, _INF)


class _FrameEscapeCollector(AILBlockViewer):
    """
    Collect the frame addresses that a statement lets escape, and whether the statement may write memory.
    A frame address escapes unless it is the address of a memory access or a stack or frame pointer update.
    A call that is not a pure helper may write any global or heap location, and any frame slot whose address the
    call received.
    """

    def __init__(self, sp_offsets: tuple[int, ...], pure_calls: frozenset[str] = frozenset()):
        super().__init__()
        self.sp_offsets = sp_offsets
        self.pure_calls = pure_calls
        self.escaped: list[tuple[int | None, int | None]] = []
        self.writes = False
        self._in_addr = 0

    def reset(self) -> None:
        self.escaped.clear()
        self.writes = False
        self._in_addr = 0

    def _handle_expr(self, expr_idx, expr, stmt_idx, stmt, block):
        if not self._in_addr:
            addr = _frame_addr(expr, self.sp_offsets)
            if addr is not None:
                self.escaped.append(addr)
                return None
        return super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)

    def _walk_addr(self, addr, stmt_idx, stmt, block):
        self._in_addr += 1
        self._handle_expr(0, addr, stmt_idx, stmt, block)
        self._in_addr -= 1

    def _handle_Assignment(self, stmt_idx, stmt, block):
        if isinstance(stmt.dst, VirtualVariable) and stmt.dst.was_reg and stmt.dst.reg_offset in self.sp_offsets:
            self._walk_addr(stmt.src, stmt_idx, stmt, block)
        else:
            self._handle_expr(1, stmt.src, stmt_idx, stmt, block)

    def _handle_Store(self, stmt_idx, stmt, block):
        self._walk_addr(stmt.addr, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.data, stmt_idx, stmt, block)
        if stmt.guard is not None:
            self._handle_expr(2, stmt.guard, stmt_idx, stmt, block)

    def _handle_CAS(self, stmt_idx, stmt, block):
        self._walk_addr(stmt.addr, stmt_idx, stmt, block)
        for idx, e in enumerate((stmt.data_lo, stmt.data_hi, stmt.expd_lo, stmt.expd_hi)):
            if e is not None:
                self._handle_expr(idx + 1, e, stmt_idx, stmt, block)

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self._walk_addr(expr.addr, stmt_idx, stmt, block)

    def _handle_BinaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.op.name.startswith("Cmp"):
            # a comparison result does not carry the address
            self._in_addr += 1
            super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)
            self._in_addr -= 1
        else:
            super()._handle_BinaryOp(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VEXCCallExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        # flag computations are pure and do not carry the address
        self._in_addr += 1
        super()._handle_VEXCCallExpression(expr_idx, expr, stmt_idx, stmt, block)
        self._in_addr -= 1

    def _handle_SideEffectStatement(self, stmt_idx, stmt, block):
        self.writes = True
        super()._handle_SideEffectStatement(stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx, expr, stmt_idx, stmt, block):
        if not (isinstance(expr.target, str) and expr.target in self.pure_calls):
            self.writes = True
        # frame addresses in argument locations outside the prototype, from `Clinic._record_callsite_frame_escapes`
        self.escaped.extend((off, off) for off in expr.tags.get("frame_escapes", None) or ())
        in_addr, self._in_addr = self._in_addr, 0
        super()._handle_Call(expr_idx, expr, stmt_idx, stmt, block)
        self._in_addr = in_addr

    def _handle_DirtyExpression(self, expr_idx, expr, stmt_idx, stmt, block):
        if dirty_has_side_effects(expr):
            self.writes = True
        in_addr, self._in_addr = self._in_addr, 0
        super()._handle_DirtyExpression(expr_idx, expr, stmt_idx, stmt, block)
        self._in_addr = in_addr


class _FrameReadCollector(AILBlockViewer):
    """Collect the Loads and the stack variable reads of an expression."""

    def __init__(self):
        super().__init__()
        self.loads: list[Load] = []
        self.stack_vvars: list[VirtualVariable] = []

    def _handle_Load(self, expr_idx, expr, stmt_idx, stmt, block):
        self.loads.append(expr)
        return super()._handle_Load(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.was_stack:
            self.stack_vvars.append(expr)

    def _handle_UnaryOp(self, expr_idx, expr, stmt_idx, stmt, block):
        if expr.op == UnaryOpKind.Reference:
            # a reference is an address, not a read
            return None
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)


def is_const_arm_ite(expr: Expression) -> bool:
    """Check whether an expression is `c ? K1 : K2`, which is the branch select of a devirtualized VM."""
    return isinstance(expr, ITE) and isinstance(expr.iftrue, Const) and isinstance(expr.iffalse, Const)


class SPropagatorModel:
    """
    The SPropagator model that stores replacements for virtual variables.
    """

    def __init__(self):
        self.replacements: Mapping[AILCodeLocation, Mapping[Expression, Expression]] = {}
        # store vvars that are definitely dead (but usually not removed by default because they are stack variables)
        self.dead_vvar_ids: set[int] = set()
        # The `(use location, varid)` pairs of replacements that ignore the expression-depth guard. They move a
        # definition into its only use, or copy a shallow VM definition into the one statement that uses it.
        self.depth_exempt: set[tuple[AILCodeLocation, int]] = set()
        # The vvars whose definitions the VM rules copy into every use on purpose
        self.copied_vvar_ids: set[int] = set()


class SPropagator:
    """
    Constant and expression propagation that only supports SSA AIL graphs.

    Deliberately not an :class:`Analysis` for better speed.
    """

    def __init__(  # pylint: disable=too-many-positional-arguments
        self,
        project: Project,
        subject: Block | Function,
        *,
        ail_manager: Manager,
        func_graph: networkx.DiGraph | None = None,
        only_consts: bool = True,
        stack_pointer_tracker=None,
        graph_defs=None,
        func_args: set[VirtualVariable] | None = None,
        func_addr: int | None = None,
        stack_arg_offsets: set[int] | None = None,
        call_sp_adjustments: Mapping[int, int | None] | None = None,
        propagate_stack_addresses: bool = False,
    ):
        """
        :param propagate_stack_addresses:   Fold stack addresses that are stored in stack variables into their uses.
        """
        self.project = project
        self.kb = project.kb

        if isinstance(subject, Block):
            self.block = subject
            self.func = None
            self.mode = "block"
        elif isinstance(subject, Function):
            self.block = None
            self.func = subject
            self.mode = "function"
        else:
            raise TypeError(f"Unsupported subject type {type(subject)}")

        self.func_graph = func_graph
        self.func_addr = func_addr
        self.func_args = func_args
        self.only_consts = only_consts
        self._sp_tracker = stack_pointer_tracker
        # unique vvar definitions of the graph that a block subject belongs to, if they are known
        self._graph_defs = graph_defs
        if call_sp_adjustments is None and stack_pointer_tracker is not None:
            call_sp_adjustments = getattr(stack_pointer_tracker, "call_sp_adjustments", None)
        # Each call instruction maps to the sp change between the end of the instruction and its return site.
        # The sp change is None when it is unknown.
        self._call_sp_adjustments = call_sp_adjustments or {}
        self._ail_manager = ail_manager
        self.stack_arg_offsets = stack_arg_offsets
        # A devirtualized VM body keeps its operand-stack pointer in a stack slot. We fold that pointer
        # into its uses so that later passes can see the slots that the pointer addresses.
        self._propagate_stack_addresses = propagate_stack_addresses

        bp_as_gpr = False
        the_func = None
        if self.func is not None:
            the_func = self.func
        else:
            if self.func_addr is not None:
                with contextlib.suppress(KeyError):
                    the_func = self.kb.functions.get_by_addr(self.func_addr)
        if the_func is not None:
            bp_as_gpr = the_func.info.get("bp_as_gpr", False)
        self._bp_as_gpr = bp_as_gpr
        # registers whose values are frame addresses by construction
        self._frame_reg_offsets: tuple[int, ...] = tuple(
            off for off in (project.arch.sp_offset, None if bp_as_gpr else project.arch.bp_offset) if off is not None
        )
        self._frame_escape_sites: dict[tuple[int, int], list] | None = None
        self._frame_writers: dict[tuple[int, int], list[int]] = {}
        self._sbo_vvars: dict[int, int] | None = None
        self._nonglobal_ptr_vvars: set[int] | None = None
        self._stack_slot_defs: dict[tuple[int, int | None], list[tuple[int, float, float]]] | None = None

        # output
        self.model = SPropagatorModel()

        self._analyze()

    @property
    def replacements(self):
        return self.model.replacements

    @property
    def dead_vvar_ids(self):
        return self.model.dead_vvar_ids

    def _stack_base_offset_at_use(
        self,
        vvar_id: int,
        useloc: AILCodeLocation,
        reg_offset: int,
        vvar_deflocs: Mapping[int, tuple[VirtualVariable, AILCodeLocation]],
        blocks: Mapping[tuple[int, int], Block],
    ) -> int | None:
        """
        Stack offset held by an sp/bp vvar at one of its uses. An SSA vvar holds what its definition wrote, which is
        not necessarily the offset before the use's instruction: the use may have been propagated past a later sp
        update (`test byte [esp+1], 0x41; lea esp, [esp+4]; jne`). So take the offset after the defining instruction,
        at the entry of the defining block for a phi, or at the entry of the block or the function of the use when the
        vvar is defined outside the analyzed blocks. An unknown offset after the defining instruction or at the entry of
        the block of a phi stays unknown. For phi sources, and for definitions that are not the last write of the
        register in their instruction, we take the offset before the instruction of the use. An example is `leave`,
        which writes esp twice.
        """
        assert self._sp_tracker is not None
        use_ins = useloc.ins_addr
        use_block = blocks.get((useloc.block_addr, useloc.block_idx))
        if use_block is None or is_phi_assignment(use_block.statements[useloc.stmt_idx]):
            return self._sp_tracker.offset_before(use_ins, reg_offset)

        sb_offset = None
        def_entry = vvar_deflocs.get(vvar_id)
        graph_def = None
        if (
            (def_entry is None or def_entry[1].is_extern)
            and self._graph_defs is not None
            and reg_offset != self.project.arch.sp_offset
        ):
            # bp is defined in another block of the graph, and the use may have been propagated here from anywhere,
            # so we take the offset that the definition of bp gave.
            # We keep the offset at the entry of the block for sp, because SSA gives a call no definition of sp.
            # After a call, an sp variable stands for the register where the callee left it.
            graph_def = self._graph_defs.def_location(vvar_id)
        if graph_def is not None:
            def_block, def_stmt_idx = graph_def
            def_ins = def_block.statements[def_stmt_idx].tags.get("ins_addr")
            if is_phi_assignment(def_block.statements[def_stmt_idx]):
                entry_ins = next(
                    (stmt.tags["ins_addr"] for stmt in def_block.statements if "ins_addr" in stmt.tags), None
                )
                return None if entry_ins is None else self._sp_tracker.offset_before(entry_ins, reg_offset)
            if (
                def_ins is not None
                and def_ins != use_ins
                and self._is_last_reg_write_in_insn(def_block, def_stmt_idx, def_ins, reg_offset)
            ):
                return self._sp_tracker.offset_after(def_ins, reg_offset)
        elif def_entry is None or def_entry[1].is_extern:
            if self.mode == "function" and self.func_addr is not None:
                # live-in at function entry
                sb_offset = self._sp_tracker.offset_before(self.func_addr, reg_offset)
            else:
                # defined in another block: live-in at the entry of the use's block
                entry_ins = next(
                    (stmt.tags["ins_addr"] for stmt in use_block.statements if "ins_addr" in stmt.tags), None
                )
                if entry_ins is not None:
                    sb_offset = self._sp_tracker.offset_before(entry_ins, reg_offset)
        else:
            defloc = def_entry[1]
            def_ins = defloc.ins_addr
            def_block = blocks.get((defloc.block_addr, defloc.block_idx))
            if def_block is not None and is_phi_assignment(def_block.statements[defloc.stmt_idx]):
                # a phi holds the offset at the entry of its block
                entry_ins = next(
                    (stmt.tags["ins_addr"] for stmt in def_block.statements if "ins_addr" in stmt.tags), None
                )
                return None if entry_ins is None else self._sp_tracker.offset_before(entry_ins, reg_offset)
            if (
                def_block is not None
                and def_ins is not None
                and def_ins != use_ins
                and self._is_last_reg_write_in_insn(def_block, defloc.stmt_idx, def_ins, reg_offset)
            ):
                # an unknown offset stays unknown because a later instruction may hold another version of the register
                return self._sp_tracker.offset_after(def_ins, reg_offset)
        if sb_offset is not None:
            return sb_offset
        return self._sp_tracker.offset_before(use_ins, reg_offset)

    def _find_call_sp_defs(
        self,
        vvar_deflocs: Mapping[int, tuple[VirtualVariable, AILCodeLocation]],
        blocks: Mapping[tuple[int, int], Block],
    ) -> dict[int, tuple[int, int | None]]:
        """
        Find the sp variables defined by the last sp write of a call instruction, which is the return-address push.
        Each sp variable maps to the call instruction and the sp change until the call returns, or None if unknown.
        SSA gives a call no sp definition, so uses after the call read these sp variables after the callee moved sp.
        """
        sp_offset = self.project.arch.sp_offset
        out: dict[int, tuple[int, int | None]] = {}
        for vvar_id, (vvar, defloc) in vvar_deflocs.items():
            if defloc.is_extern or not vvar.was_reg or vvar.oident != sp_offset:
                continue
            block = blocks.get((defloc.block_addr, defloc.block_idx))
            if block is None:
                continue
            stmt = block.statements[defloc.stmt_idx]
            ins = stmt.tags.get("ins_addr")
            if ins is None or not self._is_last_reg_write_in_insn(block, defloc.stmt_idx, ins, sp_offset):
                continue
            if stmt.tags.get("sp_after_call"):
                # StackDeadStoreEliminator marked this definition, which already holds sp after the call
                continue
            if ins in self._call_sp_adjustments:
                out[vvar_id] = ins, self._call_sp_adjustments[ins]
                continue
            for later in block.statements[defloc.stmt_idx + 1 :]:
                if later.tags.get("ins_addr") != ins:
                    break
                if has_call(later):
                    out[vvar_id] = ins, None
                    break
        return out

    @staticmethod
    def _ins_addr_at(blocks: Mapping[tuple[int, int], Block], loc: AILCodeLocation) -> int | None:
        block = blocks.get((loc.block_addr, loc.block_idx))
        if block is None:
            return None
        return block.statements[loc.stmt_idx].tags.get("ins_addr")

    def _value_after_call(self, value: Expression, adjustment: int | None) -> Expression | None:
        if adjustment is None:
            return None
        if adjustment == 0:
            return value
        if isinstance(value, StackBaseOffset):
            return StackBaseOffset(self._ail_manager.next_atom(), value.bits, value.offset + adjustment, **value.tags)
        if isinstance(value, Const) and isinstance(value.value, int):
            mask = (1 << value.bits) - 1
            return Const(self._ail_manager.next_atom(), (value.value + adjustment) & mask, value.bits, **value.tags)
        return BinaryOp(
            self._ail_manager.next_atom(),
            BinaryOpKind.Add,
            [value, Const(self._ail_manager.next_atom(), adjustment, value.bits)],
            False,
            bits=value.bits,
            **value.tags,
        )

    @staticmethod
    def _is_last_reg_write_in_insn(block: Block, stmt_idx: int, ins_addr: int, reg_offset: int) -> bool:
        stmt = block.statements[stmt_idx]
        if not isinstance(stmt, Assignment) or isinstance(stmt.src, Phi):
            return False
        for later in block.statements[stmt_idx + 1 :]:
            if later.tags.get("ins_addr") != ins_addr:
                break
            if (
                isinstance(later, Assignment)
                and isinstance(later.dst, VirtualVariable)
                and later.dst.was_reg
                and later.dst.reg_offset == reg_offset
            ):
                return False
        return True

    @staticmethod
    def _address_taken(vvar: VirtualVariable, uselocs, blocks) -> bool:
        """Check whether a use takes the address of this stack variable."""
        return vvar.was_stack and any(
            has_reference_to_vvar(blocks[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx], vvar.varid)
            for loc in uselocs
        )

    def _propagate_const_stack_slot(
        self, vvar, defloc, blocks, vvar_deflocs, uses_defs, replacements, vvarid_to_vvar, const_vvars
    ) -> None:
        """
        In a devirtualized VM body, copy an integer constant held in a stack slot into every non-phi use.
        VM entries push the encrypted VIP onto the stack, and duplicated entry blocks read the encrypted VIP.
        """
        stmt = blocks[(defloc.block_addr, defloc.block_idx)].statements[defloc.stmt_idx]
        r, v = is_const_assignment(stmt, only_consts=True)
        if not (
            r
            and isinstance(v, Const)
            and isinstance(v.value, int)
            and isinstance(stmt.dst, VirtualVariable)
            and stmt.dst.varid == vvar.varid
        ):
            return
        uses = uses_defs.vvar_uses(vvar.varid)
        if not uses:
            return
        uselocs = {loc for _, loc in uses}
        if self._address_taken(vvar, uselocs, blocks):
            return
        slot_defs = self._slot_defs(vvar_deflocs, blocks)
        # The constant reaches a use only if no call may write the slot through an escaped address, and no other
        # frame write may reach the use on the way.
        reached = {
            loc
            for loc in uselocs
            if not self._call_may_clobber_frame_read(vvar.varid, stmt.dst, defloc, loc, blocks, const_vvars)
            and not self._slot_redefined_between(blocks, defloc, loc, vvar, slot_defs)
        }
        if not reached:
            return
        vvarid_to_vvar[vvar.varid] = vvar
        if reached == uselocs:
            const_vvars[vvar.varid] = v
        for vvar_at_use, useloc in uses:
            if useloc in reached and not is_phi_assignment(
                blocks[(useloc.block_addr, useloc.block_idx)].statements[useloc.stmt_idx]
            ):
                self.replace(replacements, useloc, vvar_at_use, v)

    def _slot_defs(self, vvar_deflocs, blocks) -> dict[tuple[int, int | None], list[tuple[int, float, float]]]:
        """
        For each block, collect `(stmt idx, start, end)` of every frame write.
        A frame write is a stack variable definition, or a store to a frame address that stack SSA did not resolve.
        """
        if self._stack_slot_defs is None:
            defs = defaultdict(list)
            for v, loc in vvar_deflocs.values():
                if v.was_stack and not loc.is_extern:
                    key = (loc.block_addr, loc.block_idx)
                    defs[key].append((loc.stmt_idx, v.stack_offset, v.stack_offset + v.size))
            for key, block in blocks.items():
                for idx, stmt in enumerate(block.statements):
                    if isinstance(stmt, Store):
                        addr = _frame_addr(stmt.addr, self._frame_reg_offsets)
                        if addr is not None:
                            defs[key].append((idx, *_addr_region(addr, stmt.size)))
            self._stack_slot_defs = defs
        return self._stack_slot_defs

    def _slot_redefined_between(self, blocks, defloc, useloc, vvar, slot_defs) -> bool:
        """Check whether a frame write that overlaps `vvar` is on a path from `defloc` to `useloc`."""
        assert self.func_graph is not None
        lo, hi = vvar.stack_offset, vvar.stack_offset + vvar.size
        def_block = blocks[(defloc.block_addr, defloc.block_idx)]
        queue = [(blocks[(useloc.block_addr, useloc.block_idx)], True)]
        visited = set()
        while queue:
            block, initial = queue.pop()
            if not initial:
                if block in visited:
                    continue
                visited.add(block)
            end = useloc.stmt_idx if initial else len(block.statements)
            start = defloc.stmt_idx + 1 if block is def_block else 0
            for idx, dlo, dhi in slot_defs.get((block.addr, block.idx), ()):
                if start <= idx < end and dlo < hi and lo < dhi:
                    return True
            if block is def_block:
                continue
            queue.extend((pred, False) for pred in self.func_graph.predecessors(block) if pred not in visited)
        return False

    def _frame_info(self, blocks: Mapping[tuple[int, int], Block]):
        """
        For each block, collect `[(stmt idx, frame region)]` for the frame addresses that escape there, and the
        indices of the statements that may write memory.
        These statements are calls other than pure intrinsics, and dirty helpers with side effects.
        """
        if self._frame_escape_sites is None:
            sites = defaultdict(list)
            writers = {}
            from angr.analyses.decompiler.block_walkers import PURE_INTRINSIC_CALLS  # pylint:disable=import-outside-toplevel

            collector = _FrameEscapeCollector(self._frame_reg_offsets, PURE_INTRINSIC_CALLS | _FLAG_HELPER_CALLS)
            for key, block in blocks.items():
                idxs = []
                for idx, stmt in enumerate(block.statements):
                    collector.reset()
                    collector.walk_statement(stmt, block, idx)
                    for addr in collector.escaped:
                        sites[key].append((idx, _addr_region(addr, None)))
                    if collector.writes:
                        idxs.append(idx)
                if idxs:
                    writers[key] = idxs
            self._frame_escape_sites = sites
            self._frame_writers = writers
        return self._frame_escape_sites, self._frame_writers

    def _ranges_between(
        self, blocks: Mapping[tuple[int, int], Block], defloc: AILCodeLocation, useloc: AILCodeLocation, varid: int
    ):
        """
        Get the `(block, start, end)` statement ranges on some path from `defloc` to `useloc`.
        The ranges include the statements after the use when a loop executes the use again.
        """
        assert self.func_graph is not None
        use_block = blocks[(useloc.block_addr, useloc.block_idx)]
        def_block = blocks[(defloc.block_addr, defloc.block_idx)]
        visited = set()
        use_stmt = use_block.statements[useloc.stmt_idx]
        if is_phi_assignment(use_stmt):
            # a phi reads the variable at the end of the predecessors it comes from
            assert isinstance(use_stmt, Assignment) and isinstance(use_stmt.src, Phi)
            queue = [
                (blocks[src], False)
                for src, vvar in use_stmt.src.src_and_vvars
                if vvar is not None and vvar.varid == varid and src in blocks
            ]
        else:
            queue = [(use_block, True)]
        while queue:
            block, initial = queue.pop()
            if initial:
                end = useloc.stmt_idx
            else:
                if block in visited:
                    continue
                visited.add(block)
                end = len(block.statements)
            start = defloc.stmt_idx + 1 if block is def_block else 0
            yield block, start, end
            if block is def_block:
                continue
            for pred in self.func_graph.predecessors(block):
                if pred not in visited:
                    queue.append((pred, False))

    def _memory_writers_between(
        self, blocks: Mapping[tuple[int, int], Block], defloc: AILCodeLocation, useloc: AILCodeLocation, varid: int
    ) -> list[tuple[Block, int]]:
        """
        Get the calls on some path from `defloc` to `useloc`.
        The calls include the ones after the use when a loop executes the use again.
        """
        _, writers = self._frame_info(blocks)
        out = []
        for block, start, end in self._ranges_between(blocks, defloc, useloc, varid):
            for i in writers.get((block.addr, block.idx), ()):
                if start <= i < end:
                    out.append((block, i))
        return out

    def _drop_clobbered_memory_reads(self, replacements, vvar_deflocs, blocks, const_vvars) -> None:
        """Drop replacements that move a memory read across a call that may write the memory that it reads."""
        if not self._frame_info(blocks)[1]:
            return
        for useloc, use_reps in replacements.items():
            for vvar_at_use, value in list(use_reps.items()):
                if isinstance(value, (Const, StackBaseOffset)) or not isinstance(vvar_at_use, VirtualVariable):
                    continue
                varid = vvar_at_use.varid
                def_entry = vvar_deflocs.get(varid)
                if def_entry is None or def_entry[1].is_extern:
                    continue
                if self._call_may_clobber_read(varid, value, def_entry[1], useloc, blocks, const_vvars):
                    del use_reps[vvar_at_use]

    def _call_may_clobber_read(self, varid, src, defloc, useloc, blocks, const_vvars) -> bool:
        args = varid, src, defloc, useloc, blocks, const_vvars
        return self._call_may_clobber_nonframe_read(*args) or self._call_may_clobber_frame_read(*args)

    def _frame_addr_vvars(self, const_vvars: Mapping[int, Expression]) -> dict[int, int]:
        """Get the vvars that hold a frame address."""
        if self._sbo_vvars is None:
            self._sbo_vvars = {k: v.offset for k, v in const_vvars.items() if isinstance(v, StackBaseOffset)}
        return self._sbo_vvars

    def _call_may_clobber_nonframe_read(
        self,
        varid: int,
        src: Expression,
        defloc: AILCodeLocation,
        useloc: AILCodeLocation,
        blocks: Mapping[tuple[int, int], Block],
        const_vvars: Mapping[int, Expression],
    ) -> bool:
        """
        Check whether moving `src` from `defloc` to `useloc` lets a Load outside the frame cross a call.
        Any call may write any global or heap location.
        """
        reads = _FrameReadCollector()
        reads.walk_expression(src)
        if not reads.loads:
            return False
        sbo_vvars = self._frame_addr_vvars(const_vvars)
        if all(_frame_addr(load.addr, self._frame_reg_offsets, sbo_vvars) is not None for load in reads.loads):
            return False
        return bool(self._memory_writers_between(blocks, defloc, useloc, varid))

    def _call_may_clobber_frame_read(
        self,
        varid: int,
        src: Expression,
        defloc: AILCodeLocation,
        useloc: AILCodeLocation,
        blocks: Mapping[tuple[int, int], Block],
        const_vvars: Mapping[int, Expression],
    ) -> bool:
        """
        Check whether moving `src`, the definition of `varid`, from `defloc` to `useloc` lets one of its frame reads
        cross a call that may write the slot.
        A frame read is a Load, or a stack variable whose single SSA version does not see writes through its address.
        A call may write the slot when an escaped address of the object of the slot reaches the call.
        """
        reads = _FrameReadCollector()
        reads.walk_expression(src)
        if not reads.loads and not reads.stack_vvars:
            return False
        regions = [(v.stack_offset, v.stack_offset + v.size) for v in reads.stack_vvars]
        if reads.loads:
            sbo_vvars = self._frame_addr_vvars(const_vvars)
            for load in reads.loads:
                addr = _frame_addr(load.addr, self._frame_reg_offsets, sbo_vvars)
                if addr is not None:
                    regions.append(_addr_region(addr, load.size))
        if not regions:
            return False
        escape_sites = {}
        for key, sites in self._frame_info(blocks)[0].items():
            idxs = [idx for idx, (lo, hi) in sites if any(lo < rhi and rlo < hi for rlo, rhi in regions)]
            if idxs:
                escape_sites[key] = min(idxs)
        if not escape_sites:
            return False
        writers = self._memory_writers_between(blocks, defloc, useloc, varid)
        if not writers:
            return False
        for block, idx in writers:
            first = escape_sites.get((block.addr, block.idx))
            if first is not None and first <= idx:
                return True
        # look for an escape in a block that can reach a writer
        assert self.func_graph is not None
        seen = set()
        queue = [pred for block, _ in writers for pred in self.func_graph.predecessors(block)]
        while queue:
            block = queue.pop()
            if block in seen:
                continue
            seen.add(block)
            if (block.addr, block.idx) in escape_sites:
                return True
            queue.extend(self.func_graph.predecessors(block))
        return False

    def _is_allocator_call(self, expr) -> bool:
        if not isinstance(expr, Call):
            return False
        target = expr.target
        if isinstance(target, Const) and isinstance(target.value, int):
            func = None
            with contextlib.suppress(KeyError):
                func = self.kb.functions.get_by_addr(target.value)
            target = func.name if func is not None else None
        return isinstance(target, str) and target in _ALLOCATOR_CALLS

    def _ptr_alternatives(self, expr: Expression, sbo_vvars: Mapping[int, int]) -> list[frozenset[int]]:
        """
        Get the ways in which `expr` may be a pointer into the frame or the heap.
        Each alternative is a set of vvars that must all hold pointers into the frame or the heap. An empty set means
        a frame address. We assume that pointer arithmetic stays within its object.
        """
        if _frame_addr(expr, self._frame_reg_offsets, sbo_vvars) is not None:
            return [frozenset()]
        if isinstance(expr, VirtualVariable):
            # the SSA value of a stack variable may miss writes through its escaped address
            return [] if expr.was_stack else [frozenset((expr.varid,))]
        if isinstance(expr, Convert):
            return self._ptr_alternatives(expr.operand, sbo_vvars)
        if isinstance(expr, BinaryOp) and expr.op in (BinaryOpKind.Add, BinaryOpKind.Sub):
            alts = self._ptr_alternatives(expr.operands[0], sbo_vvars)
            if expr.op == BinaryOpKind.Add:
                alts = alts + self._ptr_alternatives(expr.operands[1], sbo_vvars)
            return alts
        return []

    def _nonglobal_ptrs(self, vvar_deflocs, blocks, const_vvars) -> set[int]:
        """
        Get the vvars that hold a pointer into the frame or into memory returned by an allocator.
        These pointers never point into a global object.
        We compute the greatest fixpoint so that loop-carried pointers qualify.
        """
        if self._nonglobal_ptr_vvars is not None:
            return self._nonglobal_ptr_vvars
        sbo_vvars = self._frame_addr_vvars(const_vvars)
        alts: dict[int, list[frozenset[int]]] = {}
        for varid, (_, defloc) in vvar_deflocs.items():
            if defloc.is_extern:
                continue
            stmt = blocks[(defloc.block_addr, defloc.block_idx)].statements[defloc.stmt_idx]
            if isinstance(stmt, SideEffectStatement):
                if (
                    isinstance(stmt.ret_expr, VirtualVariable)
                    and stmt.ret_expr.varid == varid
                    and self._is_allocator_call(stmt.expr)
                ):
                    alts[varid] = [frozenset()]
                continue
            if not (isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid == varid):
                continue
            if self._is_allocator_call(stmt.src):
                alts[varid] = [frozenset()]
            elif isinstance(stmt.src, Phi):
                srcs = [v.varid if v is not None else None for _, v in stmt.src.src_and_vvars]
                if srcs and None not in srcs:
                    alts[varid] = [frozenset(srcs)]
            else:
                a = self._ptr_alternatives(stmt.src, sbo_vvars)
                if a:
                    alts[varid] = a
        result = set(alts)
        changed = True
        while changed:
            changed = False
            for varid in list(result):
                if not any(alt <= result for alt in alts[varid]):
                    result.discard(varid)
                    changed = True
        self._nonglobal_ptr_vvars = result
        return result

    def _global_may_be_written(
        self,
        blocks: Mapping[tuple[int, int], Block],
        varid: int,
        gv_addr: int,
        gv_size: int,
        defloc: AILCodeLocation,
        useloc: AILCodeLocation,
        vvar_deflocs,
        const_vvars,
    ) -> bool:
        """
        Check whether a Store or CAS on some path from `defloc` to `useloc` may write the global
        `[gv_addr, gv_addr + gv_size)`. The Store or CAS either writes to an overlapping constant address, or writes
        through a pointer that is not proven to point into the frame or the heap.
        """
        for block, start, end in self._ranges_between(blocks, defloc, useloc, varid):
            for idx in range(start, end):
                stmt = block.statements[idx]
                if not isinstance(stmt, (Store, CAS)):
                    continue
                addr = stmt.addr
                if isinstance(addr, Const) and isinstance(addr.value, int):
                    if addr.value < gv_addr + gv_size and gv_addr < addr.value + stmt.size:
                        return True
                    continue
                ng = self._nonglobal_ptrs(vvar_deflocs, blocks, const_vvars)
                if not any(alt <= ng for alt in self._ptr_alternatives(addr, self._frame_addr_vvars(const_vvars))):
                    return True
        return False

    @staticmethod
    def vvar_propagation(
        vvar: VirtualVariable,
        stmt: Statement,
        defloc: AILCodeLocation,
        uses,
        blocks: Mapping[tuple[int, int], Block],
        func_graph,
        vvar_deflocs: Mapping[int, tuple[VirtualVariable, AILCodeLocation]],
        ret_or_jump_sites: set[tuple[int, int | None, int]],
        propagate_stack_addresses: bool,
    ) -> tuple[bool | None, list[AILCodeLocation]]:
        """
        Decide whether every use of a propagatable vvar is replaced with its definition.
        The decision is True, False for never, or None when this rule does not decide.
        We also return the uses that are exempt from the depth limit.
        `uses` holds an `(expression, location)` pair per occurrence.
        """
        uses_set = set(uses)
        useloc_to_count: defaultdict[AILCodeLocation, int] = defaultdict(int)
        for _, loc in uses:
            useloc_to_count[loc] += 1
        if SPropagator._address_taken(vvar, useloc_to_count, blocks):
            # a use takes the address of the slot instead of its value
            return False, []
        exempt: list[AILCodeLocation] = []
        if len(uses_set) == 1:
            _, useloc = next(iter(uses_set))
            assert useloc.block_addr is not None and useloc.stmt_idx is not None
            use_stmt = blocks[(useloc.block_addr, useloc.block_idx)].statements[useloc.stmt_idx]
            if propagate_stack_addresses and vvar.was_stack:
                # in a devirtualized VM body, a slot definition folds into its only use at any depth
                exempt.append(useloc)
            if (
                not SPropagator._is_phi_source_mismatch(stmt, use_stmt, vvar_deflocs, blocks)
                and is_const_vvar_load_assignment(stmt, walker_cached=_whitelist_walker(CONST_VVAR_LOAD_WHITELIST))
                and not has_store_stmt_in_between_stmts(func_graph, blocks, defloc, useloc)
                and not has_tmp_expr(stmt.src)
            ):
                # we can propagate this load because there is no store between its def and use
                return True, exempt
            if is_const_and_vvar_assignment(
                stmt, walker_cached=_whitelist_walker(CONST_VVAR_WHITELIST)
            ) and not has_tmp_expr(stmt.src):
                # if the useloc is a phi assignment statement, ensure that stmt.src is the same as the phi variable
                if is_phi_assignment(use_stmt):
                    assert (
                        isinstance(use_stmt, Assignment)
                        and isinstance(use_stmt.dst, VirtualVariable)
                        and isinstance(use_stmt.src, Phi)
                    )
                    return (
                        isinstance(stmt.src, VirtualVariable)
                        and stmt.src.oident == use_stmt.dst.oident
                        and stmt.src.category == use_stmt.dst.category
                    ), exempt
                return True, exempt
            return None, exempt

        if not is_const_and_vvar_assignment(stmt, walker_cached=_whitelist_walker(CONST_VVAR_WHITELIST)):
            return None, exempt
        if (
            propagate_stack_addresses
            and len(useloc_to_count) == 1
            and stmt.src.depth <= 3
            and not has_tmp_expr(stmt.src)
        ):
            # In a devirtualized VM body, every use is in one statement, which may be a branch condition.
            # We duplicate the shallow definition.
            useloc = next(iter(useloc_to_count))
            use_stmt = blocks[(useloc.block_addr, useloc.block_idx)].statements[useloc.stmt_idx]
            if not is_phi_assignment(use_stmt):
                if vvar.was_stack:
                    # MBA folds need the copies in conditions that are already past the depth guard, so we exempt
                    # this use.
                    exempt.append(useloc)
                return True, exempt
        non_exitsite_uselocs = []
        exitsite_uselocs_to_count: defaultdict[AILCodeLocation, int] = defaultdict(int)
        for _, loc in uses:
            if (loc.block_addr, loc.block_idx, loc.stmt_idx) in ret_or_jump_sites:
                exitsite_uselocs_to_count[loc] += 1
            else:
                non_exitsite_uselocs.append(loc)
        if not exitsite_uselocs_to_count or max(exitsite_uselocs_to_count.values()) == 1:
            if len(non_exitsite_uselocs) == 1:
                # this vvar is used once if we exclude its uses at ret sites or jump sites, and used at most once at
                # every exit site. we can propagate it
                return True, exempt
            if (
                len(set(non_exitsite_uselocs)) == 1
                and (not has_ite_expr(stmt.src) or (propagate_stack_addresses and is_const_arm_ite(stmt.src)))
                and not has_tmp_expr(stmt.src)
            ):
                useloc = non_exitsite_uselocs[0]
                assert useloc.block_addr is not None
                assert useloc.stmt_idx is not None
                useloc_stmt = blocks[(useloc.block_addr, useloc.block_idx)].statements[useloc.stmt_idx]
                if (
                    stmt.src.depth <= 3 or (propagate_stack_addresses and is_const_arm_ite(stmt.src))
                ) and not has_ite_stmt(useloc_stmt):
                    # remove duplicate use locs (e.g., if the variable is used multiple times by the same statement)
                    # - but ensure stmt is simple enough
                    return True, exempt
        return None, exempt

    @staticmethod
    def copy_propagated(
        vvar: VirtualVariable,
        stmt: Statement,
        defloc: AILCodeLocation,
        uses,
        blocks: Mapping[tuple[int, int], Block],
        func_graph,
        vvar_deflocs: Mapping[int, tuple[VirtualVariable, AILCodeLocation]],
        stack_arg_offsets: set[int] | None,
        propagate_stack_addresses: bool,
    ) -> bool:
        """
        Check whether the propagator replaces every use of `vvar` with its definition `stmt` and keeps the definition.
        `stmt` must be a copy, which only has constants and vvars.
        `uses` holds the `(expression, location)` pair of each use.
        Variable unification uses this method.
        """
        if not (
            isinstance(stmt, Assignment)
            and is_const_and_vvar_assignment(stmt, walker_cached=_whitelist_walker(CONST_VVAR_WHITELIST))
            and not has_tmp_expr(stmt.src)
            and not is_phi_assignment(stmt)
        ):
            return False
        uses = list(uses)
        if (
            (vvar.was_reg or vvar.was_stack)
            and len(set(uses)) == 2
            and SPropagator.is_vvar_used_for_addr_loading_switch_case({loc for _, loc in uses}, blocks)
        ):
            # the switch-case rule propagates the copy and removes it
            return False
        if not is_vvar_propagatable(vvar, stmt, stack_arg_offsets, propagate_stack_addresses):
            return False
        ret_or_jump_sites = set()
        for bb in blocks.values():
            if bb.statements and isinstance(bb.statements[-1], (Return, Jump)):
                ret_or_jump_sites.add((bb.addr, bb.idx, len(bb.statements) - 1))
        decision, _ = SPropagator.vvar_propagation(
            vvar, stmt, defloc, uses, blocks, func_graph, vvar_deflocs, ret_or_jump_sites, propagate_stack_addresses
        )
        return bool(decision)

    def _analyze(self):
        blocks: dict[tuple[int, int], Block]
        match self.mode:
            case "block":
                assert self.block is not None
                blocks = {(self.block.addr, self.block.idx): self.block}
            case "function":
                assert self.func_graph is not None
                blocks = {(block.addr, block.idx): block for block in self.func_graph}
            case _:
                raise NotImplementedError

        # the def/use sites of the blocks; uses and tmps are built only for what is asked about below
        uses_defs = UsesDefs(blocks.values())
        vvar_deflocs = uses_defs.vvar_defs()
        call_sp_defs = self._find_call_sp_defs(vvar_deflocs, blocks)

        # update vvar_deflocs using function arguments
        if self.func_args:
            for func_arg in self.func_args:
                vvar_deflocs[func_arg.varid] = func_arg, AILCodeLocation.make_extern(func_arg.varid)

        # find all ret sites and indirect jump sites
        retsites: set[tuple[int, int | None, int]] = set()
        jumpsites: set[tuple[int, int | None, int]] = set()
        for bb in blocks.values():
            if bb.statements:
                if isinstance(bb.statements[-1], Return):
                    retsites.add((bb.addr, bb.idx, len(bb.statements) - 1))
                elif isinstance(bb.statements[-1], Jump):
                    jumpsites.add((bb.addr, bb.idx, len(bb.statements) - 1))

        replacements = defaultdict(dict)

        # find constant and other propagatable assignments
        vvarid_to_vvar: dict[int, VirtualVariable] = {}
        const_vvars: dict[int, Const | StackBaseOffset] = {}
        phi_varids: dict[int, set[int | None]] = {}  # mapping from phi_varid to source var IDs
        for vvar_id, (vvar, defloc) in vvar_deflocs.items():
            if not vvar.was_reg and not vvar.was_parameter and not vvar.was_tmp:
                if (
                    self.mode == "function"
                    and self._propagate_stack_addresses
                    and vvar.was_stack
                    and not defloc.is_extern
                ):
                    self._propagate_const_stack_slot(
                        vvar, defloc, blocks, vvar_deflocs, uses_defs, replacements, vvarid_to_vvar, const_vvars
                    )
                continue

            vvarid_to_vvar[vvar_id] = vvar

            if defloc.is_extern:
                continue

            assert defloc.block_addr is not None
            assert defloc.stmt_idx is not None

            block = blocks[(defloc.block_addr, defloc.block_idx)]
            stmt = block.statements[defloc.stmt_idx]
            if isinstance(stmt, Assignment) and not (
                isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid == vvar_id
            ):
                # come back later, this is not the def you're looking for
                continue
            if isinstance(stmt, Assignment) and isinstance(stmt.src, Insert):
                # Do not propagate Inserts
                # if this is not acceptable, just make sure we don't proagate inserts into the base of other inserts...
                continue
            if is_phi_assignment(stmt):
                assert isinstance(stmt, Assignment) and isinstance(stmt.src, Phi)
                phi_varids[vvar_id] = {
                    src_vvar.varid if src_vvar is not None else None for _, src_vvar in stmt.src.src_and_vvars
                }
            r, v = is_const_assignment(stmt)
            const_value = v
            if r and v is not None and v.tags.get("always_propagate", False):
                # constant propagation
                pass
            elif (
                self.stack_arg_offsets is not None
                and isinstance(stmt, Assignment)
                and isinstance(stmt.dst, VirtualVariable)
                and stmt.dst.was_stack
                and stmt.dst.stack_offset in self.stack_arg_offsets
                and not isinstance(stmt.src, (Phi, Call))
            ):
                # force propagation of stack variables to callsites; we set v to stmt.src, but const_value stays None
                # (never a call: a result slot in the argument area must not re-issue the call at every use)
                r = True
                v = stmt.src
            elif not vvar.was_reg and not vvar.was_parameter and not (r and vvar.was_tmp):
                # a constant stays a constant wherever a former tmp is read
                continue

            vvarid_to_vvar[vvar_id] = vvar

            if r:
                # replace wherever it's used
                assert v is not None
                if const_value is not None:
                    const_vvars[vvar_id] = const_value
                for vvar_at_use, useloc in uses_defs.vvar_uses(vvar_id):
                    self.replace(replacements, useloc, vvar_at_use, v)

        # function mode only
        if self.mode == "function":
            assert self.func_graph is not None
            # find phi assignments whose source vvars are all constants/stackptrs
            # iterate until it reaches a fixed point
            changed = True
            while changed:
                changed = False
                for vvar_id, src_varids in phi_varids.items():
                    vvar, defloc = vvar_deflocs[vvar_id]
                    if vvar_id in const_vvars:
                        continue
                    if defloc.is_extern:
                        continue

                    assert defloc.block_addr is not None
                    assert defloc.stmt_idx is not None

                    if not vvar.was_reg and not vvar.was_parameter:
                        continue
                    if None in src_varids:
                        continue

                    expanded_src_varids = self._nonphi_src_varids(src_varids, phi_varids)
                    if None not in expanded_src_varids and all(varid in const_vvars for varid in expanded_src_varids):
                        all_int_src_varids: set[int] = {varid for varid in expanded_src_varids if varid is not None}
                        # a phi reads its sources at the end of their blocks, which is after a call
                        src_consts = {
                            varid: self._value_after_call(const_vvars[varid], call_sp_defs[varid][1])
                            if varid in call_sp_defs
                            else const_vvars[varid]
                            for varid in all_int_src_varids
                        }
                        if any(v is None for v in src_consts.values()):
                            continue
                        src_values = {
                            (True, v.value) if isinstance(v, Const) else (False, v.offset) for v in src_consts.values()
                        }
                        if len(src_values) == 1:
                            # replace it!
                            const_value = src_consts[next(iter(all_int_src_varids))]
                            const_vvars[vvar.varid] = const_value
                            for vvar_at_use, useloc in uses_defs.vvar_uses(vvar.varid):
                                self.replace(replacements, useloc, vvar_at_use, const_value)
                            changed = True

            ret_or_jump_sites = retsites | jumpsites
            for vvar_id, (vvar, defloc) in vvar_deflocs.items():
                if not uses_defs.has_vvar_uses(vvar_id):
                    continue
                if vvar_id in const_vvars:
                    continue
                if defloc.is_extern:
                    continue

                vvar_uselocs_set = set(uses_defs.vvar_uses(vvar_id))  # deduplicate
                vvar_useloc_to_count: defaultdict[AILCodeLocation, int] = defaultdict(int)
                for _, useloc in uses_defs.vvar_uses(vvar_id):
                    vvar_useloc_to_count[useloc] += 1

                block = blocks[(defloc.block_addr, defloc.block_idx)]
                stmt = block.statements[defloc.stmt_idx]

                if not (
                    isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable) and stmt.dst.varid == vvar_id
                ):
                    # come back later, this is not the def you're looking for
                    continue

                if (
                    (vvar.was_reg or vvar.was_parameter)
                    and sum(vvar_useloc_to_count.values()) <= 2
                    and isinstance(stmt.src, Load)
                    and not has_tmp_expr(stmt.src)
                ):
                    # do we want to propagate this Load expression if it's used for less than twice?
                    # it's often seen in the following pattern, where propagation will be beneficial:
                    #    v0 = Load(...)
                    #    if (!v0) {
                    #       v1 = v0 + 1;
                    #    }
                    can_replace = True
                    for vvar_useloc in vvar_useloc_to_count:
                        if has_store_stmt_in_between_stmts(self.func_graph, blocks, defloc, vvar_useloc):
                            can_replace = False

                    if can_replace:
                        # we can propagate this load because there is no store between its def and use
                        for vvar_used, vvar_useloc in vvar_uselocs_set:
                            self.replace(replacements, vvar_useloc, vvar_used, stmt.src)
                        continue

                if (vvar.was_reg or vvar.was_stack) and len(vvar_uselocs_set) == 2 and not is_phi_assignment(stmt):
                    # a special case: in a typical switch-case construct, a variable may be used once for comparison
                    # for the default case and then used again for constructing the jump target. we can propagate this
                    # variable for such cases.
                    uselocs = set(vvar_useloc_to_count)
                    if (
                        self.is_vvar_used_for_addr_loading_switch_case(uselocs, blocks)
                        and not has_tmp_expr(stmt.src)
                        and not any(
                            self._call_may_clobber_read(vvar_id, stmt.src, defloc, loc, blocks, const_vvars)
                            for loc in uselocs
                        )
                    ):
                        # the definition is removed, so we must replace every use
                        for vvar_used, vvar_useloc in vvar_uselocs_set:
                            self.replace(replacements, vvar_useloc, vvar_used, stmt.src)
                        # mark the vvar as dead and should be removed
                        self.model.dead_vvar_ids.add(vvar.varid)
                        continue

                if vvar.was_reg and self._is_cmpf_status_word(stmt.src):
                    # each use tests the status word on its own (e.g., ZF in one block and PF in another); copy it to
                    # every use so that the peephole optimizer sees the comparison it tests
                    use_stmts = [
                        blocks[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx] for _, loc in vvar_uselocs_set
                    ]
                    if not any(is_phi_assignment(use_stmt) for use_stmt in use_stmts):
                        for vvar_used, vvar_useloc in vvar_uselocs_set:
                            self.replace(replacements, vvar_useloc, vvar_used, stmt.src)
                        continue

                if (
                    self._propagate_stack_addresses
                    and isinstance(stmt, Assignment)
                    and is_stack_address_expr(stmt.src)
                    and not has_tmp_expr(stmt.src)
                    and not self._address_taken(vvar, vvar_useloc_to_count, blocks)
                ):
                    # A devirtualized VM walks its operand stack through a pointer that it keeps in a stack slot.
                    # The definition is a Reference plus a constant. We copy the definition into every use so
                    # that the slots that the pointer addresses become statically known.
                    for vvar_used, vvar_useloc in vvar_uselocs_set:
                        self.replace(replacements, vvar_useloc, vvar_used, stmt.src)
                    self.model.copied_vvar_ids.add(vvar_id)
                    continue

                if (
                    self._propagate_stack_addresses
                    and isinstance(stmt, Assignment)
                    and is_const_arm_ite(stmt.src)
                    and not has_tmp_expr(stmt.src)
                    and not self._address_taken(vvar, vvar_useloc_to_count, blocks)
                    and not any(
                        is_phi_assignment(blocks[(loc.block_addr, loc.block_idx)].statements[loc.stmt_idx])
                        for loc in vvar_useloc_to_count
                    )
                ):
                    # The branch select of a devirtualized VM is a constant on each path. We copy the branch
                    # select into every use so that the constant arithmetic around it folds back into one select.
                    for vvar_used, vvar_useloc in vvar_uselocs_set:
                        self.replace(replacements, vvar_useloc, vvar_used, stmt.src)
                    self.model.copied_vvar_ids.add(vvar_id)
                    continue

                if is_vvar_propagatable(vvar, stmt, self.stack_arg_offsets, self._propagate_stack_addresses):
                    decision, exempt = self.vvar_propagation(
                        vvar,
                        stmt,
                        defloc,
                        uses_defs.vvar_uses(vvar_id),
                        blocks,
                        self.func_graph,
                        vvar_deflocs,
                        ret_or_jump_sites,
                        self._propagate_stack_addresses,
                    )
                    for loc in exempt:
                        self.model.depth_exempt.add((loc, vvar_id))
                    if decision:
                        for vvar_used, vvar_useloc in vvar_uselocs_set:
                            self.replace(replacements, vvar_useloc, vvar_used, stmt.src)
                        continue
                    if decision is False:
                        continue

                # special logic for global variables: if it's used once or multiple times, and the variable is never
                # updated before it's used, we will propagate the load
                if (vvar.was_reg or vvar.was_parameter) and not has_tmp_expr(stmt.src):
                    stmt_src = stmt.src
                    # unpack conversions
                    while isinstance(stmt_src, Convert):
                        stmt_src = stmt_src.operand
                    if (
                        isinstance(stmt_src, Load)
                        and isinstance(stmt_src.addr, Const)
                        and isinstance(stmt_src.addr.value, int)
                    ):
                        # The forward slice from the definition also covers stores past the use. We keep it so that
                        # a load is not copied into more uses than before.
                        gv_updated = any(
                            self.is_global_variable_updated(
                                self.func_graph,
                                blocks,
                                vvar.varid,
                                stmt_src.addr.value,
                                stmt_src.size,
                                defloc,
                                vvar_useloc,
                            )
                            or self._global_may_be_written(
                                blocks,
                                vvar.varid,
                                stmt_src.addr.value,
                                stmt_src.size,
                                defloc,
                                vvar_useloc,
                                vvar_deflocs,
                                const_vvars,
                            )
                            for vvar_useloc in vvar_useloc_to_count
                        )
                        if not gv_updated:
                            for vvar_used, vvar_useloc in vvar_uselocs_set:
                                self.replace(replacements, vvar_useloc, vvar_used, stmt.src)
                            continue

            self._drop_clobbered_memory_reads(replacements, vvar_deflocs, blocks, const_vvars)

        # the definitions that we propagated above hold sp before the call returns, so we adjust them
        for vvar_id, (call_ins, adjustment) in call_sp_defs.items():
            for vvar_at_use, useloc in uses_defs.vvar_uses(vvar_id):
                use_reps = replacements.get(useloc)
                if not use_reps or vvar_at_use not in use_reps or self._ins_addr_at(blocks, useloc) == call_ins:
                    continue
                if adjustment is None:
                    del use_reps[vvar_at_use]
                else:
                    use_reps[vvar_at_use] = self._value_after_call(use_reps[vvar_at_use], adjustment)

        sp_bp_use_ids = []
        if self._sp_tracker is not None:
            # only uses of sp and bp are rewritten. function arguments are looked at as well: they replace the
            # definitions in vvarid_to_vvar
            sp_bp_offsets = [o for o in (self.project.arch.sp_offset, self.project.arch.bp_offset) if o is not None]
            arg_ids = {func_arg.varid for func_arg in self.func_args} if self.func_args else set()
            sp_bp_use_ids = uses_defs.register_use_ids(sp_bp_offsets, arg_ids)
        for vvar_id in sp_bp_use_ids:
            uselocs = uses_defs.vvar_uses(vvar_id)
            vvar = uselocs[0][0] if vvar_id not in vvarid_to_vvar else vvarid_to_vvar[vvar_id]
            vvar_uselocs_set = set(uselocs)  # deduplicate

            if vvar.category == VirtualVariableCategory.REGISTER:
                if vvar.oident == self.project.arch.sp_offset:
                    sp_bits = (
                        (self.project.arch.registers["sp"][1] * self.project.arch.byte_width)
                        if "sp" in self.project.arch.registers
                        else None
                    )
                    sp_offset = self.project.arch.sp_offset
                    assert sp_offset is not None
                    for vvar_at_use, useloc in vvar_uselocs_set:
                        sb_offset = self._stack_base_offset_at_use(vvar_id, useloc, sp_offset, vvar_deflocs, blocks)
                        if sb_offset is not None:
                            v = StackBaseOffset(self._ail_manager.next_atom(), self.project.arch.bits, sb_offset)
                            if sp_bits is not None and vvar.bits < sp_bits:
                                # truncation needed
                                v = Convert(self._ail_manager.next_atom(), sp_bits, vvar.bits, False, v)
                            self.replace(replacements, useloc, vvar_at_use, v)
                    continue
                if not self._bp_as_gpr and vvar.oident == self.project.arch.bp_offset:
                    bp_bits = (
                        (self.project.arch.registers["bp"][1] * self.project.arch.byte_width)
                        if "bp" in self.project.arch.registers
                        else None
                    )
                    bp_offset = self.project.arch.bp_offset
                    assert bp_offset is not None
                    for vvar_at_use, useloc in vvar_uselocs_set:
                        sb_offset = self._stack_base_offset_at_use(vvar_id, useloc, bp_offset, vvar_deflocs, blocks)
                        if sb_offset is not None:
                            v = StackBaseOffset(self._ail_manager.next_atom(), self.project.arch.bits, sb_offset)
                            if bp_bits is not None and vvar.bits < bp_bits:
                                # truncation needed
                                v = Convert(self._ail_manager.next_atom(), bp_bits, vvar.bits, False, v)
                            self.replace(replacements, useloc, vvar_at_use, v)
                    continue

        for block_loc, tmp_def_stmtidx, tmp_uses in uses_defs.tmp_defs_uses():
            # take a look at the definition and propagate the definition if supported
            block = blocks[block_loc]

            stmt = block.statements[tmp_def_stmtidx]
            if isinstance(stmt, Assignment):
                r, v = is_const_assignment(stmt, self.only_consts)
                if r:
                    # we can propagate it!
                    for tmp_used, tmp_use_stmtidx in tmp_uses:
                        loc = AILCodeLocation(block_loc[0], block_loc[1], tmp_use_stmtidx)
                        self.replace(replacements, loc, tmp_used, stmt.src)
                    continue

                r = is_const_vvar_tmp_assignment(stmt, walker_cached=_whitelist_walker(CONST_VVAR_TMP_WHITELIST))
                if r:
                    if len(tmp_uses) > 1 and stmt.src.depth > 4:
                        # duplicating a deep expression into every use overfolds (e.g., a rewritten adc carry
                        # feeding the result, DEP2, and NDEP of the next adc); keep it as a variable instead
                        continue
                    # we can propagate it!
                    if isinstance(stmt.src, VirtualVariable):
                        v = const_vvars.get(stmt.src.varid, stmt.src)
                        if (
                            stmt.src.varid in call_sp_defs
                            and v is not stmt.src
                            and stmt.tags.get("ins_addr") != call_sp_defs[stmt.src.varid][0]
                        ):
                            v = self._value_after_call(v, call_sp_defs[stmt.src.varid][1]) or stmt.src
                    else:
                        v = stmt.src

                    for tmp_used, tmp_use_stmtidx in tmp_uses:
                        loc = AILCodeLocation(block_loc[0], block_loc[1], tmp_use_stmtidx)
                        self.replace(replacements, loc, tmp_used, v)
                    continue

                if len(tmp_uses) <= 2 and is_const_vvar_load_dirty_assignment(
                    stmt, walker_cached=_whitelist_walker(CONST_VVAR_LOAD_DIRTY_WHITELIST)
                ):
                    dirty_exprs = get_dirty_exprs(stmt)
                    if dirty_exprs and (len(tmp_uses) > 1 or any(map(dirty_has_side_effects, dirty_exprs))):
                        # a dirty helper is never duplicated (rdtsc), and one with side effects (fldenv) stays
                        # where it is
                        continue
                    for tmp_used, tmp_use_stmtidx in tmp_uses:
                        same_inst = (
                            block.statements[tmp_def_stmtidx].tags["ins_addr"]
                            == block.statements[tmp_use_stmtidx].tags["ins_addr"]
                        )
                        between = block.statements[tmp_def_stmtidx + 1 : tmp_use_stmtidx]
                        has_store = any(isinstance(stmt_, Store) for stmt_ in between)
                        # An xchg or cmpxchg loads the old value before its own compare-and-swap writes the memory.
                        # The same holds for the intrinsic call that replaced the compare-and-swap.
                        writes_in_insn = any(
                            isinstance(stmt_, CAS) or (same_inst and has_call(stmt_)) for stmt_ in between
                        )
                        if not writes_in_insn and (same_inst or not has_store):
                            # we can propagate this load because either we do not consider memory aliasing problem
                            # within the same instruction (blocks must be originally lifted with
                            # CROSS_INSN_OPT=False), or there is no store between its def and use.
                            loc = AILCodeLocation(block_loc[0], block_loc[1], tmp_use_stmtidx)
                            self.replace(replacements, loc, tmp_used, stmt.src)

        self.model.replacements = replacements

    @staticmethod
    def is_global_variable_updated(
        func_graph, block_dict, varid: int, gv_addr: int, gv_size: int, defloc: AILCodeLocation, useloc: AILCodeLocation
    ) -> bool:
        defblock = block_dict[(defloc.block_addr, defloc.block_idx)]
        useblock = block_dict[(useloc.block_addr, useloc.block_idx)]

        # traverse a graph slice from the def block to the use block and check if the global variable is updated
        seen = {defblock}
        queue = [defblock]
        while queue:
            block = queue.pop(0)

            start_stmt_idx = defloc.stmt_idx if block is defblock else 0  # inclusive
            end_stmt_idx = useloc.stmt_idx if block is useblock else len(block.statements)  # exclusive
            assert start_stmt_idx is not None
            assert end_stmt_idx is not None

            for idx in range(start_stmt_idx, end_stmt_idx):
                stmt = block.statements[idx]
                if isinstance(stmt, Store) and isinstance(stmt.addr, Const):
                    store_addr = stmt.addr.value
                    store_size = stmt.size
                    if gv_addr <= store_addr < gv_addr + gv_size or store_addr <= gv_addr < store_addr + store_size:
                        return True

            if block is useblock:
                continue

            for succ in func_graph.successors(block):
                if succ not in seen:
                    abort_path = False
                    for stmt in succ.statements:
                        if is_phi_assignment(stmt) and any(
                            vvar.varid == varid for _, vvar in stmt.src.src_and_vvars if vvar is not None
                        ):
                            # the virtual variable is no longer live after this point
                            abort_path = True
                            break
                    if abort_path:
                        continue

                    seen.add(succ)
                    queue.append(succ)

        return False

    @staticmethod
    def _is_cmpf_status_word(expr: Expression) -> bool:
        """CmpF(a, b) over constants and vvars, possibly masked and width-converted."""
        while True:
            if isinstance(expr, Convert) and expr.from_type == Convert.TYPE_INT and expr.to_type == Convert.TYPE_INT:
                expr = expr.operand
            elif isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.And and isinstance(expr.operands[1], Const):
                expr = expr.operands[0]
            else:
                break
        return (
            isinstance(expr, BinaryOp)
            and expr.op == BinaryOpKind.CmpF
            and all(isinstance(op, (Const, VirtualVariable)) for op in expr.operands)
        )

    @staticmethod
    def is_vvar_used_for_addr_loading_switch_case(uselocs: set[AILCodeLocation], blocks) -> bool:
        """
        Check if a virtual variable is used for loading an address in a switch-case construct.

        :param uselocs: The use locations of the virtual variable.
        :param blocks:  All blocks of the current function.
        :return:        True if the virtual variable is used for loading an address in a switch-case construct, False
                        otherwise.
        """

        if len(uselocs) != 2:
            return False

        useloc_0, useloc_1 = list(uselocs)
        block_0 = blocks[(useloc_0.block_addr, useloc_0.block_idx)]
        stmt_0 = block_0.statements[useloc_0.stmt_idx]
        block_1 = blocks[(useloc_1.block_addr, useloc_1.block_idx)]
        stmt_1 = block_1.statements[useloc_1.stmt_idx]

        if isinstance(stmt_0, Jump):
            stmt_0, stmt_1 = stmt_1, stmt_0
            block_0, block_1 = block_1, block_0
        if not isinstance(stmt_0, ConditionalJump) or not isinstance(stmt_1, Jump):
            return False

        # check if stmt_0 jumps to block_1
        if not isinstance(stmt_0.true_target, Const) or not isinstance(stmt_0.false_target, Const):
            return False
        stmt_0_targets = {
            (stmt_0.true_target.value, stmt_0.true_target_idx),
            (stmt_0.false_target.value, stmt_0.false_target_idx),
        }
        return (block_1.addr, block_1.idx) in stmt_0_targets

    @staticmethod
    def _is_phi_source_mismatch(
        def_stmt: Assignment,
        use_stmt: Statement,
        vvar_deflocs: Mapping[int, tuple[VirtualVariable, AILCodeLocation]],
        blocks: Mapping[tuple[int, int], Block],
    ) -> bool:
        """
        Whether propagating def_stmt.src into use_stmt, a phi, would give the phi a source it cannot have: a non-vvar
        expression, or a stack vvar holding a floating-point value in a register phi (dephication would coalesce the
        register with the stack slot, which an integer reload of a float slot must not share a variable with).
        """
        if not is_phi_assignment(use_stmt):
            return False
        assert isinstance(use_stmt, Assignment) and isinstance(use_stmt.dst, VirtualVariable)
        if not isinstance(def_stmt.src, VirtualVariable):
            return True
        if not (def_stmt.src.was_stack and not use_stmt.dst.was_stack):
            return False
        # other slots (spills of integer registers, call results, loads) are reloaded as what they hold
        entry = vvar_deflocs.get(def_stmt.src.varid)
        if entry is None or entry[1].is_extern or entry[1].stmt_idx is None:
            return True
        block = blocks.get((entry[1].block_addr, entry[1].block_idx))
        if block is None:
            return True
        slot_def = block.statements[entry[1].stmt_idx]
        return not isinstance(slot_def, Assignment) or SPropagator._is_fp_valued(slot_def.src)

    @staticmethod
    def _is_fp_valued(expr: Expression) -> bool:
        if isinstance(expr, Convert):
            return expr.to_type == Convert.TYPE_FP
        if isinstance(expr, Reinterpret):
            return expr.to_type == "F"
        if isinstance(expr, (BinaryOp, UnaryOp)):
            return expr.op in FLOAT_OPS
        return False

    @staticmethod
    def replace(
        replacements: dict[AILCodeLocation, dict[VirtualVariable | Tmp, Expression]],
        loc: AILCodeLocation,
        expr: VirtualVariable | Tmp,
        value: Expression,
    ) -> None:
        replacements[loc][expr] = value

    @staticmethod
    def _nonphi_src_varids(
        src_varids: set[int | None], phivar_to_srcvarids: dict[int, set[int | None]]
    ) -> set[int | None]:
        """
        Expand source var IDs to non-phi var IDs.

        :param src_varids:          The source var IDs.
        :param phivar_to_srcvarids: The mapping from phi var IDs to their source var IDs.
        :return:                    The expanded non-phi var IDs.
        """

        # fast path
        if all(varid not in phivar_to_srcvarids for varid in src_varids):
            return src_varids

        result: set[int | None] = set()
        seen: set[int] = set()  # sufficient if we only store phi var IDs here
        queue: list[int | None] = list(src_varids)
        while queue:
            varid = queue.pop()
            if varid is None:
                result.add(None)
                continue
            if varid in seen:
                continue
            if varid not in phivar_to_srcvarids:
                result.add(varid)
                continue
            seen.add(varid)
            queue.extend(vid for vid in phivar_to_srcvarids[varid] if vid is not None and vid not in seen)
        return result


class SPropagatorAnalysis(Analysis, SPropagator):
    """
    A wrapper around SPropagator to make it an Analysis.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


register_analysis(SPropagatorAnalysis, "SPropagator")
