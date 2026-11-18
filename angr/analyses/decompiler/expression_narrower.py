from __future__ import annotations

import logging
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from angr.ailment import AILBlockRewriter, AILBlockWalker, BinaryOpKind, Const
from angr.ailment.expression import ITE, Atom, BinaryOp, Call, Convert, Extract, Phi, VirtualVariable
from angr.ailment.statement import Assignment, SideEffectStatement
from angr.code_location import AILCodeLocation
from angr.knowledge_plugins.key_definitions import atoms

if TYPE_CHECKING:
    from angr.ailment.block import Block
    from angr.ailment.expression import (
        DirtyExpression,
        Expression,
        Load,
        UnaryOp,
        VEXCCallExpression,
    )
    from angr.ailment.manager import Manager
    from angr.ailment.statement import Statement


_l = logging.getLogger(__name__)


class ExprNarrowingInfo:
    """
    Stores the analysis result of _narrowing_needed().
    """

    __slots__ = ("insert_deps", "narrowable", "phi_vars", "to_size", "use_exprs")

    def __init__(
        self,
        narrowable: bool,
        to_size: int | None = None,
        use_exprs: list[tuple[atoms.VirtualVariable, AILCodeLocation]] | None = None,
        phi_vars: set[VirtualVariable] | None = None,
        insert_deps: list[tuple[int, int]] | None = None,
    ):
        self.narrowable = narrowable
        self.to_size = to_size
        self.use_exprs = use_exprs
        self.phi_vars = phi_vars
        # (varid, max_size): the variable is the base of ``varid = Insert(base, lsb, value)`` with |value| = max_size
        # bytes; such a use reads no bits of the base only if varid is narrowed to at most max_size bytes
        self.insert_deps = insert_deps

    def __repr__(self):
        if self.narrowable:
            return f"<{self.use_exprs} -> {self.to_size} bytes, phi_vars={self.phi_vars}>"
        return "<not narrowable>"


class EffectiveSizeExtractor(AILBlockWalker[None, None, None]):
    """
    Walks a statement once and extracts the effective size (in bits) of every virtual variable that appears in it.

    For example, for virtual variable rax, `(rax & 0xff) + 0x1` means the effective size of rax is 8 bits, from bit
    0 to bit 7. We record this information in vvar_effective_bits as {rax.varid: {rax.idx: (0, 8)}}.

    We pay special consideration to expressions that are used as Call arguments, as they may have been converted to a
    smaller size because the Call argument needs that size, but the Call prototype may have been incorrectly inferred.

    A single walk records information for all virtual variables in the statement, so one walker instance can be
    queried for many different variables without re-walking the statement. Constraints that parent expressions impose
    on their children are handed down per visit, not keyed by node ``idx``: AIL nodes (and their idx) may be shared
    between several parents in one statement. Results are aggregated per (varid, expression idx); occurrences that
    share an idx are merged by taking the union of their bit ranges.
    """

    def __init__(self, ignore_call_args: bool = True):
        super().__init__()
        self._ignore_call_args = ignore_call_args
        # constraint the parent imposes on the next visited child, and the one in effect for the current node
        self._pending_bits: tuple[int, int] | None = None
        self._cur_bits: tuple[int, int] | None = None
        # varid -> {occurrence idx -> (lo_bits, hi_bits)}
        self.vvar_effective_bits: dict[int, dict[int, tuple[int, int]]] = {}
        # varid -> (lo_bits, hi_bits) for vvars that are (possibly narrowed) call arguments
        self.vvar_call_arg_effective_bits: dict[int, tuple[int, int]] = {}
        # varids of vvars that are used as the base expression of an Insert
        self.vvars_used_as_insert_base: set[int] = set()

    def _visit(
        self,
        expr_idx: int,
        expr: Expression,
        bits: tuple[int, int] | None,
        stmt_idx: int,
        stmt: Statement | None,
        block: Block | None,
    ) -> None:
        self._pending_bits = bits
        self._handle_expr(expr_idx, expr, stmt_idx, stmt, block)

    def _record_vvar_occurrence(self, expr: VirtualVariable, constraint: tuple[int, int] | None) -> None:
        per_idx = self.vvar_effective_bits.get(expr.varid)
        if per_idx is None:
            per_idx = {}
            self.vvar_effective_bits[expr.varid] = per_idx
        existing = per_idx.get(expr.idx)
        if constraint is None:
            if existing is None:
                per_idx[expr.idx] = 0, expr.bits
        elif existing is None:
            per_idx[expr.idx] = constraint
        else:
            # a shared node with several consumers: it must keep every bit any of them reads
            per_idx[expr.idx] = min(existing[0], constraint[0]), max(existing[1], constraint[1])

    def _top(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        pass

    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None):
        pass

    def _handle_block_end(self, stmt_results, block: Block):
        pass

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Any:
        self._cur_bits = self._pending_bits
        self._pending_bits = None
        if isinstance(expr, VirtualVariable):
            # we are done!
            self._record_vvar_occurrence(expr, self._cur_bits)
            return
        super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Insert(self, expr_idx: int, expr, stmt_idx: int, stmt: Statement | None, block: Block | None):
        # the base of an Insert is consumed at full width: every byte outside the inserted range is preserved
        # into the result, so narrowing the base (and zero-extending it back) would destroy those bytes
        self._handle_expr(0, expr.base, stmt_idx, stmt, block)
        if isinstance(expr.base, VirtualVariable):
            self.vvars_used_as_insert_base.add(expr.base.varid)
        self._handle_expr(1, expr.offset, stmt_idx, stmt, block)
        self._handle_expr(2, expr.value, stmt_idx, stmt, block)

    def _handle_Extract(self, expr_idx: int, expr, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if isinstance(expr.offset, Const) and isinstance(expr.offset.value, int):
            # Extract offsets are in bytes
            offset_bits = expr.offset.value * 8
            self._visit(0, expr.base, (offset_bits, offset_bits + expr.bits), stmt_idx, stmt, block)
        else:
            self._handle_expr(0, expr.base, stmt_idx, stmt, block)
        self._handle_expr(1, expr.offset, stmt_idx, stmt, block)

    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.addr, stmt_idx, stmt, block)

    def _handle_call_args(self, args, stmt_idx: int, stmt: Statement | None, block: Block | None) -> None:
        for i, arg in enumerate(args):
            handled = False
            if self._ignore_call_args:
                if (
                    isinstance(arg, Convert)
                    and arg.to_bits < arg.from_bits
                    and isinstance(arg.operand, VirtualVariable)
                ):
                    handled = True
                    self.vvar_call_arg_effective_bits[arg.operand.varid] = 0, arg.to_bits
                if isinstance(arg, Extract) and isinstance(arg.offset, Const) and isinstance(arg.base, VirtualVariable):
                    handled = True
                    # Extract offsets are in bytes
                    self.vvar_call_arg_effective_bits[arg.base.varid] = (
                        arg.offset.value * 8,
                        arg.offset.value * 8 + arg.bits,
                    )

            if not handled:
                self._handle_expr(i, arg, stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if expr.args is not None:
            self._handle_call_args(expr.args, stmt_idx, stmt, block)

    def _handle_SideEffectStatement(self, stmt_idx: int, stmt: SideEffectStatement, block: Block | None):
        if stmt.expr.args is not None:
            self._handle_call_args(stmt.expr.args, stmt_idx, stmt, block)

        if stmt.ret_expr is not None:
            self._handle_expr(0, stmt.ret_expr, stmt_idx, stmt, block)

    def _handle_BinaryOp(
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        effective_bits = self._cur_bits
        if effective_bits is None:
            effective_bits = 0, expr.bits
        op0_bits: tuple[int, int] | None = None
        op1_bits: tuple[int, int] | None = None
        if expr.op == BinaryOpKind.And and isinstance(expr.operands[1], Const):
            match expr.operands[1].value:
                case 0xFF:
                    lo_bits, hi_bits = 0, 8
                case 0xFFFF:
                    lo_bits, hi_bits = 0, 16
                case 0xFFFF_FFFF:
                    lo_bits, hi_bits = 0, 32
                case 0xFFFF_FFFF_FFFF_FFFF:
                    lo_bits, hi_bits = 0, 64
                case _:
                    lo_bits, hi_bits = effective_bits
            op0_bits = lo_bits, hi_bits

        elif expr.op in {
            BinaryOpKind.Add,
            BinaryOpKind.Sub,
            BinaryOpKind.Mul,
            BinaryOpKind.Xor,
            BinaryOpKind.Or,
            BinaryOpKind.And,
        }:
            # Mod is excluded: truncating the operands does not preserve the result
            op0_bits = op1_bits = effective_bits
        elif expr.op == BinaryOpKind.Shl:
            op0_bits = effective_bits

        self._visit(0, expr.operands[0], op0_bits, stmt_idx, stmt, block)
        self._visit(1, expr.operands[1], op1_bits, stmt_idx, stmt, block)

    def _handle_UnaryOp(self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.operand, stmt_idx, stmt, block)

    def _handle_Convert(self, expr_idx: int, expr: Convert, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if expr.from_type == Convert.TYPE_FP or expr.to_type == Convert.TYPE_FP:
            # FP conversions are value conversions, not bit extractions; the operand needs its full width
            effective_bits = 0, expr.from_bits
        else:
            effective_bits = self._cur_bits
            if expr.vector_count is not None:
                # every lane of the operand feeds the result
                effective_bits = 0, expr.from_bits
            elif effective_bits is None or effective_bits[1] > expr.to_bits:
                effective_bits = 0, expr.to_bits
        self._visit(expr_idx, expr.operand, effective_bits, stmt_idx, stmt, block)

    def _handle_ITE(self, expr_idx: int, expr: ITE, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.cond, stmt_idx, stmt, block)
        self._handle_expr(1, expr.iftrue, stmt_idx, stmt, block)
        self._handle_expr(2, expr.iffalse, stmt_idx, stmt, block)

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        if expr.operands:
            for i, op in enumerate(expr.operands):
                self._handle_expr(i, op, stmt_idx, stmt, block)

    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        for idx, operand in enumerate(expr.operands):
            self._handle_expr(idx, operand, stmt_idx, stmt, block)


class ExpressionNarrower(AILBlockRewriter):
    """
    Narrows an expression regardless of whether the expression is a definition or a use.
    """

    def __init__(
        self,
        project,
        rd,
        manager: Manager,
        narrowables,
        addr2blocks: dict[tuple[int, int], Block],
        new_blocks: dict[Block, Block],
    ):
        super().__init__(update_block=False)

        self.project = project
        self._rd = rd
        self.manager = manager
        self._addr2blocks = addr2blocks
        self._new_blocks = new_blocks

        self.new_vvar_sizes: dict[int, int] = {}
        self._fp_narrowed_vvars: set[int] = set()
        # the extensions that define a narrowed variable as `(from bits, to bits, signed)`, innermost first
        self._extensions: dict[int, list[tuple[int, int, bool]]] = {}
        self.replacement_core_vvars: dict[int, list[VirtualVariable]] = defaultdict(list)
        self.narrowed_any = False

        for def_, narrow_info in narrowables:
            self.new_vvar_sizes[def_.atom.varid] = narrow_info.to_size
            # Track which VVars were narrowed from FP widening definitions
            old_block = addr2blocks.get((def_.codeloc.block_addr, def_.codeloc.block_idx))
            if old_block is not None:
                block = new_blocks.get(old_block, old_block)
                if def_.codeloc.stmt_idx is not None and def_.codeloc.stmt_idx < len(block.statements):
                    def_stmt = block.statements[def_.codeloc.stmt_idx]
                    if (
                        isinstance(def_stmt, Assignment)
                        and isinstance(def_stmt.src, Convert)
                        and def_stmt.src.from_type == def_stmt.src.to_type == Convert.TYPE_FP
                    ):
                        self._fp_narrowed_vvars.add(def_.atom.varid)
                    elif isinstance(def_stmt, Assignment):
                        self._record_extensions(def_.atom.varid, def_stmt.src, narrow_info.to_size)

    def _record_extensions(self, varid: int, src: Expression, to_size: int) -> None:
        """
        Record the integer extensions that define a narrowed variable.

        The extensions apply to a value that has no more than the kept bits, as in `zext64(sext32(b))` for
        `movsx ebp, byte`.
        A use that reads more than the kept bits must read these extensions and not a zero extension.
        """
        kept = to_size * self.project.arch.byte_width
        chain = []
        while (
            isinstance(src, Convert)
            and src.from_type == src.to_type == Convert.TYPE_INT
            and src.to_bits > src.from_bits
            and src.to_bits > kept
        ):
            chain.append((max(src.from_bits, kept), src.to_bits, bool(src.is_signed)))
            if src.from_bits <= kept:
                self._extensions[varid] = chain[::-1]
                return
            src = src.operand

    def walk(self, block: Block):
        self.narrowed_any = False
        return super().walk(block)

    def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Block | None) -> Assignment:
        src_in = stmt.src
        dst_in = stmt.dst

        if isinstance(src_in, Phi):
            changed = False

            src_and_vvars = []
            for src, vvar in src_in.src_and_vvars:
                if vvar is None:
                    src_and_vvars.append((src, None))
                    continue
                if vvar.varid in self.new_vvar_sizes and self.new_vvar_sizes[vvar.varid] != vvar.size:
                    self.narrowed_any = True
                    changed = True
                    new_var = VirtualVariable(
                        vvar.idx,
                        vvar.varid,
                        self.new_vvar_sizes[vvar.varid] * self.project.arch.byte_width,
                        category=vvar.category,
                        oident=vvar.oident,
                        reg_vvars=vvar.reg_vvars,
                        **vvar.tags,
                    )

                    self.replacement_core_vvars[new_var.varid].append(new_var)
                else:
                    new_var = vvar

                src_and_vvars.append((src, new_var))

            new_src = Phi(src_in.idx, src_in.bits, src_and_vvars, **src_in.tags)

        else:
            new_src = self._handle_expr(1, src_in, stmt_idx, stmt, block)
            changed = new_src != src_in

        if isinstance(dst_in, VirtualVariable) and dst_in.varid in self.new_vvar_sizes:
            changed = True
            new_dst = VirtualVariable(
                dst_in.idx,
                dst_in.varid,
                self.new_vvar_sizes[dst_in.varid] * self.project.arch.byte_width,
                category=dst_in.category,
                oident=dst_in.oident,
                reg_vvars=dst_in.reg_vvars,
                **dst_in.tags,
            )

            self.replacement_core_vvars[new_dst.varid].append(new_dst)

            if isinstance(new_src, Phi):
                new_src.bits = self.new_vvar_sizes[dst_in.varid] * self.project.arch.byte_width
            else:
                new_src = Convert(
                    self.manager.next_atom(),
                    src_in.bits,
                    self.new_vvar_sizes[dst_in.varid] * self.project.arch.byte_width,
                    False,
                    new_src,
                    **new_src.tags,
                )
        else:
            new_dst = self._handle_expr(0, dst_in, stmt_idx, stmt, block)
            changed |= new_dst != dst_in

        if changed:
            self.narrowed_any = True
            assert isinstance(new_dst, Atom)
            return Assignment(stmt.idx, new_dst, new_src, **stmt.tags)

        return stmt

    def _handle_VirtualVariable(
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        if expr.varid in self.new_vvar_sizes and self.new_vvar_sizes[expr.varid] != expr.size:
            self.narrowed_any = True
            new_expr = VirtualVariable(
                expr.idx,
                expr.varid,
                self.new_vvar_sizes[expr.varid] * self.project.arch.byte_width,
                category=expr.category,
                oident=expr.oident,
                reg_vvars=expr.reg_vvars,
                **expr.tags,
            )

            self.replacement_core_vvars[expr.varid].append(new_expr)

            is_fp = expr.varid in self._fp_narrowed_vvars
            # Also treat as FP when widening to 80 bits (x87 extended precision)
            if not is_fp and expr.bits == 80:
                is_fp = True
            extensions = None if is_fp else self._extensions.get(expr.varid)
            if extensions is not None and extensions[-1][1] == expr.bits:
                widened: Expression = new_expr
                for from_bits, to_bits, signed in extensions:
                    widened = Convert(self.manager.next_atom(), from_bits, to_bits, signed, widened, **new_expr.tags)
                return widened
            return Convert(
                self.manager.next_atom(),
                new_expr.bits,
                expr.bits,
                False,
                new_expr,
                from_type=Convert.TYPE_FP if is_fp else Convert.TYPE_INT,
                to_type=Convert.TYPE_FP if is_fp else Convert.TYPE_INT,
                **new_expr.tags,
            )
        return expr

    def _handle_ITE(self, expr_idx, expr, stmt_idx, stmt, block):
        result = super()._handle_ITE(expr_idx, expr, stmt_idx, stmt, block)
        if result is not expr:
            assert isinstance(result, ITE)
            # Both branches may have been wrapped in Conv(32F->64F) by
            # _handle_VirtualVariable.  If so, unwrap them and narrow the ITE.
            t = result.iftrue
            f = result.iffalse
            if (
                isinstance(t, Convert)
                and t.from_type == t.to_type == Convert.TYPE_FP
                and t.from_bits < t.to_bits
                and isinstance(f, Convert)
                and f.from_type == f.to_type == Convert.TYPE_FP
                and f.from_bits < f.to_bits
                and t.from_bits == f.from_bits
            ):
                return ITE(result.idx, result.cond, t.operand, f.operand, bits=t.from_bits, **result.tags)
        return result

    def _handle_SideEffectStatement(
        self, stmt_idx: int, stmt: SideEffectStatement, block: Block | None
    ) -> SideEffectStatement:
        new_stmt = super()._handle_SideEffectStatement(stmt_idx, stmt, block)
        assert isinstance(new_stmt, SideEffectStatement)
        changed = new_stmt is not stmt

        if (
            stmt.ret_expr is not None
            and isinstance(stmt.ret_expr, VirtualVariable)
            and stmt.ret_expr.was_reg
            and stmt.ret_expr.varid in self.new_vvar_sizes
            and stmt.ret_expr.size != self.new_vvar_sizes[stmt.ret_expr.varid]
        ):
            changed = True

            # update reg name
            tags = dict(stmt.ret_expr.tags)
            tags["reg_name"] = self.project.arch.translate_register_name(
                stmt.ret_expr.reg_offset, size=self.new_vvar_sizes[stmt.ret_expr.varid]
            )
            new_ret_expr = VirtualVariable(
                stmt.ret_expr.idx,
                stmt.ret_expr.varid,
                self.new_vvar_sizes[stmt.ret_expr.varid] * self.project.arch.byte_width,
                category=stmt.ret_expr.category,
                oident=stmt.ret_expr.oident,
                reg_vvars=stmt.ret_expr.reg_vvars,
                **tags,
            )
            self.replacement_core_vvars[new_ret_expr.varid].append(new_ret_expr)
            new_stmt = new_stmt.copy_with(ret_expr=new_ret_expr)

        if changed:
            self.narrowed_any = True
            return new_stmt

        return stmt
