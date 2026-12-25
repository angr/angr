from __future__ import annotations

from collections import defaultdict

from angr.ailment.expression import Const, Load, RustEnum, StackBaseOffset, Struct, VirtualVariable
from angr.ailment.statement import ConditionalJump, Jump, Return, Store
from angr.analyses.decompiler.mixins.cfg_transformation_mixin import CFGTransformationMixin
from angr.analyses.decompiler.mixins.srda_mixin import SRDAMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.enums import Flavors
from angr.rust.analyses.rust_calling_convention import Pathfinder
from angr.rust.sim_type import (
    EnumVariant,
    RustSimStruct,
    RustSimTypeFunction,
    RustSimTypeInt,
    RustSimTypeOption,
    RustSimTypeResult,
    RustSimTypeUnit,
)
from angr.utils.ail import extract_vvar_and_offset, has_call


class StructReturnSimplifier(OptimizationPass, SRDAMixin, CFGTransformationMixin):
    """Simplify struct return patterns by wrapping return values in enum constructors."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Simplify function return sites"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        SRDAMixin.__init__(self, func, self._graph, self.project, variable_map_of(manager))
        CFGTransformationMixin.__init__(self, self._graph)
        self.analyze()

    def _check(self):
        return self.project.is_rust_binary, None

    def _build_struct_ty(self, fields):
        if not fields:
            return RustSimTypeUnit().with_arch(self.project.arch)
        ty_fields = {}
        for offset in sorted(fields.keys()):
            expr = fields[offset]
            arg_ty = RustSimTypeInt(expr.bits, signed=False)
            cur_size = RustSimStruct(ty_fields).with_arch(self.project.arch).size // self.project.arch.bytes
            if cur_size < offset:
                ty_fields[f"padding_{cur_size}"] = RustSimTypeInt(offset - cur_size, signed=False)
            ty_fields[f"field_{offset}"] = arg_ty
        struct_ty = RustSimStruct(ty_fields).with_arch(self.project.arch)
        struct_ty.name = f"struct{struct_ty.size // 8}"
        return struct_ty.with_arch(self.project.arch)

    @staticmethod
    def _is_stack_mem(expr):
        offset, size = None, None
        if isinstance(expr, Load) and isinstance(expr.addr, StackBaseOffset):
            offset = expr.addr.offset
            size = expr.size
        elif isinstance(expr, VirtualVariable) and expr.was_stack:
            offset = expr.stack_offset
            size = expr.size
        return offset, size

    def get_existing_vvar(self, fields, block):
        cur_offset = 0
        src_stack_offset = None
        if 0 in fields:
            offset, _ = self._is_stack_mem(fields[0])
            if offset is not None:
                src_stack_offset = offset
        if src_stack_offset is not None:
            while cur_offset in fields:
                expr = fields[cur_offset]
                offset, size = self._is_stack_mem(expr)
                if offset == src_stack_offset + cur_offset and size is not None:
                    cur_offset += size
                else:
                    return None
        if cur_offset == sum(field.size for field in fields.values()):
            if not isinstance(src_stack_offset, int):
                return None
            return self.get_stack_vvar_by_insn(
                src_stack_offset, block.statements[-1].tags["ins_addr"], block.idx, size=cur_offset
            )
        return None

    def _remove_discriminant_from_struct(self, struct: Struct, variant: EnumVariant):
        new_fields = {}
        for offset, v in struct.fields.items():
            new_offset = offset - variant.first_field_offset
            if new_offset >= 0:
                new_fields[new_offset] = v
        struct_ty = self._build_struct_ty(new_fields)
        return Struct(self.manager.next_atom(), struct_ty.name, new_fields, struct_ty.offsets, struct_ty.size)

    def try_convert_to_enum(self, struct: Struct):
        prototype = self._func.get_prototype(Flavors.RUST_FLAVOR)
        if isinstance(prototype, RustSimTypeFunction):
            prototype = prototype.normalize()
            discriminant = None
            if isinstance(struct.fields[0], Const):
                discriminant = struct.fields[0].value
            variant = None
            returnty = prototype.returnty
            if isinstance(returnty, (RustSimTypeResult, RustSimTypeOption)):
                returnty = returnty.with_arch(self.project.arch)
                variant = returnty.get_variant(discriminant)
                if not variant and discriminant is not None:
                    variant = returnty.get_variant(None)
                if variant and struct.size == variant.size:
                    new_expr = self._remove_discriminant_from_struct(struct, variant)
                    if len(new_expr.fields) == 1 and 0 in new_expr.fields:
                        new_expr = new_expr.fields[0]
                    return RustEnum(self.manager.next_atom(), variant.name, [new_expr], returnty.size)
        return struct

    def collect_ret_expr(self, path, kept_stores=()):
        """
        Collect the stores to arg0 on a path into the value it returns.

        :param path:        The path, from the block that starts storing to arg0 to a return block.
        :param kept_stores: Stores an earlier path kept for their call. They are not collected again: on that path
                            a later store overwrote them, and that path's return already holds the field.
        :return:            The returned value, the stores to remove from each block, and the stores kept for their
                            call; (None, None, []) when the path returns nothing through arg0.
        """
        fields = {}
        field_stores = {}
        stmts_to_remove = defaultdict(list)
        kept = []
        for block in path:
            for stmt in block.statements:
                if isinstance(stmt, Store) and not any(stmt is k for k in kept_stores):
                    vvar, offset = extract_vvar_and_offset(stmt.addr)
                    if vvar and vvar.was_parameter and vvar.varid == 0:
                        if offset in field_stores:
                            prev_block, prev_stmt = field_stores[offset]
                            if has_call(prev_stmt.data):
                                # A later store overwrites this field, so this value is not returned. Keep the store
                                # for its call; only a store in path[0] survives, since _analyze removes path[1:].
                                stmts_to_remove[prev_block].remove(prev_stmt)
                                kept.append(prev_stmt)
                        fields[offset] = stmt.data
                        field_stores[offset] = block, stmt
                        stmts_to_remove[block].append(stmt)
        existing_vvar = self.get_existing_vvar(fields, path[0])
        if existing_vvar:
            return existing_vvar, stmts_to_remove, kept
        if 0 in fields:
            struct_ty = self._build_struct_ty(fields)
            result = Struct(self.manager.next_atom(), struct_ty.name, fields, struct_ty.offsets, struct_ty.size)
            return self.try_convert_to_enum(result), stmts_to_remove, kept
        return None, None, []

    def _analyze(self, cache=None):
        ret_blocks = set()
        for block in self._graph.nodes:
            if block.statements and isinstance(block.statements[-1], Return):
                ret_blocks.add(block)

        blocks_to_remove = set()
        # Paths can share their first block. A store one path kept for its call stays there, and a later path must
        # not take it for its own return value: its return would replace the first one, and the call the first
        # return took from a later block would be lost.
        kept_stores = []
        paths = Pathfinder(self._graph, self).find_ret2arg0_paths()
        for path in paths:
            ret_expr, stmts_to_remove, kept = self.collect_ret_expr(path, kept_stores)
            if ret_expr and stmts_to_remove is not None:
                kept_stores.extend(kept)
                for block in path[1:]:
                    blocks_to_remove.add(block)
                head_block = path[0]
                last_stmt = head_block.statements[-1]
                if isinstance(last_stmt, (Jump, ConditionalJump, Return)):
                    # the return replaces the head's exit into the path; a ConditionalJump also loses its other edge
                    head_block.statements[-1] = Return(self.manager.next_atom(), [ret_expr], **last_stmt.tags)
                else:
                    # The head falls through into the rest of the path, so its last statement is work that must
                    # stay, often a call. The return goes after it. clobber_defs and extra_defs name definitions
                    # that statement makes (a call defines the registers it clobbers); the return does not make them.
                    ret_tags = dict(last_stmt.tags)
                    ret_tags.pop("clobber_defs", None)
                    ret_tags.pop("extra_defs", None)
                    head_block.statements.append(Return(self.manager.next_atom(), [ret_expr], **ret_tags))
                for block, stmts in stmts_to_remove.items():
                    for stmt in stmts:
                        if stmt in block.statements:
                            block.statements.remove(stmt)
        for block in blocks_to_remove:
            self.remove_block(block)
