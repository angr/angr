from __future__ import annotations

import logging
from collections import defaultdict, deque

from angr.ailment import Block
from angr.ailment.expression import (
    Array,
    Call,
    Const,
    FunctionLikeMacro,
    Phi,
    StringLiteral,
    Struct,
    VirtualVariable,
)
from angr.ailment.statement import Assignment, Store
from angr.analyses.analysis import AnalysesHub, Analysis
from angr.analyses.decompiler.mixins import CFAMixin, DFAMixin, SRDAMixin, SSAVariableMixin
from angr.analyses.decompiler.mixins.dfa_mixin import StackDefinition
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.analyses.decompiler.variable_map import variable_map_of
from angr.knowledge_plugins import KnowledgeBasePlugin
from angr.rust.optimization_passes.utils import CallRewriter, extract_str_from_addr
from angr.rust.sim_type import RustSimStruct, RustSimType, RustSimTypeSize
from angr.rust.utils.ail import extract_vvar_and_offset, unwrap_stack_vvar_reference
from angr.rust.utils.demangler import demangle, normalize
from angr.utils.ail import CallVisitor

from .fmt_template import Placeholder, decode_template, num_args

FORMAT_FUNCTIONS = (
    "std::io::stdio::_print",
    "std::io::stdio::_eprint",
    "alloc::fmt::format::format_inner",
    "alloc::fmt::format",
    "core::option::Option<T>::map_or_else",
    "core::panicking::panic_fmt",
    "std::io::Write::write_fmt",
    "core::fmt::write",
    "core::fmt::Write::write_fmt",
    "core::fmt::Formatter::write_fmt",
)

NEW_ARGUMENTS_FUNCTION = (
    "core::fmt::rt::<impl core::fmt::Arguments>::new_v1",
    "core::fmt::rt::<impl core::fmt::Arguments>::new_const",
)

NEW_ARGUMENT_FUNCTION = ("core::fmt::rt::Argument::new_display",)

# formatting trait in a formatter's name -> format spec type
FORMAT_TRAITS = (
    ("core::fmt::Debug", "?"),
    ("core::fmt::LowerHex", "x"),
    ("core::fmt::UpperHex", "X"),
    ("core::fmt::Octal", "o"),
    ("core::fmt::Binary", "b"),
    ("core::fmt::LowerExp", "e"),
    ("core::fmt::UpperExp", "E"),
    ("core::fmt::Pointer", "p"),
)

l = logging.getLogger(__name__)


class FormatWrapperIdentification(Analysis):
    """Identify functions that wrap format/print operations."""

    def __init__(self):
        self._format_wrappers = {}

        self._analyze()

    @property
    def format_wrappers(self):
        return self._format_wrappers

    def _analyze(self):
        format_functions_set = set(FORMAT_FUNCTIONS)
        for addr, func in self.project.kb.functions.items():
            normalized = normalize(func.name, monopolize=False, use_trait_name=False)
            if normalized in format_functions_set:
                self._format_wrappers[addr] = normalized
        queue = deque(self._format_wrappers.keys())
        while queue:
            func_addr = queue.popleft()
            callers = self.project.kb.callgraph.predecessors(func_addr)
            for caller_addr in callers:
                if caller_addr not in self._format_wrappers:
                    self._format_wrappers[caller_addr] = self._format_wrappers[func_addr]
                    queue.append(caller_addr)


AnalysesHub.register_default("FormatWrapperIdentification", FormatWrapperIdentification)


class FormatWrappers(KnowledgeBasePlugin):
    """Knowledge base plugin for resolving format wrapper functions."""

    def __init__(self, kb):
        super().__init__(kb)
        self._analyzed = False
        self._format_wrappers = {}

    def resolve(self, addr):
        if not self._analyzed:
            self._format_wrappers = self._kb._project.analyses.FormatWrapperIdentification().format_wrappers
            self._analyzed = True
        return self._format_wrappers.get(addr, None)


KnowledgeBasePlugin.register_default("format_wrappers", FormatWrappers)


class FormatMacroSimplifier(OptimizationPass, CFAMixin, DFAMixin, SRDAMixin, SSAVariableMixin):
    """Recover print-like macros from format argument construction patterns."""

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.BEFORE_VARIABLE_RECOVERY
    NAME = "Recover print-like macros"

    def __init__(self, func, manager, **kwargs):
        super().__init__(func, manager, **kwargs)
        CFAMixin.__init__(self, self._graph, self.project)
        DFAMixin.__init__(self, self._graph)
        SRDAMixin.__init__(self, func, self._graph, self.project, variable_map_of(manager))
        SSAVariableMixin.__init__(self, self)

        self._stmts_to_remove = defaultdict(list)
        self.analyze()

    def _check(self):
        return self.project.is_rust_binary, None

    def _select_macro(self, func_name, fmt_str) -> tuple[str, str, RustSimType | None] | tuple[None, None, None]:
        match func_name.split("::")[-1]:
            case "_print":
                if fmt_str.endswith("\n"):
                    return "println", fmt_str[:-1], None
                return "print", fmt_str, None
            case "_eprint":
                if fmt_str.endswith("\n"):
                    return "eprintln", fmt_str[:-1], None
                return "eprint", fmt_str, None
            case "format_inner" | "format" | "map_or_else":
                return "format", fmt_str, self.project.kb.known_structs.get("alloc::string::String")
            case "panic_fmt":
                return "panic", fmt_str, None
            case "write_fmt" | "write":
                if fmt_str.endswith("\n"):
                    return "writeln", fmt_str[:-1], RustSimTypeSize(signed=False)
                return "write", fmt_str, RustSimTypeSize(signed=False)
        l.error("Can't find a macro for %s", func_name)
        assert False

    def _is_debug_formatter(self, arg: Struct):
        # Only flip to `{:?}` on positive evidence the formatter is a Debug impl.
        # Any unknown / unsymbolized formatter (e.g. a `<T as Display>::fmt` instance
        # that FLIRT didn't recognize) defaults to `{}`, since Display is by far the
        # more common case and "name doesn't mention Display" is not proof of Debug.
        formatter = arg.get_field("formatter") or arg.get_field("field_8")
        if isinstance(formatter, Const) and formatter.value in self.project.kb.functions:
            name = demangle(self.project.kb.functions[formatter.value].name)
            return "core::fmt::Debug" in name
        return False

    def _try_find_arguments_struct(self, call: Call):
        arguments_ty = self.project.kb.known_structs.get("core::fmt::Arguments")
        if arguments_ty is None:
            return None, None, None

        for i in range(len(call.args or [])):
            if call.args and (arg_vvar := unwrap_stack_vvar_reference(call.args[i])):
                arg_value = self.get_terminal_vvar_value(arg_vvar)
                def_block, def_stmt = self.get_def_block_and_stmt(arg_value)
                if isinstance(arg_value, Struct) and arg_value.name == "core::fmt::Arguments":
                    return arg_value, def_block, def_stmt
                if (
                    isinstance(arg_value, Call)
                    and isinstance(arg_value.target, Const)
                    and arg_value.target.value in self.project.kb.functions
                ):
                    func = self.project.kb.functions[arg_value.target.value]
                    clinic = self.project.kb.clinic_factory.get(func)
                    srda_mixin = SRDAMixin(func, clinic.graph, self.project, variable_map_of(self.manager))
                    fields = {}
                    for block in clinic.graph.nodes:
                        for stmt in block.statements:
                            if isinstance(stmt, Store):
                                vvar, offset = extract_vvar_and_offset(stmt.addr)
                                if vvar:
                                    data = stmt.data
                                    if isinstance(data, VirtualVariable):
                                        data = srda_mixin.get_terminal_vvar_value(data) or data
                                    fields[offset] = data
                    for offset, data in fields.copy().items():
                        if (
                            isinstance(data, VirtualVariable)
                            and data.was_parameter
                            and arg_value.args is not None
                            and data.varid - 1 < len(arg_value.args)
                        ):
                            fields[offset] = arg_value.args[data.varid - 1]
                    builder = self.project.analyses.StructBuilder(context=self, strict=True)
                    struct = builder.build(fields, arguments_ty)
                    if struct:
                        return struct, def_block, def_stmt
        return None, None, None

    def _try_find_argument_structs(self, arguments_struct: Struct, arguments_def_block: Block, arguments_def_stmt):
        args = arguments_struct.get_field("args")
        if args is None or not isinstance(args, Array) or args.length == 0:
            return [], {}
        argument_ty = self.project.kb.known_structs.get("core::fmt::rt::Argument") or self.project.kb.known_structs.get(
            "core::fmt::ArgumentV1"
        )
        if argument_ty is None:
            return [], {}
        argument_structs = []
        stmts_to_remove = defaultdict(list)
        arg_vvars = []
        for arg in args.elements:  # narrowed by isinstance check above
            arg_vvar = self.get_stack_vvar_by_insn(
                arg.stack_offset,
                arguments_def_stmt.tags["ins_addr"],
                arguments_def_block.idx,
            )
            arg_vvars.append(arg_vvar)
        arg_values = [self.get_terminal_vvar_value(arg_vvar) if arg_vvar else None for arg_vvar in arg_vvars]
        # In case args structs are packed into one struct
        if (
            arg_values
            and arg_values[0] is not None
            and isinstance(arg_values[0], Struct)
            and arg_values[0].size == len(arg_values) * argument_ty.size // self.project.arch.bytes
            and all(
                isinstance(field, VirtualVariable) and field.size == argument_ty.size // self.project.arch.bytes
                for field in arg_values[0].fields.values()
            )
        ):
            def_block, def_stmt = self.get_def_block_and_stmt(arg_values[0])
            stmts_to_remove[def_block].append(def_stmt)
            arg_values = [self.get_terminal_vvar_value(field) for field in arg_values[0].fields.values()]
        # Pattern-1: Argument(s) are constructed via calls
        if all(isinstance(arg_value, Call) for arg_value in arg_values):
            for arg_value in arg_values:
                if not isinstance(arg_value, Call):
                    continue
                arg_def_block, arg_def_stmt = self.get_def_block_and_stmt(arg_value)
                fields = {}
                target = arg_value.target
                func = self.project.kb.functions.get(target.value, None) if isinstance(target, Const) else None
                clinic = self.project.kb.clinic_factory.get(func)
                for block in clinic.graph.nodes:
                    for stmt in block.statements:
                        if isinstance(stmt, Store):
                            vvar, offset = extract_vvar_and_offset(stmt.addr)
                            if vvar:
                                fields[offset] = stmt.data
                for offset, data in fields.copy().items():
                    if (
                        isinstance(data, VirtualVariable)
                        and data.was_parameter
                        and arg_value.args is not None
                        and data.varid - 1 < len(arg_value.args)
                    ):
                        fields[offset] = arg_value.args[data.varid - 1]
                struct = self.project.analyses.StructBuilder(context=self, strict=True).build(fields, argument_ty)
                if isinstance(struct, Struct):
                    argument_structs.append(struct)
                    stmts_to_remove[arg_def_block].append(arg_def_stmt)
                else:
                    return None, None
            return argument_structs, stmts_to_remove
        # Pattern-2: Argument(s) are directly Structs
        if all(isinstance(arg_value, Struct) for arg_value in arg_values):
            for arg_value in arg_values:
                argument_structs.append(arg_value)
                def_block, def_stmt = self.get_def_block_and_stmt(arg_value)
                stmts_to_remove[def_block].append(def_stmt)
            return argument_structs, stmts_to_remove
        # Pattern-3: Argument(s) are stack-allocated and are not recovered yet
        stack_defs = self.collect_callsite_stack_defs(arguments_def_block)
        for arg in args.elements:
            argument_ty_value_offset = argument_ty.get_field_offset("value", 0) if argument_ty else 0
            argument_ty_formatter_offset = (
                argument_ty.get_field_offset("formatter", self.project.arch.bytes)
                if argument_ty
                else self.project.arch.bytes
            )
            value_def = stack_defs.get(arg.stack_offset + argument_ty_value_offset, None)
            formatter_def = stack_defs.get(arg.stack_offset + argument_ty_formatter_offset, None)
            if (
                value_def
                and isinstance(value_def.data, Struct)
                and value_def.data.size == argument_ty.size // self.project.arch.byte_width
            ):
                argument_structs.append(value_def.data)
                stmts_to_remove[value_def.block].append(value_def.stmt)
            elif value_def and formatter_def:
                fields = {
                    argument_ty_value_offset: value_def.data,
                    argument_ty_formatter_offset: formatter_def.data,
                }
                struct = self.project.analyses.StructBuilder(context=self, strict=True).build(fields, argument_ty)
                if isinstance(struct, Struct):
                    argument_structs.append(struct)
                    stmts_to_remove[value_def.block].append(value_def.stmt)
                    stmts_to_remove[formatter_def.block].append(formatter_def.stmt)
                else:
                    return None, None
            else:
                return None, None
        return argument_structs, stmts_to_remove

    def replace_call(self, call: Call, _block: Block, _stmt):
        name = direct_name = self.match_call(call, FORMAT_FUNCTIONS, monopolize=False, use_trait_name=False)
        if name is None and isinstance(call.target, Const):
            name = self.project.kb.format_wrappers.resolve(call.target.value)
        if name and self._uses_template_layout():
            return self._replace_template_call(call, name, _block, direct=direct_name is not None)
        if name:
            arguments_struct, arguments_def_block, arguments_def_stmt = self._try_find_arguments_struct(call)
            # Sanity check
            if arguments_struct:
                pieces = arguments_struct.get_field("pieces")
                args = arguments_struct.get_field("args")
                if (
                    isinstance(pieces, Array)
                    and isinstance(args, Array)
                    and 0 <= pieces.length - args.length <= 1
                    and all(isinstance(arg, VirtualVariable) and arg.was_stack for arg in args.elements)
                ):
                    if arguments_def_block is None:
                        return None
                    macro_args, stmts_to_remove = self._try_find_argument_structs(
                        arguments_struct, arguments_def_block, arguments_def_stmt
                    )
                    if macro_args is not None:
                        pieces = [extract_str_from_addr(self.project, ele.value) for ele in pieces.elements]
                        if len(pieces) == args.length:
                            pieces.append("")
                        placeholders = [
                            "{:?}" if self._is_debug_formatter(macro_arg) else "{}" for macro_arg in macro_args
                        ]
                        placeholders.append("")
                        macro_args = [
                            macro_arg.get_field("value.pointer")
                            or macro_arg.get_field("value")
                            or macro_arg.get_field("field_0")
                            for macro_arg in macro_args
                        ]
                        for block, stmts in (stmts_to_remove or {}).items():
                            for stmt in stmts:
                                self._stmts_to_remove[block].append(stmt)
                        self._stmts_to_remove[arguments_def_block].append(arguments_def_stmt)
                        fmt_str = ""
                        for piece, placeholder in zip(pieces, placeholders):
                            fmt_str += (piece or "") + placeholder
                        macro_name, fmt_str, returnty = self._select_macro(name, fmt_str)
                        if macro_name is None or fmt_str is None:
                            return None
                        if returnty is not None:
                            returnty = returnty.with_arch(  # pyright: ignore[reportAttributeAccessIssue]
                                self.project.arch
                            )
                        macro_args.insert(
                            0, StringLiteral(self.manager.next_atom(), fmt_str, self.project.arch.bits * 2)
                        )
                        macro = FunctionLikeMacro(
                            self.manager.next_atom(),
                            macro_name,
                            macro_args,
                            bits=call.bits,
                            **call.tags,
                        )
                        variable_map_of(self.manager).set_returnty(macro, returnty)
                        return macro
        return call

    #
    # rustc >= 1.93: Arguments { template: NonNull<u8>, args: NonNull<rt::Argument> }
    #

    def _uses_template_layout(self) -> bool:
        ty = self.project.kb.known_structs.get("core::fmt::Arguments")
        return isinstance(ty, RustSimStruct) and "template" in ty.fields

    def _read_memory(self, addr: int, size: int) -> bytes | None:
        try:
            return self.project.loader.memory.load(addr, size)
        except KeyError:
            return None

    def _find_template_args(
        self, call: Call, allow_literal: bool = True
    ) -> tuple[int, list[str | Placeholder], int | None] | None:
        """
        Find the (template, args) argument pair of a call. Returns (index of the template argument, decoded template,
        stack offset of the rt::Argument array or None if there are no arguments).
        """
        args = call.args or []
        for i in range(len(args) - 1):
            tmpl, fmt_args = args[i], args[i + 1]
            if not isinstance(tmpl, Const) or not isinstance(tmpl.value, int):
                continue
            if allow_literal and isinstance(fmt_args, Const) and isinstance(fmt_args.value, int) and fmt_args.value & 1:
                # string literal representation: args = len << 1 | 1
                data = self._read_memory(tmpl.value, fmt_args.value >> 1)
                if data is None:
                    continue
                try:
                    return i, [data.decode("utf-8")], None
                except UnicodeDecodeError:
                    continue
            if (arr := unwrap_stack_vvar_reference(fmt_args)) is not None:
                pieces = decode_template(self._read_memory, tmpl.value)
                if pieces is not None:
                    return i, pieces, arr.stack_offset
        return None

    def _find_template_in_callee(self, call: Call) -> tuple[int, list[str | Placeholder], int | None] | None:
        """
        LTO may specialize a format function for its only caller, dropping the constant template argument. Find the
        template inside the callee, where it is passed along with one of the callee's parameters.
        """
        if not isinstance(call.target, Const) or call.target.value not in self.project.kb.functions or not call.args:
            return None
        func = self.project.kb.functions[call.target.value]
        clinic = self.project.kb.clinic_factory.get(func)
        if clinic is None or clinic.graph is None or not clinic.arg_vvars:
            return None
        param_idx = {vvar.varid: idx for idx, (vvar, _) in clinic.arg_vvars.items()}
        found = []

        def _on_call(inner: Call, *_args, **_kwargs):
            inner_args = inner.args or []
            for i in range(len(inner_args) - 1):
                tmpl, fmt_args = inner_args[i], inner_args[i + 1]
                if (
                    isinstance(tmpl, Const)
                    and isinstance(tmpl.value, int)
                    and isinstance(fmt_args, VirtualVariable)
                    and fmt_args.varid in param_idx
                ):
                    pieces = decode_template(self._read_memory, tmpl.value)
                    if pieces is not None:
                        found.append((param_idx[fmt_args.varid], pieces))

        CallVisitor(_on_call).visit(clinic.graph)
        if len(found) != 1:
            return None
        idx, pieces = found[0]
        if idx >= len(call.args):
            return None
        if (arr := unwrap_stack_vvar_reference(call.args[idx])) is None:
            return None
        return idx, pieces, arr.stack_offset

    @staticmethod
    def _stack_value_at(stack_defs: dict[int, StackDefinition], offset: int, size: int | None):
        """The expression stored at a stack offset, also looking into Struct values that cover it."""
        sdef = stack_defs.get(offset)
        if sdef is not None and not isinstance(sdef.data, Struct):
            return (sdef.data, sdef) if size is None or sdef.data.size == size else (None, None)
        for base, sdef in stack_defs.items():
            data = sdef.data
            if isinstance(data, Struct) and base <= offset < base + data.size:
                field = data.fields.get(offset - base)
                if isinstance(field, Struct):
                    field = field.fields.get(0)
                if field is not None and (size is None or field.size == size):
                    return field, sdef
                return None, None
        return None, None

    def _argument_field_at(
        self, stack_defs: dict[int, StackDefinition], offset: int, size: int | None, call: Call, block
    ):
        value, sdef = self._stack_value_at(stack_defs, offset, size)
        if value is not None:
            return value, sdef
        # the array may be filled before control flow merges, away from the call site
        if "ins_addr" not in call.tags:
            return None, None
        vvar = self.get_stack_vvar_by_insn(offset, call.tags["ins_addr"], block.idx, size=size)
        if vvar is None:
            return None, None
        for blk in self._graph.nodes:
            for idx, stmt in enumerate(blk.statements):
                if (
                    isinstance(stmt, Assignment)
                    and isinstance(stmt.dst, VirtualVariable)
                    and stmt.dst.varid == vvar.varid
                    and not isinstance(stmt.src, Phi)
                ):
                    return stmt.src, StackDefinition(stmt.src, stmt, idx, blk)
        return None, None

    def _format_trait(self, formatter) -> str | None:
        if not isinstance(formatter, Const) or not isinstance(formatter.value, int):
            return None
        if formatter.value in self.project.kb.functions:
            name = self.project.kb.functions[formatter.value].name
        else:
            # the formatter may lie outside a partially recovered CFG
            sym = self.project.loader.find_symbol(formatter.value)
            if sym is None or sym.rebased_addr != formatter.value:
                return None
            name = sym.name
        name = demangle(name)
        if "core::fmt::" not in name:
            return None
        for trait, spec in FORMAT_TRAITS:
            if trait in name:
                return spec
        return ""

    def _replace_template_call(self, call: Call, name: str, block: Block | None, direct: bool):
        # Arguments of a wrapper are not guaranteed to be (template, args) pairs. Only trust them when every
        # placeholder's formatter is a core::fmt trait implementation.
        found = self._find_template_args(call, allow_literal=direct)
        if found is None and direct:
            found = self._find_template_in_callee(call)
        if found is None or block is None:
            return call
        tmpl_idx, pieces, args_offset = found
        placeholders = [p for p in pieces if isinstance(p, Placeholder)]
        if not direct and not placeholders:
            return call
        # arguments holding a dynamic width or precision (rt::Argument::from_usize)
        count_indices = {p.width for p in placeholders if p.width_indirect} | {
            p.precision for p in placeholders if p.precision_indirect
        }
        if count_indices & {p.arg_index for p in placeholders}:
            return call

        # collect (value, formatter) of each rt::Argument
        n_args = num_args(pieces)
        if n_args and args_offset is None:
            return call
        argument_ty = self.project.kb.known_structs.get("core::fmt::rt::Argument")
        ptr_size = self.project.arch.bytes
        if isinstance(argument_ty, RustSimStruct):
            argument_ty = argument_ty.with_arch(self.project.arch)
            arg_size = argument_ty.size // self.project.arch.byte_width
            value_off = argument_ty.get_field_offset("value", 0)
            formatter_off = argument_ty.get_field_offset("formatter", ptr_size)
        else:
            arg_size, value_off, formatter_off = 2 * ptr_size, 0, ptr_size
        stack_defs = self.collect_callsite_stack_defs(block) if n_args else {}
        values, traits, defs = [], [], []
        for i in range(n_args):
            assert args_offset is not None
            if i in count_indices:
                # ArgumentType::Count(u16): a null value pointer followed by the count
                marker, marker_def = self._argument_field_at(
                    stack_defs, args_offset + i * arg_size + value_off, ptr_size, call, block
                )
                count, count_def = self._argument_field_at(
                    stack_defs, args_offset + i * arg_size + formatter_off, None, call, block
                )
                if not (isinstance(marker, Const) and marker.value == 0) or count is None:
                    return call
                values.append(count)
                traits.append("")
                defs += [marker_def, count_def]
                continue
            value, value_def = self._argument_field_at(
                stack_defs, args_offset + i * arg_size + value_off, ptr_size, call, block
            )
            formatter, formatter_def = self._argument_field_at(
                stack_defs, args_offset + i * arg_size + formatter_off, ptr_size, call, block
            )
            if value is None or formatter is None:
                return call
            trait = self._format_trait(formatter)
            if trait is None and not direct:
                return call
            values.append(value)
            traits.append("" if trait is None else trait)
            defs += [value_def, formatter_def]

        # rebuild the format string
        implicit = [p.arg_index for p in placeholders] == list(range(n_args))
        fmt_str = ""
        for piece in pieces:
            if isinstance(piece, str):
                fmt_str += piece.replace("{", "{{").replace("}", "}}")
                continue
            spec = piece.spec(traits[piece.arg_index])
            fmt_str += "{" + ("" if implicit else str(piece.arg_index)) + (":" + spec if spec else "") + "}"

        macro_name, fmt_str, returnty = self._select_macro(name, fmt_str)
        if macro_name is None or fmt_str is None:
            return call
        if returnty is not None:
            returnty = returnty.with_arch(self.project.arch)  # pyright: ignore[reportAttributeAccessIssue]
        macro_args = [StringLiteral(self.manager.next_atom(), fmt_str, self.project.arch.bits * 2), *values]
        if macro_name in ("write", "writeln") and tmpl_idx > 0 and call.args:
            macro_args.insert(0, call.args[0])
        for sdef in defs:
            if sdef.stmt not in self._stmts_to_remove[sdef.block]:
                self._stmts_to_remove[sdef.block].append(sdef.stmt)
        macro = FunctionLikeMacro(self.manager.next_atom(), macro_name, macro_args, bits=call.bits, **call.tags)
        variable_map_of(self.manager).set_returnty(macro, returnty)
        return macro

    def _analyze(self, cache=None):
        for block in self._graph.nodes:
            CallRewriter(self.replace_call).walk(block)
        for block, stmts in self._stmts_to_remove.items():
            for stmt in stmts:
                if stmt in block.statements:
                    block.statements.remove(stmt)
