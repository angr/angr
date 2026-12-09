from __future__ import annotations

from collections import OrderedDict

from angr.ailment import Const
from angr.analyses.decompiler.optimization_passes.rewriter_utils import extract_str_from_addr
from angr.knowledge_plugins.plugin import KnowledgeBasePlugin
from angr.rust.sim_type import RustSimStruct


class StructMatcher:
    """Match memory write patterns against known Rust struct layouts."""

    def __init__(self, project):
        self.project = project
        self._matchers = (self._match_Arguments,)

    def _match_Arguments(self, fields):
        arguments_ty = self.project.kb.known_structs.get("core::fmt::Arguments")
        if arguments_ty is None:
            return None
        arguments_ty = arguments_ty.with_arch(self.project.arch)
        offsets = arguments_ty.offsets
        if not {"pieces", "args", "fmt"} <= offsets.keys():
            # rustc >= 1.93 passes the 16-byte {template, args} layout in registers
            return None
        pieces_ptr_offset = offsets["pieces"]
        pieces_len_offset = pieces_ptr_offset + self.project.arch.bytes
        args_ptr_offset = offsets["args"]
        args_len_offset = args_ptr_offset + self.project.arch.bytes
        fmt_offset = offsets["fmt"]
        if (
            max(fields) < arguments_ty.size // 8
            and pieces_ptr_offset in fields
            and pieces_len_offset in fields
            and args_ptr_offset in fields
            and args_len_offset in fields
            and isinstance(fields[pieces_ptr_offset], Const)
            and isinstance(fields[pieces_len_offset], Const)
            and isinstance(fields[args_len_offset], Const)
            and 1 >= fields[pieces_len_offset].value - fields[args_len_offset].value >= 0
            and extract_str_from_addr(self.project, fields[pieces_ptr_offset].value) is not None
            and (
                fmt_offset in fields
                or (
                    args_len_offset == fmt_offset - self.project.arch.bytes
                    and isinstance(fields[args_len_offset], Const)
                    and fields[args_len_offset].value == 0
                    and fields[args_len_offset].size == 2 * self.project.arch.bytes
                )
            )
        ):
            return arguments_ty
        return None

    def match(self, fields):
        for matcher in self._matchers:
            result = matcher(fields)
            if result:
                return result
        return None


class KnownStructs(KnowledgeBasePlugin):
    """Store known Rust struct type definitions."""

    def __init__(self, kb):
        super().__init__(kb)
        self.known_struct_types = OrderedDict()

    def __iter__(self):
        return iter(self.known_struct_types)

    def __setitem__(self, key, value):
        self.known_struct_types[key] = value

    def __getitem__(self, item):
        return self.known_struct_types[item]

    def get(self, item, default=None):
        return self.known_struct_types.get(item, default)

    def __contains__(self, item):
        return item in self.known_struct_types

    def match_with_known_structs(self, fields) -> RustSimStruct | None:
        return StructMatcher(self._kb._project).match(fields)


KnowledgeBasePlugin.register_default("known_structs", KnownStructs)
