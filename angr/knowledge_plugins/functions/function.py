# pylint:disable=too-many-boolean-expressions,protected-access
from __future__ import annotations

import contextlib
import itertools
import json
import logging
import os
import re
import weakref
from bisect import bisect_right
from collections import UserDict, defaultdict
from collections.abc import Iterable, Iterator, Mapping
from enum import Enum
from functools import wraps
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, NamedTuple, Self

import networkx
import pydemumble
from archinfo.arch_arm import is_arm_arch
from cle.backends.symbol import Symbol

from angr import claripy
from angr.calling_conventions import DEFAULT_CC, SimCC, default_cc_for_project
from angr.codenode import BlockNode, CodeNode, FuncNode, HookNode, SyscallNode
from angr.enums import Flavors
from angr.errors import AngrValueError, SimEngineError, SimMemoryError
from angr.knowledge_plugins.cfg.memory_data import MemoryDataSort
from angr.knowledge_plugins.native_addr import addr_overflow
from angr.knowledge_plugins.xrefs.xref import XRef
from angr.procedures import SIM_LIBRARIES
from angr.procedures.definitions import SimLibrary, SimSyscallLibrary
from angr.protos import function_pb2
from angr.rust.utils.demangler import demangle
from angr.rustylib.function_core import FunctionCore  # pylint:disable=import-error,no-name-in-module
from angr.rustylib.function_graph import (  # pylint:disable=import-error,no-name-in-module
    PRESENT_CONFIRMED,
    PRESENT_INS_ADDR,
    PRESENT_OUTSIDE,
    PRESENT_STMT_IDX,
    PRESENT_TYPE,
    EdgeKind,
    EndpointKind,
    FunctionGraph,
    NodeKind,
    SiteKind,
)
from angr.serializable import Serializable
from angr.sim_type import SimTypeFunction, cpp_decl_specifies_arguments_only, parse_defns
from angr.utils.library import get_cpp_function_name_and_metadata
from angr.utils.types import dereference_simtype, find_type_refs, type_collections_for_lib
from angr.utils.vex import block_branch_ins_addr, block_ends_with_branch

from .function_index import FLAG_ALIGNMENT, FLAG_SIMPROCEDURE, FLAG_SYSCALL
from .function_parser import FunctionParser
from .transition_graph import TransitionGraph

if TYPE_CHECKING:
    from angr.knowledge_plugins.functions.function_manager import FunctionManager
    from angr.project import Project

l = logging.getLogger(name=__name__)


def _flavor_key(flavor: str | None) -> str:
    return Flavors.DEFAULT_FLAVOR if flavor is None else flavor


_NODE_KINDS: dict[type, NodeKind] = {
    BlockNode: NodeKind.BLOCK,
    FuncNode: NodeKind.FUNC,
    HookNode: NodeKind.HOOK,
    SyscallNode: NodeKind.SYSCALL,
}
_EDGE_KINDS: dict[str, EdgeKind] = {
    "transition": EdgeKind.TRANSITION,
    "call": EdgeKind.CALL,
    "fake_return": EdgeKind.FAKE_RETURN,
    "return": EdgeKind.RETURN,
    "exception": EdgeKind.EXCEPTION,
    "syscall": EdgeKind.SYSCALL,
}
_EDGE_KIND_NAMES: dict[EdgeKind, str] = {v: k for k, v in _EDGE_KINDS.items()}
_ENDPOINT_KINDS: dict[str, EndpointKind] = {
    "call": EndpointKind.CALL,
    "return": EndpointKind.RETURN,
    "transition": EndpointKind.TRANSITION,
    "exception": EndpointKind.EXCEPTION,
}
_ENDPOINT_SORTS: dict[EndpointKind, str] = {v: k for k, v in _ENDPOINT_KINDS.items()}


def _node_key(node: CodeNode) -> tuple[NodeKind, int, int, bool]:
    kind = _NODE_KINDS.get(type(node))
    if kind is None:
        if isinstance(node, BlockNode):
            kind = NodeKind.BLOCK
        elif isinstance(node, SyscallNode):
            kind = NodeKind.SYSCALL
        elif isinstance(node, HookNode):
            kind = NodeKind.HOOK
        elif isinstance(node, FuncNode):
            kind = NodeKind.FUNC
        else:
            return _foreign_node_key(node)
    size = node.size
    # hook nodes that are built from CFGNodes may have size=None
    return kind, node.addr, 0 if size is None else size, bool(node.thumb)


def _foreign_node_key(node) -> tuple[NodeKind, int, int, bool]:
    """
    VM deobfuscation registers CFGENodes and callee Function objects directly. A CFGENode has the
    deobfuscated `.irsb`.
    """
    from angr.knowledge_plugins.cfg.cfg_node import CFGNode  # pylint:disable=import-outside-toplevel

    if isinstance(node, CFGNode):
        if node.is_syscall:
            kind = NodeKind.SYSCALL
        elif node.is_simprocedure:
            kind = NodeKind.HOOK
        else:
            kind = NodeKind.BLOCK
        size = node.size
        return kind, node.addr, 0 if size is None else size, bool(node.thumb)
    if isinstance(node, Function):
        return NodeKind.FUNC, node.addr, 0, False
    raise TypeError(f"{node!r} is not a CodeNode")


_UNSET = object()


def _node_delta(node: CodeNode) -> int:
    return node.delta if isinstance(node, BlockNode) else 0


def is_rust_function_name(name: str) -> bool:
    """
    Determines if a function name follows Rust mangling conventions.
    """
    # 1. Check for Rust v0 mangling (Newer standard, e.g., _RNvCs...)
    # Starts with _R followed by alphanumeric/underscores
    if name.startswith("_R"):
        return True

    # 2. Check for Legacy/Itanium mangling (Standard, e.g., _ZN3std2io...)
    # Rust legacy symbols almost always start with _ZN
    if name.startswith("_ZN"):
        # To distinguish from C++, look for the specific Rust hash pattern at the end.
        # Rust legacy symbols typically end with 'h' followed by 16 hex characters.
        # Example: _ZN3std2io5stdio6_print17h560ab85309735912E
        rust_hash_pattern = re.compile(r"h[0-9a-fA-F]{16}E?$")
        if rust_hash_pattern.search(name):
            return True

        # Fallback: If no hash is found, it *might* still be Rust (unhashed symbols),
        # but _ZN is shared with C++.
        # You might optionally check for common Rust crates in the name here.

    return False


def demangle_function_name(name: str) -> str:
    """
    Demangle a function name. The name is returned unchanged if it is not a mangled name.
    """
    if is_rust_function_name(name):
        return demangle(name)
    ast = pydemumble.demangle(name).strip()
    return ast or name


def dirty_func(func):
    """
    Decorate a method of Function that modifies the function.
    """

    @wraps(func)
    def wrapper(self, *args, **kwargs):
        if self.read_only:
            self._check_writable()
        try:
            return func(self, *args, **kwargs)
        finally:
            # We must mark the function dirty after the modification
            self.mark_dirty()

    return wrapper


if TYPE_CHECKING:
    _core_property = property
else:

    def _core_property(getter):
        """
        Create a property that uses the getter of the FunctionCore field with the same name.
        """
        return property(vars(FunctionCore)[getter.__name__].__get__)


class PrototypeSource(int, Enum):
    """
    An enumeration to represent the source of a function prototype. The values are ordered by certainty, with higher
    values indicating more certainty.
    """

    # guessed
    NONE = 0
    GUESSED = 1
    CCA_LOW = 2  # low-level IR (VEX or P-Code) based CCA
    # slightly more certain
    CALLSITE_LOW = 3  # low-level IR (VEX or P-Code) based call-site analysis
    CALLSITE_DECOMPILER = 6
    # more certain
    CCA_DECOMPILER = 20
    SIMPROC = 21  # SimProcedures
    SIGNATURES = 25  # function matching, e.g., FLIRT
    USER = 100


class FunctionInfo(UserDict):
    """
    A dictionary that updates the .dirty field of the Function object when modified.
    """

    def __init__(self, func: Function):
        super().__init__()
        self._func_ref: weakref.ref[Function] | None = weakref.ref(func)

    @property
    def _func(self) -> Function | None:
        return None if self._func_ref is None else self._func_ref()

    @_func.setter
    def _func(self, func: Function) -> None:
        self._func_ref = weakref.ref(func)

    def _check_writable(self) -> None:
        func = self._func
        if func is not None:
            func._check_writable()

    def _mark_dirty(self) -> None:
        func = self._func
        if func is not None:
            func.mark_dirty()

    def __getstate__(self):
        return {"data": self.data}

    def __setstate__(self, state):
        # The owner function sets itself as the owner when it is unpickled.
        self.data = state["data"]
        self._func_ref = None

    def __setitem__(self, key, value):
        if not isinstance(value, (str, int, float, bool, list, dict)):
            raise TypeError(
                "FunctionInfo only supports JSON-serializable values (str, int, float, bool, list, and dict)."
            )
        if not isinstance(key, str):
            raise TypeError("FunctionInfo only supports str keys.")
        self._check_writable()
        super().__setitem__(key, value)
        self._mark_dirty()

    def __delitem__(self, key):
        self._check_writable()
        super().__delitem__(key)
        self._mark_dirty()

    def copy(self, owner: Function) -> FunctionInfo:  # type: ignore[reportIncompatibleMethodOverride]
        new_info = FunctionInfo(owner)
        new_info.data = self.data.copy()
        return new_info

    def to_json(self) -> str:
        return json.dumps(self.data)

    @classmethod
    def from_json(cls, json_str: str, owner: Function) -> FunctionInfo:
        info = cls(owner)
        info.data = json.loads(json_str)
        return info


# Read-only stand-ins for the lazily created Python containers of a Function
_DEFAULT_PROTOTYPES: Mapping[str, SimTypeFunction | None] = MappingProxyType({Flavors.DEFAULT_FLAVOR: None})
_DEFAULT_PROTOTYPE_SOURCES: Mapping[str, PrototypeSource] = MappingProxyType(
    {Flavors.DEFAULT_FLAVOR: PrototypeSource.NONE}
)
_NO_INFO: Mapping[str, Any] = MappingProxyType({})


# Fields that are pickled under their public names
_PICKLED_AS_PUBLIC = ("binary_name", "is_default_name", "normalized", "ran_cca", "sp_delta")

# FunctionCore flags; pickled states from before the core moved to Rust may hold None for them
_CORE_BOOL_SLOTS = frozenset(
    {
        "_dirty",
        "_is_alignment",
        "_is_plt",
        "_is_simprocedure",
        "_is_syscall",
        "bp_on_stack",
        "evicted",
        "is_default_name",
        "meta_only",
        "normalized",
        "ran_cca",
        "retaddr_on_stack",
    }
)


class FunctionRecord(NamedTuple):
    """
    The fields of a function for bulk creation (FunctionManager.bulk_add_functions). None means: determine it from
    the project the way Function.__init__ does.
    """

    addr: int
    graph: FunctionGraph | None = None
    name: str | None = None
    syscall: bool | None = None
    is_simprocedure: bool | None = None
    is_plt: bool | None = None
    returning: bool | None = None
    alignment: bool = False
    binary_name: str | None = None
    info: dict[str, Any] | None = None
    normalized: bool = False


class Function(FunctionCore, Serializable):
    """
    A representation of a function and various information about it.

    The plain-data state (address, names, flags, returning status, dirty bookkeeping and the FunctionGraph) lives in
    the Rust FunctionCore base; the slots below hold the Python-object state.

    :ivar meta_only:            Whether this function only contains meta-information and in read-only mode. A
                                meta-only function does not have a graph. Reading its blocks, edges, endpoints, call
                                sites, size, or cyclomatic complexity raises AngrMetaOnlyFunctionError.
    :ivar read_only:            Whether this function is a read-only copy of a function in the FunctionManager.
                                Modifying a read-only function raises AngrReadOnlyFunctionError.
    :ivar _dirty:                Whether this function has been modified since last serialization.
    :ivar evicted:              Whether the FunctionManager has spilled this function to external storage and no
                                longer keeps the function in the cache. The FunctionManager puts an evicted function
                                back into the cache when the function is looked up or modified.
    """

    __slots__ = (
        "__weakref__",
        "_argument_registers",
        "_argument_stack_variables",
        "_block_addrs_cache",
        "_block_discs",
        "_block_ids",
        "_block_ranges",
        "_calling_convention",
        "_function_manager",
        "_info",
        "_local_transition_graph",
        "_node_objs",
        "_project",
        "_prototype_ref_warned",
        "_prototype_sources",
        "_prototypes",
        "_prototypes_resolved",
        "_sp_delta",
        "_tags",
        "_transition_graph",
    )

    # None until first written: _prototypes/_prototype_sources (both None means only the default flavor with no
    # prototype), the two sets, _info, the argument lists and _node_objs
    _prototypes: dict[str, SimTypeFunction | None] | None
    _prototype_sources: dict[str, PrototypeSource] | None
    _prototypes_resolved: set[str] | None
    _prototype_ref_warned: set[str] | None
    _info: FunctionInfo | None
    _node_objs: dict[int, CodeNode] | None
    _argument_registers: list[int] | None
    _argument_stack_variables: list[int] | None

    def __init__(
        self,
        function_manager: FunctionManager | None,
        addr: int,
        name=None,
        syscall=None,
        is_simprocedure: bool | None = None,
        binary_name=None,
        is_plt: bool | None = None,
        returning=None,
        alignment=False,
        calling_convention: SimCC | None = None,
        prototype: SimTypeFunction | None = None,
        prototype_libname: str | None = None,
        prototype_source: PrototypeSource | None = None,
        # deprecated
        is_prototype_guessed: bool = True,
    ):
        """
        Function constructor. If the optional parameters are not provided, they will be automatically determined upon
        the creation of a Function object.

        :param addr:            The address of the function.
        :param str name:        The name of the function.
        :param bool syscall:    Whether this function is a syscall or not.
        :param bool is_simprocedure:    Whether this function is a SimProcedure or not.
        :param str binary_name: Name of the binary where this function is.
        :param bool is_plt:     If this function is a PLT entry.
        :param bool returning:  If this function returns.
        :param bool alignment:  If this function acts as an alignment filler. Such functions usually only contain nops.
        """
        if prototype_source is None:
            prototype_source = (
                PrototypeSource.NONE
                if prototype is None
                else PrototypeSource.GUESSED
                if is_prototype_guessed
                else PrototypeSource.USER
            )
        self._init_slots(
            function_manager,
            addr,
            FunctionGraph(addr),
            calling_convention,
            prototype,
            prototype_libname,
            prototype_source,
            alignment,
        )

        self._init_derived(name, syscall, is_simprocedure, binary_name, is_plt, returning)
        self._init_prototype_and_calling_convention()

    def _init_derived(
        self,
        name: str | None,
        syscall: bool | None,
        is_simprocedure: bool | None,
        binary_name: str | None,
        is_plt: bool | None,
        returning: bool | None,
    ) -> None:
        """
        Set the given properties, and determine the others (None) from the project as __init__ does.
        """
        addr = self.addr

        if syscall is not None:
            self._is_syscall = bool(syscall)
        else:
            if self.project is None:
                raise ValueError(
                    "'syscall' must be specified if you do not specify a function manager for this new function."
                )

            # Determine whether this function is a syscall or not
            self._is_syscall = self.project.simos.is_syscall_addr(addr)

        # Determine whether this function is a SimProcedure
        if is_simprocedure is not None:
            self._is_simprocedure = bool(is_simprocedure)
        else:
            if self.project is None:
                raise ValueError(
                    "'is_simprocedure' must be specified if you do not specify a function manager for this new "
                    "function."
                )

            if self.is_syscall or self.project.is_hooked(addr):
                self._is_simprocedure = True

        # Determine if this function is a PLT entry
        if is_plt is not None:
            self._is_plt = bool(is_plt)
        else:
            if self._function_manager is not None:
                # use the faster cached version
                self._is_plt = self._function_manager.is_plt_cached(addr)
            else:
                # Whether this function is a PLT entry or not is primarily relying on the PLT detection in CLE; it may
                # also be updated (to True) during CFG recovery.
                if self.project is None:
                    raise ValueError(
                        "'is_plt' must be specified if you do not specify a function manager for this new function."
                    )
                self._is_plt = self.project.loader.find_plt_stub_name(addr) is not None

        # Determine the name of this function
        if name is None:
            self._name = self._get_initial_name()
        else:
            self.is_default_name = False
            self._name = name

        # Determine the name the binary where this function is.
        if binary_name is not None:
            self.binary_name = binary_name
        else:
            self.binary_name = self._get_initial_binary_name()

        # Determine returning status for SimProcedures and Syscalls
        if returning is not None:
            self.returning = returning
        else:
            if self.project is None:
                raise ValueError(
                    "'returning' must be specified if you do not specify a function manager for this new function."
                )

            self.returning = self._get_initial_returning()

    @classmethod
    def _bulk_create(cls, function_manager: FunctionManager | None, records: Iterable[FunctionRecord]) -> list[Self]:
        """
        Create many functions at once. Each is what ``cls(function_manager, addr, ...)`` with the record's fields
        would give, with the record's graph and info. The functions are not added to the function manager.
        """
        records = list(records)
        funcs = cls._bulk_new(
            [
                (
                    r.addr,
                    "",
                    False,
                    None,
                    False,
                    False,
                    False,
                    bool(r.alignment),
                    None,
                    FunctionGraph(r.addr) if r.graph is None else r.graph,
                )
                for r in records
            ]
        )
        for func, r in zip(funcs, records):
            func._init_py_slots(function_manager)
            func._init_derived(r.name, r.syscall, r.is_simprocedure, r.binary_name, r.is_plt, r.returning)
            func._init_prototype_and_calling_convention()
            if r.info:
                func.info.data = dict(r.info)
            if r.normalized:
                func.normalized = True
        return funcs

    def _init_slots(
        self,
        function_manager: FunctionManager | None,
        addr: int,
        graph: FunctionGraph,
        calling_convention: SimCC | None,
        prototype: SimTypeFunction | None,
        prototype_libname: str | None,
        prototype_source: PrototypeSource,
        alignment: bool,
    ) -> None:
        """
        Initialize every slot to its default. Shared by __init__ and FunctionParser, which fills in the stored values
        afterwards instead of letting __init__ derive them from the project. The object must be fresh: the core
        fields that are not set here keep the defaults FunctionCore.__new__ gave them.
        """
        self._graph = graph
        self.addr = addr
        self._is_alignment = alignment
        self._prototype_libname = prototype_libname
        self._init_py_slots(function_manager, calling_convention, prototype, prototype_source)

    def _init_py_slots(
        self,
        function_manager: FunctionManager | None,
        calling_convention: SimCC | None = None,
        prototype: SimTypeFunction | None = None,
        prototype_source: PrototypeSource = PrototypeSource.NONE,
    ) -> None:
        """
        Initialize the Python-side slots (everything outside FunctionCore).
        """
        # the networkx view of the store, created on-demand
        self._transition_graph: TransitionGraph | None = None
        # CodeNode objects, created on demand
        self._node_objs = None
        # Interned block IDs of nodes for VM deobfuscation. The disc of a node is 0 if its `block_id` is None.
        # Otherwise the disc is the 1-based index of its `block_id` in `_block_ids`.
        self._block_discs: dict[Any, int] | None = None
        self._block_ids: list[Any] | None = None
        self._block_addrs_cache: set[int] | None = None
        self._block_ranges: tuple[list[tuple[int, int, int, int]], list[int]] | None = None
        self._local_transition_graph = None
        self._function_manager = function_manager

        # set by VariableManager
        self._sp_delta = 0
        # Calling convention
        self._calling_convention = calling_convention
        # Function prototypes, keyed by decompilation flavor. The default-flavor entry always exists; other
        # flavors have an entry only once a flavored decompilation writes one. Prototypes may contain SimTypeRefs
        # (e.g., when loaded from a library definition or an angrdb); they are dereferenced lazily on the first read.
        if prototype is None and prototype_source == PrototypeSource.NONE:
            self._prototypes = None
            self._prototype_sources = None
        else:
            self._prototypes = {Flavors.DEFAULT_FLAVOR: prototype}
            self._prototype_sources = {Flavors.DEFAULT_FLAVOR: prototype_source}
        self._prototypes_resolved = None
        self._prototype_ref_warned = None

        self._info = None  # storing special information, like $gp values for MIPS32
        self._tags = ()

        # TODO: Can we remove the following two members?
        # Register offsets of those arguments passed in registers
        self._argument_registers = None
        # Stack offsets of those arguments passed in stack variables
        self._argument_stack_variables = None

        self._project: Project | None = None  # will be initialized upon the first access to self.project

    @property
    def sp_delta(self) -> int:
        return self._sp_delta

    @sp_delta.setter
    def sp_delta(self, v: int) -> None:
        if v == self._sp_delta:
            return
        if self.read_only:
            self._check_writable()
        self._sp_delta = v
        self.mark_dirty()

    @_core_property
    def name(self) -> str: ...

    @name.setter
    def name(self, v: str) -> None:
        old = self._name
        if v == old:
            return
        if self.read_only:
            self._check_writable()
        self._add_previous_name(old)
        if self._function_manager is not None:
            self._function_manager.function_name_changed(self.addr, old, v)
            self._function_manager.kb.labels[self.addr] = v
        self._name = v
        self.mark_dirty()

    @_core_property
    def from_signature(self) -> str | None: ...

    @from_signature.setter
    def from_signature(self, v: str | None) -> None:
        if self._from_signature == v:
            return
        if self.read_only:
            self._check_writable()
        self._from_signature = v

        # update the cache
        if self._function_manager is not None:
            self._function_manager.set_from_signature(self.addr, v)
        self.mark_dirty()

    @_core_property
    def is_syscall(self) -> bool: ...

    @is_syscall.setter
    def is_syscall(self, v: bool) -> None:
        if self._is_syscall == v:
            return
        if self.read_only:
            self._check_writable()
        self._is_syscall = v
        if self._function_manager is not None:
            self._function_manager.set_function_flag(self.addr, FLAG_SYSCALL, v)
        self.mark_dirty()

    @_core_property
    def is_simprocedure(self) -> bool: ...

    @is_simprocedure.setter
    def is_simprocedure(self, v: bool) -> None:
        if self._is_simprocedure == v:
            return
        if self.read_only:
            self._check_writable()
        self._is_simprocedure = v
        if self._function_manager is not None:
            self._function_manager.set_function_flag(self.addr, FLAG_SIMPROCEDURE, v)
        self.mark_dirty()

    @_core_property
    def is_alignment(self) -> bool: ...

    @is_alignment.setter
    def is_alignment(self, v: bool) -> None:
        if self._is_alignment == v:
            return
        if self.read_only:
            self._check_writable()
        self._is_alignment = v
        if self._function_manager is not None:
            self._function_manager.set_function_flag(self.addr, FLAG_ALIGNMENT, v)
        self.mark_dirty()

    @property
    def tags(self) -> tuple[str, ...]:
        """
        Tags of the function. The CodeTagging analysis creates tags.
        """
        return self._tags

    @tags.setter
    def tags(self, v: Iterable[str]) -> None:
        v = tuple(v)
        if self._tags == v:
            return
        if self.read_only:
            self._check_writable()
        self._tags = v
        if self._function_manager is not None:
            self._function_manager.set_func_tags(self.addr, v)
        self.mark_dirty()

    @property
    def project(self) -> Project | None:
        if self._project is None and self._function_manager is not None:
            # try to set it from function manager
            self._project = self._function_manager.kb.project
        return self._project

    @_core_property
    def returning(self) -> bool | None: ...

    @returning.setter
    def returning(self, v: bool | None) -> None:
        if self._returning == v:
            return
        if self.read_only:
            self._check_writable()
        self._returning = v if v is None else bool(v)

        # update the cache
        if self._function_manager is not None:
            self._function_manager.set_function_returning(self.addr, self._returning)
        self.mark_dirty()

    @property
    def calling_convention(self) -> SimCC | None:
        return self._calling_convention

    @calling_convention.setter
    @dirty_func
    def calling_convention(self, cc: SimCC | None):
        self._calling_convention = cc

    #
    # Prototypes
    #

    def _prototype_map(self) -> Mapping[str, SimTypeFunction | None]:
        protos = self._prototypes
        return _DEFAULT_PROTOTYPES if protos is None else protos

    def _prototype_source_map(self) -> Mapping[str, PrototypeSource]:
        sources = self._prototype_sources
        return _DEFAULT_PROTOTYPE_SOURCES if sources is None else sources

    def _writable_prototype_maps(self) -> tuple[dict[str, SimTypeFunction | None], dict[str, PrototypeSource]]:
        protos, sources = self._prototypes, self._prototype_sources
        if protos is None or sources is None:
            protos = self._prototypes = {Flavors.DEFAULT_FLAVOR: None}
            sources = self._prototype_sources = {Flavors.DEFAULT_FLAVOR: PrototypeSource.NONE}
        return protos, sources

    def _copy_prototypes_from(self, other: Function) -> None:
        """Copy the prototype and source maps of another function (shallow)."""
        if other._prototypes is None or other._prototype_sources is None:
            self._prototypes = self._prototype_sources = None
        else:
            self._prototypes = dict(other._prototypes)
            self._prototype_sources = dict(other._prototype_sources)

    def _discard_prototype_flags(self, key: str) -> None:
        if self._prototypes_resolved is not None:
            self._prototypes_resolved.discard(key)
        if self._prototype_ref_warned is not None:
            self._prototype_ref_warned.discard(key)

    @property
    def prototypes(self) -> dict[str, SimTypeFunction | None]:
        """
        A snapshot of every flavor's prototype, keyed by decompilation flavor. Write through set_prototype(); the
        default-flavor entry is also exposed as .prototype.
        """
        return {flavor: self._resolved_prototype(flavor) for flavor in self._prototype_map()}

    @property
    def prototype_sources(self) -> dict[str, PrototypeSource]:
        """A snapshot of every flavor's prototype source; the default-flavor entry is also exposed as .prototype_source."""
        return dict(self._prototype_source_map())

    @property
    def prototype(self) -> SimTypeFunction | None:
        return self._resolved_prototype(Flavors.DEFAULT_FLAVOR)

    @prototype.setter
    def prototype(self, proto: SimTypeFunction | None):
        self.set_prototype(Flavors.DEFAULT_FLAVOR, proto)

    def get_prototype(self, flavor: str | None) -> SimTypeFunction | None:
        """
        The prototype a decompilation of the given flavor should use: the flavor's own entry, or the C prototype when
        the flavor has none. The C flavor never falls back to another flavor.
        """
        key = _flavor_key(flavor)
        if key not in self._prototype_map():
            key = Flavors.DEFAULT_FLAVOR
        return self._resolved_prototype(key)

    def has_prototype_for_flavor(self, flavor: str | None) -> bool:
        """Whether the flavor has its own entry (as opposed to falling back to the C prototype)."""
        return _flavor_key(flavor) in self._prototype_map()

    def uses_default_prototype_for(self, flavor: str | None) -> bool:
        """Whether get_prototype(flavor) is the default flavor's (C) prototype, e.g., to dereference it by library."""
        key = _flavor_key(flavor)
        return key == Flavors.DEFAULT_FLAVOR or key not in self._prototype_map()

    def get_prototype_source(self, flavor: str | None) -> PrototypeSource:
        """The source of the prototype get_prototype(flavor) returns."""
        key = _flavor_key(flavor)
        if key not in self._prototype_map():
            key = Flavors.DEFAULT_FLAVOR
        return self._prototype_source_map()[key]

    @dirty_func
    def set_prototype(
        self, flavor: str | None, proto: SimTypeFunction | None, source: PrototypeSource | None = None
    ) -> None:
        """
        Set the prototype of a flavor. A flavor's first entry starts with the source of the prototype it used to fall
        back to (the C one) unless ``source`` is given.
        """
        key = _flavor_key(flavor)
        # if an argument does not have a name, assign it with the name of the exiting argument or a default name
        if (
            proto is not None
            and proto.args
            and (len(proto.arg_names) < len(proto.args) or any(not arg_name for arg_name in proto.arg_names))
        ):
            existing = self._prototype_map().get(key)
            proto = proto.copy()
            arg_names = list(proto.arg_names)
            for i in range(len(proto.args)):
                if i < len(arg_names):
                    if not arg_names[i]:
                        if existing is not None and i < len(existing.arg_names):
                            arg_names[i] = existing.arg_names[i]
                        else:
                            arg_names[i] = f"a{i}"
                else:
                    if existing is not None and i < len(existing.arg_names):
                        arg_names.append(existing.arg_names[i])
                    else:
                        arg_names.append(f"a{i}")
            proto.arg_names = tuple(arg_names)
        protos, sources = self._writable_prototype_maps()
        if key not in sources:
            sources[key] = sources[Flavors.DEFAULT_FLAVOR]
        protos[key] = proto
        self._discard_prototype_flags(key)
        if source is not None:
            sources[key] = source

    def set_prototype_source(self, flavor: str | None, source: PrototypeSource) -> None:
        """Set the source of a flavor's prototype; a flavor without an entry gets one that falls back to C's."""
        if self.read_only:
            self._check_writable()
        key = _flavor_key(flavor)
        if key not in self._prototype_map():
            protos, _ = self._writable_prototype_maps()
            c_proto = protos[Flavors.DEFAULT_FLAVOR]
            protos[key] = c_proto.copy() if c_proto is not None else None
        if self._prototype_source_map().get(key) == source:
            return
        self._writable_prototype_maps()[1][key] = source
        self.mark_dirty()

    @dirty_func
    def clear_prototype(self, flavor: str | None) -> None:
        """Drop a flavor's own entry so that it falls back to the C prototype; clearing C sets it to None."""
        key = _flavor_key(flavor)
        protos, sources = self._prototypes, self._prototype_sources
        if protos is not None and sources is not None:
            if key == Flavors.DEFAULT_FLAVOR:
                protos[key] = None
                sources[key] = PrototypeSource.NONE
            else:
                protos.pop(key, None)
                sources.pop(key, None)
        self._discard_prototype_flags(key)

    def _resolved_prototype(self, key: str) -> SimTypeFunction | None:
        proto = self._prototype_map()[key]
        if proto is None or (self._prototypes_resolved is not None and key in self._prototypes_resolved):
            return proto
        self._resolve_prototype(key)
        return self._prototype_map()[key]

    def _resolve_prototype(self, key: str) -> None:
        """
        Dereference SimTypeRefs in the prototype using the loaded type collections. Unresolvable references are kept
        and retried on the next read.
        """
        protos, _ = self._writable_prototype_maps()
        proto = protos[key]
        assert proto is not None
        refs = find_type_refs(proto)
        if refs:
            proto = dereference_simtype(proto, type_collections_for_lib(self._prototype_libname), keep_missing=True)
            assert isinstance(proto, SimTypeFunction)
            protos[key] = proto
            refs = find_type_refs(proto)
        if refs:
            if self._prototype_ref_warned is None:
                self._prototype_ref_warned = set()
            if key not in self._prototype_ref_warned:
                self._prototype_ref_warned.add(key)
                l.warning(
                    "Prototype of function %s references unknown types %s; load the type library that defines them.",
                    self.name,
                    sorted(refs),
                )
        else:
            if self._prototypes_resolved is None:
                self._prototypes_resolved = set()
            self._prototypes_resolved.add(key)

    @_core_property
    def prototype_libname(self) -> str | None: ...

    @prototype_libname.setter
    def prototype_libname(self, libname: str | None) -> None:
        if self._prototype_libname == libname:
            return
        if self.read_only:
            self._check_writable()
        self._prototype_libname = libname
        self._prototypes_resolved = None
        self._prototype_ref_warned = None
        self.mark_dirty()

    @property
    def is_prototype_guessed(self) -> bool:
        return self.is_prototype_guessed_for(Flavors.DEFAULT_FLAVOR)

    def is_prototype_guessed_for(self, flavor: str | None) -> bool:
        return self.get_prototype_source(flavor) in {
            PrototypeSource.NONE,
            PrototypeSource.GUESSED,
            PrototypeSource.CCA_LOW,
        }

    @property
    def is_prototype_groundtruth(self) -> bool:
        """
        True if the prototype comes from outside of the decompiler (SimProcedures, signatures, or the user) and may be
        fed back into type inference as ground truth. Prototypes inferred by the decompiler itself are excluded so that
        re-decompiling a function does not freeze its own earlier guess.
        """
        return self.is_prototype_groundtruth_for(Flavors.DEFAULT_FLAVOR)

    def is_prototype_groundtruth_for(self, flavor: str | None) -> bool:
        """is_prototype_groundtruth for the prototype get_prototype(flavor) returns."""
        return (
            self.get_prototype(flavor) is not None
            and self.get_prototype_source(flavor) > PrototypeSource.CCA_DECOMPILER
        )

    def is_prototype_args_groundtruth_for(self, flavor: str | None) -> bool:
        """
        Check if the argument types of the prototype may be fed back into type inference as ground truth. They may if
        the whole prototype is ground truth, or if the prototype is a guess only in its return type: the demangled
        Itanium name of a function that is neither a member nor a template states its arguments but not its return
        type, and CallingConventionAnalysis guesses only the return type of such a function.

        :param flavor: The decompilation flavor of the prototype.
        """
        if self.is_prototype_groundtruth_for(flavor):
            return True
        if self.get_prototype(flavor) is None or self.is_plt or self.is_simprocedure or self.is_syscall:
            return False
        name = self.demangled_name
        return name != self.name and cpp_decl_specifies_arguments_only(name)

    def is_prototype_refinable_for(self, flavor: str | None) -> bool:
        """
        Check if the decompiler may refine the prototype of this function with the type evidence from its call sites.

        Only functions in the main binary are refinable. PLT stubs, SimProcedures, and syscalls are not refinable. A
        prototype that comes from a library definition, a signature match, or the user is not refinable either, and
        neither is a prototype with arguments from the demangled name of the function.

        :param flavor: The decompilation flavor of the prototype.
        """
        if self.is_plt or self.is_simprocedure or self.is_syscall:
            return False
        if self.get_prototype_source(flavor) >= PrototypeSource.SIMPROC:
            return False
        if self.is_prototype_args_groundtruth_for(flavor):
            return False
        project = self.project
        if project is not None:
            main_object = project.loader.main_object
            if main_object is not None and not main_object.contains_addr(self.addr):
                return False
        return True

    @property
    def prototype_source(self) -> PrototypeSource:
        return self._prototype_source_map()[Flavors.DEFAULT_FLAVOR]

    @prototype_source.setter
    def prototype_source(self, source: PrototypeSource) -> None:
        self.set_prototype_source(Flavors.DEFAULT_FLAVOR, source)

    @property
    def info(self) -> FunctionInfo:
        info = self._info
        if info is None:
            info = self._info = FunctionInfo(self)
        return info

    def _info_data(self) -> Mapping[str, Any]:
        """The info dict, without creating a FunctionInfo for a function that has none."""
        info = self._info
        return _NO_INFO if info is None else info.data

    @info.setter
    @dirty_func
    def info(self, info: FunctionInfo | dict):
        if not isinstance(info, FunctionInfo):
            o = FunctionInfo(self)
            o.update(info)
            info = o
        self._info = info
        # update the owner
        info._func = self
        if self._function_manager is not None:
            self._function_manager.index_key_func_addrs(self)

    # is_plt is a FunctionCore property. Setting it to a new value marks the function dirty.

    #
    # Graph store access
    #

    def _node_obj(self, idx: int) -> CodeNode:
        """
        Get a CodeNode object for a given node ID.
        """
        node_objs = self._node_objs
        obj = None if node_objs is None else node_objs.get(idx)
        if obj is None:
            graph = self._graph
            kind, addr, size, thumb = graph.node(idx)
            project = self.project
            extra = {}
            if self._block_ids is not None:
                disc = graph.node_disc(idx)
                if disc:
                    extra["block_id"] = self._block_ids[disc - 1]
            if kind == NodeKind.BLOCK:
                obj = BlockNode(
                    addr,
                    size,
                    bytestr=graph.node_bytes(idx),
                    thumb=thumb,
                    delta=graph.node_delta(idx),
                    **extra,
                )
            elif kind == NodeKind.FUNC:
                obj = FuncNode(addr, **extra)
            elif kind == NodeKind.HOOK:
                obj = HookNode(
                    addr, size, project.hooked_by(addr) if project is not None else None, thumb=thumb, **extra
                )
            else:
                obj = SyscallNode(
                    addr,
                    size,
                    project.simos.syscall_from_addr(addr) if project is not None else None,
                    thumb=thumb,
                    **extra,
                )
            obj.set_owner(self)
            if node_objs is None:
                node_objs = self._node_objs = {}
            node_objs[idx] = obj
        return obj

    def _store_manual_bytes(self, idx: int, node: CodeNode) -> None:
        if isinstance(node, BlockNode) and node._bytestr is not None:
            self._graph.set_node_bytes(idx, node._bytestr)

    def _node_objs_of(self, idxs: Iterable[int]) -> list[CodeNode]:
        cached = self._node_objs
        if cached is None:
            return [self._node_obj(i) for i in idxs]
        out = []
        for i in idxs:
            obj = cached.get(i)
            out.append(self._node_obj(i) if obj is None else obj)
        return out

    def _node_disc(self, node, create: bool = True) -> int | None:
        """
        Get the discriminator of a node, which is 0 if the node has no block ID.
        We return None if the block ID is unknown and `create` is False.
        """
        block_id = getattr(node, "block_id", None)
        if block_id is None:
            return 0
        discs = self._block_discs
        if discs is None:
            if not create:
                return None
            discs = self._block_discs = {}
            self._block_ids = []
        disc = discs.get(block_id)
        if disc is None and create:
            assert self._block_ids is not None
            self._block_ids.append(block_id)
            disc = discs[block_id] = len(self._block_ids)
        return disc

    def _graph_node(self, node: CodeNode) -> int:
        """
        Add a node to the graph if necessary. Return the ID of the node.
        """
        kind, addr, size, thumb = _node_key(node)
        idx, created = self._graph.add_node(kind, addr, size, thumb, _node_delta(node), self._node_disc(node))
        if isinstance(node, CodeNode):
            node.set_owner(self)
        if created:
            self._store_manual_bytes(idx, node)
        node_objs = self._node_objs
        if node_objs is None:
            node_objs = self._node_objs = {}
        if created or idx not in node_objs:
            node_objs[idx] = node
        if self._transition_graph is not None:
            self._transition_graph._mirror_add_node(node_objs[idx])
        return idx

    def _find_node(self, node: CodeNode) -> int | None:
        if addr_overflow(node.addr):
            return None
        disc = self._node_disc(node, create=False)
        if disc is None:
            return None
        return self._graph.find_node(*_node_key(node), disc)

    def _add_edge(self, src: int, dst: int, kind: EdgeKind, present: int, **data) -> None:
        self._graph.add_edge(src, dst, kind, present, **data)
        if self._transition_graph is not None:
            attrs = dict(data)
            if present & PRESENT_TYPE:
                attrs["type"] = _EDGE_KIND_NAMES[kind]
            self._transition_graph._mirror_add_edge(self._node_obj(src), self._node_obj(dst), attrs)

    def _node_index(self, node: CodeNode) -> int:
        idx = self._find_node(node)
        if idx is None or not self._graph.contains_node(idx):
            raise networkx.NetworkXError(f"The node {node} is not in the graph.")
        return idx

    def _successors_of(self, node: CodeNode) -> list[CodeNode]:
        """
        The successors of a node in the transition graph.
        """
        return self._node_objs_of(self._graph.successors(self._node_index(node)))

    def _predecessors_of(self, node: CodeNode) -> list[CodeNode]:
        return self._node_objs_of(self._graph.predecessors(self._node_index(node)))

    def first_non_block_successor(self, node: CodeNode) -> CodeNode | None:
        """First function, hook or syscall successor in transition graph order."""
        if not isinstance(self.addr, int):
            return next(
                (s for s in self.transition_graph.successors(node) if isinstance(s, (FuncNode, HookNode))), None
            )
        idx = self._find_node(node)
        if idx is None or not self._graph.contains_node(idx):
            return None
        target = self._graph.first_non_block_successor(idx)
        return self._node_obj(target) if target is not None else None

    def local_successors(self, node: CodeNode) -> list[tuple[CodeNode, str]]:
        """Successors and edge kinds in the local graph, in traversal order."""
        if not isinstance(self.addr, int):
            return [(dst, data["type"]) for _, dst, data in self.graph.out_edges(node, data=True)]
        idx = self._find_node(node)
        if idx is None:
            return []
        return [(self._node_obj(dst), _EDGE_KIND_NAMES[kind]) for dst, kind in self._graph.local_successors(idx)]

    def local_predecessors(self, node: CodeNode) -> list[CodeNode]:
        """Predecessors in the local graph, in traversal order."""
        if not isinstance(self.addr, int):
            return list(self.graph.predecessors(node))
        idx = self._find_node(node)
        return [] if idx is None else self._node_objs_of(self._graph.local_predecessors(idx))

    def local_rpo_dependencies(self, targets: set[int]) -> Iterator[tuple[CodeNode, list[CodeNode]]]:
        """Nodes and their earlier predecessors needed for one reverse-postorder pass to the target addresses."""
        for idx, preds in self._graph.local_rpo_dependencies(list(targets)):
            yield self._node_obj(idx), self._node_objs_of(preds)

    def transition_out_edges(self, node: CodeNode) -> list[tuple[CodeNode, Mapping[str, Any]]]:
        """
        (successor, edge data) pairs of a node, in the order of ``transition_graph.out_edges(node, data=True)``,
        without building the networkx transition graph when it does not exist yet.
        """
        tg = self._transition_graph
        if tg is not None:
            return [(dst, data) for _, dst, data in tg.out_edges(node, data=True)]
        idx = self._node_index(node)
        g = self._graph
        objs = self._node_obj
        return [(objs(dst), g.edge_data(idx, dst) or {}) for dst in g.successors(idx)]

    def transition_in_edges(self, node: CodeNode) -> list[tuple[CodeNode, Mapping[str, Any]]]:
        """
        (predecessor, edge data) pairs of a node, in the order of ``transition_graph.in_edges(node, data=True)``,
        without building the networkx transition graph when it does not exist yet.
        """
        tg = self._transition_graph
        if tg is not None:
            return [(src, data) for src, _, data in tg.in_edges(node, data=True)]
        idx = self._node_index(node)
        g = self._graph
        objs = self._node_obj
        # a freshly built transition graph lists predecessors in node order
        return [(objs(src), g.edge_data(src, idx) or {}) for src in sorted(g.predecessors(idx))]

    # Reads of the local view (Function.graph) in its networkx order, without building it

    @staticmethod
    def _local_view_index(graph: FunctionGraph, node: CodeNode | None) -> int:
        idx = None if node is None or addr_overflow(node.addr) else graph.find_node(*_node_key(node))
        if idx is None or not graph.in_local_view(idx):
            raise networkx.NetworkXError(f"The node {node} is not in the digraph.")
        return idx

    def local_dfs_postorder(self, source: CodeNode) -> list[CodeNode]:
        """
        ``list(networkx.dfs_postorder_nodes(self.graph, source))``.
        """
        graph = self._graph
        return self._node_objs_of(graph.local_dfs_postorder(self._local_view_index(graph, source)))

    def local_view_predecessors(self, node: CodeNode) -> list[CodeNode]:
        """
        ``list(self.graph.predecessors(node))``.
        """
        graph = self._graph
        return self._node_objs_of(graph.local_view_predecessors(self._local_view_index(graph, node)))

    def local_out_edges(self, node: CodeNode) -> list[tuple[CodeNode, dict[str, Any]]]:
        """
        ``[(dst, data) for _, dst, data in self.graph.out_edges(node, data=True)]``; the dicts are copies.
        """
        objs = self._node_obj
        graph = self._graph
        return [(objs(v), d) for v, d in graph.local_out_edges_with_data(self._local_view_index(graph, node))]

    def first_callee_successor(self, node: CodeNode) -> CodeNode | None:
        """
        The first FuncNode or HookNode among ``self.transition_graph.successors(node)``, or None if the node is not
        in the transition graph.
        """
        idx = self._find_node(node)
        if idx is None:
            return None
        succ = self._graph.first_callee_successor(idx)
        return None if succ is None else self._node_obj(succ)

    def has_node(self, node: CodeNode) -> bool:
        idx = self._find_node(node)
        return idx is not None and self._graph.contains_node(idx)

    def set_edge_outside(self, src: CodeNode, dst: CodeNode, outside: bool) -> None:
        if self.read_only:
            self._check_writable()
        s, d = self._find_node(src), self._find_node(dst)
        if s is None or d is None or not self._graph.has_edge(s, d):
            raise networkx.NetworkXError(f"The edge {src}-{dst} is not in the graph.")
        self._add_edge(s, d, EdgeKind.TRANSITION, PRESENT_OUTSIDE, outside=outside)
        self.mark_dirty()
        self._local_transition_graph = None

    def _set_edge_confirmed(self, src: int, dst: int, confirmed: bool) -> None:
        self._graph.set_edge_confirmed(src, dst, confirmed)
        if self._transition_graph is not None:
            self._transition_graph._mirror_set_edge_attr(
                self._node_obj(src), self._node_obj(dst), "confirmed", confirmed
            )

    # Direct graph edits.
    #
    # The networkx views are read-only. The methods below are the equivalents of
    # DiGraph.add_node, add_edge, remove_node, and remove_edge on the transition graph.

    def add_graph_node(self, node: CodeNode) -> None:
        """
        Add a node to the transition graph without registering it as a local block.
        """
        if self.read_only:
            self._check_writable()
        self._graph_node(node)
        self.mark_dirty()
        self._local_transition_graph = None

    def add_graph_edge(
        self,
        src: CodeNode,
        dst: CodeNode,
        type: str | None = None,  # pylint:disable=redefined-builtin
        outside: bool | None = None,
        ins_addr: int | None = _UNSET,  # type: ignore[assignment]
        stmt_idx: int | None = _UNSET,  # type: ignore[assignment]
        confirmed: bool | None = None,
    ) -> None:
        """
        Add or update an edge of the transition graph.
        """
        if self.read_only:
            self._check_writable()
        present = 0
        kind = EdgeKind.TRANSITION
        data = {}
        if type is not None:
            present |= PRESENT_TYPE
            kind = _EDGE_KINDS[type]
        if outside is not None:
            present |= PRESENT_OUTSIDE
            data["outside"] = bool(outside)
        if ins_addr is not _UNSET:
            present |= PRESENT_INS_ADDR
            data["ins_addr"] = ins_addr
        if stmt_idx is not _UNSET:
            present |= PRESENT_STMT_IDX
            data["stmt_idx"] = stmt_idx
        if confirmed is not None:
            present |= PRESENT_CONFIRMED
            data["confirmed"] = bool(confirmed)
        self._add_edge(self._graph_node(src), self._graph_node(dst), kind, present, **data)
        self.mark_dirty()
        self._local_transition_graph = None

    def remove_graph_node(self, node: CodeNode) -> None:
        """
        Remove a node and its edges from the transition graph.
        """
        if self.read_only:
            self._check_writable()
        idx = self._find_node(node)
        if idx is None or not self._graph.remove_node(idx):
            raise networkx.NetworkXError(f"The node {node} is not in the graph.")
        if self._transition_graph is not None:
            self._transition_graph._mirror_remove_node(self._node_obj(idx))
        self.mark_dirty()
        self._local_transition_graph = None

    def set_edge_confirmed(self, src: CodeNode, dst: CodeNode, confirmed: bool) -> None:
        if self.read_only:
            self._check_writable()
        s, d = self._find_node(src), self._find_node(dst)
        if s is None or d is None or not self._graph.has_edge(s, d):
            raise networkx.NetworkXError(f"The edge {src}-{dst} is not in the graph.")
        self._set_edge_confirmed(s, d, confirmed)
        self.mark_dirty()
        self._local_transition_graph = None

    @property
    def transition_graph(self) -> TransitionGraph:
        """
        A read-only networkx view of the transition graph, created on-demand and kept in sync with the
        Function's updates.
        """
        tg = self._transition_graph
        if tg is None:
            tg = TransitionGraph()
            objs = self._node_obj
            tg._mirror_add_nodes(objs(i) for i in self._graph.nodes())
            tg._mirror_add_edges((objs(u), objs(v), d) for u, v, d in self._graph.edges_with_data())
            self._transition_graph = tg
        return tg

    @property
    def startpoint(self) -> CodeNode | None:
        idx = self._graph.startpoint
        return None if idx is None else self._node_obj(idx)

    @startpoint.setter
    def startpoint(self, node: CodeNode | None) -> None:
        self._graph.startpoint = None if node is None else self._graph_node(node)

    @property
    def blocks(self):
        """
        An iterator of all local blocks in the current function.

        :return: angr.lifter.Block instances.
        """

        yield from self._lift_local_blocks(self._graph.local_items())

    def _lift_local_blocks(self, items: Iterable[tuple[int, int]]):
        node_objs = self._node_objs
        for block_addr, idx in items:
            node = None if node_objs is None else node_objs.get(idx)
            # bytestr is only set for user-supplied bytes
            bytestr = node._bytestr if isinstance(node, BlockNode) else None
            with contextlib.suppress(SimEngineError, SimMemoryError):
                yield self.get_block(block_addr, size=self._graph.node_size(idx), byte_string=bytestr)

    def local_block_specs(self) -> list[tuple[int, int, bytes | None]]:
        """
        (addr, size, user-supplied bytes or None) of each local block, in ``blocks`` order, without creating Blocks.
        """
        node_objs = self._node_objs
        graph = self._graph
        specs = []
        for block_addr, idx in graph.local_items():
            node = None if node_objs is None else node_objs.get(idx)
            specs.append((block_addr, graph.node_size(idx), node._bytestr if isinstance(node, BlockNode) else None))
        return specs

    def local_block_source(self) -> tuple[FunctionGraph, dict[int, bytes] | None]:
        """
        (graph, {node id: user-supplied bytes} or None): what local_block_specs() reads, for consumers in Rust.
        """
        node_objs = self._node_objs
        overrides = None
        if node_objs:
            overrides = {
                idx: node._bytestr
                for idx, node in node_objs.items()
                if isinstance(node, BlockNode) and node._bytestr is not None
            }
        return self._graph, overrides or None

    @property
    def code_nodes(self) -> dict[int, CodeNode]:
        return {addr: self._node_obj(idx) for addr, idx in self._graph.local_items()}

    @property
    def cyclomatic_complexity(self):
        """
        The cyclomatic complexity of the function.

        Cyclomatic complexity is a software metric used to indicate the complexity of a program.
        It is a quantitative measure of the number of linearly independent paths through a program's source code.
        It is computed using the formula: M = E - N + 2P, where
        E = the number of edges in the graph,
        N = the number of nodes in the graph,
        P = the number of connected components.

        :return: The cyclomatic complexity of the function.
        :rtype: int
        """
        return self._graph.cyclomatic_complexity()

    @property
    def xrefs(self) -> Iterator[XRef]:
        """
        An iterator of all xrefs of the current function.

        :return: angr.knowledge_plugins.xrefs.xref.XRef instances.
        """
        assert self._function_manager is not None
        for block in self.blocks:
            yield from self._function_manager.kb.xrefs.get_xrefs_by_ins_addr_region(block.addr, block.addr + block.size)

    @property
    def block_addrs(self):
        """
        An iterator of all local block addresses in the current function.

        :return: block addresses.
        """

        return self._graph.local_addrs()

    @property
    def block_addrs_set(self):
        """
        Return a set of block addresses for a better performance of inclusion tests.

        :return: A set of block addresses.
        :rtype: set
        """

        if self._block_addrs_cache is None:
            self._block_addrs_cache = set(self._graph.local_addrs())
        return self._block_addrs_cache

    def local_block_count(self) -> int:
        """
        The number of local blocks, i.e., ``len(self.block_addrs_set)``.
        """
        return self._graph.local_count()

    def get_block(self, addr: int, size: int | None = None, byte_string: bytes | None = None):
        """
        Getting a block out of the current function.

        :param int addr:    The address of the block.
        :param int size:    The size of the block. This is optional. If not provided, angr will load
        :param byte_string:
        :return:
        """
        in_range = not addr_overflow(addr)
        if size is None and in_range and self._graph.is_local(addr):
            # we know the size
            size = self._graph.block_size(addr)

        assert self.project is not None
        block = self.project.factory.block(addr, size=size, byte_string=byte_string)
        if size is None and in_range:
            # update block_size dict
            self._graph.set_block_size(addr, block.size)
        return block

    # compatibility
    _get_block = get_block

    def get_block_size(self, addr: int) -> int | None:
        return None if addr_overflow(addr) else self._graph.block_size(addr)

    @property
    def nodes(self) -> Iterable[CodeNode]:
        return self.transition_graph.nodes()

    def get_node(self, addr) -> BlockNode | None:
        idx = None if addr_overflow(addr) else self._graph.block_node_at(addr)
        if idx is None:
            return None
        # this is a BlockNode, or a CFGENode that VM deobfuscation registered
        return self._node_obj(idx)  # type: ignore[return-value]

    @property
    def has_unresolved_jumps(self):
        assert self._function_manager is not None
        for addr in self.block_addrs:
            if addr in self._function_manager.kb.unresolved_indirect_jumps:
                b = self._function_manager.kb.project.factory.block(addr)
                if b.vex.jumpkind == "Ijk_Boring":
                    return True
        return False

    @property
    def has_unresolved_calls(self):
        assert self._function_manager is not None
        for addr in self.block_addrs:
            if addr in self._function_manager.kb.unresolved_indirect_jumps:
                b = self._function_manager.kb.project.factory.block(addr)
                if b.vex.jumpkind == "Ijk_Call":
                    return True
        return False

    @property
    def operations(self):
        """
        All of the operations that are done by this functions.
        """
        return [op for block in self.blocks for op in block.vex.operations]

    @property
    def code_constants(self):
        """
        All of the constants that are used by this functions's code.
        """
        # TODO: remove link register values
        return [const.value for block in self.blocks for const in block.vex.constants]

    @classmethod
    def _get_cmsg(cls):
        return function_pb2.Function()  # type: ignore  # pylint:disable=no-member

    def serialize_to_cmessage(self):
        return FunctionParser.serialize(self)

    @classmethod
    def parse_from_cmessage(cls, cmsg, **kwargs):
        """
        :param cmsg:

        :return Function: The function instantiated out of the cmsg data.
        """
        return FunctionParser.parse_from_cmsg(cmsg, **kwargs)

    def string_references(self, minimum_length=2):
        """
        All of the constant string references used by this function.

        :param minimum_length:  The minimum length of strings to find (default is 1)
        :return:                A generator yielding tuples of (address, string) where is address
                                is the location of the string in memory.
        """

        assert self._function_manager is not None
        cfg = self._function_manager.kb.cfgs.get_most_accurate()
        if cfg is None:
            return

        for x in self.xrefs:
            if x.dst is None:
                continue
            try:
                md = cfg.memory_data[x.dst]
            except KeyError:
                continue
            if md.sort not in {MemoryDataSort.String, MemoryDataSort.UnicodeString}:
                continue
            if md.content is None:
                continue
            if len(md.content) < minimum_length:
                continue

            yield md.addr, md.content

    @property
    def local_runtime_values(self):
        """
        Tries to find all runtime values of this function which do not come from inputs.
        These values are generated by starting from a blank state and reanalyzing the basic blocks once each.
        Function calls are skipped, and back edges are never taken so these values are often unreliable,
        This function is good at finding simple constant addresses which the function will use or calculate.

        :return: a set of constants
        """
        constants = set()

        assert self.project is not None
        if not self.project.loader.main_object.contains_addr(self.addr):
            return constants

        # FIXME the old way was better for architectures like mips, but we need the initial irsb
        # reanalyze function with a new initial state (use persistent registers)
        # initial_state = self._function_manager._cfg.get_any_irsb(self.addr).initial_state
        # fresh_state = self.project.factory.blank_state(mode="fastpath")
        # for reg in initial_state.arch.persistent_regs + ['ip']:
        #     fresh_state.registers.store(reg, initial_state.registers.load(reg))

        # reanalyze function with a new initial state
        fresh_state = self.project.factory.blank_state(mode="fastpath")
        fresh_state.regs.ip = self.addr

        graph_addrs = {x.addr for x in self.graph.nodes() if isinstance(x, BlockNode)}

        # process the nodes in a breadth-first order keeping track of which nodes have already been analyzed
        analyzed = set()
        q = [fresh_state]
        analyzed.add(fresh_state.solver.eval(fresh_state.ip))
        while len(q) > 0:
            state = q.pop()
            # make sure its in this function
            if state.solver.eval(state.ip) not in graph_addrs:
                continue
            # don't trace into simprocedures
            if self.project.is_hooked(state.solver.eval(state.ip)):
                continue
            # don't trace outside of the binary
            if not self.project.loader.main_object.contains_addr(state.solver.eval(state.ip)):
                continue
            # don't trace unreachable blocks
            if state.history.jumpkind in {
                "Ijk_EmWarn",
                "Ijk_NoDecode",
                "Ijk_MapFail",
                "Ijk_NoRedir",
                "Ijk_SigTRAP",
                "Ijk_SigSEGV",
                "Ijk_ClientReq",
            }:
                continue

            curr_ip = state.solver.eval(state.ip)

            # get runtime values from logs of successors
            successors = self.project.factory.successors(state)
            for succ in successors.flat_successors + successors.unsat_successors:
                for a in succ.history.recent_actions:
                    for ao in a.all_objects:
                        if not isinstance(ao.ast, claripy.ast.Base):
                            constants.add(ao.ast)
                        elif not ao.ast.symbolic:
                            constants.add(succ.solver.eval(ao.ast))

                # add successors to the queue to analyze
                if not succ.solver.symbolic(succ.ip):
                    succ_ip = succ.solver.eval(succ.ip)
                    if succ_ip in self and succ_ip not in analyzed:
                        analyzed.add(succ_ip)
                        q.insert(0, succ)

            # force jumps to missing successors
            # (this is a slightly hacky way to force it to explore all the nodes in the function)
            node = self.get_node(curr_ip)
            if node is None:
                # the node does not exist. maybe it's not a block node.
                continue
            missing = {x.addr for x in list(self.graph.successors(node))} - analyzed
            for succ_addr in missing:
                l.info("Forcing jump to missing successor: %#x", succ_addr)
                if succ_addr not in analyzed:
                    all_successors = (
                        successors.unconstrained_successors + successors.flat_successors + successors.unsat_successors
                    )
                    if len(all_successors) > 0:
                        # set the ip of a copied successor to the successor address
                        succ = all_successors[0].copy()
                        succ.ip = succ_addr
                        analyzed.add(succ_addr)
                        q.insert(0, succ)
                    else:
                        l.warning("Could not reach successor: %#x", succ_addr)

        return constants

    @property
    def num_arguments(self):
        return len(self._argument_registers or ()) + len(self._argument_stack_variables or ())

    def __contains__(self, val):
        if isinstance(val, int) and not addr_overflow(val):
            return self._graph.has_block_size(val)
        return False

    def __str__(self):
        if self.meta_only:
            summary = (
                f"Function {self.name} [{self.addr:#x}] (meta-only)\n"
                f"  Syscall: {self.is_syscall}\n"
                f"  SP difference: {self.sp_delta}\n"
                f"  Returning: {'Unknown' if self.returning is None else self.returning}\n"
                f"  Alignment: {self.is_alignment}\n"
                f"  Arguments: reg: {self._argument_registers}, stack: {self._argument_stack_variables}\n"
                f"  Calling convention: {self.calling_convention}"
            )
            if (prototype := self.prototype) is not None:
                summary += f"\n  Prototype: {prototype.c_repr(self.name, name_parens=False)}"
            return summary
        summary = (
            f"Function {self.name} [{self.addr:#x}]\n"
            f"  Syscall: {self.is_syscall}\n"
            f"  SP difference: {self.sp_delta}\n"
            f"  Has return: {self.has_return}\n"
            f"  Returning: {'Unknown' if self.returning is None else self.returning}\n"
            f"  Alignment: {self.is_alignment}\n"
            f"  Arguments: reg: {self._argument_registers or []}, stack: {self._argument_stack_variables or []}\n"
            f"  Blocks: [{', '.join(f'{i:#x}' for i in self.block_addrs)}]\n"
            f"  Cyclomatic Complexity: {self.cyclomatic_complexity}\n"
            f"  Calling convention: {self.calling_convention}"
        )
        if (prototype := self.prototype) is not None:
            summary += f"\n  Prototype: {prototype.c_repr(self.name, name_parens=False)}"
        return summary

    def __repr__(self):
        if self.is_syscall:
            return f"<Syscall function {self.name} ({hex(self.addr) if isinstance(self.addr, int) else self.addr})>"
        return f"<Function {self.name} ({hex(self.addr) if isinstance(self.addr, int) else self.addr})>"

    def __setstate__(self, state):
        self._block_ranges = None
        # A pickled function always has its graph and is not a read-only copy
        self.meta_only = False
        state.pop("meta_only", None)
        self.read_only = False
        state.pop("read_only", None)
        if "_prototype" in state:
            # pickled before prototypes became per-flavor
            state["_prototypes"] = {Flavors.DEFAULT_FLAVOR: state.pop("_prototype")}
            state["_prototype_sources"] = {Flavors.DEFAULT_FLAVOR: state.pop("_prototype_source")}
            state["_prototypes_resolved"] = set()
            state["_prototype_ref_warned"] = set()
            state.pop("_prototype_resolved", None)
        for k in _CORE_BOOL_SLOTS:
            # older pickles may carry None for flags (e.g., _is_alignment)
            if k in state and state[k] is None:
                state[k] = False
        for name in _PICKLED_AS_PUBLIC:
            if name in state:
                state[f"_{name}"] = state.pop(name)
        # pickled when the cyclomatic complexity was cached
        state.pop("_cyclomatic_complexity", None)
        if "tags" in state:
            # pickled before tags became a property
            state["_tags"] = tuple(state.pop("tags"))
        if "_graph" not in state:
            self._set_legacy_state(state)
        else:
            # this state was pickled before block IDs were interned
            self._block_discs = None
            self._block_ids = None
            for k, v in state.items():
                setattr(self, k, v)
        info = self._info
        if isinstance(info, FunctionInfo):
            info._func = self

    def _set_legacy_state(self, state: dict) -> None:
        """
        Restore legacy Function pickling result (before we migrate FunctionGraph into Rust).
        """
        graph_keys = {
            "transition_graph",
            "_local_transition_graph",
            "_addr_to_block_node",
            "_block_sizes",
            "_local_blocks",
            "_local_block_addrs",
            "_ret_sites",
            "_jumpout_sites",
            "_callout_sites",
            "_retout_sites",
            "_endpoints",
            "_call_sites",
            "startpoint",
        }
        for k, v in state.items():
            if k not in graph_keys:
                setattr(self, k, v)
        self._graph = FunctionGraph(self.addr)
        self._transition_graph = None
        self._node_objs = None
        self._block_addrs_cache = None
        self._local_transition_graph = None
        self._block_discs = None
        self._block_ids = None
        for node in state["_local_blocks"].values():
            self.register(True, node, update_func_block_count=False)
        old_graph = state["transition_graph"]
        for node in old_graph.nodes():
            self._graph_node(node)
        for src, dst, data in old_graph.edges(data=True):
            self.add_graph_edge(src, dst, **data)
        for addr, size in state["_block_sizes"].items():
            self._graph.set_block_size(addr, size)
        for node in state["_addr_to_block_node"].values():
            self._graph.set_block_node_at(node.addr, self._graph_node(node))
        for sort, nodes in state["_endpoints"].items():
            for node in nodes:
                self.add_endpoint(node, sort)
        for key, kind in (
            ("_ret_sites", SiteKind.RET),
            ("_jumpout_sites", SiteKind.JUMPOUT),
            ("_callout_sites", SiteKind.CALLOUT),
            ("_retout_sites", SiteKind.RETOUT),
        ):
            for node in state[key]:
                self._graph.add_site(self._graph_node(node), kind)
        for addr, (target, ret) in state["_call_sites"].items():
            self._graph.add_call_site(addr, target, ret)
        self.startpoint = state["startpoint"]

    def __getstate__(self):
        # the networkx views and node objects are caches. don't pickle them
        d = self._core_state()
        # Omit the new index slot entirely so earlier readers can still restore the function.
        d.update((k, getattr(self, k)) for k in Function.__slots__ if k not in {"__weakref__", "_block_ranges"})
        d["sp_delta"] = d.pop("_sp_delta")
        d["_local_transition_graph"] = None
        d["_transition_graph"] = None
        d["_node_objs"] = {}
        d["_block_addrs_cache"] = None
        d["_project"] = None
        d["_function_manager"] = None
        # the state keeps the materialized form of the lazy containers
        if d["_prototypes"] is None or d["_prototype_sources"] is None:
            d["_prototypes"] = dict(_DEFAULT_PROTOTYPES)
            d["_prototype_sources"] = dict(_DEFAULT_PROTOTYPE_SOURCES)
        for k in ("_prototypes_resolved", "_prototype_ref_warned"):
            if d[k] is None:
                d[k] = set()
        for k in ("_argument_registers", "_argument_stack_variables"):
            if d[k] is None:
                d[k] = []
        if d["_info"] is None:
            d["_info"] = FunctionInfo(self)
        return d

    @property
    def endpoints(self) -> list[CodeNode]:
        return list(itertools.chain.from_iterable(self.endpoints_with_type.values()))

    def has_endpoints(self) -> bool:
        """``len(self.endpoints) > 0``, without creating CodeNode objects."""
        graph = self._graph
        return any(graph.endpoints(kind) for kind in _ENDPOINT_SORTS)

    @property
    def endpoints_with_type(self) -> defaultdict[str, set[CodeNode]]:
        d: defaultdict[str, set[CodeNode]] = defaultdict(set)
        for kind, sort in _ENDPOINT_SORTS.items():
            idxs = self._graph.endpoints(kind)
            if idxs:
                d[sort] = set(self._node_objs_of(idxs))
        return d

    @property
    def ret_sites(self) -> list[CodeNode]:
        return self._node_objs_of(self._graph.sites(SiteKind.RET))

    @property
    def jumpout_sites(self) -> list[CodeNode]:
        return self._node_objs_of(self._graph.sites(SiteKind.JUMPOUT))

    @property
    def retout_sites(self) -> list[CodeNode]:
        return self._node_objs_of(self._graph.sites(SiteKind.RETOUT))

    @property
    def callout_sites(self) -> list[CodeNode]:
        return self._node_objs_of(self._graph.sites(SiteKind.CALLOUT))

    @property
    def size(self):
        return self._graph.local_size()

    @property
    def binary(self):
        """
        Get the object this function belongs to.
        :return: The object this function belongs to.
        """
        assert self.project is not None
        return self.project.loader.find_object_containing(self.addr, membership_check=False)

    @property
    def offset(self) -> int:
        """
        :return: the function's binary offset (i.e., non-rebased address)
        """
        assert self.binary is not None
        return self.addr - self.binary.mapped_base

    @property
    def symbol(self) -> Symbol | None:
        """
        :return: the function's Symbol, if any
        """
        assert self.binary is not None
        return self.binary.loader.find_symbol(self.addr)

    @property
    def pseudocode(self) -> str | None:
        """
        :return: the function's pseudocode
        """
        if self.project is None:
            l.error("Cannot generate pseudocode because the function is not associated with any angr project.")
            return None
        assert self._function_manager is not None
        dec = self.project.analyses.Decompiler(self, cfg=self._function_manager.kb.cfgs.get_most_accurate())
        return dec.codegen.text if dec.codegen else None

    # dirty and mark_dirty() are FunctionCore's

    def _readopt(self) -> None:
        if self._function_manager is not None:
            self._function_manager._readopt_function(self)

    @dirty_func
    def add_jumpout_site(self, node: CodeNode):
        """
        Add a custom jumpout site.

        :param node:    The address of the basic block that control flow leaves during this transition.
        :return:        None
        """

        idx = self.register(True, node)
        self._graph.add_site(idx, SiteKind.JUMPOUT)
        self._graph.add_endpoint(idx, EndpointKind.TRANSITION)

    @dirty_func
    def add_retout_site(self, node: CodeNode):
        """
        Add a custom retout site.

        Retout (returning to outside of the function) sites are very rare. It mostly occurs during CFG recovery when we
        incorrectly identify the beginning of a function in the first iteration, and then correctly identify that
        function later in the same iteration (function alignments can lead to this bizarre case). We will mark all edges
        going out of the header of that function as a outside edge, because all successors now belong to the
        incorrectly-identified function. This identification error will be fixed in the second iteration of CFG
        recovery. However, we still want to keep track of jumpouts/retouts during the first iteration so other logic in
        CFG recovery still work.

        :param node: The address of the basic block that control flow leaves the current function after a call.
        :return:     None
        """

        idx = self.register(True, node)
        self._graph.add_site(idx, SiteKind.RETOUT)
        self._graph.add_endpoint(idx, EndpointKind.RETURN)

    def _get_initial_name(self):
        """
        Determine the most suitable name of the function.

        :return:    The initial function name.
        :rtype:     string
        """

        name = None
        addr = self.addr

        self.is_default_name = False
        # Try to get a name from existing labels
        if self._function_manager is not None and addr in self._function_manager.kb.labels:
            name = self._function_manager.kb.labels[addr]

        # try to get the name from a hook
        if name is None and self.project is not None:
            project = self.project
            if project.is_hooked(addr):
                hooker = project.hooked_by(addr)
                if hooker is not None:
                    name = hooker.display_name
            elif project.simos.is_syscall_addr(addr):
                syscall_inst = project.simos.syscall_from_addr(addr)
                if syscall_inst is not None:
                    name = syscall_inst.display_name

        # generate an IDA-style sub_X name
        if name is None:
            self.is_default_name = True
            name = f"sub_{addr:x}"

        return name

    def _get_initial_binary_name(self) -> str | None:
        """
        Determine the name of the binary where this function is.

        :return: None
        """

        binary_name = None

        # if this function is a simprocedure but not a syscall, use its library name as
        # its binary name
        # if it is a syscall, fall back to use self.binary.binary which explicitly says cle##kernel
        if self.project and self.is_simprocedure and not self.is_syscall:
            hooker = self.project.hooked_by(self.addr)
            if hooker is not None:
                binary_name = hooker.library_name

        if binary_name is None:
            if self._function_manager is not None:
                # use the faster cached version
                binary_name = self._function_manager.get_binary_name_cached(self.addr)
            else:
                if self.binary is not None and self.binary.binary:
                    binary_name = os.path.basename(self.binary.binary)

        return binary_name

    def _get_initial_returning(self):
        """
        Determine if this function returns or not *if it is hooked by a SimProcedure or a user hook*.

        :return:    True if the hooker returns, False otherwise.
        :rtype:     bool
        """

        hooker = None
        assert self.project is not None
        if self.is_syscall:
            hooker = self.project.simos.syscall_from_addr(self.addr)
        elif self.is_simprocedure:
            hooker = self.project.hooked_by(self.addr)
        if hooker:
            if hasattr(hooker, "DYNAMIC_RET") and hooker.DYNAMIC_RET:
                return True
            return hooker.returns

        # Cannot determine
        return None

    @dirty_func
    def _init_prototype_and_calling_convention(self) -> None:
        """
        Initialize prototype and calling convention from a SimProcedure, if available.
        """
        hooker = None
        if self.is_syscall and self.project is not None and self.project.simos.is_syscall_addr(self.addr):
            hooker = self.project.simos.syscall_from_addr(self.addr)
        elif self.is_simprocedure and self.project is not None:
            hooker = self.project.hooked_by(self.addr)
        if hooker is None or hooker.guessed_prototype:
            return

        if hooker.prototype:
            self.prototype_libname = hooker.library_name
            self.prototype = hooker.prototype
            self.prototype_source = PrototypeSource.SIMPROC

        cc = hooker.cc
        if cc is None and self.project is not None:
            arch = self.project.arch
            if arch.name in DEFAULT_CC:
                cc_cls = default_cc_for_project(self.project)
                if cc_cls is not None:
                    cc = cc_cls(arch)
        self.calling_convention = cc

    @dirty_func
    def clear_transition_graph(self):
        self._graph = FunctionGraph(self.addr)
        self._transition_graph = None
        self._node_objs = None
        self._block_discs = None
        self._block_ids = None
        self._block_addrs_cache = None
        self._block_ranges = None
        self._local_transition_graph = None

    @dirty_func
    def confirm_fakeret(self, src, dst):
        s, d = self._find_node(src), self._find_node(dst)
        if s is None or d is None or not self._graph.has_edge(s, d):
            raise AngrValueError(f"FakeRet edge ({src}, {dst}) is not in transition graph.")

        if self._graph.edge_kind(s, d) != EdgeKind.FAKE_RETURN:
            raise AngrValueError(f"Edge ({src}, {dst}) is not a FakeRet edge")

        # it's confirmed. register the node if needed
        if not self._graph.edge_is_outside(s, d):
            self.register(True, dst)

        self._set_edge_confirmed(s, d, True)

    @dirty_func
    def transit_to(
        self,
        from_node: CodeNode,
        to_node,
        outside=False,
        ins_addr=None,
        stmt_idx=None,
        is_exception=False,
        update_func_block_count: bool = True,
    ):
        """
        Registers an edge between basic blocks in this function's transition graph.
        Arguments are CodeNode objects.

        :param from_node:           The address of the basic block that control
                                    flow leaves during this transition.
        :param to_node:             The address of the basic block that control
                                    flow enters during this transition.
        :param bool outside:        If this is a transition to another function, e.g. tail call optimization
        :return: None
        """

        src = self.register(True, from_node, update_func_block_count=update_func_block_count)
        dst = None
        if to_node is not None:
            dst = self.register(not outside, to_node, update_func_block_count=update_func_block_count)
        graph = self._graph
        if outside:
            graph.add_site(src, SiteKind.JUMPOUT)

        kind = EdgeKind.EXCEPTION if is_exception else EdgeKind.TRANSITION
        if dst is not None:
            self._add_edge(
                src,
                dst,
                kind,
                PRESENT_TYPE | PRESENT_OUTSIDE | PRESENT_INS_ADDR | PRESENT_STMT_IDX,
                outside=outside,
                ins_addr=ins_addr,
                stmt_idx=stmt_idx,
            )

        if outside:
            # this node is an endpoint of the current function
            graph.add_endpoint(src, EndpointKind.EXCEPTION if is_exception else EndpointKind.TRANSITION)

        # clear the cache
        self._local_transition_graph = None

    @dirty_func
    def call_to(
        self,
        from_node,
        to_func: FuncNode | HookNode,
        ret_node,
        stmt_idx=None,
        ins_addr=None,
        return_to_outside=False,
        syscall: bool = False,
        update_func_block_count: bool = True,
    ):
        """
        Registers an edge between the caller basic block and callee function.

        :param from_node:   The basic block that control flow leaves during the transition.
        :type  from_node:   angr.knowledge.CodeNode
        :param to_func:     The function that we are calling, represented as a FuncNode.
        :param ret_node:    The basic block that control flow should return to after the
                            function call.
        :type  ret_node:    angr.knowledge.CodeNode or None
        :param stmt_idx:    Statement ID of this call.
        :type  stmt_idx:    int, str or None
        :param ins_addr:    Instruction address of this call.
        :type  ins_addr:    int or None
        """

        src = self.register(True, from_node, update_func_block_count=update_func_block_count)
        dst = self._graph_node(to_func)
        self._add_edge(
            src,
            dst,
            EdgeKind.SYSCALL if syscall else EdgeKind.CALL,
            PRESENT_TYPE | PRESENT_STMT_IDX | PRESENT_INS_ADDR,
            stmt_idx=stmt_idx,
            ins_addr=ins_addr,
        )
        if ret_node is not None and not syscall:
            self.register(return_to_outside is False, ret_node, update_func_block_count=update_func_block_count)
            self.fakeret_to(
                from_node, ret_node, to_outside=return_to_outside, update_func_block_count=update_func_block_count
            )

        self._local_transition_graph = None

    @dirty_func
    def fakeret_to(self, from_node, to_node, confirmed=None, to_outside=False, update_func_block_count: bool = True):
        src = self.register(True, from_node, update_func_block_count=update_func_block_count)
        if confirmed:
            dst = self.register(not to_outside, to_node, update_func_block_count=update_func_block_count)
        else:
            dst = self._graph_node(to_node)

        if confirmed is None:
            self._add_edge(src, dst, EdgeKind.FAKE_RETURN, PRESENT_TYPE | PRESENT_OUTSIDE, outside=to_outside)
        else:
            self._add_edge(
                src,
                dst,
                EdgeKind.FAKE_RETURN,
                PRESENT_TYPE | PRESENT_OUTSIDE | PRESENT_CONFIRMED,
                outside=to_outside,
                confirmed=confirmed,
            )

        self._local_transition_graph = None

    @dirty_func
    def remove_fakeret(self, from_node, to_node):
        self.remove_edge(from_node, to_node)

    def remove_edge(self, from_node: CodeNode, to_node: CodeNode) -> None:
        s, d = self._find_node(from_node), self._find_node(to_node)
        if s is None or d is None or not self._graph.remove_edge(s, d):
            raise networkx.NetworkXError(f"The edge {from_node}-{to_node} is not in the graph.")
        if self._transition_graph is not None:
            self._transition_graph._mirror_remove_edge(self._node_obj(s), self._node_obj(d))
        self._local_transition_graph = None

    @dirty_func
    def return_from_call(self, from_func: FuncNode | HookNode, to_node, to_outside=False, confirm_fakeret: bool = True):
        src = self._graph_node(from_func)
        dst = self._graph_node(to_node)
        self._add_edge(src, dst, EdgeKind.RETURN, PRESENT_TYPE | PRESENT_OUTSIDE, outside=to_outside)
        if confirm_fakeret:
            graph = self._graph
            for pred in graph.predecessors(dst):
                if graph.edge_kind(pred, dst) == EdgeKind.FAKE_RETURN:
                    self._set_edge_confirmed(pred, dst, True)

        self._local_transition_graph = None

    def update_func_block_count(self) -> None:
        """Update the cached block count of this function in the function manager."""
        if self._function_manager is not None:
            self._function_manager.set_func_block_count(self.addr, self._graph.local_count())

    def register(self, is_local: bool, node: CodeNode, update_func_block_count: bool = True) -> int:
        """
        Register a node with the function and return its ID. The first object that is registered
        for a fresh ID becomes the ID's canonical CodeNode object.
        """
        if self.read_only:
            self._check_writable()
        kind, addr, size, thumb = _node_key(node)
        graph = self._graph
        prev_startpoint = graph.startpoint
        delta, disc = _node_delta(node), self._node_disc(node)
        idx, created, new_local, changed = graph.register_node(is_local, kind, addr, size, thumb, delta, disc)
        if created and disc:
            # In VM deobfuscation each context of a block is a node of the graph
            graph.add_node(kind, addr, size, thumb, delta, disc)
        if disc and prev_startpoint is not None and graph.startpoint != prev_startpoint:
            # in VM deobfuscation the entry block may be a hook, so we keep the chosen startpoint
            graph.startpoint = prev_startpoint
        if isinstance(node, CodeNode):
            node.set_owner(self)
        if created:
            self._store_manual_bytes(idx, node)
        if not changed:
            return idx
        node_objs = self._node_objs
        if node_objs is None:
            node_objs = self._node_objs = {}
        if created or idx not in node_objs:
            node_objs[idx] = node
        self.mark_dirty()
        self._local_transition_graph = None
        if new_local:
            self._block_ranges = None
            if self._block_addrs_cache is not None:
                self._block_addrs_cache.add(addr)
            if update_func_block_count:
                self.update_func_block_count()
        tg = self._transition_graph
        if tg is not None and graph.contains_node(idx):
            tg._mirror_add_node(node_objs[idx])
        return idx

    def register_node(self, is_local: bool, node: CodeNode, update_func_block_count: bool = True) -> CodeNode:
        return self._node_obj(self.register(is_local, node, update_func_block_count=update_func_block_count))

    @dirty_func
    def add_return_site(self, return_site: CodeNode):
        """
        Registers a basic block as a site for control flow to return from this function.

        :param return_site:     The block node that ends with a return.
        """
        idx = self.register(True, return_site)

        graph = self._graph
        graph.add_site(idx, SiteKind.RET)
        # A return site must be an endpoint of the function - you cannot continue execution of the current function
        # after returning
        graph.add_endpoint(idx, EndpointKind.RETURN)

    @dirty_func
    def mark_ret_site(self, node: CodeNode) -> None:
        """
        Flag a node as a return site without registering it as a local block or making it an endpoint.
        """
        self._graph.add_site(self._graph_node(node), SiteKind.RET)

    @dirty_func
    def add_call_site(self, call_site_addr, call_target_addr, retn_addr):
        """
        Registers a basic block as calling a function and returning somewhere.

        :param call_site_addr:       The address of a basic block that ends in a call.
        :param call_target_addr:     The address of the target of said call.
        :param retn_addr:            The address that said call will return to.
        """
        self._graph.add_call_site(call_site_addr, call_target_addr, retn_addr)

    @dirty_func
    def add_endpoint(self, endpoint_node, sort):
        """
        Registers an endpoint with a type of `sort`. The type can be one of the following:
        - call: calling a function that does not return
        - return: returning from the current function
        - transition: a jump/branch targeting a different function

        It is possible for a block to act as two different sorts of endpoints. For example, consider the following
        block:

        .text:0000000000024350                 mov     eax, 1
        .text:0000000000024355                 lock xadd [rdi+4], eax
        .text:000000000002435A                 retn

        VEX code:
            00 | ------ IMark(0x424350, 5, 0) ------
            01 | PUT(rax) = 0x0000000000000001
            02 | PUT(rip) = 0x0000000000424355
            03 | ------ IMark(0x424355, 5, 0) ------
            04 | t11 = GET:I64(rdi)
            05 | t10 = Add64(t11,0x0000000000000004)
            06 | t0 = LDle:I32(t10)
            07 | t2 = Add32(t0,0x00000001)
            08 | t(4,4294967295) = CASle(t10 :: (t0,None)->(t2,None))
            09 | t14 = CasCmpNE32(t4,t0)
            10 | if (t14) { PUT(rip) = 0x424355; Ijk_Boring }
            11 | PUT(cc_op) = 0x0000000000000003
            12 | t15 = 32Uto64(t0)
            13 | PUT(cc_dep1) = t15
            14 | PUT(cc_dep2) = 0x0000000000000001
            15 | t17 = 32Uto64(t0)
            16 | PUT(rax) = t17
            17 | PUT(rip) = 0x000000000042435a
            18 | ------ IMark(0x42435a, 1, 0) ------
            19 | t6 = GET:I64(rsp)
            20 | t7 = LDle:I64(t6)
            21 | t8 = Add64(t6,0x0000000000000008)
            22 | PUT(rsp) = t8
            23 | t18 = Sub64(t8,0x0000000000000080)
            24 | ====== AbiHint(0xt18, 128, t7) ======
            NEXT: PUT(rip) = t7; Ijk_Ret

        This block acts as both a return endpoint and a transition endpoint (transitioning to 0x424355).

        :param endpoint_node:       The endpoint node.
        :param sort:                Type of the endpoint.
        :return:                    None
        """

        self._graph.add_endpoint(self._graph_node(endpoint_node), _ENDPOINT_KINDS[sort])

    def mark_nonreturning_calls_endpoints(self):
        """
        Iterate through all call edges in transition graph. For each call a non-returning function, mark the source
        basic block as an endpoint.

        This method should only be executed once all functions are recovered and analyzed by CFG recovery, so we know
        whether each function returns or not.

        :return: None
        """

        if self.read_only:
            self._check_writable()
        assert self._function_manager is not None

        graph = self._graph
        for src, dst in graph.edges_of_kind(EdgeKind.CALL):
            func_addr = graph.node_addr(dst)
            if self._function_manager.contains_addr(func_addr) and self._function_manager.is_func_nonreturning(
                func_addr
            ):
                # the target function does not return
                the_node = graph.block_node_at(graph.node_addr(src))
                if the_node is not None:
                    graph.add_site(the_node, SiteKind.CALLOUT)
                    graph.add_endpoint(the_node, EndpointKind.CALL)
                    self.mark_dirty()

    @property
    def call_sites(self) -> dict[int, tuple[int | None, int | None]]:
        return {addr: (target, ret) for addr, target, ret in self._graph.call_sites()}

    def call_edge_addrs(self) -> list[tuple[int, int]]:
        """
        (call-site block address, callee address) of every call edge, in transition-graph order. Unlike call_sites,
        a block with several call targets contributes one pair per target.
        """
        graph = self._graph
        return [(graph.node_addr(src), graph.node_addr(dst)) for src, dst in graph.edges_of_kind(EdgeKind.CALL)]

    def jumpout_targets(self) -> list[tuple[int, int, int | None]]:
        """
        (jump-out site block address, target address, branch instruction address) of every transition that leaves
        this function, such as a tail jump. The instruction address is None when the CFG did not record it.
        """
        graph = self._graph
        out = []
        for idx in graph.sites(SiteKind.JUMPOUT):
            for src, dst in graph.out_edges(idx):
                if graph.edge_is_outside(src, dst):
                    data = graph.edge_data(src, dst) or {}
                    out.append((graph.node_addr(src), graph.node_addr(dst), data.get("ins_addr")))
        return out

    def unconfirmed_fakeret_edges(self) -> list[tuple[CodeNode, CodeNode]]:
        """
        Fake-return edges that have not been confirmed by a return of the callee, in transition-graph order.
        """
        graph = self._graph
        objs = self._node_obj
        return [
            (objs(src), objs(dst))
            for src, dst in graph.edges_of_kind(EdgeKind.FAKE_RETURN)
            if graph.edge_confirmed(src, dst) is not True
        ]

    def outgoing_function_targets(self) -> list[int]:
        """
        Addresses of the functions this function calls or jumps out to.
        """
        return [addr for addr, _ in self._graph.outgoing_function_targets()]

    def get_call_sites(self) -> Iterable[int]:
        """
        Gets a list of all the basic blocks that end in calls.

        :return:                    A view of the addresses of the blocks that end in calls.
        """
        return self._graph.call_site_addrs()

    def get_call_target(self, callsite_addr):
        """
        Get the target of a call.

        :param callsite_addr:       The address of a basic block that ends in a call.
        :return:                    The target of said call, or None if callsite_addr is not a
                                    callsite.
        """
        site = self._call_site(callsite_addr)
        return None if site is None else site[0]

    def _call_site(self, callsite_addr) -> tuple[int | None, int | None] | None:
        if isinstance(callsite_addr, int) and not addr_overflow(callsite_addr):
            return self._graph.call_site(callsite_addr)
        return None

    def get_call_return(self, callsite_addr):
        """
        Get the hypothetical return address of a call.

        :param callsite_addr:       The address of the basic block that ends in a call.
        :return:                    The likely return target of said call, or None if callsite_addr
                                    is not a callsite.
        """
        site = self._call_site(callsite_addr)
        return None if site is None else site[1]

    @property
    def graph(self) -> TransitionGraph:
        """
        Get a local transition graph. A local transition graph is a transition graph that only contains nodes that
        belong to the current function. All edges, except for the edges going out from the current function or coming
        from outside the current function, are included.

        The generated graph is a read-only view cached in self._local_transition_graph.

        :return:    A local transition graph.
        """

        if self._local_transition_graph is not None:
            return self._local_transition_graph

        objs = self._node_obj
        g = TransitionGraph()
        startpoint = self._graph.startpoint
        if startpoint is not None:
            g._mirror_add_node(objs(startpoint))
        g._mirror_add_nodes(objs(idx) for _, idx in self._graph.local_items())
        g._mirror_add_edges((objs(u), objs(v), d) for u, v, d in self._graph.local_edges_with_data())

        self._local_transition_graph = g

        return g

    def graph_ex(self, exception_edges=True) -> networkx.DiGraph[CodeNode]:
        """
        Get a local transition graph with a custom configuration. A local transition graph is a transition graph that
        only contains nodes that belong to the current function. This method allows user to include certain types of
        edges and nodes, such as exception edges.

        The generated graph is not cached. It is a mutable copy.

        :param bool exception_edges:    Should exception edges and the nodes that are only reachable through exception
                                        edges be kept.
        :return:                        A local transition graph with a special configuration.
        """

        graph = self.graph

        # fast path
        if exception_edges:
            return graph.copy()

        # BFS on local graph but ignoring certain types of graphs
        g = networkx.classes.digraph.DiGraph()
        queue = [n for n in graph if n is self.startpoint or graph.in_degree[n] == 0]
        traversed = set(queue)

        while queue:
            node = queue.pop(0)

            g.add_node(node)
            for _, dst, edge_data in graph.out_edges(node, data=True):
                edge_type = edge_data.get("type", None)
                if not exception_edges and edge_type == "exception":
                    # ignore this edge
                    continue
                g.add_edge(node, dst, **edge_data)

                if dst not in traversed:
                    traversed.add(dst)
                    queue.append(dst)

        return g

    def transition_graph_ex(self, exception_edges=True):
        """
        Get a transition graph with a custom configuration. This method allows user to exclude certain types of edges
        together with the nodes that are only reachable through such edges, such as exception edges.

        The generated graph is not cached.

        :param bool exception_edges:    Should exception edges and the nodes that are only reachable through exception
                                        edges be kept.
        :return:                        A local transition graph with a special configuration.
        :rtype:                         networkx.DiGraph
        """

        graph = self.transition_graph

        # fast path
        if exception_edges:
            return graph

        # BFS on local graph but ignoring certain types of graphs
        g = networkx.classes.digraph.DiGraph()
        queue = [n for n in graph if n is self.startpoint or graph.in_degree[n] == 0]
        traversed = set(queue)

        while queue:
            node = queue.pop(0)
            traversed.add(node)

            g.add_node(node)
            for _, dst, edge_data in graph.out_edges(node, data=True):
                edge_type = edge_data.get("type", None)
                if not exception_edges and edge_type == "exception":
                    # ignore this edge
                    continue
                g.add_edge(node, dst, **edge_data)

                if dst not in traversed:
                    traversed.add(dst)
                    queue.append(dst)

        return g

    def subgraph(self, ins_addrs):
        """
        Generate a sub control flow graph of instruction addresses based on self.graph

        :param iterable ins_addrs: A collection of instruction addresses that should be included in the subgraph.
        :return networkx.DiGraph: A subgraph.
        """

        # find all basic blocks that include those instructions
        blocks = []
        block_addr_to_insns = {}

        for b in self.code_nodes.values():
            # TODO: should I call get_blocks?
            block = self.get_block(b.addr, size=b.size, byte_string=b._bytestr if isinstance(b, BlockNode) else None)
            common_insns = set(block.instruction_addrs).intersection(ins_addrs)
            if common_insns:
                blocks.append(b)
                block_addr_to_insns[b.addr] = sorted(common_insns)

        # subgraph = networkx.subgraph(self.graph, blocks)
        subgraph = self.graph.subgraph(blocks).copy()
        assert isinstance(subgraph, networkx.DiGraph)
        g = networkx.classes.digraph.DiGraph()

        for n in subgraph.nodes():
            insns = block_addr_to_insns[n.addr]

            in_edges = subgraph.in_edges(n)
            # out_edges = subgraph.out_edges(n)
            # the first instruction address should be included
            if len(in_edges) > 1 and n.addr not in insns:
                insns = [n.addr, *insns]

            for src, _ in in_edges:
                last_instr = block_addr_to_insns[src.addr][-1]
                g.add_edge(last_instr, insns[0])

            for i in range(len(insns) - 1):
                g.add_edge(insns[i], insns[i + 1])

        return g

    def _blocks_covering(self, addr: int):
        """Lift only candidate blocks, preserving the graph's order for overlapping ranges."""
        if type(self) is not Function or type(addr) is not int or self._graph.local_count() < 2:
            return self.blocks
        if self._block_ranges is None:
            # A one-off query at the entry point usually needs only the first block.
            if addr == self.addr:
                return self.blocks
            # Index the graph's bounds, not decoded instructions. The underlying bytes can change.
            ranges = sorted(
                (start, start + self._graph.node_size(idx), pos, idx)
                for pos, (start, idx) in enumerate(self._graph.local_items())
            )
            # Even an earlier, longer block may extend past addr.
            ends = list(itertools.accumulate((end for _, end, _, _ in ranges), max))
            self._block_ranges = ranges, ends

        ranges, ends = self._block_ranges
        candidates = []
        for i in range(bisect_right(ends, addr), len(ranges)):
            start, end, pos, idx = ranges[i]
            if start > addr:
                break
            if addr < end:
                candidates.append((pos, start, idx))
        candidates.sort()
        return self._lift_local_blocks((start, idx) for _, start, idx in candidates)

    def instruction_size(self, insn_addr):
        """
        Get the size of the instruction specified by `insn_addr`.

        :param int insn_addr: Address of the instruction
        :return int: Size of the instruction in bytes, or None if the instruction is not found.
        """

        for block in self._blocks_covering(insn_addr):
            if insn_addr in block.instruction_addrs:
                index = block.instruction_addrs.index(insn_addr)
                if index == len(block.instruction_addrs) - 1:
                    # the very last instruction
                    size = block.addr + block.size - insn_addr
                else:
                    size = block.instruction_addrs[index + 1] - insn_addr
                return size

        return None

    def addr_to_instruction_addr(self, addr):
        """
        Obtain the address of the instruction that covers @addr.

        :param int addr:    An address.
        :return:            Address of the instruction that covers @addr, or None if this addr is not covered by any
                            instruction of this function.
        :rtype:             int or None
        """

        for b in self._blocks_covering(addr):
            if b.addr <= addr < b.addr + b.size:
                # found it
                for i, instr_addr in enumerate(b.instruction_addrs):
                    if (i < len(b.instruction_addrs) - 1 and instr_addr <= addr < b.instruction_addrs[i + 1]) or (
                        i == len(b.instruction_addrs) - 1 and instr_addr <= addr
                    ):
                        return instr_addr
                # Not covered by any instruction... why?
                return None
        return None

    def dbg_print(self):
        """
        Returns a representation of the list of basic blocks in this function.
        """
        return "[{}]".format(", ".join((f"{n.addr:#08x}") for n in self.transition_graph.nodes()))

    def dbg_draw(self, filename):
        """
        Draw the graph and save it to a PNG file.
        """
        from matplotlib import pyplot  # pylint: disable=import-error,import-outside-toplevel,consider-using-from-import
        from networkx.drawing.nx_agraph import graphviz_layout  # pylint: disable=import-error,import-outside-toplevel

        tmp_graph = networkx.classes.digraph.DiGraph()
        ret_site_addrs = {n.addr for n in self.ret_sites}
        call_site_addrs = set(self.get_call_sites())
        for from_block, to_block in self.transition_graph.edges():
            node_a = f"{from_block.addr:#08x}"
            node_b = f"{to_block.addr:#08x}"
            if to_block.addr in ret_site_addrs:
                node_b += "[Ret]"
            if from_block.addr in call_site_addrs:
                node_a += "[Call]"
            tmp_graph.add_edge(node_a, node_b)
        pos = graphviz_layout(tmp_graph, prog="fdp")  # pylint: disable=no-member
        networkx.draw(tmp_graph, pos, node_size=1200)
        pyplot.savefig(filename)

    @dirty_func
    def _add_argument_register(self, reg_offset):
        """
        Registers a register offset as being used as an argument to the function.

        :param reg_offset:          The offset of the register to register.
        """
        assert self._function_manager is not None
        if self._argument_registers is None:
            self._argument_registers = []
        if reg_offset in self._function_manager.arg_registers and reg_offset not in self._argument_registers:
            self._argument_registers.append(reg_offset)

    @dirty_func
    def _add_argument_stack_variable(self, stack_var_offset):
        if self._argument_stack_variables is None:
            self._argument_stack_variables = []
        if stack_var_offset not in self._argument_stack_variables:
            self._argument_stack_variables.append(stack_var_offset)

    @property
    def arguments(self):
        if self.calling_convention is None:
            return (self._argument_registers or []) + (self._argument_stack_variables or [])
        if self.prototype is None:
            return []
        return self.calling_convention.arg_locs(self.prototype)

    @property
    def has_return(self):
        return len(self._graph.sites(SiteKind.RET)) > 0

    @property
    def callable(self):
        assert self.project is not None
        return self.project.factory.callable(self.addr)

    @property
    def has_cached_transition_graphs(self) -> bool:
        return self._transition_graph is not None or self._local_transition_graph is not None

    def clear_cache(self) -> None:
        self._transition_graph = None
        self._local_transition_graph = None
        self._block_addrs_cache = None
        self._block_ranges = None

    @dirty_func
    def normalize(self):
        """
        Make sure all basic blocks in the transition graph of this function do not overlap. You will end up with a CFG
        that IDA Pro generates.

        This method does not touch the CFG result. You may call CFG{Emulated, Fast}.normalize() for that matter.

        :return: None
        """
        assert self.project is not None

        # let's put a check here
        if self._graph.startpoint is None:
            # this function is empty
            l.debug("Unexpected error: %s does not have any blocks. normalize() fails.", repr(self))
            return

        project = self.project

        def branch_ins_addr(addr: int, size: int) -> int | None:
            block = project.factory.block(addr, size=size)
            return block_branch_ins_addr(block.instruction_addrs, block.addr, block.size, project.arch)

        def is_delay_slot(addr: int, size: int, ins_addr: int) -> bool:
            block = project.factory.block(addr, size=size)
            return block.instruction_addrs[-1] == ins_addr and block_ends_with_branch(block.vex)

        self._graph.normalize(
            is_arm_arch(project.arch), branch_ins_addr, is_delay_slot if project.arch.branch_delay_slot else None
        )

        # Clear the cache
        self.clear_cache()

        self.normalized = True

    def find_declaration(self, ignore_binary_name: bool = False, binary_name_hint: str | None = None) -> bool:
        """
        Find the most likely function declaration from the embedded collection of prototypes, set it to self.prototype,
        and update self.calling_convention with the declaration.

        :param ignore_binary_name:  Do not rely on the executable or library where the function belongs to determine
                                    its source library. This is useful when working on statically linked binaries
                                    (because all functions will belong to the main executable). We will search for all
                                    libraries in angr to find the first declaration match.
        :param binary_name_hint:    Substring of the library name where this function might be originally coming from.
                                    Useful for FLIRT-identified functions in statically linked binaries.
        :return:                    True if a declaration is found and self.prototype and self.calling_convention are
                                    updated. False if we fail to find a matching function declaration, in which case
                                    self.prototype or self.calling_convention will be kept untouched.
        """

        libraries: dict[SimLibrary, None]

        if not ignore_binary_name:
            # determine the library name
            if not self.is_plt:
                binary_name = self.binary_name
                if binary_name not in SIM_LIBRARIES:
                    return False
            else:
                binary_name = None
                # PLT entries must have the same declaration as their jump targets
                # Try to determine which library this PLT entry will jump to
                edges = self.transition_graph.edges()
                if len(edges) == 0:
                    return False
                node = next(iter(edges))[1]
                if len(edges) == 1 and isinstance(node, (FuncNode, HookNode, SyscallNode)):
                    target = node.addr
                    if self._function_manager is not None and self._function_manager.contains_addr(target):
                        target_func = self._function_manager.get_by_addr(target)
                        binary_name = target_func.binary_name

            # cannot determine the binary name. since we are forced to respect binary name, we give up in this case.
            if binary_name is None:
                return False

            lib = SIM_LIBRARIES.get(binary_name, None)
            libraries = {}
            if lib is not None:
                libraries.update(dict.fromkeys(lib))

        else:
            # try all libraries or all libraries that match the given library name hint
            libraries = {}
            for lib_name, libs in SIM_LIBRARIES.items():
                # TODO: Add support for syscall libraries. Note that syscall libraries have different function
                #  prototypes for .has_prototype() and .get_prototype()...
                for lib in libs:
                    if not isinstance(lib, SimSyscallLibrary):
                        if binary_name_hint:
                            if binary_name_hint.lower() in lib_name.lower():
                                libraries[lib] = None
                        else:
                            libraries[lib] = None

        if not libraries:
            return False

        name_variants = [self.name]
        # remove "_" prefixes
        if self.name.startswith("_"):
            name_variants.append(self.name[1:])
        if self.name.startswith("__"):
            name_variants.append(self.name[2:])
        # special handling for libc
        if self.name.startswith("__libc_"):
            name_variants.append(self.name[7:])

        for library in libraries:
            for name in name_variants:
                if isinstance(library, SimSyscallLibrary):
                    # FIXME: we don't support getting declaration from a syscall library yet. we don't have the concept
                    # of abi at this point.
                    continue
                if not library.has_prototype(name):
                    continue

                proto = library.get_prototype(name)
                if self.project is None:
                    # we need to get arch from self.project
                    l.warning(
                        "Function %s does not have .project set. A possible prototype is found, but we cannot set it "
                        "without .project.arch.",
                        self.name,
                    )
                    return False
                self.prototype = proto.with_arch(self.project.arch) if proto is not None else proto
                self.prototype_libname = library.name
                self.returning = library.is_returning(name)

                # update self.calling_convention if necessary
                if self.calling_convention is None:
                    if self.project.arch.name in library.default_ccs and self.is_syscall is False:
                        self.calling_convention = library.default_ccs[self.project.arch.name](self.project.arch)
                    elif self.project.arch.name in DEFAULT_CC:
                        cc_cls = default_cc_for_project(self.project, syscall=self.is_syscall is True)
                        if cc_cls is not None:
                            self.calling_convention = cc_cls(self.project.arch)

                return True

        return False

    @staticmethod
    def _addr_to_funcloc(addr):
        return addr

    def is_rust_function(self):
        """
        Determines if the function name follows Rust mangling conventions.
        """
        return is_rust_function_name(self.name)

    @staticmethod
    def _rust_fmt_node(node):
        result = []
        rest = node
        if rest.startswith("_$"):
            rest = rest[1:]
        while True:
            if rest.startswith("."):
                if len(rest) > 1 and rest[1] == ".":
                    result.append("::")
                    rest = rest[2:]
                else:
                    result.append(".")
                    rest = rest[1:]
            elif rest.startswith("$"):
                if "$" in rest[1:]:
                    escape, rest = rest[1:].split("$", 1)
                else:
                    break

                unescaped = {"SP": "@", "BP": "*", "RF": "&", "LT": "<", "GT": ">", "LP": "(", "RP": ")", "C": ","}.get(
                    escape
                )

                if unescaped is None and escape.startswith("u"):
                    digits = escape[1:]
                    if all(c in "0123456789abcdef" for c in digits):
                        c = chr(int(digits, 16))
                        if ord(c) >= 32 and ord(c) != 127:
                            result.append(c)
                            continue
                if unescaped:
                    result.append(unescaped)
                else:
                    break
            else:
                idx = min((rest.find(c) for c in "$." if c in rest), default=len(rest))
                result.append(rest[:idx])
                rest = rest[idx:]
                if not rest:
                    break
        return "".join(result)

    @property
    def demangled_name(self):
        return demangle_function_name(self.name)

    @property
    def short_name(self):
        if self.is_rust_function():
            ast = pydemumble.demangle(self.name)
            return Function._rust_fmt_node(ast.split("::")[-2])
        func_name, meta = get_cpp_function_name_and_metadata(self.demangled_name)
        if meta["ctor"]:
            return "<ctor>"
        if meta["dtor"]:
            return "<dtor>"
        if "<" in func_name and ">" in func_name:
            # remove template arguments
            depth = 0
            new_name_chars = []
            suffix = ""
            if func_name.endswith(("<<", ">>")):
                suffix = func_name[-2:]
                func_name = func_name[:-2]
            for c in func_name:
                if c == "<":
                    depth += 1
                elif c == ">":
                    depth -= 1
                else:
                    if depth == 0:
                        new_name_chars.append(c)
            func_name = "".join(new_name_chars) + suffix
        return func_name.split("::")[-1] if "::" in func_name else func_name

    def get_unambiguous_name(self, display_name: str | None = None) -> str:
        """
        Get a disambiguated function name.

        :param display_name: Name to display, otherwise the function name.
        :return: The function name in one of the following forms:

            - ``::<name>`` when the function binary is the main object.
            - ``::<obj>::<name>`` when the function binary is not the main object.
            - ``::<addr>::<name>`` when the function binary is an unnamed non-main object, or when multiple functions
              with the same name are defined in the function binary.
        """
        assert self.project is not None
        must_disambiguate_by_addr = self.binary is not self.project.loader.main_object and self.binary_name is None

        # If there are multiple functions with the same name in the same object, disambiguate by address
        if not must_disambiguate_by_addr and self._function_manager is not None:
            for func in self._function_manager.get_by_name(self.name):
                if func is not self and func.binary is self.binary:
                    must_disambiguate_by_addr = True
                    break

        separator = "::"
        n = separator
        if must_disambiguate_by_addr:
            n += hex(self.addr) + separator
        elif self.binary is not self.project.loader.main_object and self.binary_name is not None:
            n += self.binary_name + separator
        return n + (display_name or self.name)

    def apply_definition(self, definition: str, calling_convention: SimCC | type[SimCC] | None = None) -> None:
        assert self.project is not None
        if not definition.endswith(";"):
            definition += ";"
        func_def = parse_defns(definition, arch=self.project.arch)
        if len(func_def.keys()) > 1:
            raise AngrValueError(f"Too many definitions: {list(func_def.keys())} ")

        name, ty = func_def.popitem()
        assert isinstance(ty, SimTypeFunction)
        self.name = name
        self.prototype = ty.with_arch(self.project.arch)
        # setup the calling convention
        # If a SimCC object is passed assume that this is sane and just use it
        if isinstance(calling_convention, SimCC):
            self.calling_convention = calling_convention

        # If it is a subclass of SimCC we can instantiate it
        elif isinstance(calling_convention, type) and issubclass(calling_convention, SimCC):
            self.calling_convention = calling_convention(self.project.arch)

        # If none is specified default to something
        elif calling_convention is None:
            self.calling_convention = self.project.factory.cc()

        else:
            raise TypeError("calling_convention has to be one of: [SimCC, type(SimCC), None]")

    def functions_reachable(self) -> set[Function]:
        """
        :return: The set of all functions that can be reached from the function represented by self.
        """
        if self._function_manager is None:
            return set()

        seen: set[int] = set()
        called: set[Function] = set()

        def _find_called(function_address):
            assert self._function_manager is not None
            for s in self._function_manager.callgraph.successors(function_address):
                if s in seen:
                    continue
                seen.add(s)
                func = self._function_manager.function(s)
                assert func is not None
                called.add(func)
                _find_called(s)

        _find_called(self.addr)
        return called

    def holes(self, min_size: int = 8) -> int:
        """
        Find the number of non-consecutive areas in the function that are at least `min_size` bytes large.
        """

        block_addrs = sorted(self._graph.local_addrs())
        if not block_addrs:
            return 0
        holes = 0
        for i, addr in enumerate(block_addrs):
            if i == len(block_addrs) - 1:
                break
            next_addr = block_addrs[i + 1]
            size = self._graph.block_size(addr)
            assert size is not None
            if next_addr > addr + size and next_addr - (addr + size) >= min_size:
                holes += 1
        return holes

    def copy(self):
        graph = self._graph.copy()
        func = Function(self._function_manager, self.addr, name=self.name, syscall=self.is_syscall)
        func._graph = graph
        if self._block_ids is not None:
            func._block_ids = list(self._block_ids)
            func._block_discs = dict(self._block_discs)  # type: ignore[arg-type]
        func.normalized = self.normalized
        func._project = self._project
        func.previous_names = list(self.previous_names)
        func._is_plt = self.is_plt
        func._is_simprocedure = self.is_simprocedure
        func.binary_name = self.binary_name
        func.bp_on_stack = self.bp_on_stack
        func.retaddr_on_stack = self.retaddr_on_stack
        func._sp_delta = self._sp_delta
        func._calling_convention = self.calling_convention
        if self._prototypes is None or self._prototype_sources is None:
            func._prototypes = func._prototype_sources = None
        else:
            func._prototypes = {flavor: self._resolved_prototype(flavor) for flavor in self._prototypes}
            func._prototype_sources = dict(self._prototype_sources)
        func._prototypes_resolved = None if self._prototypes_resolved is None else set(self._prototypes_resolved)
        func._prototype_libname = self._prototype_libname
        func._returning = self._returning
        func._is_alignment = self.is_alignment
        func._info = None if self._info is None else self._info.copy(func)
        func._tags = self._tags
        func._dirty = self._dirty

        return func

    def read_only_copy(self, meta_only: bool = False) -> Function:
        """
        Make a read-only copy of this function. The copy does not follow later changes of this function.

        :param meta_only:   True to make a copy without the graph.
        """
        meta_only = meta_only or self.meta_only
        func = Function.__new__(Function)
        func._init_slots(
            self._function_manager,
            self.addr,
            FunctionGraph(self.addr) if meta_only else self._graph.copy(),
            self._calling_convention,
            None,
            self._prototype_libname,
            PrototypeSource.NONE,
            self._is_alignment,
        )
        func._normalized = self._normalized
        func._is_syscall = self._is_syscall
        func._is_simprocedure = self._is_simprocedure
        func._is_plt = self._is_plt
        func._name = self._name
        func._is_default_name = self._is_default_name
        func.previous_names = list(self.previous_names)
        func._from_signature = self._from_signature
        func._binary_name = self._binary_name
        func.bp_on_stack = self.bp_on_stack
        func.retaddr_on_stack = self.retaddr_on_stack
        func._sp_delta = self._sp_delta
        if self._prototypes is not None and self._prototype_sources is not None:
            func._prototypes = dict(self._prototypes)
            func._prototype_sources = dict(self._prototype_sources)
        if self._prototypes_resolved is not None:
            func._prototypes_resolved = set(self._prototypes_resolved)
        func._returning = self._returning
        if self._info is not None:
            func._info = self._info.copy(func)
        func._tags = self._tags
        if self._argument_registers is not None:
            func._argument_registers = list(self._argument_registers)
        if self._argument_stack_variables is not None:
            func._argument_stack_variables = list(self._argument_stack_variables)
        func._project = self._project
        func._ran_cca = self._ran_cca
        func._dirty = False
        func.meta_only = meta_only
        func.read_only = True
        return func

    def pp(self, **kwargs):
        """
        Pretty-print the function disassembly.
        """
        assert self.project is not None
        print(self.project.analyses.Disassembly(self).render(**kwargs))
