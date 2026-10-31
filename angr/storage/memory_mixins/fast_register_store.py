"""
A shortcut for the register writes of the VEX engine through the default memory stack.

`fast_register_store` handles a Put of a BV to a concrete register offset, which most store mixins forward
unchanged.
`fast_register_store` returns False when any store mixin could act differently, and callers fall back to the
normal store.
"""

from __future__ import annotations

from angr import claripy
from angr import sim_options as o
from angr.state_plugins.inspect import BP_AFTER, BP_BEFORE

_CHAIN_OK: dict[type, bool] = {}

# the store implementations in MRO order that `fast_register_store` reproduces
_EXPECTED_CHAIN = (
    "UnwrapperMixin",
    "NameResolutionMixin",
    "DataNormalizationMixin",
    "SimplificationMixin",
    "ActionsMixinHigh",
    "UnderconstrainedMixin",
    "SizeConcretizationMixin",
    "SizeNormalizationMixin",
    "InspectMixin",
    "AddressConcretizationMixin",
    "ActionsMixinLow",
    "ConditionalMixin",
    "ConvenientMappingsMixin",
    "DirtyAddrsMixin",
    "PagedMemoryMixin",
    "MemoryMixin",
)

# options that a layer above PagedMemoryMixin reads on a register store, except SIMPLIFY_REGISTER_WRITES
_OPTIONS_READ = (
    o.AUTO_REFS,
    o.MEMORY_SYMBOLIC_BYTES_MAP,
    o.REVERSE_MEMORY_NAME_MAP,
    o.REVERSE_MEMORY_HASH_MAP,
)


def _chain_ok(cls) -> bool:
    ok = _CHAIN_OK.get(cls)
    if ok is None:
        from angr.storage.memory_mixins.paged_memory.paged_memory_mixin import PagedMemoryMixin

        chain = tuple(k.__name__ for k in cls.__mro__ if "store" in k.__dict__)
        ok = chain == _EXPECTED_CHAIN and any(k is PagedMemoryMixin for k in cls.__mro__)
        _CHAIN_OK[cls] = ok
    return ok


def fast_register_store(state, offset, data, inspect=True) -> bool:
    """
    Run `state.registers.store(offset, data, action=None, inspect=inspect)` for an int or BVV offset and a BV.
    Return False and do nothing when the shortcut does not apply.
    """
    mem = state.registers
    if type(offset) is int:
        concrete_offset = offset
    elif type(offset) is claripy.ast.BV and offset.op == "BVV":
        # the inspect events still receive the AST of the offset
        concrete_offset = offset.args[0]
    else:
        return False
    if concrete_offset < 0 or type(data) is not claripy.ast.BV or mem.category != "reg":
        return False
    if not _chain_ok(type(mem)):
        return False
    bits = len(data)
    byte_width = state.arch.byte_width
    if bits == 0 or bits % byte_width != 0:
        return False
    options = state.options
    for opt in _OPTIONS_READ:
        if opt in options:
            return False

    if o.SIMPLIFY_REGISTER_WRITES in options:
        # we simplify the value here because the size and inspect layers must see the simplified value
        data = state.solver.simplify(data)
        if type(data) is not claripy.ast.BV:
            return False
        bits = len(data)
        if bits == 0 or bits % byte_width != 0:
            return False
    size = bits // byte_width
    events = inspect and state.supports_inspect
    if events:
        inspector = state.inspect
        from angr.state_plugins.inspect import SimInspector  # pylint:disable=import-outside-toplevel

        # a breakpoint may rewrite the store, so we leave this case to InspectMixin
        if type(inspector) is not SimInspector or inspector._breakpoints.get("reg_write", True):
            return False
        state._inspect(
            "reg_write",
            BP_BEFORE,
            reg_write_offset=offset,
            reg_write_length=size,
            reg_write_expr=data,
            reg_write_condition=None,
            reg_write_endness=None,
        )

    from angr.storage.memory_mixins.paged_memory.paged_memory_mixin import PagedMemoryMixin  # pylint:disable=import-outside-toplevel

    # DirtyAddrsMixin passes these arguments to PagedMemoryMixin
    PagedMemoryMixin.store(mem, concrete_offset, data, size=size, endness=None, inspect=inspect, action=None)

    if events:
        state._inspect(
            "reg_write",
            BP_AFTER,
            reg_write_offset=offset,
            reg_write_length=size,
            reg_write_expr=data,
            reg_write_condition=None,
            reg_write_endness=None,
        )
    return True


_LOAD_CHAIN_OK: dict[type, bool] = {}

_EXPECTED_LOAD_CHAIN = (
    "UnwrapperMixin",
    "NameResolutionMixin",
    "DataNormalizationMixin",
    "ActionsMixinHigh",
    "UnderconstrainedMixin",
    "SizeConcretizationMixin",
    "SizeNormalizationMixin",
    "InspectMixin",
    "AddressConcretizationMixin",
    "ActionsMixinLow",
    "ConditionalMixin",
    "PagedMemoryMixin",
    "MemoryMixin",
)

# options a layer above PagedMemoryMixin reads on a register load
_LOAD_OPTIONS_READ = (o.AUTO_REFS, o.AST_DEPS)

NO_FAST_LOAD = object()


def _load_chain_ok(cls) -> bool:
    ok = _LOAD_CHAIN_OK.get(cls)
    if ok is None:
        from angr.storage.memory_mixins.paged_memory.paged_memory_mixin import PagedMemoryMixin

        chain = tuple(k.__name__ for k in cls.__mro__ if "load" in k.__dict__)
        ok = chain == _EXPECTED_LOAD_CHAIN and any(k is PagedMemoryMixin for k in cls.__mro__)
        _LOAD_CHAIN_OK[cls] = ok
    return ok


def fast_register_load(state, offset, size, inspect=True):
    """
    Run `state.registers.load(offset, size, action=None, inspect=inspect)` for an int or BVV offset and an int
    size. Return NO_FAST_LOAD and do nothing when the shortcut does not apply.
    """
    mem = state.registers
    if type(offset) is int:
        concrete_offset = offset
    elif type(offset) is claripy.ast.BV and offset.op == "BVV":
        concrete_offset = offset.args[0]
    else:
        return NO_FAST_LOAD
    if type(size) is not int or concrete_offset < 0 or mem.category != "reg" or not _load_chain_ok(type(mem)):
        return NO_FAST_LOAD
    options = state.options
    for opt in _LOAD_OPTIONS_READ:
        if opt in options:
            return NO_FAST_LOAD

    events = inspect and state.supports_inspect
    if events:
        inspector = state.inspect
        from angr.state_plugins.inspect import SimInspector  # pylint:disable=import-outside-toplevel

        # a breakpoint may supply or rewrite the value, so we leave this case to InspectMixin
        if type(inspector) is not SimInspector or inspector._breakpoints.get("reg_read", True):
            return NO_FAST_LOAD
        state._inspect(
            "reg_read",
            BP_BEFORE,
            reg_read_offset=offset,
            reg_read_length=size,
            reg_read_condition=None,
            reg_read_endness=None,
            reg_read_expr=None,
        )

    from angr.storage.memory_mixins.paged_memory.paged_memory_mixin import PagedMemoryMixin  # pylint:disable=import-outside-toplevel

    # ConditionalMixin passes these arguments to PagedMemoryMixin
    r = PagedMemoryMixin.load(mem, concrete_offset, size, condition=None, endness=None, inspect=inspect, action=None)

    if events:
        state._inspect(
            "reg_read",
            BP_AFTER,
            reg_read_expr=r,
            reg_read_offset=offset,
            reg_read_length=size,
            reg_read_condition=None,
            reg_read_endness=None,
        )
    return r
