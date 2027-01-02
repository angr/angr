"""Shared reads for the concrete-input branches of the line-oriented libc procedures."""

from __future__ import annotations

from angr import claripy, sim_options
from angr.storage.file import SimFile, SimFileDescriptor, SimFileDescriptorDuplex, SimFileStream
from angr.storage.memory_mixins import DefaultMemory


def _concrete_int(value) -> int | None:
    if type(value) is int:
        return value
    if type(value) is claripy.ast.BV and value.op == "BVV" and not value.annotations:
        return value.concrete_value
    return None


def _read_size(state, simfd, dst, limit, delimiter) -> int:
    # Keep individual accesses observable, including the file position at a fault.
    if (
        limit <= 1
        or type(simfd) not in (SimFileDescriptor, SimFileDescriptorDuplex)
        or type(simfd.read_storage) not in (SimFile, SimFileStream)
        or type(state.memory) is not DefaultMemory
        or state.supports_inspect
        or sim_options.AUTO_REFS in state.options
        or sim_options.MEMORY_CHUNK_INDIVIDUAL_READS in state.options
        or sim_options.REVERSE_MEMORY_HASH_MAP in state.options
        or sim_options.STRICT_PAGE_ACCESS in state.options
        or state.arch.byte_width != 8
        or state.memory.endness != "Iend_BE"
        or simfd.read_storage.endness != "Iend_BE"
    ):
        return 1

    storage = simfd.read_storage
    pos = _concrete_int(simfd.read_pos)
    end = _concrete_int(storage.size)
    delim = _concrete_int(delimiter)
    addr = _concrete_int(dst)
    if pos is None or end is None or delim is None or not 0 <= pos < end < 1 << (state.arch.bits - 1):
        return 1
    if addr is None:
        return 1
    # Recompute dst + count at the wrap point, even for a narrow pointer.
    address_limit = 1 << (state.arch.bits if type(dst) is int else min(state.arch.bits, len(dst)))
    if not 0 <= addr < address_limit:
        return 1
    limit = min(limit, address_limit - addr)

    # Peek at most one page without advancing the stream. A mostly concrete file
    # may still contain symbolic bytes. Stop before the first one.
    size = min(limit, end - pos, storage.page_size - pos % storage.page_size)
    prefix = storage.concrete_load(pos, size)
    index = bytes(prefix).find(delim)
    return index + 1 if index >= 0 else max(1, len(prefix))


def read_until(state, simfd, dst, limit: int, delimiter: claripy.ast.BV) -> tuple[int, bool]:
    """Copy at most limit bytes. Return the count and whether we hit the delimiter or EOF."""
    count = 0
    while count < limit:
        addr = dst + count
        size = _read_size(state, simfd, addr, limit - count, delimiter)
        data, real_size = simfd.read_data(size)
        if state.solver.is_true(real_size == 0):
            return count, True
        state.memory.store(addr, data)
        count += size
        last = data if size == 1 else data[7:0]
        if state.solver.is_true(last == delimiter):
            return count, True
    return count, False
