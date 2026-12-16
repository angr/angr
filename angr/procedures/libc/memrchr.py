from __future__ import annotations

import logging

import angr
from angr import claripy, storage

l = logging.getLogger(name=__name__)


class memrchr(angr.SimProcedure):
    # pylint:disable=arguments-differ, missing-class-docstring

    def _search_concrete(self, addr, c, size):
        # Individual loads must remain visible to inspection and action tracking.
        if (
            type(self.state.memory) is not storage.DefaultMemory
            or self.state.memory.id != "mem"
            or self.state.supports_inspect
            or angr.options.AUTO_REFS in self.state.options
            or angr.options.MEMORY_CHUNK_INDIVIDUAL_READS in self.state.options
            or self.state.arch.byte_width != 8
        ):
            return None
        if (
            type(addr) is claripy.ast.BV
            and addr.op == "BVV"
            and not addr.annotations
            and len(addr) == self.state.arch.bits
        ):
            addr = addr.concrete_value
        if type(addr) is not int or addr < 0 or addr + size > 1 << self.state.arch.bits:
            return None

        # Read forward to check the whole range, without materializing a copy of it.
        # A short read requires the ordinary loads below, even after a match.
        end = addr + size
        page_size = self.state.memory.page_size
        needle = c.args[0] if c.op == "BVV" else None
        found = 0
        last = {}
        while addr < end:
            count = min(end - addr, page_size - addr % page_size)
            data = bytes(self.state.memory.concrete_load(addr, count))
            if len(data) != count:
                return None
            if needle is not None:
                index = data.rfind(needle)
                if index >= 0:
                    found = addr + index
            else:
                # Only the last occurrence of each of the 256 possible bytes can win.
                for i, byte in enumerate(data, addr):
                    last[byte] = i
            addr += count

        bits = self.state.arch.bits
        if needle is not None:
            return claripy.BVV(found, bits)
        return claripy.ite_dict(c, {byte: claripy.BVV(i, bits) for byte, i in last.items()}, claripy.BVV(0, bits))

    def run(self, s_addr, c_int, n):
        c = c_int[7:0]

        if self.state.solver.is_true(n == 0):
            return claripy.BVV(0, self.state.arch.bits)

        symbolic_n = self.state.solver.symbolic(n)
        if symbolic_n:
            max_search = min(self.state.solver.max_int(n), self.state.libc.max_buffer_size)  # type: ignore
        else:
            max_search = self.state.solver.eval(n)

        if max_search <= 0:
            return claripy.BVV(0, self.state.arch.bits)

        l.debug("memrchr searching last of %d bytes for byte", max_search)

        if not symbolic_n and type(c) is claripy.ast.BV and not c.annotations:
            match = self._search_concrete(s_addr, c, max_search)
            if match is not None:
                return match

        # memrchr returns a pointer to the LAST occurrence of c in the first n
        # bytes. Build the result forward so that a later (higher-index) match
        # overrides an earlier one; positions beyond n are never inspected.
        result = claripy.BVV(0, self.state.arch.bits)
        for i in range(max_search):
            b = self.state.memory.load(s_addr + i, 1)
            # Respect the n bound for symbolic n: only positions < n contribute.
            in_bounds = True if not symbolic_n else claripy.ULT(i, n)
            result = claripy.If((b == c) & in_bounds, s_addr + i, result)

        return result
