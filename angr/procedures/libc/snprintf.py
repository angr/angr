from __future__ import annotations

import logging

from angr import claripy
from angr.procedures.stubs.format_parser import FormatParser

l = logging.getLogger(name=__name__)


class snprintf(FormatParser):
    def run(self, dst_ptr, size, fmt):  # pylint:disable=arguments-differ
        fmt_str = self._parse(fmt)
        out_str = fmt_str.replace(self.va_arg)
        out_len = out_str.size() // self.arch.byte_width

        # Keep the existing concretization policy used by vsnprintf so
        # symbolic sizes do not pick an unconstrained write bound.
        concrete_size = self.state.solver.eval(size)
        self.state.add_constraints(size == concrete_size)
        if concrete_size == 0:
            return out_len

        # snprintf writes at most size - 1 bytes, followed by a NUL.
        write_len = min(out_len, concrete_size - 1)
        if write_len > 0:
            self.state.memory.store(dst_ptr, out_str.get_bytes(0, write_len))

        self.state.memory.store(dst_ptr + write_len, claripy.BVV(0, self.arch.byte_width))
        return out_len


class __snprintf_chk(snprintf):
    def run(self, dst_ptr, maxlen, flag, size, fmt):  # type:ignore[reportIncompatibleMethodOverride] # pylint:disable=arguments-differ,unused-argument
        return super().run(dst_ptr, maxlen, fmt)
