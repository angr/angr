from __future__ import annotations

import logging

import angr
from angr import claripy

l = logging.getLogger(name=__name__)


class strnlen(angr.SimProcedure):
    def run(self, s, n, wchar=False):  # pylint:disable=arguments-differ,unused-argument
        strlen = angr.SIM_PROCEDURES["libc"]["strlen"]

        maxlen = self.state.solver.eval_one(n)
        length = self.inline_call(strlen, s, maxlen=maxlen).ret_expr
        # strlen may keep searching past maxlen for the terminator; strnlen never reports more than maxlen
        return claripy.If(claripy.ULT(length, maxlen), length, claripy.BVV(maxlen, length.size()))
