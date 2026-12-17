from __future__ import annotations

import angr
from angr import claripy
from angr.procedures.posix.read import read
from angr.procedures.posix.write import write
from angr.sim_type import parse_types, register_types

register_types(
    parse_types("""
struct iovec {
    void  *iov_base;    /* Starting address */
    size_t iov_len;     /* Number of bytes to transfer */
};
""")
)


class readv(angr.SimProcedure):
    def run(self, fd, iovec, iovcnt):
        if iovec.symbolic or iovcnt.symbolic:
            raise angr.errors.SimPosixError("Can't handle symbolic arguments to readv")
        iovcnt = self.state.solver.eval(iovcnt)
        res = 0
        for element in self.state.mem[iovec].struct.iovec.array(iovcnt).resolved:
            tmpres = self.inline_call(read, fd, element.iov_base, element.iov_len).ret_expr
            # a plain int is the -1 that read/write return for a bad file descriptor
            if not isinstance(tmpres, claripy.ast.BV) or self.state.solver.is_true(claripy.SLT(tmpres, 0)):
                return tmpres
            res += tmpres

        return res


class writev(angr.SimProcedure):
    def run(self, fd, iovec, iovcnt):
        if iovec.symbolic or iovcnt.symbolic:
            raise angr.errors.SimPosixError("Can't handle symbolic arguments to writev")
        iovcnt = self.state.solver.eval(iovcnt)
        res = 0
        for element in self.state.mem[iovec].struct.iovec.array(iovcnt).resolved:
            tmpres = self.inline_call(write, fd, element.iov_base, element.iov_len).ret_expr
            # a plain int is the -1 that read/write return for a bad file descriptor
            if not isinstance(tmpres, claripy.ast.BV) or self.state.solver.is_true(claripy.SLT(tmpres, 0)):
                return tmpres
            res += tmpres

        return res
