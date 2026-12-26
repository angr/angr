from __future__ import annotations

from cle.backends.externs.simdata.io_file import io_file_data_for_arch

import angr
from angr import claripy


class fwrite(angr.SimProcedure):
    # pylint:disable=arguments-differ

    def run(self, src, size, nmemb, file_ptr):
        fd_offset = io_file_data_for_arch(self.state.arch)["fd"]
        fileno = self.state.mem[file_ptr + fd_offset :].int.resolved
        simfd = self.state.posix.get_fd(fileno)
        if simfd is None:
            return 0

        total = size * nmemb
        if self.state.solver.is_true(total == 0):
            return 0

        # simfd.write counts bytes, but fwrite returns the number of complete items
        written = simfd.write(src, total)
        return claripy.If(size == 0, 0, claripy.If(written == total, nmemb, written // size))


fwrite_unlocked = fwrite
