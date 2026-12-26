from __future__ import annotations

from cle.backends.externs.simdata.io_file import io_file_data_for_arch

import angr
from angr import claripy
from angr.storage.memory_mixins.address_concretization_mixin import MultiwriteAnnotation


class fgets(angr.SimProcedure):
    # pylint:disable=arguments-differ

    def run(self, dst, size, file_ptr):
        if size.size() < self.arch.bits:
            size = size.zero_extend(self.arch.bits - self.arch.sizeof["int"])

        # let's get the memory back for the file we're interested in and find the newline
        fd_offset = io_file_data_for_arch(self.state.arch)["fd"]
        fd = self.state.mem[file_ptr + fd_offset :].int.resolved
        simfd = self.state.posix.get_fd(fd)
        if simfd is None:
            return 0

        # case 0: empty read
        if self.state.solver.is_true(size == 0):
            return 0

        # case 1: the data is concrete. we should read it a byte at a time since we can't seek for
        # the newline and we don't have any notion of buffering in-memory
        if simfd.read_storage.concrete and not size.symbolic:
            size = self.state.solver.eval(size)
            count = 0
            while count < size - 1:
                data, real_size = simfd.read_data(1)
                if self.state.solver.is_true(real_size == 0):
                    break
                self.state.memory.store(dst + count, data)
                count += 1
                if self.state.solver.is_true(data == b"\n"):
                    break
            self.state.memory.store(dst + count, b"\0")
            # NULL means that the file ended before any byte was read. size == 1 leaves no room to read one.
            return dst if count > 0 or size == 1 else 0

        # case 2: symbolic data. Find the first newline before consuming memory-backed files.
        # Packet streams use SHORT_READS for a variable read length.
        if isinstance(simfd.read_storage, angr.SimFile):
            data, read_size, _ = simfd.read_storage.read(simfd.read_pos, size - 1, no_stream=True)
            real_size = claripy.ite_cases(
                ((claripy.And(i < read_size, byte == b"\n"), i + 1) for i, byte in enumerate(data.chop(8))),
                read_size,
            )
            _, real_size = simfd.read_data(real_size)
        else:
            data, real_size = simfd.read_data(size - 1)

        for i, byte in enumerate(data.chop(8)):
            self.state.add_constraints(
                claripy.If(
                    i + 1 < real_size,
                    byte != b"\n",  # if not last byte returned, not newline
                    claripy.Or(  # otherwise one of the following must be true:
                        i >= real_size,  # - this byte was not read, or
                        i + 2 == size,  # - we ran out of space, or
                        simfd.eof(),  # - the file is at EOF, or
                        byte == b"\n",  # - it is a newline
                    ),
                )
            )
        self.state.memory.store(dst, data, size=real_size)
        end_address = dst + real_size
        end_address = end_address.annotate(MultiwriteAnnotation())
        self.state.memory.store(end_address, b"\0")

        null = claripy.BVV(0, self.state.arch.bits)
        return claripy.If(claripy.And(real_size == 0, size != 1), null, dst)


fgets_unlocked = fgets
