from __future__ import annotations

import angr
from angr import claripy


class select(angr.SimProcedure):
    # pylint:disable=arguments-differ

    def run(self, nfds, readfds, writefds, exceptfds, timeout):  # pylint: disable=unused-argument
        try:
            nfds_v = self.state.solver.eval_one(nfds)
            # readfds_v = self.state.solver.eval_one(readfds)
            writefds_v = self.state.solver.eval_one(writefds)
            exceptfds_v = self.state.solver.eval_one(exceptfds)
        except angr.errors.SimSolverError as err:
            raise angr.errors.SimProcedureArgumentError("Can't handle symbolic select arguments") from err

        if writefds_v != 0 or exceptfds_v != 0:
            raise angr.errors.SimProcedureError("Can't handle write or exception events in select")

        arch_bits = self.arch.bits
        arch_bytes = self.arch.bytes

        long_array = []
        long_array_size = ((nfds_v - 1) + arch_bits) // arch_bits
        for offset in range(long_array_size):
            long = self.state.memory.load(readfds + offset * arch_bytes, arch_bytes, endness=self.arch.memory_endness)
            long_array.append(long)
        # the sets cover file descriptors 0 to nfds - 1
        for i in range(nfds_v):
            # get a bit
            long_pos = i // arch_bits
            bit_offset = i % arch_bits
            long = long_array[long_pos]
            bit = long[bit_offset]

            if bit.symbolic or self.state.solver.eval(bit) == 1:
                # set this bit to symbolic, keeping the bits on either side of it
                pieces = [claripy.BVS("fd_state", 1)]
                if bit_offset < arch_bits - 1:
                    pieces.insert(0, long[arch_bits - 1 : bit_offset + 1])
                if bit_offset > 0:
                    pieces.append(long[bit_offset - 1 : 0])
                long_array[long_pos] = claripy.Concat(*pieces)

        # write things back
        for offset in range(long_array_size):
            self.state.memory.store(readfds + offset * arch_bytes, long_array[offset], endness=self.arch.memory_endness)

        return claripy.BVV(0, 1).concat(claripy.BVS("select_ret", 31))
