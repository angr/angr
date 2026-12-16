from __future__ import annotations

import logging

import angr
from angr import claripy

l = logging.getLogger(name=__name__)


class strncmp(angr.SimProcedure):
    # pylint:disable=arguments-differ

    def run(self, a_addr, b_addr, limit, a_len=None, b_len=None, wchar=False, ignore_case=False):  # pylint:disable=arguments-differ
        strlen = angr.SIM_PROCEDURES["libc"]["strlen"]
        char_size = 1 if not wchar else 2

        a_strlen = a_len if a_len is not None else self.inline_call(strlen, a_addr, wchar=wchar)
        b_strlen = b_len if b_len is not None else self.inline_call(strlen, b_addr, wchar=wchar)

        a_len = a_strlen.ret_expr
        b_len = b_strlen.ret_expr

        match_constraints = []
        variables = a_len.variables | b_len.variables | limit.variables
        ret_expr = self.state.solver.Unconstrained("strncmp_ret", 32, key=("api", "strncmp"))

        # determine the maximum number of bytes to compare
        concrete_run = False
        if (
            self.state.solver.single_valued(a_len)
            and self.state.solver.single_valued(b_len)
            and self.state.solver.single_valued(limit)
        ):
            c_a_len = self.state.solver.eval(a_len)
            c_b_len = self.state.solver.eval(b_len)
            c_limit = self.state.solver.eval(limit)

            l.debug("everything is concrete: a_len %d, b_len %d, limit %d", c_a_len, c_b_len, c_limit)

            if (c_a_len < c_limit or c_b_len < c_limit) and c_a_len != c_b_len:
                l.debug("lengths < limit and unmatched")

            concrete_run = True
            maxlen = min(c_a_len + 1, c_b_len + 1, c_limit)
        else:
            if self.state.solver.single_valued(limit):
                c_limit = self.state.solver.eval(limit)
                maxlen = min(a_strlen.max_null_index, b_strlen.max_null_index, c_limit)
            else:
                maxlen = max(a_strlen.max_null_index, b_strlen.max_null_index)

            match_constraints.append(
                claripy.Or(
                    a_len == b_len,
                    claripy.And(claripy.UGE(a_len, limit), claripy.UGE(b_len, limit)),
                )
            )

        if maxlen == 0:
            # there is a corner case: if a or b are not both empty string, and limit is greater than 0, we should return
            # non-equal. Basically we only return equal when limit is 0, or a_len == b_len == 0
            if self.state.solver.single_valued(limit) and self.state.solver.eval(limit) == 0:
                # limit is 0
                l.debug("returning equal for 0-limit")
                return claripy.BVV(0, 32)
            if (
                self.state.solver.single_valued(a_len)
                and self.state.solver.single_valued(b_len)
                and self.state.solver.eval(a_len) == self.state.solver.eval(b_len) == 0
            ):
                # two empty strings
                l.debug("returning equal for two empty strings")
                return claripy.BVV(0, 32)
            # all other cases fall into this branch
            l.debug("returning non-equal for comparison of an empty string and a non-empty string")
            if a_strlen.max_null_index == 0:
                return claripy.BVV(-1, 32)
            return claripy.BVV(1, 32)

        # the bytes
        max_byte_len = maxlen * char_size
        a_bytes = self.state.memory.load(a_addr, max_byte_len, endness="Iend_BE")
        b_bytes = self.state.memory.load(b_addr, max_byte_len, endness="Iend_BE")

        # The two loads already cover exactly the bytes this comparison can observe.
        if (
            concrete_run
            and type(a_bytes) is claripy.ast.BV
            and type(b_bytes) is claripy.ast.BV
            and a_bytes.op == b_bytes.op == "BVV"
            and not a_bytes.annotations
            and not b_bytes.annotations
            and self.state.arch.byte_width == 8
            and len(a_bytes) == len(b_bytes) == max_byte_len * 8
        ):
            # Equal-width big-endian bit-vectors have the same unsigned order as their bytes.
            if claripy.is_true(a_bytes == b_bytes):
                return claripy.BVV(0, 32)
            if not ignore_case:
                return claripy.BVV(-1 if claripy.is_true(claripy.ULT(a_bytes, b_bytes)) else 1, 32)

            # Fold only ASCII a-z. Bound conversion work when the first mismatch is early.
            chunk_size = 1024
            for start in range(0, max_byte_len, chunk_size):
                size = min(chunk_size, max_byte_len - start)
                left = self.state.solver.eval(a_bytes.get_bytes(start, size), cast_to=bytes).upper()
                right = self.state.solver.eval(b_bytes.get_bytes(start, size), cast_to=bytes).upper()
                if left != right:
                    return claripy.BVV(-1 if left < right else 1, 32)
            return claripy.BVV(0, 32)

        # TODO: deps

        # all possible return values in static mode
        return_values = []

        for i in range(max_byte_len):
            l.debug("Processing byte %d", i)
            maxbit = (max_byte_len - i) * 8
            a_byte = a_bytes[maxbit - 1 : maxbit - 8]
            b_byte = b_bytes[maxbit - 1 : maxbit - 8]

            if concrete_run and self.state.solver.single_valued(a_byte) and self.state.solver.single_valued(b_byte):
                a_conc = self.state.solver.eval(a_byte)
                b_conc = self.state.solver.eval(b_byte)
                variables |= a_byte.variables
                variables |= b_byte.variables

                if ignore_case:
                    # convert both to lowercase
                    if ord("a") <= a_conc <= ord("z"):
                        a_conc -= ord(" ")
                    if ord("a") <= b_conc <= ord("z"):
                        b_conc -= ord(" ")

                if a_conc != b_conc:
                    l.debug("... found mismatching concrete bytes 0x%x and 0x%x", a_conc, b_conc)
                    if a_conc < b_conc:
                        return claripy.BVV(-1, 32)
                    return claripy.BVV(1, 32)
            else:
                if self.state.mode == "static":
                    return_values.append(a_byte - b_byte)

                concrete_run = False

            if self.state.mode != "static":
                if ignore_case:
                    byte_constraint = claripy.Or(
                        claripy.Or(
                            a_byte == b_byte,
                            claripy.And(
                                ord("A") <= a_byte,
                                a_byte <= ord("Z"),
                                ord("a") <= b_byte,
                                b_byte <= ord("z"),
                                b_byte - ord(" ") == a_byte,
                            ),
                            claripy.And(
                                ord("A") <= b_byte,
                                b_byte <= ord("Z"),
                                ord("a") <= a_byte,
                                a_byte <= ord("z"),
                                a_byte - ord(" ") == b_byte,
                            ),
                        ),
                        claripy.ULT(a_len, i),
                        claripy.ULE(limit, i),
                    )
                else:
                    byte_constraint = claripy.Or(a_byte == b_byte, claripy.ULT(a_len, i), claripy.ULE(limit, i))
                match_constraints.append(byte_constraint)

        if concrete_run:
            l.debug("concrete run made it to the end!")
            return claripy.BVV(0, 32)

        if self.state.mode == "static":
            match len(return_values):
                case 0:
                    ret_expr = claripy.BVS("unnamed", self.state.arch.bits - 24)
                case 1:
                    ret_expr = return_values[0]
                case _:
                    ret_expr = claripy.union(*return_values)
            ret_expr = ret_expr.sign_extend(24)

        else:
            # make the constraints

            l.debug("returning symbolic")
            match_constraint = claripy.And(*match_constraints)
            nomatch_constraint = claripy.Not(match_constraint)

            # l.debug("match constraints: %s", match_constraint)
            # l.debug("nomatch constraints: %s", nomatch_constraint)

            match_case = claripy.And(limit != 0, match_constraint, ret_expr == 0)
            nomatch_case = claripy.And(limit != 0, nomatch_constraint, ret_expr == 1)
            l0_case = claripy.And(limit == 0, ret_expr == 0)
            empty_case = claripy.And(a_strlen.ret_expr == 0, b_strlen.ret_expr == 0, ret_expr == 0)

            self.state.add_constraints(claripy.Or(match_case, nomatch_case, l0_case, empty_case))

        return ret_expr
