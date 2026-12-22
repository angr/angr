from __future__ import annotations

from angr import claripy, sim_options, storage
from angr.errors import SimSegfaultException
from angr.storage.memory_mixins.memory_mixin import MemoryMixin


class SmartFindMixin(MemoryMixin):
    """
    Memory mixin providing basic searching over concrete and symbolic data.
    """

    def find(
        self,
        addr,
        data,
        max_search,
        *,
        default=None,
        endness=None,
        chunk_size=None,
        max_symbolic_bytes=None,
        condition=None,
        char_size=1,
        **kwargs,
    ):
        cases = []
        match_indices = []
        constraints = []

        try:
            for i, subaddr, element in self._find_iter_items(
                addr, data, char_size, chunk_size, max_search, endness, condition, max_symbolic_bytes, **kwargs
            ):
                comparison, concrete_comparison = self._find_compare(element, data)

                if concrete_comparison is False:
                    continue

                match_indices.append(i)
                if isinstance(subaddr, int):
                    subaddr = claripy.BVV(subaddr, size=self.state.arch.bits)
                cases.append((comparison, subaddr))

                if concrete_comparison is True:
                    break

            else:
                # the loop terminated, meaning we exhausted some sort of limit instead of finding a concrete answer.
                if default is None:
                    clauses = [c for c, _ in cases]
                    constraints.append(claripy.Or(*clauses) if clauses else claripy.BoolV(False))
        except SimSegfaultException:
            # The default chunk has more than one character exactly when max_search does.
            if (max_search if chunk_size is None else chunk_size) > 1:
                return self.find(
                    addr,
                    data,
                    max_search,
                    default=default,
                    endness=endness,
                    chunk_size=1,
                    max_symbolic_bytes=max_symbolic_bytes,
                    condition=condition,
                    **kwargs,
                )
            raise

        return self._find_process_cases(cases, match_indices, constraints, default, **kwargs)

    def _calc_char_num(self, needle, char_size):
        """
        calculate the number of chars in needle
        char can be of multiple bytes here
        """
        if type(needle) is bytes:
            return len(needle)
        bytelen = len(needle) // self.state.arch.byte_width
        if bytelen % char_size != 0:
            bytelen += char_size - (bytelen % char_size)
        return bytelen // char_size

    def _find_concrete_params(self, addr, needle, read_size: int) -> tuple[int, bytes, int] | None:
        """Return the address, pattern and page size for a search that can use direct concrete reads."""
        # Direct reads must not bypass a custom memory model, inspection, or action recording.
        if (
            type(self) is not storage.DefaultMemory
            or self.id != "mem"
            or self.state.supports_inspect
            or sim_options.AUTO_REFS in self.state.options
            or sim_options.MEMORY_CHUNK_INDIVIDUAL_READS in self.state.options
            or self.state.arch.byte_width != 8
        ):
            return None

        limit = 1 << self.state.arch.bits
        if type(addr) is claripy.ast.BV and addr.op == "BVV" and not addr.annotations:
            limit = min(limit, 1 << len(addr))
            addr = addr.concrete_value
        if type(addr) is not int or addr < 0 or addr + read_size > limit:
            return None
        if type(needle) is claripy.ast.BV and needle.op == "BVV" and not needle.annotations and len(needle) % 8 == 0:
            value = needle.concrete_value
            if value is None:
                return None
            needle = value.to_bytes(len(needle) // 8, "big")
        if type(needle) is not bytes or not needle:
            return None
        return addr, needle, self.page_size

    def _find_iter_items(
        self, addr, needle, char_size, chunk_size, max_search, endness, condition, max_symbolic_bytes, **kwargs
    ):
        """Yield the character index, address and value of each potential match."""
        if max_search <= 0:
            return
        if endness is None:
            endness = self.endness if self.endness is not None else "Iend_BE"
        char_num = self._calc_char_num(needle, char_size)
        if chunk_size is None:
            chunk_size = min(max_search, max(0x80, char_num))

        chunk_bytes = chunk_size * char_size
        load_size = chunk_bytes + char_num * char_size

        concrete = None
        if char_size == 1 and endness == "Iend_BE" and condition is None and not kwargs and chunk_size > 1:
            # Account for the full final read, including any lookahead, before ruling out wraparound.
            concrete = self._find_concrete_params(addr, needle, max_search + load_size - 1)
        if condition is None:
            condition = claripy.true()

        scanned = 0
        for start in range(0, max_search, chunk_bytes):
            if start < scanned:
                continue
            if concrete is not None:
                base, pattern, page_size = concrete
                chunk_addr = base + start
                # Batch reads on this page only, unless the next chunk itself crosses a page.
                page_left = page_size - chunk_addr % page_size
                size = max(load_size, min(page_left, max_search - start + char_num))
                data = self.concrete_load(chunk_addr, size)
                # Only skip complete chunks, including their lookahead. A short
                # read can end at a symbolic byte or an inaccessible page.
                chunks = (len(data) - char_num) // chunk_size
                if chunks > 0:
                    scanned = min(max_search, start + chunks * chunk_size)
                    match = bytes(data).find(pattern)
                    if 0 <= match < scanned - start:
                        index = start + match
                        yield index, addr + index, claripy.BVV(pattern)
                        return
                    continue

            chunk = self.load(  # pylint: disable=assignment-from-no-return
                addr + start,
                size=load_size,
                endness=endness,
                condition=condition & self._find_condition(addr + start),
                **kwargs,
            )
            for j, offset in enumerate(range(start, min(start + chunk_bytes, max_search), char_size)):
                chunk_idx = j if endness == "Iend_BE" else chunk_size - 1 - j
                substr = chunk.get_bytes(chunk_idx * char_size, char_num * char_size)

                # Count only the first character so overlapping windows do not consume the budget repeatedly.
                if self._find_are_bytes_symbolic(substr.get_bytes(0, char_size)) and max_symbolic_bytes is not None:
                    if not max_symbolic_bytes:
                        return
                    max_symbolic_bytes -= 1
                yield offset // char_size, addr + offset, substr

    def _find_are_bytes_symbolic(self, b):
        if not b.symbolic:
            return False
        if b.has_annotation_type(claripy.annotation.UninitializedAnnotation):
            return True
        return len(self.state.solver.eval_upto(b, 2)) > 1

    def _find_condition(self, target_addr):  # pylint:disable=unused-argument,no-self-use
        # TODO: fill this in in order to make each load have the correct condition associated with it
        return claripy.true()

    def _find_compare(self, element, target):
        comparison = element == target
        if self.state.solver.is_true(comparison):
            concrete_comparison = True
        elif self.state.solver.is_false(comparison):
            concrete_comparison = False
        else:
            concrete_comparison = None
        return comparison, concrete_comparison

    def _find_process_cases(self, cases, match_indices, constraints, default):
        if default is None:
            default = claripy.BVV(0, self.state.arch.bits)
        if cases and cases[-1][0].is_true():
            default = cases.pop(-1)[1]
        result = claripy.ite_cases(cases, default)
        return result, constraints, match_indices
