"""
The memory classes of VM deobfuscation.

`TopListPagesMemory` is the memory and the register file of the symbolizer states and the constant propagation states.
A merge of two of these states resolves each value under the pre-merge states, and merges the values that differ
to TOP.
"""

from __future__ import annotations

import logging

from angr import claripy
from angr.storage.memory_mixins import (
    ActionsMixinHigh,
    ActionsMixinLow,
    AddressConcretizationMixin,
    ClemoryBackerMixin,
    ConditionalMixin,
    ConvenientMappingsMixin,
    DataNormalizationMixin,
    DefaultFillerMixin,
    DictBackerMixin,
    DirtyAddrsMixin,
    HexDumperMixin,
    InspectMixin,
    ListPage,
    ListPagesMixin,
    NameResolutionMixin,
    PagedMemoryMixin,
    PrivilegedPagingMixin,
    SimplificationMixin,
    SizeConcretizationMixin,
    SizeNormalizationMixin,
    SmartFindMixin,
    StackAllocationMixin,
    UnderconstrainedMixin,
    UnwrapperMixin,
)
from angr.storage.memory_object import SimLabeledMemoryObject, SimMemoryObject

from .context import knob
from .eval_top_merger_mixin import EvalTopMergerMixin

l = logging.getLogger(name=__name__)

_CONCRETIZE_UNSEEN = object()  # the AST is not decided yet in this pass
_CONCRETIZE_SKIP = object()  # the AST must stay symbolic


def _concrete_byte(state, byte, sentinel):
    """Solve `byte` under `state`. Return `sentinel` when `byte` has no single solution."""
    if not state.solver.symbolic(byte):
        return byte.concrete_value
    try:
        return state.partial_symbolic_constraint_solver.eval_one(byte)
    except Exception:  # pylint:disable=broad-except
        return sentinel


def _concrete_byte_cached(cache, state, mo, addr, byte, sentinel):
    """
    Return the same result as `_concrete_byte` with fewer solver calls.

    We solve the whole memory object once per state and object, for one value or two witnesses.
    One solution means that every byte has a single value. When there are two witnesses, every byte
    on which the witnesses differ gets `sentinel`. The other bytes go through `_concrete_byte`.
    """
    if not state.solver.symbolic(byte):
        return byte.concrete_value
    key = (id(state), id(mo))
    witnesses = cache.get(key, cache)
    if witnesses is cache:
        witnesses = None
        obj = mo.object
        if isinstance(obj, claripy.ast.BV):
            try:
                solver = state.partial_symbolic_constraint_solver
                # any two distinct solutions can be the witnesses, so we use the uniqueness query
                eval_unique = getattr(solver, "_eval_unique", None)
                solutions = eval_unique(obj) if eval_unique is not None else solver.eval_upto(obj, 2)
                witnesses = [
                    SimMemoryObject(claripy.BVV(v, len(obj)), mo.base, mo.endness, byte_width=mo._byte_width)
                    for v in solutions
                ]
            except Exception:  # pylint:disable=broad-except
                witnesses = None
        cache[key] = witnesses
    if witnesses:
        first = witnesses[0].bytes_at(addr, 1).concrete_value
        if len(witnesses) == 1:
            return first
        if witnesses[1].bytes_at(addr, 1).concrete_value != first:
            return sentinel
    return _concrete_byte(state, byte, sentinel)


class VMListPage(ListPage):
    """
    A list page that merges and compares its content under the pre-merge states of a merge.

    `merge` and `changed_bytes` are copies of the methods of `ListPage` that take the pre-merge states in
    `all_states`.
    """

    def merge(
        self,
        others: list[ListPage],
        merge_conditions,
        common_ancestor=None,
        page_addr: int | None = None,
        memory=None,
        changed_offsets: set[int] | None = None,
        is_widening: bool = False,
        all_states=None,
    ):
        if changed_offsets is None:
            changed_offsets = set()
            for other in others:
                changed_offsets |= self.changed_bytes(other, page_addr)

        all_pages: list[ListPage] = [self, *others]
        if merge_conditions is None:
            merge_conditions = [None] * len(all_pages)

        merged_to = None
        merged_objects = set()
        merged_offsets = set()
        for b in sorted(changed_offsets):
            if merged_to is not None and not b >= merged_to:
                l.debug("merged_to = %d ... already merged byte 0x%x", merged_to, b)
                continue
            l.debug("... on byte 0x%x", b)

            memory_objects = []
            unconstrained_in = []

            # first get a list of all memory objects at that location, and
            # all memories that don't have those bytes
            for sm, fv in zip(all_pages, merge_conditions):
                if sm._contains(b, page_addr):
                    l.debug("... present in %s", fv)
                    memory_objects.append((sm.content[b], fv))
                else:
                    l.debug("... not present in %s", fv)
                    unconstrained_in.append((sm, fv))

            mos = {mo for mo, _ in memory_objects}
            mo_bases = {mo.base for mo, _ in memory_objects}
            mo_lengths = {mo.length for mo, _ in memory_objects}
            endnesses = {mo.endness for mo in mos}

            if not unconstrained_in and not (mos - merged_objects):  # pylint:disable=superfluous-parens
                continue

            # first, optimize the case where we are dealing with the same-sized memory objects
            if len(mo_bases) == 1 and len(mo_lengths) == 1 and not unconstrained_in and len(endnesses) == 1:
                the_endness = next(iter(endnesses))
                to_merge = [(mo.object, fv) for mo, fv in memory_objects]

                # Update `merged_to`
                mo_base = next(iter(mo_bases))
                mo_length = memory_objects[0][0].length
                size = mo_length - (page_addr + b - mo_base)
                merged_to = b + size

                merged_val = self._merge_values(
                    to_merge,
                    mo_length,
                    memory=memory,
                    is_widening=is_widening,
                    all_states=all_states,
                    page_addr=page_addr,
                    offset=b,
                    size=size,
                )
                if merged_val is None:
                    # merge_values() determines that we should not attempt to merge this value
                    continue

                # do the replacement
                # TODO: Implement in-place replacement instead of calling store()
                # new_object = self._replace_memory_object(our_mo, merged_val, page_addr, memory.page_size)

                if isinstance(memory_objects[0][0], SimLabeledMemoryObject):
                    labels = [
                        (mo_.label if isinstance(mo_, SimLabeledMemoryObject) else {}) for mo_, _ in memory_objects
                    ]
                    merged_label = self._merge_labels(labels, memory=memory)
                    new_mo = SimLabeledMemoryObject(merged_val, mo_base, endness=the_endness, label=merged_label)
                else:
                    new_mo = SimMemoryObject(merged_val, mo_base, endness=the_endness)
                self.store(b, new_mo, size=size, cooperate=True)
                # merged_objects.add(new_object)
                # merged_objects.update(mos)
                merged_offsets.add(b)

            else:
                # get the size that we can merge easily. This is the minimum of the size of all memory objects and
                # unallocated spaces.
                min_size = None
                mask = (1 << memory.state.arch.bits) - 1
                for mo, _ in memory_objects:
                    mo_size = mo.length - ((b + page_addr - mo.base) & mask)
                    if min_size is None or mo_size < min_size:
                        min_size = mo_size
                for um, _ in unconstrained_in:
                    for i in range(min_size):
                        if um._contains(b + i, page_addr):
                            min_size = i
                            break
                merged_to = b + min_size
                l.debug("... determined minimum size of %d", min_size)

                # Now, we have the minimum size. We'll extract/create expressions of that
                # size and merge them
                extracted = (
                    [(mo.bytes_at(page_addr + b, min_size), fv) for mo, fv in memory_objects] if min_size != 0 else []
                )
                created = [
                    (self._default_value(None, min_size, name=f"merge_uc_{uc.id}_{b:x}", memory=memory), fv)
                    for uc, fv in unconstrained_in
                ]
                to_merge = extracted + created

                merged_val = self._merge_values(
                    to_merge,
                    min_size,
                    memory=memory,
                    is_widening=is_widening,
                    all_states=all_states,
                    page_addr=page_addr,
                    offset=b,
                    size=min_size,
                )
                if merged_val is None:
                    continue

                if isinstance(memory_objects[0][0], SimLabeledMemoryObject):
                    labels = [
                        (mo_.label if isinstance(mo_, SimLabeledMemoryObject) else {}) for mo_, _ in memory_objects
                    ]
                    merged_label = self._merge_labels(labels, memory=memory)
                    new_mo = SimLabeledMemoryObject(merged_val, page_addr + b, endness="Iend_BE", label=merged_label)
                else:
                    new_mo = SimMemoryObject(merged_val, page_addr + b, endness="Iend_BE")
                self.store(
                    b, new_mo, size=min_size, endness="Iend_BE", cooperate=True
                )  # do not convert endianness again
                merged_offsets.add(b)

        self.stored_offset |= merged_offsets
        return merged_offsets

    def changed_bytes(self, other: ListPage, page_addr: int | None = None, all_states=None):
        # we skip `ListPage.changed_bytes`, which this method replaces
        candidates = super(ListPage, self).changed_bytes(other)
        if candidates is None:
            candidates: set[int] = set()
            if self.sinkhole is None:
                candidates |= self.stored_offset
            else:
                for i in range(len(self.content)):
                    if self._contains(i, page_addr):
                        candidates.add(i)

            if other.sinkhole is None:
                candidates |= other.stored_offset
            else:
                for i in range(len(other.content)):
                    if other._contains(i, page_addr):
                        candidates.add(i)

        byte_width = 8  # TODO: Introduce self.state if we want to use self.state.arch.byte_width
        differences: set[int] = set()
        solutions: dict = {}
        for c in candidates:
            s_contains = self._contains(c, page_addr)
            o_contains = other._contains(c, page_addr)
            if (not s_contains and o_contains) or (s_contains and not o_contains):
                differences.add(c)
            else:
                if self.content[c] is None:
                    v = claripy.BVV(0, 8) if self.sinkhole is None else self.sinkhole.bytes_at(page_addr + c, 1)
                    self.content[c] = SimMemoryObject(
                        v,
                        page_addr + c,
                        byte_width=byte_width,
                        endness="Iend_BE",
                    )
                if other.content[c] is None:
                    v = claripy.BVV(0, 8) if other.sinkhole is None else other.sinkhole.bytes_at(page_addr + c, 1)
                    other.content[c] = SimMemoryObject(
                        v,
                        page_addr + c,
                        byte_width=byte_width,
                        endness="Iend_BE",
                    )
                if (
                    s_contains
                    and all_states
                    and self.content[c] is other.content[c]
                    and any(
                        v.startswith("mba_state_split_cond") for v in getattr(self.content[c].object, "variables", ())
                    )
                ):
                    # Both paths hold the same value selected by split conditions. The merged constraint does
                    # not decide the value, so we let the merger resolve the value for each path.
                    differences.add(c)
                elif s_contains and self.content[c] != other.content[c]:
                    same = None
                    if self._mo_cmp is not None:
                        same = self._mo_cmp(self.content[c], other.content[c], page_addr + c, 1)
                    if same is None:
                        # We compare by value because two ASTs can hold the same value and differ only in
                        # their annotations. When the pre-merge states are available, we solve each byte
                        # so that symbolic bytes with one agreed solution are not a difference.
                        self_byte = self.content[c].bytes_at(page_addr + c, 1)
                        other_byte = other.content[c].bytes_at(page_addr + c, 1)
                        if all_states:
                            # this is a symbolizer or constant-propagation merge, so we compare solved values
                            if not (self_byte == other_byte).is_true():
                                conc_self = _concrete_byte_cached(
                                    solutions, all_states[0], self.content[c], page_addr + c, self_byte, "mismatch1"
                                )
                                conc_other = _concrete_byte_cached(
                                    solutions, all_states[1], other.content[c], page_addr + c, other_byte, "mismatch2"
                                )
                                if conc_self != conc_other:
                                    differences.add(c)
                        else:
                            same = self_byte is other_byte

                    if same is False:
                        differences.add(c)
                else:
                    # this means the byte is in neither memory
                    pass

        return differences


class VMPagedMemoryMixin(PagedMemoryMixin):
    """
    A paged memory that merges under the pre-merge states of a symbolizer merge or a constant propagation merge.

    The pre-merge states are in the `orig_state_copy` globals of the merged states.
    `merge` and `changed_pages` are copies of the methods of `PagedMemoryMixin` that pass the pre-merge states to
    the pages.
    """

    def concretize_pages_in_place(self, pages, state):
        """
        Replace every symbolic memory object that has a single solution under `state` with the
        concrete value.
        """
        # We decide once per distinct AST.
        # Set the tuning option `vm_deob_concretize_cache` to False to solve every page entry.
        decisions = {} if knob(getattr(state, "project", None), "vm_deob_concretize_cache") else None
        for pageno in pages._pages:
            page = pages._get_page(pageno, writing=True)
            for offset in sorted(page.stored_offset):
                mo = page.content[offset]
                if mo is None:
                    continue

                obj = mo.object
                key = obj.hash() if decisions is not None and hasattr(obj, "hash") else None
                conc_val = decisions.get(key, _CONCRETIZE_UNSEEN) if key is not None else _CONCRETIZE_UNSEEN
                if conc_val is _CONCRETIZE_UNSEEN:
                    conc_val = self._concretize_memory_object(obj, state)
                    if key is not None:
                        decisions[key] = conc_val

                if conc_val is _CONCRETIZE_SKIP:
                    continue

                page.content[offset] = SimMemoryObject(
                    claripy.BVV(conc_val, obj.size()),
                    mo.base,
                    byte_width=mo._byte_width,
                    endness=mo.endness,
                )

    @staticmethod
    def _concretize_memory_object(obj, state):
        """
        Return the concrete value that `obj` takes during a symbolizer or constant-propagation merge.
        Return _CONCRETIZE_SKIP when `obj` must stay symbolic.
        """
        if not state.solver.symbolic(obj):
            return _CONCRETIZE_SKIP
        if any(var.startswith("precon_sp") for var in obj.variables):
            # the preconstrained stack pointer must stay symbolic
            return _CONCRETIZE_SKIP
        try:
            return state.partial_symbolic_constraint_solver.eval_one(obj)
        except Exception:  # pylint:disable=broad-except
            return _CONCRETIZE_SKIP

    def _vm_merge_states(self, others):
        """
        Return the pre-merge states behind `self` and `others`.
        Return None when this merge is not a symbolizer or constant-propagation merge.
        """
        globs = getattr(self.state, "globals", None)
        if globs is None or not isinstance(getattr(self, "id", None), str) or self.category == "file":
            return None
        if "is_symbolizer" not in globs or "is_constant_propagation" not in globs:
            return None
        if not (globs["is_symbolizer"] or globs["is_constant_propagation"]):
            return None
        return [self.state.globals["orig_state_copy"]] + [o.state.globals["orig_state_copy"] for o in others]

    def merge(self, others, merge_conditions, common_ancestor=None, is_widening=False):
        vm_states = self._vm_merge_states(others)
        if vm_states is not None:
            self.concretize_pages_in_place(self, state=vm_states[0])
            for i, o in enumerate(others, start=1):
                self.concretize_pages_in_place(o, state=vm_states[i])

        changed_pages_and_offsets: dict[int, set[int] | None] = {}
        for o in others:
            for changed_page, changed_offsets in self.changed_pages(o, vm_states).items():
                if changed_offsets is None:
                    changed_pages_and_offsets[changed_page] = None
                elif changed_page not in changed_pages_and_offsets:  # changed_offsets is a set of offsets (ints)
                    # update our dict
                    changed_pages_and_offsets[changed_page] = changed_offsets
                elif changed_pages_and_offsets[changed_page] is None:  # changed_page in our dict
                    # in at least one `other` memory can we not determine the changed offsets
                    # do nothing
                    pass
                else:
                    # union changed_offsets with known ones
                    changed_pages_and_offsets[changed_page] = changed_pages_and_offsets[changed_page].union(
                        changed_offsets
                    )

        if merge_conditions is None:
            merge_conditions = [None] * (len(list(others)) + 1)

        globs = getattr(self.state, "globals", None)
        vm_merge = (
            globs is not None
            and "is_symbolizer" in globs
            and "is_constant_propagation" in globs
            and bool(globs["is_symbolizer"] or globs["is_constant_propagation"])
        )

        merged_bytes = set()
        for page_no in sorted(changed_pages_and_offsets.keys()):
            l.debug("... on page %x", page_no)

            page = self._get_page(page_no, True)
            other_pages = []
            all_states = [globs["orig_state_copy"]] if vm_merge else None

            for o in others:
                if page_no in o._pages:
                    other_pages.append(o._get_page(page_no, False))
                    if all_states is not None:
                        all_states.append(o.state.globals["orig_state_copy"])

            page_addr = page_no * self.page_size
            changed_offsets = changed_pages_and_offsets[page_no]
            merged_offsets = page.merge(
                other_pages,
                merge_conditions,
                page_addr=page_addr,
                memory=self,
                changed_offsets=changed_offsets,
                is_widening=is_widening,
                all_states=all_states,
            )

            for off in merged_offsets:
                merged_bytes.add(page_addr + off)

        return bool(merged_bytes)

    def changed_pages(self, other, all_states=None) -> dict[int, set[int] | None]:
        my_pages = set(self._pages)
        other_pages = set(other._pages)
        intersection = my_pages.intersection(other_pages)
        difference = my_pages.symmetric_difference(other_pages)
        changes: dict[int, set[int] | None] = dict.fromkeys(difference)

        for pageno in intersection:
            my_page = self._pages[pageno]
            other_page = other._pages[pageno]

            if (my_page is None) ^ (other_page is None):
                changes[pageno] = None
            elif my_page is None or my_page is other_page:
                pass
            else:
                changed_offsets = my_page.changed_bytes(
                    other_page, page_addr=pageno * self.page_size, all_states=all_states
                )
                if changed_offsets:
                    changes[pageno] = changed_offsets

        return changes


class TopListPagesMemory(
    HexDumperMixin,
    SmartFindMixin,
    UnwrapperMixin,
    NameResolutionMixin,
    DataNormalizationMixin,
    SimplificationMixin,
    ActionsMixinHigh,
    UnderconstrainedMixin,
    SizeConcretizationMixin,
    SizeNormalizationMixin,
    InspectMixin,
    AddressConcretizationMixin,
    ActionsMixinLow,
    ConditionalMixin,
    ConvenientMappingsMixin,
    DirtyAddrsMixin,
    # -----
    StackAllocationMixin,
    ClemoryBackerMixin,
    DictBackerMixin,
    PrivilegedPagingMixin,
    ListPagesMixin,
    DefaultFillerMixin,
    EvalTopMergerMixin,
    VMPagedMemoryMixin,
):
    """
    A list-page memory that merges values to TOP.
    """

    PAGE_TYPE = VMListPage

    def _default_value(self, addr, size, **kwargs):
        if kwargs.get("name", "").startswith("merge_uc_"):
            # this is a hack. when this condition is satisfied, _default_value() is called inside Listpage.merge() to
            # create temporary values. we simply return a TOP value here.
            return self._top_func(size * self.state.arch.byte_width)

        return super()._default_value(addr, size, **kwargs)
