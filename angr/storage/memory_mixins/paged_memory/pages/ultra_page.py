# pylint:disable=arguments-differ
from __future__ import annotations

import logging
from collections.abc import Iterable
from typing import Any

from sortedcontainers import SortedDict

import angr
from angr import claripy
from angr.errors import SimMemoryError

from .base import PageBase
from .cooperation import MemoryObjectMixin, SimMemoryObject
from .symbolic_bitmap import SymbolicBitmap

l = logging.getLogger(name=__name__)

DEFAULT_PAGE_SIZE = 4096


class UltraPage(MemoryObjectMixin, PageBase):
    """
    Default page implementation
    """

    SUPPORTS_CONCRETE_LOAD = True
    _symbolic_data_shared = False

    def __init__(self, memory=None, init_zero=False, **kwargs):
        super().__init__(**kwargs)

        self._owner = getattr(memory, "_page_owner", None)
        self.concrete_data = None
        self.symbolic_bitmap = SymbolicBitmap(
            memory.page_size if memory is not None else DEFAULT_PAGE_SIZE, 0 if init_zero else 1
        )

        self.symbolic_data = SortedDict()

    @classmethod
    def new_from_shared(cls, data, memory=None, **kwargs):
        o = cls(**kwargs)
        o.concrete_data = data
        o.symbolic_bitmap = SymbolicBitmap(memory.page_size if memory is not None else DEFAULT_PAGE_SIZE, 0)
        o.refcount = 2  # pylint: disable=attribute-defined-outside-init
        return o

    def copy(self, memo):
        o = super().copy(memo)
        o.concrete_data = None if self.concrete_data is None else bytearray(self.concrete_data)
        o.symbolic_bitmap = self.symbolic_bitmap.copy()
        # A concrete write (often just the IP) only changes the byte buffer
        # and bitmap. Keep the sorted index shared until a symbolic update.
        self._symbolic_data_shared = o._symbolic_data_shared = True
        o.symbolic_data = self.symbolic_data
        return o

    def _writable_symbolic_data(self):
        if self._symbolic_data_shared:
            self.symbolic_data = SortedDict(self.symbolic_data)
            self._symbolic_data_shared = False
        return self.symbolic_data

    def _concrete(self):
        """
        Return the concrete backing store, allocating it (zero-filled) on first use.
        """
        data = self.concrete_data
        if data is None:
            data = bytearray(self.symbolic_bitmap.size)
            self.concrete_data = data
        return data

    def load(self, addr, size=None, page_addr=None, endness=None, memory=None, cooperate=False, **kwargs):  # pylint: disable=arguments-differ
        concrete_run = []
        symbolic_run = ...
        last_run = None
        result = []

        def cycle(end):
            if last_run is symbolic_run and symbolic_run is None:
                fill(end)
            elif last_run is concrete_run:
                new_ast = claripy.BVV(concrete_run, (end - result[-1][0]) * memory.state.arch.byte_width)
                new_obj = SimMemoryObject(new_ast, result[-1][0], endness)
                result[-1] = (result[-1][0], new_obj)

        def fill(end):
            global_end_addr = end
            global_start_addr = result[-1][0]
            size = global_end_addr - global_start_addr
            new_ast = self._default_value(
                global_start_addr,
                size,  # pylint: disable=assignment-from-no-return
                key=(self.category, global_start_addr),
                memory=memory,
                endness=endness,
                **kwargs,
            )
            new_item = SimMemoryObject(new_ast, global_start_addr, endness=endness)
            self._writable_symbolic_data()[global_start_addr - page_addr] = new_item
            result[-1] = (global_start_addr, new_item)

        subaddr = addr
        end = addr + size
        bitmap = self.symbolic_bitmap
        while subaddr < end:
            realaddr = subaddr + page_addr
            if bitmap.get(subaddr):
                cur_val = self._get_object(subaddr, page_addr, memory=memory)
                # it must be a different object
                cycle(realaddr)
                next_addr = subaddr + 1

                # figure out how long the current object is (limit end of page)
                if cur_val is None:
                    obj_end = end
                else:
                    obj_end = subaddr + cur_val.length
                    obj_end = min(end, obj_end)

                # determine how many bytes come from this object: scan forward until the end of the object, the first
                # non-symbolic byte, or the start of the next object, whichever comes first
                if next_addr < obj_end and bitmap.get(next_addr):
                    next_place = self._get_next_place(next_addr)
                    limit = obj_end if next_place is None or next_place > obj_end else next_place
                    next_addr = bitmap.next_clear(next_addr, limit)

                subaddr = next_addr
                last_run = symbolic_run = cur_val
                result.append((realaddr, cur_val))

            else:
                max_concrete_read = bitmap.next_set(subaddr, end)
                cur_val = self._concrete()[subaddr:max_concrete_read]
                subaddr = max_concrete_read
                # we know the last run was not a concrete one
                cycle(realaddr)
                if endness == "Iend_LE":
                    last_run = concrete_run = cur_val[::-1]
                else:
                    last_run = concrete_run = cur_val
                result.append((realaddr, cur_val))

        cycle(page_addr + addr + size)
        if not cooperate:
            result = self._force_load_cooperation(result, size, endness, page_addr=page_addr, memory=memory, **kwargs)
        return result

    def store(
        self,
        addr,
        data: int | SimMemoryObject,
        size: int | None = None,
        endness=None,
        memory=None,
        page_addr=None,  # pylint: disable=arguments-differ
        cooperate=False,
        **kwargs,
    ):
        super().store(
            addr, data, size=size, endness=endness, memory=memory, cooperate=cooperate, page_addr=page_addr, **kwargs
        )

        if not cooperate:
            data = self._force_store_cooperation(
                addr, data, size, endness, page_addr=page_addr, memory=memory, **kwargs
            )

        size = min(size, memory.page_size - addr)

        byte_width = memory.state.arch.byte_width

        if type(data) is not int and data.object.op == "BVV" and not data.object.annotations:
            # trim the unnecessary leading bytes if there are any
            full_bits = len(data.object)
            start = (page_addr + addr - data.base) & ((1 << memory.state.arch.bits) - 1)
            if start >= data.base + data.length:
                raise SimMemoryError("Not enough bytes to store.")
            start_bits = full_bits - start * byte_width - 1
            # trim the overflowing bytes if there are any
            end_bits = start_bits + 1 - size * byte_width
            if start_bits != full_bits - 1 or end_bits != 0:
                if endness == "Iend_LE":
                    start_bits, end_bits = len(data.object) - end_bits - 1, len(data.object) - start_bits - 1

                concrete_data: bytes = data.concrete_bytes(
                    (full_bits - start_bits - 1) // byte_width, (start_bits - end_bits + 1) // byte_width
                )
                data = int.from_bytes(concrete_data, "big")

        if type(data) is int or (data.object.op == "BVV" and not data.object.annotations):
            # mark range as not symbolic
            self.symbolic_bitmap.clear_range(addr, addr + size)

            # store
            ival = data if type(data) is int else data.object.args[0]

            assert memory.state.arch.byte_width == 8
            # TODO: Make UltraPage support architectures with greater byte_widths (but are still multiples of 8)
            concrete_data = self._concrete()

            # Serialize in one step.
            concrete_data[addr : addr + size] = (ival & ((1 << (size * 8)) - 1)).to_bytes(
                size, "big" if endness == "Iend_BE" else "little"
            )
        else:
            # mark range as symbolic
            self.symbolic_bitmap.set_range(addr, addr + size)
            symbolic_data = self._writable_symbolic_data()

            # set ending object
            try:
                endpiece = next(symbolic_data.irange(maximum=addr + size, reverse=True))
            except StopIteration:
                pass
            else:
                if endpiece != addr + size and addr + size < memory.page_size:
                    symbolic_data[addr + size] = symbolic_data[endpiece]

            # clear range
            for midpiece in symbolic_data.irange(maximum=addr + size - 1, minimum=addr, reverse=True):
                del symbolic_data[midpiece]

            # set.
            symbolic_data[addr] = data

    def merge(
        self,
        others: list[UltraPage],
        merge_conditions,
        common_ancestor=None,
        page_addr: int | None = None,  # pylint: disable=arguments-differ
        memory=None,
        changed_offsets: set[int] | None = None,
        is_widening: bool = False,
    ):
        assert page_addr is not None
        all_pages = [self, *others]
        merged_to = None
        merged_objects = set()
        merged_offsets = set()

        if changed_offsets is None:
            changed_offsets = set()
            for other in others:
                changed_offsets |= self.changed_bytes(other, page_addr)

        for b in sorted(changed_offsets):
            if merged_to is not None and not b >= merged_to:
                l.debug("merged_to = %d ... already merged byte 0x%x", merged_to, b)
                continue
            l.debug("... on byte 0x%x", b)

            memory_objects: list[tuple[SimMemoryObject, Any]] = []
            concretes: list[tuple[UltraPage, Any]] = []
            unconstrained_in: list[tuple[UltraPage, Any]] = []
            our_mo: SimMemoryObject | None = None

            # first get a list of all memory objects at that location, and
            # all memories that don't have those bytes
            for pg, fv in zip(all_pages, merge_conditions):
                if pg.symbolic_bitmap.get(b):
                    mo = pg._get_object(b, page_addr)  # pylint: disable=protected-access
                    if mo is not None:
                        l.debug("... MO present in %s", fv)
                        memory_objects.append((mo, fv))
                        if pg is self:
                            our_mo = mo
                    else:
                        l.debug("... not present in %s", fv)
                        unconstrained_in.append((pg, fv))
                else:
                    # concrete data
                    concretes.append((pg, fv))

            # fast path: no memory objects, no unconstrained positions, and only one concrete value
            if (
                not memory_objects and not unconstrained_in and len({pg._concrete()[b] for pg, _ in concretes}) == 1  # pylint: disable=protected-access
            ):
                cv = concretes[0][0]._concrete()[b]  # pylint: disable=protected-access
                self.store(b, cv, size=1, cooperate=True, page_addr=page_addr, memory=memory)
                continue

            # convert all concrete values into memory objects. When the symbolic objects all span the same range and
            # the concrete pages are fully concrete over it, convert the whole range so values merge as one object
            # instead of byte-by-byte
            conv_len = 1
            conv_endness = "Iend_LE"
            mo_bases = {mo.base for mo, _ in memory_objects}
            mo_lengths = {mo.length for mo, _ in memory_objects}
            if len(mo_bases) == 1 and len(mo_lengths) == 1 and next(iter(mo_bases)) == page_addr + b:
                length = next(iter(mo_lengths))
                if (
                    isinstance(length, int)
                    and length > 1
                    and b + length <= self.symbolic_bitmap.size
                    and not any(pg.symbolic_bitmap.any_set(b, b + length) for pg, _ in concretes)
                ):
                    conv_len = length
                    conv_endness = memory_objects[0][0].endness
            for pg, fv in concretes:
                raw = bytes(pg._concrete()[b : b + conv_len])  # pylint: disable=protected-access
                cv = int.from_bytes(raw, "little" if conv_endness == "Iend_LE" else "big")
                mo = SimMemoryObject(claripy.BVV(cv, size=conv_len * 8), page_addr + b, conv_endness)
                memory_objects.append((mo, fv))
            if our_mo is None and concretes and not self.symbolic_bitmap.get(b):
                # our (concrete) value must come first: _merge_values() treats values[0] as the value being merged into
                our_idx = len(memory_objects) - len(concretes)
                memory_objects.insert(0, memory_objects.pop(our_idx))

            mos = {mo for mo, _ in memory_objects}
            mo_bases = {mo.base for mo, _ in memory_objects}
            mo_lengths = {mo.length for mo, _ in memory_objects}

            if not unconstrained_in and not mos - merged_objects:
                continue

            # first, optimize the case where we are dealing with the same-sized memory objects
            if len(mo_bases) == 1 and len(mo_lengths) == 1 and not unconstrained_in:
                to_merge = [(mo.object, fv) for mo, fv in memory_objects]

                # Update `merged_to`
                merged_to = b + next(iter(mo_lengths))

                merged_val = self._merge_values(
                    to_merge, memory_objects[0][0].length, memory=memory, is_widening=is_widening
                )
                if merged_val is None:
                    continue

                if our_mo is None:
                    # this object does not exist in the current page. do the store
                    new_object = SimMemoryObject(merged_val, page_addr + b, memory_objects[0][0].endness)
                    self.store(
                        b, new_object, size=next(iter(mo_lengths)), cooperate=True, page_addr=page_addr, memory=memory
                    )
                    # page-level stores bypass the memory-level name/hash map bookkeeping
                    for i in range(next(iter(mo_lengths))):
                        self._update_mappings(page_addr + b + i, None, merged_val, memory=memory)
                    merged_objects.add(new_object)
                else:
                    # do the replacement
                    new_object = self._replace_memory_object(our_mo, merged_val, memory=memory)
                    merged_objects.add(new_object)

                merged_objects.update(mos)
                merged_offsets.add(b)

            else:
                # object boundaries disagree: merge over the longest span that every page has data for, so that a
                # value is kept as one object instead of being fragmented into bytes
                pages = list(zip(all_pages, merge_conditions))
                unconstrained_pages = {id(pg) for pg, _ in unconstrained_in}
                endness = our_mo.endness if our_mo is not None else memory_objects[0][0].endness
                size = self._merge_span(
                    b, page_addr, pages, memory_objects, unconstrained_pages, memory.MERGE_WHOLE_OBJECTS
                )
                merged_to = b + size
                l.debug("... determined merge size of %d", size)

                to_merge = []
                for pg, fv in pages:
                    if id(pg) in unconstrained_pages:
                        default = self._default_value(None, size, name=f"merge_uc_{pg.id}_{b:x}", memory=memory)
                        to_merge.append((default, fv))
                    else:
                        to_merge.append((pg._span_value(b, size, page_addr, endness), fv))

                merged_val = self._merge_values(to_merge, size, memory=memory, is_widening=is_widening)
                if merged_val is None:
                    continue

                for i in range(size):
                    old_mo = self._get_object(b + i, page_addr) if self.symbolic_bitmap.get(b + i) else None
                    self._update_mappings(
                        page_addr + b + i, old_mo.object if old_mo is not None else None, merged_val, memory=memory
                    )
                self.store(
                    b,
                    merged_val,
                    size=size,
                    endness=endness,
                    inspect=False,
                    page_addr=page_addr,
                    memory=memory,
                )

                merged_offsets.add(b)

        return merged_offsets

    def _merge_span(
        self, b: int, page_addr: int, pages, memory_objects, unconstrained_pages: set[int], whole_objects: bool
    ) -> int:
        """
        Number of bytes starting at b to merge as one value. With whole_objects (abstract memories, where splitting an
        interval loses information) this reaches the end of the farthest memory object; otherwise it is the smallest
        object remainder. Either way it is cut down to what every page has data for (or, for pages without data at b,
        to where their data begins).
        """

        remainders = [mo.base + mo.length - (page_addr + b) for mo, _ in memory_objects]
        size = max(remainders) if whole_objects else min(remainders)
        size = min(size, self.symbolic_bitmap.size - b)
        for pg, _ in pages:
            has_data_at_b = id(pg) not in unconstrained_pages
            for i in range(size):
                if pg._contains(b + i, page_addr) != has_data_at_b:  # pylint: disable=protected-access
                    size = i
                    break
        return size

    def _span_value(self, b: int, size: int, page_addr: int, endness: str) -> claripy.ast.BV:
        """
        The content of bytes [b, b + size) as a single expression in the given endness.
        """

        mo = self._get_object(b, page_addr) if self.symbolic_bitmap.get(b) else None
        if mo is not None and mo.base == page_addr + b and mo.length == size:
            return mo.bytes_at(page_addr + b, size, endness=endness)

        # object-aligned pieces in memory order: slicing per byte would be quadratic on deep merge trees
        pieces = []
        off = b
        end = b + size
        while off < end:
            if self.symbolic_bitmap.get(off):
                piece_mo = self._get_object(off, page_addr)
                assert piece_mo is not None
                piece_end = min(end, piece_mo.base + piece_mo.length - page_addr)
                pieces.append(piece_mo.bytes_at(page_addr + off, piece_end - off))
            else:
                piece_end = off + self.concrete_run_length(off, end - off)
                raw = bytes(self._concrete()[off:piece_end])
                pieces.append(claripy.BVV(int.from_bytes(raw, "big"), len(raw) * 8))
            off = piece_end
        if endness == "Iend_LE":
            pieces.reverse()
        return claripy.Concat(*pieces)

    def concrete_run_length(self, addr, size, **kwargs) -> int:  # pylint: disable=unused-argument
        """
        Return the number of concrete bytes at ``addr``, capped at ``size``.
        """
        assert self.symbolic_bitmap is not None
        return self.symbolic_bitmap.next_set(addr, addr + size) - addr

    def concrete_load(self, addr, size, writing=False, with_bitmap=False, **kwargs):  # pylint: disable=arguments-differ
        assert self.symbolic_bitmap is not None
        concrete_data = self._concrete()
        mv_data = (
            concrete_data
            if isinstance(
                concrete_data,
                (memoryview, angr.storage.memory_mixins.paged_memory.page_backer_mixins.NotMemoryview),
            )
            else memoryview(concrete_data)
        )
        data = mv_data[addr : addr + size]
        if not with_bitmap:
            return data
        return data, self.symbolic_bitmap.view(addr, addr + size)

    def changed_bytes(self, other, page_addr=None) -> set[int]:
        # Rewriting an input buffer can dirty an entire page without changing a single byte.
        # Only a fully concrete page can be compared without consulting the symbolic objects.
        concrete = self.symbolic_bitmap.uniform_value == other.symbolic_bitmap.uniform_value == 0
        if concrete and self.concrete_data == other.concrete_data:
            return set()

        changed_candidates = super().changed_bytes(other)
        if changed_candidates is None:
            if concrete:
                # Independent snapshots have no shared write history. Skip equal chunks
                # before enumerating individual bytes, even for loader-backed pages.
                left = self._concrete()
                right = other._concrete()  # pylint: disable=protected-access
                changed = set()
                chunk_size = 128
                for start in range(0, self.symbolic_bitmap.size, chunk_size):
                    a = left[start : start + chunk_size]
                    b = right[start : start + chunk_size]
                    if a != b:
                        changed.update(i for i, (x, y) in enumerate(zip(a, b), start) if x != y)
                return changed
            changed_candidates = self._ultra_changed_candidates(other)

        changes: set[int] = set()
        self_bitmap = self.symbolic_bitmap
        other_bitmap = other.symbolic_bitmap

        for addr in changed_candidates:
            self_sym = self_bitmap.get(addr)
            if bool(self_sym) != bool(other_bitmap.get(addr)):
                changes.add(addr)
            elif not self_sym:
                if self._concrete()[addr] != other._concrete()[addr]:  # pylint: disable=protected-access
                    changes.add(addr)
            else:
                try:
                    aself = next(self.symbolic_data.irange(maximum=addr, reverse=True))
                except StopIteration:
                    aself = None
                try:
                    aother = next(other.symbolic_data.irange(maximum=addr, reverse=True))
                except StopIteration:
                    aother = None

                if aself is None and aother is None:
                    pass
                elif aself is None and aother is not None:
                    oobj = other.symbolic_data[aother]
                    if oobj.includes(addr + page_addr):
                        changes.add(addr)
                elif aother is None and aself is not None:
                    aobj = self.symbolic_data[aself]
                    if aobj.includes(addr + page_addr):
                        changes.add(addr)
                else:
                    real_addr = page_addr + addr
                    aobj = self.symbolic_data[aself]
                    oobj = other.symbolic_data[aother]

                    acont = aobj.includes(real_addr)
                    ocont = oobj.includes(real_addr)
                    if acont != ocont:
                        changes.add(addr)
                    elif acont is False:
                        pass
                    else:
                        abyte = aobj.bytes_at(real_addr, 1)
                        obyte = oobj.bytes_at(real_addr, 1)
                        if abyte is not obyte:
                            changes.add(addr)

        return changes

    def _ultra_changed_candidates(self, other: UltraPage) -> set[int]:
        """
        Return candidates of changed bytes between self and other UltraPage, with special consideration of
        uninitialized offsets.

        :param other:   Another UltraPage to compare with.
        :return:        A set of candidate offsets that may have changed.
        """

        candidate_offsets = set()
        size = self.symbolic_bitmap.size
        # calculate symbolic offsets (approximation)
        for off, mo in self.symbolic_data.items():
            candidate_offsets |= set(range(off, min(size, off + mo.length)))
        for off, mo in other.symbolic_data.items():
            candidate_offsets |= set(range(off, min(size, off + mo.length)))

        # calculate concrete offsets
        CHUNK_SIZE = 128
        self_bitmap = self.symbolic_bitmap
        other_bitmap = other.symbolic_bitmap
        if size % CHUNK_SIZE == 0 and self_bitmap.all_set(0, size) and other_bitmap.all_set(0, size):
            # both pages are entirely symbolic; no concrete offsets are candidates
            return candidate_offsets
        for i in range(0, size, CHUNK_SIZE):
            end = min(i + CHUNK_SIZE, size)
            if not (self_bitmap.all_set(i, end) and other_bitmap.all_set(i, end)):
                candidate_offsets |= set(range(i, end))
        return candidate_offsets

    def _contains(self, start: int, page_addr: int):
        if not (0 <= start < self.symbolic_bitmap.size):
            return False
        if not self.symbolic_bitmap.get(start):
            # concrete data
            return True
        # symbolic data or does not exist
        return self._get_object(start, page_addr) is not None

    def _get_object(self, start: int, page_addr: int, memory=None) -> SimMemoryObject | None:
        try:
            place = next(self.symbolic_data.irange(maximum=start, reverse=True))
        except StopIteration:
            return None
        obj = self.symbolic_data[place]
        if obj.includes(start + page_addr) or (
            memory is not None and obj.includes(start + page_addr + (1 << memory.state.arch.bits))
        ):
            return obj
        return None

    def _get_next_place(self, start):
        try:
            place = next(self.symbolic_data.irange(minimum=start, reverse=False))
        except StopIteration:
            return None
        return place

    def replace_all_with_offsets(self, offsets: Iterable[int], old: claripy.ast.BV, new: claripy.ast.BV, memory=None):
        memory_objects = set()
        for offset in sorted(offsets):
            try:
                a = next(self.symbolic_data.irange(maximum=offset, reverse=True))
            except StopIteration:
                a = None

            if a is None:
                continue
            aobj = self.symbolic_data[a]
            memory_objects.add(aobj)

        replaced_objects_cache = {}
        for mo in memory_objects:
            replaced_object = None

            if mo.object in replaced_objects_cache:
                if mo.object is not replaced_objects_cache[mo.object]:
                    replaced_object = replaced_objects_cache[mo.object]

            else:
                replaced_object = claripy.replace(mo.object, old, new)
                replaced_objects_cache[mo.object] = replaced_object
                if mo.object is replaced_object:
                    # The replace does not really occur
                    replaced_object = None

            if replaced_object is not None:
                self._replace_memory_object(mo, replaced_object, memory=memory)

    def _replace_memory_object(self, old: SimMemoryObject, new_content: claripy.ast.Bits, memory=None):
        """
        Replaces the memory object `old` with a new memory object containing `new_content`.

        :param old:         A SimMemoryObject (i.e., one from :func:`memory_objects_for_hash()` or :func:`
                            memory_objects_for_name()`).
        :param new_content: The content (claripy expression) for the new memory object.
        :returns: the new memory object
        """

        if (
            old.object.size() if not old.is_bytes else len(old.object) * self.state.arch.byte_width
        ) != new_content.size():
            raise SimMemoryError("memory objects can only be replaced by the same length content")

        new = SimMemoryObject(
            new_content,
            old.base,
            old.endness,
            byte_width=old._byte_width,  # pylint: disable=protected-access
        )
        for k in list(self.symbolic_data):
            if self.symbolic_data[k] is old:
                self._writable_symbolic_data()[k] = new
                # record the write so that changed_bytes() sees it (merge/replace_all do not go through store())
                self._changed_offsets.occupy(k, old.length, "")

        if isinstance(new.object, claripy.ast.BV):  # pylint:disable=isinstance-second-argument-not-valid-type
            for b in range(old.base, old.base + old.length):
                self._update_mappings(b, old.object, new.object, memory=memory)

        return new
