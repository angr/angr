from __future__ import annotations

import logging
from collections.abc import Iterator
from typing import TYPE_CHECKING

from angr.knowledge_plugins.plugin import KnowledgeBasePlugin
from angr.protos import xrefs_pb2
from angr.rustylib.xrefs import XRefStore
from angr.serializable import Serializable

from .xref import XRef

if TYPE_CHECKING:
    from angr.knowledge_plugins.cfg.cfg_model import CFGModel
    from angr.knowledge_plugins.cfg.memory_data import MemoryDataDict

l = logging.getLogger(name=__name__)

_MAX_ADDR = 2**64 - 1


def _is_addr(addr) -> bool:
    return isinstance(addr, int) and 0 <= addr <= _MAX_ADDR


class XRefsView:
    """
    A read-only mapping from an address to the set of XRefs at that address, sorted by address. The sets are new
    objects on every access.
    """

    __slots__ = ("_by_dst", "_manager")

    def __init__(self, manager: XRefManager, by_dst: bool):
        self._manager = manager
        self._by_dst = by_dst

    def __getitem__(self, key: int) -> set[XRef]:
        # a missing key gives an empty set like XrefDict did, but we do not insert it
        return self.get(key, set())

    def get(self, key: int, default=None):
        if not _is_addr(key) or not self._manager._store.contains(self._by_dst, key):
            return default
        return self._manager._store.get(self._by_dst, key, self._manager.memory_data_source)

    def __contains__(self, key) -> bool:
        return _is_addr(key) and self._manager._store.contains(self._by_dst, key)

    def __len__(self) -> int:
        return self._manager._store.num_keys(self._by_dst)

    def __iter__(self) -> Iterator[int]:
        return iter(self._manager._store.keys(self._by_dst))

    def keys(self) -> list[int]:
        return self._manager._store.keys(self._by_dst)

    def values(self) -> list[set[XRef]]:
        return self._manager._store.values(self._by_dst, self._manager.memory_data_source)

    def items(self) -> list[tuple[int, set[XRef]]]:
        return list(zip(self.keys(), self.values(), strict=True))

    def irange(self, minimum=None, maximum=None, inclusive=(True, True), reverse=False) -> Iterator[int]:
        if (minimum is not None and minimum > _MAX_ADDR) or (maximum is not None and maximum < 0):
            return iter(())
        if minimum is not None and minimum < 0:
            minimum, inclusive = None, (True, inclusive[1])
        if maximum is not None and maximum > _MAX_ADDR:
            maximum, inclusive = None, (inclusive[0], True)
        return iter(self._manager._store.irange(self._by_dst, minimum, maximum, inclusive, reverse))

    def get_xrefs_in_range(self, start: int, end: int) -> set[XRef]:
        """
        Get a set of XRef objects at the addresses in [start, end). The end is not included.
        """
        if end <= 0 or start >= end or start > _MAX_ADDR:
            return set()
        return self._manager._store.in_range(
            self._by_dst, max(start, 0), min(end - 1, _MAX_ADDR), self._manager.memory_data_source
        )


class XRefManager(KnowledgeBasePlugin, Serializable):
    """
    The cross references of a knowledge base. They live in a Rust XRefStore; XRef objects are created on access and
    read their memory_data from the CFG model that the manager is bound to.
    """

    def __init__(self, kb):
        super().__init__(kb=kb)

        self._store = XRefStore()
        self._cfg_model: CFGModel | None = None

    @property
    def xrefs_by_ins_addr(self) -> XRefsView:
        return XRefsView(self, False)

    @property
    def xrefs_by_dst(self) -> XRefsView:
        return XRefsView(self, True)

    def bind_cfg_model(self, cfg_model: CFGModel | None) -> None:
        """
        Set the CFG model whose memory data the XRefs of this manager refer to.
        """
        self._cfg_model = cfg_model

    @property
    def memory_data_source(self) -> MemoryDataDict | None:
        """
        The memory data of the bound CFG model. An unbound manager uses the most accurate CFG model of its KB.
        """
        model = self._cfg_model
        if model is None and self._kb is not None:
            model = self._kb.cfgs.get_most_accurate()
        return None if model is None else model.memory_data

    def copy(self):
        xm = XRefManager(self._kb)
        xm._store = self._store.copy()
        xm._cfg_model = self._cfg_model
        return xm

    def clear(self):
        self._store.clear()

    def add_xref(self, xref: XRef) -> None:
        self._store.add(xref)

    def add_xrefs(self, xrefs):
        for xref in xrefs:
            self.add_xref(xref)

    def get_xrefs_by_ins_addr(self, ins_addr) -> set[XRef]:
        if not _is_addr(ins_addr):
            return set()
        return self._store.get(False, ins_addr, self.memory_data_source)

    def get_xrefs_by_dst(self, dst) -> set[XRef]:
        if not _is_addr(dst):
            return set()
        return self._store.get(True, dst, self.memory_data_source)

    def get_xrefs_by_dst_region(self, start, end) -> set[XRef]:
        """
        Get a set of XRef objects that point to the address region [start, end). The end is not included.
        Will only return absolute xrefs, not relative ones (like SP offsets)
        """
        return self.xrefs_by_dst.get_xrefs_in_range(start, end)

    def get_next_xref_addr_by_dst(self, addr: int) -> int | None:
        """
        Get the next XRef object whose address is greater than or equal to the given address.
        Will only return absolute xrefs, not relative ones (like SP offsets)
        """
        if addr > _MAX_ADDR:
            return None
        return self._store.next_key(True, max(addr, 0))

    def get_xrefs_by_ins_addr_region(self, start, end) -> set[XRef]:
        """
        Get a set of XRef objects that originate in the address region [start, end). The end is not included, so
        the region of a block is (block.addr, block.addr + block.size).
        """
        return self.xrefs_by_ins_addr.get_xrefs_in_range(start, end)

    # TODO: Maybe add some helpers that accept Function or Block objects for the sake of clean analyses.

    @classmethod
    def _get_cmsg(cls):
        return xrefs_pb2.XRefs()

    def serialize_to_cmessage(self):
        # pylint:disable=no-member
        cmsg = self._get_cmsg()
        # references
        refs = []
        for ref_set in self.xrefs_by_ins_addr.values():
            for ref in ref_set:
                refs.append(ref.serialize_to_cmessage())
        cmsg.xrefs.extend(refs)
        return cmsg

    @classmethod
    def parse_from_cmessage(cls, cmsg, cfg_model=None, kb=None, **kwargs):  # pylint:disable=arguments-differ
        model = XRefManager(kb)
        model.bind_cfg_model(cfg_model)
        bits = kb.project.arch.bits

        # references
        for xref_pb2 in cmsg.xrefs:
            if xref_pb2.data_ea == -1:
                l.warning("Unknown address of the referenced data item. Ignore the reference at %#x.", xref_pb2.ea)
                continue
            model.add_xref(XRef.parse_from_cmessage(xref_pb2, bits=bits))

        return model


KnowledgeBasePlugin.register_default("xrefs", XRefManager)
