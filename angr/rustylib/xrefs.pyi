from collections.abc import Mapping
from typing import Any

from angr.knowledge_plugins.cfg.memory_data import MemoryData

type MemoryDataSource = Mapping[int, MemoryData] | Any

class XRef:
    """
    A reference from an instruction to an address. XRefs are immutable; `replace` makes a changed copy. Two XRefs
    are equal when their type, instruction address and destination are equal.
    """

    def __init__(
        self,
        ins_addr: int | None = None,
        block_addr: int | None = None,
        stmt_idx: int | None = None,
        insn_op_idx: int | None = None,
        memory_data: MemoryData | None = None,
        dst: int | None = None,
        xref_type: int | None = None,
    ) -> None: ...
    @property
    def ins_addr(self) -> int | None: ...
    @property
    def block_addr(self) -> int | None: ...
    @property
    def stmt_idx(self) -> int | None: ...
    @property
    def insn_op_idx(self) -> int | None: ...
    @property
    def dst(self) -> int | None: ...
    @property
    def type(self) -> int | None: ...
    @property
    def type_string(self) -> str: ...
    @property
    def memory_data(self) -> MemoryData | None:
        """
        The MemoryData the XRef was created with. An XRef that comes out of an XRefStore looks `dst` up in the
        store's memory data source instead.
        """

    def copy(self) -> XRef: ...
    def serialize_to_cmessage(self) -> Any:
        """Get the `primitives_pb2.CodeReference` message of this XRef."""

    def serialize(self) -> bytes: ...
    @classmethod
    def parse_from_cmessage(cls, cmsg: Any, bits: int | None = None, **kwargs: Any) -> XRef: ...
    @classmethod
    def parse(cls, s: bytes, **kwargs: Any) -> XRef: ...
    def replace(
        self,
        *,
        ins_addr: int | None = ...,
        block_addr: int | None = ...,
        stmt_idx: int | None = ...,
        insn_op_idx: int | None = ...,
        memory_data: MemoryData | None = ...,
        dst: int | None = ...,
        xref_type: int | None = ...,
    ) -> XRef:
        """A copy with the given constructor arguments changed."""

    def __hash__(self) -> int: ...
    def __eq__(self, other: object) -> bool: ...

class XRefStore:
    """
    The xrefs behind an XRefManager, indexed by instruction address and by destination. Methods with `by_dst` use
    the destination index when it is True and the instruction index otherwise. `source` is the mapping from
    address to MemoryData that the returned XRefs read `memory_data` from.
    """

    def __init__(self) -> None: ...
    def __len__(self) -> int: ...
    def copy(self) -> XRefStore: ...
    def clear(self) -> None: ...
    def add(self, xref: XRef) -> bool:
        """`XRefManager.add_xref`. Returns True when the xref was inserted."""

    def get(self, by_dst: bool, key: int, source: MemoryDataSource | None = None) -> set[XRef]: ...
    def contains(self, by_dst: bool, key: int) -> bool: ...
    def num_keys(self, by_dst: bool) -> int: ...
    def keys(self, by_dst: bool) -> list[int]: ...
    def values(self, by_dst: bool, source: MemoryDataSource | None = None) -> list[set[XRef]]: ...
    def irange(
        self,
        by_dst: bool,
        minimum: int | None = None,
        maximum: int | None = None,
        inclusive: tuple[bool, bool] = (True, True),
        reverse: bool = False,
    ) -> list[int]:
        """`SortedDict.irange` over the keys."""

    def next_key(self, by_dst: bool, key: int) -> int | None:
        """The first key at or after `key`."""

    def in_range(self, by_dst: bool, start: int, end: int, source: MemoryDataSource | None = None) -> set[XRef]:
        """The xrefs of all keys in `[start, end]`."""
