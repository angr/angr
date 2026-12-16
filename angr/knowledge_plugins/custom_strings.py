from __future__ import annotations

from functools import cached_property

from .plugin import KnowledgeBasePlugin


class CustomStrings(KnowledgeBasePlugin):
    """
    Store recovered strings under stable, project-local IDs.

    Add strings through :meth:`allocate` to keep the ID and value indexes in sync.
    """

    def __init__(self, kb):
        super().__init__(kb=kb)

        self.string_id = 0
        self.strings: dict[int, bytes] = {}

    @cached_property
    def _string_to_id(self) -> dict[bytes, int]:
        # AngrDB restores strings after construction. Build the index on first use.
        index = {}
        for idx, value in self.strings.items():
            index.setdefault(value, idx)
        return index

    def __getstate__(self):
        state = self.__dict__.copy()
        state.pop("_string_to_id", None)
        return state

    def allocate(self, s: bytes) -> int:
        idx = self._string_to_id.get(s)
        if idx is not None:
            return idx

        string_id = self.string_id
        self.strings[string_id] = s
        self._string_to_id[s] = string_id
        self.string_id += 1
        return string_id

    def __getitem__(self, idx):
        return self.strings[idx]

    def copy(self):
        o = CustomStrings(self._kb)
        o.strings = self.strings.copy()
        o.string_id = self.string_id
        return o


KnowledgeBasePlugin.register_default("custom_strings", CustomStrings)
