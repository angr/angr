from __future__ import annotations

from collections.abc import Callable
from functools import reduce
from typing import Any


class MP:
    """
    A list of items that forwards attribute accesses, calls, and item accesses to every item in the list.
    Each forwarded operation returns an MP of the results.

    When an argument of a forwarded operation is an MP, the n-th item in the list receives the n-th item of the
    argument.
    """

    mp_items: list[Any]

    def __init__(self, items: list[Any]):
        object.__setattr__(self, "mp_items", items)

    @staticmethod
    def _resolve_object(a: Any, n: int) -> Any:
        return a.mp_items[n] if isinstance(a, MP) else a

    def _expand(self, o: Any) -> list[Any]:
        """
        Get the value of an argument for each item in the list.
        """
        expanded = []
        for n in range(len(self.mp_items)):
            if isinstance(o, dict):
                e = {k: self._resolve_object(a, n) for k, a in o.items()}
            elif isinstance(o, list):
                e = [self._resolve_object(a, n) for a in o]
            elif isinstance(o, tuple):
                e = tuple(self._resolve_object(a, n) for a in o)
            else:
                e = self._resolve_object(o, n)
            expanded.append(e)
        return expanded

    def __repr__(self) -> str:
        return f"MP({self.mp_items})"

    #
    # Forwarded operations
    #

    def __getattr__(self, k: str) -> MP:
        # `mp_items` does not exist before `__init__` runs, which happens when we copy or unpickle an MP
        if k == "mp_items":
            raise AttributeError(k)
        return MP([getattr(i, k) for i in self.mp_items])

    def __setattr__(self, k: str, v: Any) -> None:
        for i, value in zip(self.mp_items, self._expand(v), strict=True):
            setattr(i, k, value)

    def __call__(self, *args: Any, **kwargs: Any) -> MP:
        return MP([i(*a, **k) for i, a, k in zip(self.mp_items, self._expand(args), self._expand(kwargs), strict=True)])

    def __getitem__(self, k: Any) -> MP:
        return MP([i[key] for i, key in zip(self.mp_items, self._expand(k), strict=True)])

    def __setitem__(self, k: Any, v: Any) -> None:
        for i, key, value in zip(self.mp_items, self._expand(k), self._expand(v), strict=True):
            i[key] = value

    def __dir__(self) -> list[str]:
        attrs: set[str] = set(object.__dir__(self))
        if self.mp_items:
            attrs |= frozenset.intersection(*(frozenset(dir(i)) for i in self.mp_items))
        return sorted(attrs)

    #
    # Operations on the list
    #

    def mp_len(self) -> list[int]:
        return [len(i) for i in self.mp_items]

    def mp_map(self, func: Callable[[Any], Any]) -> MP:
        return MP([func(i) for i in self.mp_items])

    def mp_filter(self, func: Callable[[Any], Any]) -> MP:
        return MP([i for i in self.mp_items if func(i)])

    def mp_flatten(self) -> MP:
        items = []
        for i in self.mp_items:
            if isinstance(i, (list, tuple, set)):
                items += list(i)
        return MP(items)

    def mp_union(self) -> MP:
        items = set()
        for i in self.mp_items:
            if isinstance(i, (list, tuple, set)):
                items |= set(i)
        return MP(list(items))

    @property
    def mp_first(self) -> Any:
        return self.mp_items[0]

    @property
    def mp_last(self) -> Any:
        return self.mp_items[-1]

    def mp_sorted(self, key: Callable[[Any], Any] | None = None, reverse: bool = False) -> MP:
        return MP(sorted(self.mp_items, key=key, reverse=reverse))

    def mp_reduce(self, function: Callable[[Any, Any], Any], initial: Any = None) -> Any:
        if initial is None:
            return reduce(function, self.mp_items)
        return reduce(function, self.mp_items, initial)
