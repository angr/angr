from __future__ import annotations


class CompanionSet[T](set[T]):
    """
    A set that also updates another set when adding or removing elements.
    """

    __slots__ = ("_companion",)

    def __init__(self, companion: set[T]):
        super().__init__()
        self._companion = companion

    def add(self, element: T, /) -> None:
        if element not in self:
            super().add(element)
            self._companion.add(element)

    def discard(self, element: T, /) -> None:  # type: ignore[override]
        if element in self:
            super().discard(element)
            self._companion.add(element)

    def remove(self, element: T, /) -> None:
        super().remove(element)
        self._companion.add(element)
