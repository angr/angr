"""
Read-only views of an SRDAModel.

Each view forwards every request to the SRDAModel, so a view always reflects the current def/use sites and the
current implicit uses of the model.
"""

from __future__ import annotations

from collections.abc import ItemsView, Iterator, Mapping, Sequence, ValuesView
from collections.abc import Set as AbstractSet
from typing import TYPE_CHECKING, TypeVar, overload

from angr.ailment.expression import VirtualVariable
from angr.code_location import AILCodeLocation

if TYPE_CHECKING:
    from .s_rda_model import SRDAModel

T = TypeVar("T")

VVarUses = Sequence[tuple[VirtualVariable | None, AILCodeLocation]]


class VVarView(Mapping[int, VirtualVariable]):
    """
    A read-only mapping of vvar IDs -> the vvars with definitions.
    """

    __slots__ = ("_model",)

    def __init__(self, model: SRDAModel):
        self._model = model

    def __getitem__(self, varid: int) -> VirtualVariable:
        vvar = self._model.get_vvar(varid)
        if vvar is None:
            raise KeyError(varid)
        return vvar

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._model.has_vvar(varid)

    def __iter__(self) -> Iterator[int]:
        return iter(self._model.vvar_ids())

    def __len__(self) -> int:
        return self._model.vvar_count()


class VVarDefinitionView(Mapping[int, AILCodeLocation]):
    """
    A read-only mapping of vvar IDs -> the locations of the definitions of the vvars.
    """

    __slots__ = ("_model",)

    def __init__(self, model: SRDAModel):
        self._model = model

    def __getitem__(self, varid: int) -> AILCodeLocation:
        loc = self._model.get_vvar_def_loc(varid)
        if loc is None:
            raise KeyError(varid)
        return loc

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._model.has_vvar(varid)

    def __iter__(self) -> Iterator[int]:
        return iter(self._model.vvar_ids())

    def __len__(self) -> int:
        return self._model.vvar_count()


class VVarUseView(Mapping[int, VVarUses]):
    """
    A read-only mapping of vvar IDs -> the uses of the vvars. Only the vvars with at least one use are keys.
    Reading a vvar ID that is not a key returns an empty list.
    """

    __slots__ = ("_model",)

    def __init__(self, model: SRDAModel):
        self._model = model

    def __getitem__(self, varid: int) -> VVarUses:
        return self._model.get_vvar_uses_and_exprs(varid)

    @overload
    def get(self, key: int, default: None = None, /) -> VVarUses | None: ...

    @overload
    def get(self, key: int, default: VVarUses | T, /) -> VVarUses | T: ...

    def get(self, key: int, default: VVarUses | T | None = None, /) -> VVarUses | T | None:
        uses = self._model.get_vvar_uses_and_exprs(key)
        return uses or default

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._model.has_vvar_uses(varid)

    def __iter__(self) -> Iterator[int]:
        return iter(self._model.used_vvar_ids())

    def __len__(self) -> int:
        return len(self._model.used_vvar_ids())


class PhiSourceViewBase[SourceT: (int, int | None)](Mapping[int, set[SourceT]]):
    """
    A read-only mapping of phi vvar IDs -> the IDs of the source vvars.
    """

    __slots__ = ("_model",)

    def __init__(self, model: SRDAModel):
        self._model = model

    def _sources(self, varid: int) -> set[SourceT] | None:
        raise NotImplementedError

    def _all_sources(self) -> dict[int, set[SourceT]]:
        raise NotImplementedError

    def __getitem__(self, varid: int) -> set[SourceT]:
        srcs = self._sources(varid)
        if srcs is None:
            raise KeyError(varid)
        return srcs

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._model.is_phi_vvar_id(varid)

    def __iter__(self) -> Iterator[int]:
        return iter(self._model.phi_vvar_id_list())

    def __len__(self) -> int:
        return self._model.phi_vvar_count()

    def items(self) -> ItemsView[int, set[SourceT]]:
        return self._all_sources().items()

    def values(self) -> ValuesView[set[SourceT]]:
        return self._all_sources().values()


class PhiSourceView(PhiSourceViewBase[int | None]):
    """
    A read-only mapping of phi vvar IDs -> the IDs of the source vvars. The sets have None for an unknown source.
    """

    __slots__ = ()

    def _sources(self, varid: int) -> set[int | None] | None:
        return self._model.get_phi_sources(varid, True)

    def _all_sources(self) -> dict[int, set[int | None]]:
        return self._model.get_all_phi_sources(True)


class KnownPhiSourceView(PhiSourceViewBase[int]):
    """
    A read-only mapping of phi vvar IDs -> the IDs of the known source vvars.
    """

    __slots__ = ()

    def _sources(self, varid: int) -> set[int] | None:
        return self._model.get_phi_sources(varid, False)

    def _all_sources(self) -> dict[int, set[int]]:
        return self._model.get_all_phi_sources(False)


class PhiVVarIdView(AbstractSet[int]):
    """
    A read-only set of the IDs of the phi vvars.
    """

    __slots__ = ("_model",)

    def __init__(self, model: SRDAModel):
        self._model = model

    @classmethod
    def _from_iterable(cls, it):
        return set(it)

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._model.is_phi_vvar_id(varid)

    def __iter__(self) -> Iterator[int]:
        return iter(self._model.phi_vvar_id_list())

    def __len__(self) -> int:
        return self._model.phi_vvar_count()
