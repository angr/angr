"""
Read-only views of an SRDAModel.

Each view forwards every request to the SRDAModel, so a view always reflects the current def/use sites and the
current implicit uses of the model.
"""

from __future__ import annotations

from collections.abc import ItemsView, Iterator, Mapping, ValuesView
from collections.abc import Set as AbstractSet
from typing import TYPE_CHECKING, Any, TypeVar, overload

from angr.ailment.expression import VirtualVariable
from angr.code_location import AILCodeLocation

if TYPE_CHECKING:
    from .s_rda_model import SRDAModel

T = TypeVar("T")

VVarUses = list[tuple[VirtualVariable | None, AILCodeLocation]]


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

    @overload
    def get(self, varid: int, default: None = None) -> VirtualVariable | None: ...

    @overload
    def get(self, varid: int, default: T) -> VirtualVariable | T: ...

    def get(self, varid: int, default: Any = None) -> Any:
        vvar = self._model.get_vvar(varid)
        return default if vvar is None else vvar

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

    @overload
    def get(self, varid: int, default: None = None) -> AILCodeLocation | None: ...

    @overload
    def get(self, varid: int, default: T) -> AILCodeLocation | T: ...

    def get(self, varid: int, default: Any = None) -> Any:
        loc = self._model.get_vvar_def_loc(varid)
        return default if loc is None else loc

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
    def get(self, varid: int, default: None = None) -> VVarUses | None: ...

    @overload
    def get(self, varid: int, default: T) -> VVarUses | T: ...

    def get(self, varid: int, default: Any = None) -> Any:
        uses = self._model.get_vvar_uses_and_exprs(varid)
        return uses or default

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._model.has_vvar_uses(varid)

    def __iter__(self) -> Iterator[int]:
        return iter(self._model.used_vvar_ids())

    def __len__(self) -> int:
        return len(self._model.used_vvar_ids())


class PhiSourceView(Mapping[int, set[int | None]]):
    """
    A read-only mapping of phi vvar IDs -> the IDs of the source vvars.

    :ivar with_unknown: Whether the sets have None for an unknown source.
    """

    __slots__ = ("_model", "with_unknown")

    def __init__(self, model: SRDAModel, with_unknown: bool):
        self._model = model
        self.with_unknown = with_unknown

    def __getitem__(self, varid: int) -> set[int | None]:
        srcs = self._model.get_phi_sources(varid, self.with_unknown)
        if srcs is None:
            raise KeyError(varid)
        return srcs

    @overload
    def get(self, varid: int, default: None = None) -> set[int | None] | None: ...

    @overload
    def get(self, varid: int, default: T) -> set[int | None] | T: ...

    def get(self, varid: int, default: Any = None) -> Any:
        srcs = self._model.get_phi_sources(varid, self.with_unknown)
        return default if srcs is None else srcs

    def __contains__(self, varid: object) -> bool:
        return isinstance(varid, int) and self._model.is_phi_vvar_id(varid)

    def __iter__(self) -> Iterator[int]:
        return iter(self._model.phi_vvar_id_list())

    def __len__(self) -> int:
        return self._model.phi_vvar_count()

    def items(self) -> ItemsView[int, set[int | None]]:
        return self._model.get_all_phi_sources(self.with_unknown).items()

    def values(self) -> ValuesView[set[int | None]]:
        return self._model.get_all_phi_sources(self.with_unknown).values()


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
