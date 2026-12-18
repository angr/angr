# pylint:disable=missing-class-docstring
"""
All type constants used in type inference. They can be mapped, translated, or rewritten to C-style types.
"""

from __future__ import annotations

import functools
import itertools

from ._typehash import type_tag


class _ReprMemo(set):
    """
    The ids of the type constants on the current repr path, plus the number of expansions this top-level repr may
    still make. The path set alone only bounds the depth: a DAG with shared subtrees (a known struct type reaching
    hundreds of other named structs) is re-expanded once per path, which is exponential.
    """

    __slots__ = ("budget",)

    def __init__(self):
        super().__init__()
        self.budget = 256


def memoize(f):
    @functools.wraps(f)
    def wrapped_repr(self, *args, **kwargs):
        memo = kwargs.pop("memo", None)
        if memo is None:
            memo = _ReprMemo()
        # cycle detection by identity: equality of type constants hashes their whole structure. Recursive types
        # rebuilt during solving can nest hundreds of distinct objects deep; the label does not need all of them.
        if id(self) in memo or len(memo) > 48 or memo.budget <= 0:
            return "..."
        memo.budget -= 1
        memo.add(id(self))
        r = f(self, *args, memo=memo, **kwargs)
        memo.discard(id(self))
        return r

    return wrapped_repr


class _HashMemo(set):
    """
    The set of object ids on the current hashing path, plus the hashes already computed for structs during this
    top-level hash so shared subtrees are hashed once instead of once per path (which is exponential).
    """

    __slots__ = ("results",)

    def __init__(self):
        super().__init__()
        self.results: dict[int, int] = {}


class TypeConstant:
    SIZE = None

    TYPE_HASH: int = 0

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        cls.TYPE_HASH = type_tag(cls)

    def __init__(self, name: str | None = None):
        self.name = name

    def pp_str(self, mapping) -> str:  # pylint:disable=unused-argument
        return repr(self)

    def _hash(self, visited: set[int]):  # pylint:disable=unused-argument
        return self.TYPE_HASH

    def __eq__(self, other):
        return type(self) is type(other)

    def __hash__(self):
        # the hash of a plain type constant is fully determined by its class, so there is nothing to
        # recompute here -- see TYPE_HASH above
        return self.TYPE_HASH

    @property
    def size(self) -> int:
        if self.SIZE is None:
            raise NotImplementedError
        return self.SIZE

    def __repr__(self, memo=None) -> str:
        raise NotImplementedError

    def replace(
        self,
        mapping: dict[int, TypeConstant],
        memo: set[TypeConstant] | None = None,  # pylint:disable=unused-argument
    ) -> TypeConstant:
        return mapping.get(id(self), self)


TypeConstant.TYPE_HASH = type_tag(TypeConstant)


class TopType(TypeConstant):
    SIZE = 1

    def __repr__(self, memo=None):
        return "TOP"


class BottomType(TypeConstant):
    SIZE = 1

    def __repr__(self, memo=None):
        return "BOT"


class Int(TypeConstant):
    def __repr__(self, memo=None) -> str:
        return "intbase"


class Int1(Int):
    SIZE = 1


class Int8(Int):
    SIZE = 1

    def __repr__(self, memo=None) -> str:
        return "int8"


class Int16(Int):
    SIZE = 2

    def __repr__(self, memo=None) -> str:
        return "int16"


class Int24(Int):
    SIZE = 3

    def __repr__(self, memo=None) -> str:
        return "int24"


class Int32(Int):
    SIZE = 4

    def __repr__(self, memo=None) -> str:
        return "int32"


class Fd(Int):
    SIZE = 4

    def __repr__(self, memo=None) -> str:
        return "fd"


class Int64(Int):
    SIZE = 8

    def __repr__(self, memo=None) -> str:
        return "int64"


class SInt8(Int8):
    def __repr__(self, memo=None) -> str:
        return "sint8"


class UInt8(Int8):
    def __repr__(self, memo=None) -> str:
        return "uint8"


class SInt16(Int16):
    def __repr__(self, memo=None) -> str:
        return "sint16"


class UInt16(Int16):
    def __repr__(self, memo=None) -> str:
        return "uint16"


class SInt24(Int24):
    def __repr__(self, memo=None) -> str:
        return "sint24"


class UInt24(Int24):
    def __repr__(self, memo=None) -> str:
        return "uint24"


class SInt32(Int32):
    def __repr__(self, memo=None) -> str:
        return "sint32"


class UInt32(Int32):
    def __repr__(self, memo=None) -> str:
        return "uint32"


class SInt64(Int64):
    def __repr__(self, memo=None) -> str:
        return "sint64"


class UInt64(Int64):
    def __repr__(self, memo=None) -> str:
        return "uint64"


class Int128(Int):
    SIZE = 16

    def __repr__(self, memo=None):
        return "int128"


class Int256(Int):
    SIZE = 32

    def __repr__(self, memo=None):
        return "int256"


class Int512(Int):
    SIZE = 32

    def __repr__(self, memo=None):
        return "int512"


class IntVar(Int):
    def __init__(self, size, name: str | None = None):
        super().__init__(name)
        self._size = size

    @property
    def size(self) -> int:
        return self._size

    def __repr__(self, memo=None):
        return "intvar"


class Float(TypeConstant):
    def __repr__(self, memo=None) -> str:
        return "floatbase"


class Float32(Float):
    SIZE = 4

    def __repr__(self, memo=None):
        return "float32"


class Float64(Float):
    SIZE = 8

    def __repr__(self, memo=None):
        return "float64"


class Float80(Float):
    SIZE = 10

    def __repr__(self, memo=None):
        return "float80"


class Float128(Float):
    SIZE = 16

    def __repr__(self, memo=None):
        return "float128"


class Pointer(TypeConstant):
    def __init__(self, basetype: TypeConstant | None, name: str | None = None):
        super().__init__(name=name)
        self.basetype: TypeConstant | None = basetype

    def __eq__(self, other):
        return type(self) is type(other) and self.basetype == other.basetype

    def _hash(self, visited: set[int]):
        if self.basetype is None:
            return self.TYPE_HASH
        return hash((self.TYPE_HASH, self.basetype._hash(visited)))

    def new(self, basetype, name: str | None = None):
        return self.__class__(basetype, name=name)

    def __hash__(self):
        return self._hash(_HashMemo())

    def replace(self, mapping: dict[int, TypeConstant], memo: set | None = None) -> TypeConstant:
        if id(self) in mapping:
            return mapping[id(self)]
        if memo is None:
            memo = set()
        else:
            if id(self) in memo:
                return self
        memo.add(id(self))
        new_basetype = self.basetype.replace(mapping, memo=memo) if self.basetype else None
        if new_basetype is self.basetype:
            return self
        return self.new(new_basetype, name=self.name)


class Pointer16(Pointer, Int16):
    """
    16-bit pointers.
    """

    def __init__(self, basetype=None, name: str | None = None):
        Pointer.__init__(self, basetype, name=name)
        Int16.__init__(self, name=name)

    @memoize
    def __repr__(self, memo=None):
        bt = self.basetype.__repr__(memo=memo) if isinstance(self.basetype, TypeConstant) else repr(self.basetype)
        name_str = f"{self.name}#" if self.name else ""
        return f"{name_str}ptr16({bt})"


class Pointer24(Pointer, Int24):
    """
    24-bit pointers.
    """

    def __init__(self, basetype=None, name: str | None = None):
        Pointer.__init__(self, basetype, name=name)
        Int24.__init__(self, name=name)

    @memoize
    def __repr__(self, memo=None):
        bt = self.basetype.__repr__(memo=memo) if isinstance(self.basetype, TypeConstant) else repr(self.basetype)
        name_str = f"{self.name}#" if self.name else ""
        return f"{name_str}ptr24({bt})"


class Pointer32(Pointer, Int32):
    """
    32-bit pointers.
    """

    def __init__(self, basetype=None, name: str | None = None):
        Pointer.__init__(self, basetype, name=name)
        Int32.__init__(self, name=name)

    @memoize
    def __repr__(self, memo=None):
        bt = self.basetype.__repr__(memo=memo) if isinstance(self.basetype, TypeConstant) else repr(self.basetype)
        name_str = f"{self.name}#" if self.name else ""
        return f"{name_str}ptr32({bt})"


class Pointer64(Pointer, Int64):
    """
    64-bit pointers.
    """

    def __init__(self, basetype=None, name: str | None = None):
        Pointer.__init__(self, basetype, name=name)
        Int64.__init__(self, name=name)

    @memoize
    def __repr__(self, memo=None):
        bt = self.basetype.__repr__(memo=memo) if isinstance(self.basetype, TypeConstant) else repr(self.basetype)
        name_str = f"{self.name}#" if self.name else ""
        return f"{name_str}ptr64({bt})"


class Array(TypeConstant):
    def __init__(self, element=None, count=None, name: str | None = None):
        super().__init__(name=name)
        self.element: TypeConstant | None = element
        self.count: int | None = count

    @property
    def size(self) -> int:
        if not self.count or not self.element:
            return 0
        return self.element.size * self.count

    @memoize
    def __repr__(self, memo=None):
        elem = self.element.__repr__(memo=memo) if isinstance(self.element, TypeConstant) else repr(self.element)
        if self.count is None:
            return f"{elem}[?]"
        return f"{elem}[{self.count}]"

    def __eq__(self, other):
        return type(other) is type(self) and self.element == other.element and self.count == other.count

    def _hash(self, visited: set[int]):
        if id(self) in visited:
            return 0
        visited.add(id(self))
        elem_hash = self.element._hash(visited) if self.element is not None else None
        return hash((self.TYPE_HASH, elem_hash, self.count))

    def __hash__(self):
        return self._hash(_HashMemo())

    def replace(self, mapping: dict[int, TypeConstant], memo: set | None = None) -> TypeConstant:
        if id(self) in mapping:
            return mapping[id(self)]
        if memo is None:
            memo = {id(self)}
        new_element = self.element.replace(mapping, memo=memo) if self.element else None
        if new_element is self.element:
            return self
        return Array(new_element, self.count, name=self.name)


_STRUCT_ID = itertools.count()


class Struct(TypeConstant):
    def __init__(
        self,
        fields=None,
        name=None,
        field_names=None,
        is_cppclass: bool = False,
        idx: int = -1,
        size: int | None = None,
    ):
        super().__init__(name=name)
        self._cached_hash: int | None = None
        self._fields: dict[int, TypeConstant] = {} if fields is None else fields  # offset to type
        self.field_names = field_names
        self.is_cppclass = is_cppclass
        self.idx = idx if idx != -1 else next(_STRUCT_ID)
        # a pinned size (bytes) for structs whose fields are not spelled out (opaque known types)
        self._size = size

    @property
    def fields(self) -> dict[int, TypeConstant]:
        return self._fields

    @fields.setter
    def fields(self, v: dict[int, TypeConstant]) -> None:
        # the hash covers the whole reachable structure; a struct whose fields are replaced must be re-hashed.
        # mutating the dict in place bypasses this, so callers replace the dict instead (see _convert_arrays)
        self._fields = v
        self._cached_hash = None

    def _hash(self, visited: set[int]):
        if id(self) in visited:
            results = visited.results if isinstance(visited, _HashMemo) else None
            return results.get(id(self), 0) if results is not None else 0
        visited.add(id(self))
        if len(visited) > 128:
            # a chain of distinct structs this deep is pathological (recursive types rebuilt during solving);
            # the identity part of the hash is enough to stay consistent with __eq__
            return hash((self.TYPE_HASH, self.idx))
        h = hash((self.TYPE_HASH, self.idx, self._hash_fields(visited)))
        results = visited.results if isinstance(visited, _HashMemo) else None
        if results is not None:
            results[id(self)] = h
        return h

    def _hash_fields(self, visited: set[int]):
        keys = sorted(self.fields.keys())
        tpl = tuple((k, self.fields[k]._hash(visited) if self.fields[k] is not None else None) for k in keys)
        return hash(tpl)

    @property
    def size(self) -> int:
        if self._size is not None:
            return self._size
        if not self.fields:
            return 0
        max_field_off = max(self.fields.keys())
        return max_field_off + (
            self.fields[max_field_off].size if not isinstance(self.fields[max_field_off], BottomType) else 1
        )

    @memoize
    def __repr__(self, memo=None):
        prefix = "CppClass" if self.is_cppclass else "struct"
        prefix += f"#{self.idx}"
        if self.name:
            prefix = f"{prefix} {self.name}"
            if memo is not None and len(memo) > 1:
                # a named struct nested in another type constant is identified by its name; its fields belong to
                # its own definition
                return prefix
        return (
            prefix
            + "{"
            + ", ".join(f"{k}:{v.__repr__(memo=memo) if v is not None else 'None'}" for k, v in self.fields.items())
            + "}"
        )

    def __eq__(self, other):
        # Different struct IDs cannot compare equal. Avoid hashing either reachable graph in this case.
        return self is other or (type(other) is type(self) and self.idx == other.idx and hash(self) == hash(other))

    def __hash__(self):
        # cached per object: the walk over the reachable structure is O(graph) and every comparison needs it. only
        # the top-level value is cached; nested values (_hash with a path) stay path-dependent for recursive types
        if self._cached_hash is None:
            self._cached_hash = self._hash(_HashMemo())
        return self._cached_hash


class EnumVariant:
    def __init__(self, name, fields, discriminant, discriminant_size, size):
        self.name = name
        self.fields: list[tuple[TypeConstant, str | None]] = fields
        self.discriminant = discriminant
        self.discriminant_size = discriminant_size
        self.size = size

    def __eq__(self, other):
        return (
            type(self) is type(other)
            and self.name == other.name
            and self.fields == other.fields
            and self.discriminant == other.discriminant
            and self.discriminant_size == other.discriminant
            and self.size == other.size
        )

    def __hash__(self):
        return hash(
            (type_tag(type(self)), self.name, tuple(self.fields), self.discriminant, self.discriminant_size, self.size)
        )


class RustEnum(TypeConstant):
    def __init__(self, name=None, variants=None):
        super().__init__(name)
        self.variants = variants if variants is not None else []

    def _hash(self, visited: set[int]):
        if id(self) in visited:
            return 0
        visited.add(id(self))
        return hash((self.TYPE_HASH, self._hash_fields(visited)))

    def _hash_fields(self, visited: set[int]):  # pylint:disable=unused-argument
        tpl = tuple(hash(variant) for variant in self.variants)
        return hash(tpl)

    def get_variant(self, name) -> EnumVariant | None:
        for variant in self.variants:
            if name == variant.name:
                return variant
        return None

    @property
    def size(self) -> int:
        return max(variant.size for variant in self.variants)

    @memoize
    def __repr__(self, memo=None):
        prefix = "enum"
        if self.name:
            prefix = f"{prefix} {self.name}"
        return prefix + "{" + ", ".join(variant.name for variant in self.variants) + "}"

    def __eq__(self, other):
        return type(other) is type(self) and hash(self) == hash(other)

    def __hash__(self):
        return self._hash(_HashMemo())

    def replace(self, mapping: dict[int, TypeConstant], memo: set | None = None) -> TypeConstant:
        if id(self) in mapping:
            return mapping[id(self)]
        if memo is None:
            memo = set()
        else:
            if id(self) in memo:
                return self
        memo.add(id(self))
        return self


_ENUM_ID = itertools.count()


class Enum(TypeConstant):
    """
    Enum type constant for type inference.

    :ivar members:      Mapping of enum member names to their integer values
    :ivar base_type:    The underlying type constant (defaults to Int32)
    :ivar idx:          Unique identifier for this enum
    """

    def __init__(
        self,
        members: dict[str, int] | None = None,
        base_type: TypeConstant | None = None,
        name: str | None = None,
        idx: int = -1,
    ):
        super().__init__(name=name)
        self.members: dict[str, int] = members if members is not None else {}
        self.base_type = base_type
        self.idx = idx if idx != -1 else next(_ENUM_ID)
        self._cached_hash = hash((self.TYPE_HASH, self.idx, tuple(sorted(self.members.items()))))

    @property
    def size(self) -> int:
        """Return the size of the enum in bytes."""
        if self.base_type is not None:
            return self.base_type.size
        return 4  # Default to 32-bit int size

    @memoize
    def __repr__(self, memo=None):
        members_str = ", ".join(f"{k}={v}" for k, v in self.members.items())
        name_str = f" {self.name}" if self.name else ""
        return f"enum#{self.idx}{name_str}{{{members_str}}}"

    def __eq__(self, other):
        return type(other) is type(self) and self.idx == other.idx and self.members == other.members

    def _hash(self, visited: set[int]):
        if id(self) in visited:
            return 0
        visited.add(id(self))
        return self._cached_hash

    def __hash__(self):
        return self._cached_hash

    def replace(
        self,
        mapping: dict[int, TypeConstant],
        memo: set | None = None,
    ) -> TypeConstant:
        if id(self) in mapping:
            return mapping[id(self)]
        # Enums don't contain nested types that need recursive replacement
        return self


class Function(TypeConstant):
    def __init__(self, params: list, outputs: list, name: str | None = None):
        super().__init__(name=name)
        self.params = params
        self.outputs = outputs

    @memoize
    def __repr__(self, memo=None):
        param_str = ", ".join(repr(param) for param in self.params)
        outputs_str = ", ".join(repr(output) for output in self.outputs)
        return f"func({param_str}) -> {outputs_str}"

    def __eq__(self, other):
        if not isinstance(other, Function):
            return False
        return self.params == other.params and self.outputs == other.outputs

    def _hash(self, visited: set[int]):
        if id(self) in visited:
            return 0
        visited.add(id(self))

        params_hash = tuple(param._hash(visited) for param in self.params)
        outputs_hash = tuple(out._hash(visited) for out in self.outputs)
        return hash((self.TYPE_HASH, params_hash, outputs_hash))

    def __hash__(self):
        return self._hash(_HashMemo())

    def replace(self, mapping: dict[int, TypeConstant], memo: set | None = None) -> TypeConstant:
        if id(self) in mapping:
            return mapping[id(self)]
        if memo is None:
            memo = set()
        else:
            if id(self) in memo:
                return self
        memo.add(id(self))
        new_params = []
        new_outputs = []
        changed = False
        for param in self.params:
            new_param = param.replace(mapping, memo=memo)
            new_params.append(new_param)
            if new_param is not param:
                changed = True
        for output in self.outputs:
            new_output = output.replace(mapping, memo=memo)
            new_outputs.append(new_output)
            if new_output is not output:
                changed = True
        if not changed:
            return self
        return Function(new_params, new_outputs, name=self.name)


class TypeVariableReference(TypeConstant):
    def __init__(self, typevar, name: str | None = None):
        super().__init__(name=name)
        self.typevar = typevar

    def __repr__(self, memo=None):
        return f"ref({self.typevar})"

    def __eq__(self, other):
        return type(other) is type(self) and self.typevar == other.typevar

    def __hash__(self):
        return hash((self.TYPE_HASH, self.typevar))


#
# Methods
#


def int_type(bits: int) -> Int:
    mapping = {
        1: Int1,
        8: Int8,
        16: Int16,
        24: Int24,
        32: Int32,
        64: Int64,
        128: Int128,
        256: Int256,
        512: Int512,
    }
    return mapping[bits]() if bits in mapping else IntVar(bits)


def pointer_type(bits: int) -> type[Pointer16 | Pointer24 | Pointer32 | Pointer64]:
    mapping = {16: Pointer16, 24: Pointer24, 32: Pointer32, 64: Pointer64}
    if bits not in mapping:
        raise NotImplementedError(f"No pointer type constant for a {bits}-bit address")
    return mapping[bits]


def signed_int_type(bits: int) -> Int:
    mapping = {8: SInt8, 16: SInt16, 24: SInt24, 32: SInt32, 64: SInt64}
    return mapping[bits]() if bits in mapping else int_type(bits)


def unsigned_int_type(bits: int) -> Int:
    mapping = {8: UInt8, 16: UInt16, 24: UInt24, 32: UInt32, 64: UInt64}
    return mapping[bits]() if bits in mapping else int_type(bits)


def float_type(bits: int) -> Float | None:
    if bits == 32:
        return Float32()
    if bits == 64:
        return Float64()
    if bits == 80:
        return Float80()
    if bits == 128:
        return Float128()
    return None
