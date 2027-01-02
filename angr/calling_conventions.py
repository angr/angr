# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

import contextlib
import logging
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Self, cast

import archinfo
from archinfo import RegisterName

import angr
from angr import claripy

from .errors import AngrTypeError
from .rust.sim_type import RustSimEnum
from .sim_type import (
    NamedTypeMixin,
    SimCppClass,
    SimStruct,
    SimStructValue,
    SimType,
    SimTypeArray,
    SimTypeBitfield,
    SimTypeBool,
    SimTypeBottom,
    SimTypeChar,
    SimTypeDouble,
    SimTypeEnum,
    SimTypeFixedSizeArray,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongDouble,
    SimTypeNum,
    SimTypePointer,
    SimTypeRef,
    SimTypeReference,
    SimTypeReg,
    SimTypeString,
    SimUnion,
    TypeRef,
    parse_signature,
)
from .state_plugins.sim_action_object import SimActionObject

if TYPE_CHECKING:
    from angr.knowledge_plugins.functions import Function


l = logging.getLogger(name=__name__)


class PointerWrapper:
    def __init__(self, value, buffer=False):
        self.value = value
        self.buffer = buffer


class AllocHelper:
    def __init__(self, ptrsize):
        self.base = claripy.BVS("alloc_base", ptrsize)
        self.ptr = self.base
        self.stores = {}
        self.store_asts = {}

    def alloc(self, size):
        out = self.ptr
        self.ptr += size
        return out

    def dump(self, val, state, loc=None):
        if loc is None:
            loc = self.stack_loc(val, state.arch)
        self.stores[self.ptr] = (val, loc)
        return self.alloc(self.calc_size(val, state.arch))

    def translate(self, val, base):
        if type(val) is SimStructValue:
            return SimStructValue(
                val.struct, {field: self.translate(subval, base) for field, subval in val._values.items()}
            )
        if isinstance(val, claripy.ast.Bits):
            return claripy.replace(val, self.base, base)
        if type(val) is list:
            return [self.translate(subval, base) for subval in val]
        raise TypeError(type(val))

    def apply(self, state, base):
        for ptr, (val, loc) in self.stores.items():
            translated_val = self.translate(val, base)
            translated_ptr = self.translate(ptr, base)
            loc.set_value(state, translated_val, stack_base=translated_ptr)

    def size(self):
        val = self.translate(self.ptr, claripy.BVV(0, len(self.ptr)))
        assert isinstance(val, claripy.ast.Base) and val.op == "BVV"
        assert isinstance(val.args[0], int)
        return abs(val.args[0])

    @classmethod
    def calc_size(cls, val, arch):
        if type(val) is SimStructValue:
            return val.struct.size // arch.byte_width
        if isinstance(val, claripy.ast.Bits):
            return len(val) // arch.byte_width
        if type(val) is list:
            # TODO real strides
            if len(val) == 0:
                return 0
            return cls.calc_size(val[0], arch) * len(val)
        raise TypeError(type(val))

    @classmethod
    def stack_loc(cls, val, arch, offset=0):
        if isinstance(val, claripy.ast.Bits):
            return SimStackArg(offset, len(val) // arch.byte_width)
        if type(val) is list:
            # TODO real strides
            if len(val) == 0:
                return SimArrayArg([])
            stride = cls.calc_size(val[0], arch)
            return SimArrayArg([cls.stack_loc(subval, arch, offset + i * stride) for i, subval in enumerate(val)])
        if type(val) is SimStructValue:
            return SimStructArg(
                val.struct,
                {
                    field: cls.stack_loc(subval, arch, offset + val.struct.offsets[field])
                    for field, subval in val._values.items()
                },
            )
        raise TypeError(type(val))


def opaque_cpp_class(ty: SimType) -> bool:
    """Whether ``ty`` is a C++ class whose definition angr never saw.

    ``sim_type`` builds one of these from a demangled name it cannot resolve: no members, and a
    size forced to one word. There is no layout to lay out.
    """
    return isinstance(ty, SimCppClass) and not ty.fields and bool(ty.size)


class _LayoutOverflow(Exception):
    """The type's layout runs past the locations reserved for it."""


def refine_locs_with_struct_type(
    arch: archinfo.Arch,
    locs: list,
    arg_type: SimType,
    offset: int = 0,
    treat_bot_as_int=True,
    treat_unsupported_as_int=True,
):
    # CONTRACT FOR USING THIS METHOD: locs must be a list of locs which are all wordsize, in address order: the
    # first one holds the bytes of arg_type that start at offset 0
    # ADDITIONAL NUANCE: this will not respect the need for big-endian integers to be stored at the end of words.
    # that's why this is named with_struct_type, because it will blindly trust the offsets given to it.
    try:
        return _refine_locs_with_struct_type(arch, locs, arg_type, offset, treat_bot_as_int, treat_unsupported_as_int)
    except _LayoutOverflow:
        # the fields of arg_type (a struct whose declared size disagrees with its field layout, or a type wider
        # than the words the convention reserved) run past locs; the unrefined locations are still right
        if len(locs) == 1:
            return locs[0]
        return SimComboArg(_least_significant_first(arch, list(locs)))


def _least_significant_first(arch: archinfo.Arch, pieces: list) -> list:
    """Order the pieces of one value, given in address order, the way SimComboArg takes them.

    SimComboArg takes its locations least-significant first. On a big-endian target the most significant
    bytes are at the lowest address, which is where the first piece is, so the order is reversed. A
    floating-point value is no different: a double that big-endian MIPS or ARM passes in two integer
    registers has its high word in the lower-numbered one, as a long long does.
    """
    return pieces[::-1] if arch.memory_endness == archinfo.Endness.BE else pieces


def _refine_locs_with_struct_type(
    arch: archinfo.Arch,
    locs: list,
    arg_type: SimType,
    offset: int,
    treat_bot_as_int: bool,
    treat_unsupported_as_int: bool,
):
    if treat_bot_as_int and isinstance(arg_type, SimTypeBottom):
        arg_type = SimTypeInt(label=arg_type.label).with_arch(arch)

    if isinstance(arg_type, (SimTypeReg, SimTypeNum, SimTypeFloat)):
        assert arg_type.size is not None
        seen_bytes = 0
        pieces = []
        while seen_bytes < arg_type.size // arch.byte_width:
            start_offset = offset + seen_bytes
            chunk = start_offset // arch.bytes
            chunk_offset = start_offset % arch.bytes
            chunk_remaining = arch.bytes - chunk_offset
            type_remaining = arg_type.size // arch.byte_width - seen_bytes
            use_bytes = min(chunk_remaining, type_remaining)
            if chunk >= len(locs):
                raise _LayoutOverflow
            pieces.append(locs[chunk].refine(size=use_bytes, offset=chunk_offset))
            seen_bytes += use_bytes
        if len(pieces) == 1:
            piece = pieces[0]
        elif (
            len(pieces) > 1
            and type(pieces[0]) is SimRegArg
            and all(
                type(p) is SimRegArg and p.reg_name == q.reg_name and p.reg_offset == q.reg_offset + q.size
                for q, p in zip(pieces, pieces[1:])
            )
        ):
            # consecutive words of one register, such as an SSEUP eightbyte after its SSE eightbyte, are one location
            piece = SimRegArg(pieces[0].reg_name, seen_bytes, pieces[0].reg_offset)
        else:
            # pieces are in address order
            piece = SimComboArg(_least_significant_first(arch, pieces))
        if isinstance(arg_type, SimTypeFloat):
            piece.is_fp = True
        return piece
    if isinstance(arg_type, SimTypeFixedSizeArray):
        if arg_type.elem_type.size is None or arg_type.length is None:
            # an array with no length, such as a flexible array member, or of elements with no size has no layout
            raise AngrTypeError(f"I don't know how to lay out a {arg_type}: it has no length or its elements no size")
        # TODO explicit stride
        locs_list = [
            _refine_locs_with_struct_type(
                arch,
                locs,
                arg_type.elem_type,
                offset + i * arg_type.elem_type.size // arch.byte_width,
                treat_bot_as_int,
                treat_unsupported_as_int,
            )
            for i in range(arg_type.length)
        ]
        return SimArrayArg(locs_list)
    # An opaque class has a size and no members: nothing to lay out field by field, so leave it to the
    # integer case below, which is how SimCCSystemVAMD64._classify already classifies it.
    if isinstance(arg_type, SimStruct) and (arg_type.fields or not arg_type.size):
        offsets = arg_type.offsets
        locs_dict = {}
        for field, field_ty in arg_type.fields.items():
            if field not in offsets:
                # SimStruct.offsets leaves out a member with no size (SimTypeBottom, an unresolved SimTypeRef).
                # Checked member by member, so a member before it that runs past locs still ends in the
                # fallback of refine_locs_with_struct_type.
                raise AngrTypeError(f"I don't know how to lay out a {arg_type}: no size for {field}")
            locs_dict[field] = _refine_locs_with_struct_type(
                arch, locs, field_ty, offset + offsets[field], treat_bot_as_int, treat_unsupported_as_int
            )
        return SimStructArg(arg_type, locs_dict)
    if isinstance(arg_type, SimUnion):
        # Treat a SimUnion as functionality equivalent to its longest member
        for member in arg_type.members.values():
            if member.size == arg_type.size:
                return _refine_locs_with_struct_type(
                    arch, locs, member, offset, treat_bot_as_int, treat_unsupported_as_int
                )

    # for all other types, we basically treat them as integers until someone implements proper layouting logic
    if treat_unsupported_as_int:
        arg_type = SimTypeInt().with_arch(arch)
        return _refine_locs_with_struct_type(arch, locs, arg_type, offset, treat_bot_as_int, treat_unsupported_as_int)

    raise TypeError(f"I don't know how to lay out a {arg_type}")


class SerializableIterator:
    def __iter__(self):
        return self

    def __next__(self):
        raise NotImplementedError

    def getstate(self):
        raise NotImplementedError

    def setstate(self, state):
        raise NotImplementedError


class SerializableListIterator(SerializableIterator):
    def __init__(self, lst):
        self._lst = lst
        self._index = 0

    def __next__(self):
        if self._index >= len(self._lst):
            raise StopIteration
        result = self._lst[self._index]
        self._index += 1
        return result

    def getstate(self):
        return self._index

    def setstate(self, state):
        self._index = state


class SerializableCounter(SerializableIterator):
    def __init__(self, start, stride, mapping=lambda x: x):
        self._next = start
        self._stride = stride
        self._mapping = mapping

    def __next__(self):
        result = self._mapping(self._next)
        self._next += self._stride
        return result

    def getstate(self):
        return self._next

    def setstate(self, state):
        self._next = state


class SimFunctionArgument:
    """
    Represent a generic function argument.

    :ivar int size:    The size of the argument, in number of bytes.
    :ivar bool is_fp:  Whether loads from this location should return a floating point bitvector
    """

    def __init__(self, size: int, is_fp: bool = False):
        self.size = size
        self.is_fp = is_fp

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(("function_argument", self.size))

    def check_value_set(self, value, arch):
        if not isinstance(value, claripy.ast.Base) and self.size is None:
            raise TypeError("Only claripy objects may be stored through SimFunctionArgument when size is not provided")
        if self.size is not None and isinstance(value, claripy.ast.Base) and self.size * arch.byte_width < value.length:
            raise TypeError(f"{value} doesn't fit in an argument of size {self.size}")
        if isinstance(value, int):
            value = claripy.BVV(value, self.size * arch.byte_width)
        if isinstance(value, float):
            if self.size not in (4, 8):
                raise ValueError(f"What do I do with a float {self.size} bytes long")
            value = claripy.FPV(value, claripy.FSORT_FLOAT if self.size == 4 else claripy.FSORT_DOUBLE)
        return value.raw_to_bv()  # type: ignore

    def check_value_get(self, value):
        if self.is_fp:
            return value.raw_to_fp()
        return value

    def set_value(self, state, value, **kwargs):
        raise NotImplementedError

    def get_value(self, state, **kwargs):
        raise NotImplementedError

    def refine(self, size, arch=None, offset=None, is_fp=None):
        raise NotImplementedError

    def get_footprint(self) -> Iterable[SimRegArg | SimStackArg]:
        """
        Return a list of SimRegArg and SimStackArgs that are the base components used for this location
        """
        raise NotImplementedError


class SimRegArg(SimFunctionArgument):
    """
    Represents a function argument that has been passed in a register.

    :ivar string reg_name:    The name of the represented register.
    :ivar int size:           The size of the data to store, in number of bytes.
    :ivar reg_offset:         The offset into the register to start storing data.
    :ivar clear_entire_reg:   Whether a store to this register should zero the unused parts of the register.
    :ivar bool is_fp:  Whether loads from this location should return a floating point bitvector
    """

    def __init__(self, reg_name: RegisterName, size: int, reg_offset=0, is_fp=False, clear_entire_reg=False):
        super().__init__(size, is_fp)
        self.reg_name = reg_name
        self.reg_offset = reg_offset
        self.clear_entire_reg = clear_entire_reg

    def get_footprint(self):
        return {self}

    def __repr__(self):
        return f"<{self.reg_name}>"

    def __eq__(self, other):
        return (
            type(other) is SimRegArg
            and self.reg_name == other.reg_name
            and self.reg_offset == other.reg_offset
            and self.size == other.size
        )

    def __hash__(self):
        return hash((self.size, self.reg_name, self.reg_offset))

    def check_offset(self, arch) -> int:
        return arch.registers[self.reg_name][0] + self.reg_offset

    def set_value(self, state, value, **kwargs):  # pylint: disable=unused-argument,arguments-differ
        value = self.check_value_set(value, state.arch)
        offset = self.check_offset(state.arch)
        if self.clear_entire_reg:
            state.registers.store(self.reg_name, 0)
        state.registers.store(offset, value, size=self.size)

    def get_value(self, state, **kwargs):  # pylint: disable=unused-argument,arguments-differ
        offset = self.check_offset(state.arch)
        return self.check_value_get(state.registers.load(offset, size=self.size))

    def refine(self, size, arch=None, offset=None, is_fp=None):
        passed_offset_none = offset is None
        if offset is None:
            if arch is None:
                raise ValueError("Need to specify either offset or arch in order to refine a register argument")
            offset = 0 if arch.register_endness == "Iend_LE" else self.size - size
        if is_fp is None:
            is_fp = self.is_fp
        return SimRegArg(self.reg_name, size, self.reg_offset + offset, is_fp, clear_entire_reg=passed_offset_none)

    def sse_extend(self, size: int) -> SimRegArg:
        """
        The ``size``-byte word of this register that begins ``size`` bytes past the start of this location, which is
        where an SSEUP eightbyte goes. The caller passes the word size because this location may be wider than one
        word, as ``SimCCSystemVAMD64.FP_RETURN_VAL`` is.
        """
        return SimRegArg(self.reg_name, size, self.reg_offset + size, is_fp=self.is_fp)


class SimStackArg(SimFunctionArgument):
    """
    Represents a function argument that has been passed on the stack.

    :var int stack_offset:    The position of the argument relative to the stack pointer after the function prelude.
    :ivar int size:           The size of the argument, in number of bytes.
    :ivar bool is_fp:  Whether loads from this location should return a floating point bitvector
    """

    def __init__(self, stack_offset: int, size: int, is_fp: bool = False):
        SimFunctionArgument.__init__(self, size, is_fp)
        self.stack_offset: int = stack_offset

    def get_footprint(self):
        return {self}

    def __repr__(self):
        return f"[{self.stack_offset:#x}]"

    def __eq__(self, other):
        return type(other) is SimStackArg and self.stack_offset == other.stack_offset

    def __hash__(self):
        return hash((self.size, self.stack_offset))

    def set_value(self, state, value, stack_base=None, **kwargs):  # pylint: disable=arguments-differ
        value = self.check_value_set(value, state.arch)
        if stack_base is None:
            stack_base = state.regs.sp
        state.memory.store(stack_base + self.stack_offset, value, endness=state.arch.memory_endness)

    def get_value(self, state, stack_base=None, **kwargs):  # pylint: disable=arguments-differ
        if stack_base is None:
            stack_base = state.regs.sp
        value = state.memory.load(stack_base + self.stack_offset, endness=state.arch.memory_endness, size=self.size)
        return self.check_value_get(value)

    def refine(self, size, arch=None, offset=None, is_fp=None):
        if offset is None:
            if arch is None:
                raise ValueError("Need to specify either offset or arch in order to refine a stack argument")
            offset = 0 if arch.register_endness == "Iend_LE" else self.size - size
        if is_fp is None:
            is_fp = self.is_fp
        return SimStackArg(self.stack_offset + offset, size, is_fp)


class SimComboArg[T: SimFunctionArgument](SimFunctionArgument):
    """
    An argument which spans multiple storage locations. Locations should be given least-significant first.
    """

    def __init__(self, locations: list[T], is_fp=False):
        super().__init__(sum(x.size for x in locations), is_fp=is_fp)
        self.locations = locations

    def get_footprint(self):
        return {y for x in self.locations for y in x.get_footprint()}

    def __repr__(self):
        return f"SimComboArg({self.locations!r})"

    def __eq__(self, other):
        return type(other) is SimComboArg and all(a == b for a, b in zip(self.locations, other.locations))

    def set_value(self, state, value, **kwargs):  # pylint:disable=arguments-differ
        value = self.check_value_set(value, state.arch)
        cur = 0
        for loc in self.locations:
            size_bits = loc.size * state.arch.byte_width
            loc.set_value(state, value[cur + size_bits - 1 : cur], **kwargs)
            cur += size_bits

    def get_value(self, state, **kwargs):  # pylint:disable=arguments-differ
        vals = []
        for loc in reversed(self.locations):
            vals.append(loc.get_value(state, **kwargs))
        return self.check_value_get(claripy.Concat(*vals))


class SimStructArg(SimFunctionArgument):
    """
    An argument which de/serializes a struct from a list of storage locations

    :ivar struct:   The simtype describing the structure
    :ivar locs:     The storage locations to use
    """

    def __init__(self, struct: SimStruct, locs: dict[str, SimFunctionArgument]):
        super().__init__(sum(loc.size for loc in locs.values()))
        self.struct = struct
        self.locs = locs

    def get_footprint(self):
        regs: defaultdict[str, set[SimRegArg]] = defaultdict(set)
        others: set[SimRegArg | SimStackArg] = set()
        for loc in self.locs.values():
            for footloc in loc.get_footprint():
                if isinstance(footloc, SimRegArg):
                    regs[footloc.reg_name].add(footloc)
                else:
                    others.add(footloc)

        for reg, locset in regs.items():
            min_offset = min(loc.reg_offset for loc in locset)
            max_offset = max(loc.reg_offset + loc.size for loc in locset)
            others.add(SimRegArg(reg, max_offset - min_offset, min_offset))

        return others

    def get_single_footprint(self) -> SimStackArg | SimRegArg | SimComboArg:
        if self.struct._arch is None:
            raise TypeError("Can't tell the size of a struct without an arch")
        stack_min = None
        stack_max = None
        regs = []
        for field in self.struct.fields:
            loc = self.locs[field]
            if isinstance(loc, SimStackArg):
                if stack_min is None or stack_max is None:
                    stack_min = loc.stack_offset
                    stack_max = loc.stack_offset
                else:
                    # sanity check that arguments are laid out in order...
                    assert loc.stack_offset >= stack_max
                    stack_max = loc.stack_offset + loc.size
            elif isinstance(loc, SimRegArg):
                regs.append(loc)
            else:
                assert False, "Why would a struct have layout elements other than stack and reg?"

        # things to consider...
        # what happens if we return the concat of two registers but there's slack space missing?
        # an example of this would be big-endian struct { long a; int b; }
        # do any CCs do this??
        # for now assume no

        if stack_min is not None:
            if regs:
                assert False, (
                    "Unknown CC argument passing structure - why are we passing both regs and stack at the same time?"
                )
            return SimStackArg(stack_min, self.struct.size // self.struct._arch.byte_width)
        if not regs:
            assert False, "huh??????"
        if len(regs) == 1:
            return regs[0]
        return SimComboArg(regs)

    def get_value(self, state, **kwargs):
        return SimStructValue(
            self.struct, {field: getter.get_value(state, **kwargs) for field, getter in self.locs.items()}
        )

    def set_value(self, state, value, **kwargs):
        for field, setter in self.locs.items():
            setter.set_value(state, value[field], **kwargs)


class SimArrayArg(SimFunctionArgument):
    def __init__(self, locs):
        super().__init__(sum(loc.size for loc in locs))
        self.locs = locs

    def get_footprint(self):
        return {y for x in self.locs for y in x.get_footprint()}

    def get_value(self, state, **kwargs):
        return [getter.get_value(state, **kwargs) for getter in self.locs]

    def set_value(self, state, value, **kwargs):
        if len(value) != len(self.locs):
            raise TypeError(f"Expected {len(self.locs)} elements, got {len(value)}")
        for subvalue, setter in zip(value, self.locs):
            setter.set_value(state, subvalue, **kwargs)


class SimReferenceArgument(SimFunctionArgument):
    """
    A function argument which is passed by reference.

    :ivar ptr_loc:      The location the reference's pointer is stored
    :ivar main_loc:     A SimStackArgument describing how to load the argument's value as if it were stored at offset
                        zero on the stack. It will be passed ``stack_base=ptr_loc.get_value(state)``
    """

    def __init__(self, ptr_loc: SimFunctionArgument, main_loc: SimFunctionArgument):
        super().__init__(ptr_loc.size)  # ???
        self.ptr_loc = ptr_loc
        self.main_loc = main_loc

    def get_footprint(self):
        # only the pointer occupies an argument location; the referenced copy lives in the caller's frame
        return self.ptr_loc.get_footprint()

    def get_value(self, state, **kwargs):
        ptr_val = self.ptr_loc.get_value(state, **kwargs)
        return self.main_loc.get_value(state, stack_base=ptr_val, **kwargs)

    def set_value(self, state, value, **kwargs):
        ptr_val = self.ptr_loc.get_value(state, **kwargs)
        self.main_loc.set_value(state, value, stack_base=ptr_val, **kwargs)


class ArgSession:
    """
    A class to keep track of the state accumulated in laying parameters out into memory
    """

    __slots__ = (
        "both_iter",
        "cc",
        "fp_iter",
        "int_iter",
    )

    def __init__(self, cc):
        self.cc = cc
        self.fp_iter = cc.fp_args
        self.int_iter = cc.int_args
        self.both_iter = cc.memory_args

    def getstate(self):
        return (self.fp_iter.getstate(), self.int_iter.getstate(), self.both_iter.getstate())

    def setstate(self, state):
        fp, int_, both = state
        self.fp_iter.setstate(fp)
        self.int_iter.setstate(int_)
        self.both_iter.setstate(both)


class UsercallArgSession:
    """
    An argsession for use with SimCCUsercall
    """

    __slots__ = (
        "cc",
        "real_args",
    )

    def __init__(self, cc):
        self.cc = cc
        self.real_args = SerializableListIterator(self.cc.args)

    def getstate(self):
        return self.real_args.getstate()

    def setstate(self, state):
        self.real_args.setstate(state)


# (SimCC class, arch) -> argument register offsets; computed once since the callers ask per register
_ARG_REG_OFFSETS_CACHE: dict[tuple, frozenset[int]] = {}


@dataclass(frozen=True, slots=True)
class SimCCReturnFacts:
    """
    Facts about the return sites of a function.
    """

    #: bytes of the return value in RETURN_VAL (plus OVERFLOW_RETURN_VAL if available)
    size: int | None
    #: the argument register whose value is stored in RETURN_VAL at all return sites
    passthru_arg: str | None = None
    #: whether OVERFLOW_RETURN_VAL is updated on every path to every return site
    overflow_at_all_rets: bool = False


class SimCC:
    """
    A calling convention allows you to extract from a state the data passed from function to
    function by calls and returns. Most of the methods provided by SimCC that operate on a state
    assume that the program is just after a call but just before stack frame allocation, though
    this may be overridden with the `stack_base` parameter to each individual method.

    This is the base class for all calling conventions.
    """

    def __init__(self, arch: archinfo.Arch, x87_args: int = 0):
        """
        :param arch:        The Archinfo arch for this CC
        :param x87_args:    How many leading arguments are passed on the x87 stack (st(0), st(1), ...) and popped by
                            the callee, as by MSVC's _CI* and _ftol helpers.
        """
        self.arch = arch
        self.x87_args = x87_args

    #
    # Here are all the things a subclass needs to specify!
    #

    ARG_REGS: list[str] = []  # A list of all the registers used for integral args, in order (names or offsets)
    FP_ARG_REGS: list[str] = []  # A list of all the registers used for floating point args, in order
    x87_args: int = 0  # class default for instances unpickled from before the attribute existed
    # Whether calling-convention analysis may scan the whole function body (not just ret-block predecessors) for an
    # FP return value. Safe on x86/amd64 where FP registers are dedicated; false on arches (e.g. ARM VFP) where FP
    # registers are used for general computation and a function-wide scan yields false positives.
    FP_RET_WHOLE_FUNCTION_SCAN: bool = False
    STACKARG_SP_BUFF = 0  # The amount of stack space reserved between the saved return address
    # (if applicable) and the arguments. Probably zero.
    STACKARG_SP_DIFF = 0  # The amount of stack space reserved for the return address
    CALLER_SAVED_REGS: list[str] = []  # Caller-saved registers
    RETURN_ADDR: SimFunctionArgument | None = (
        None  # The location where the return address is stored, as a SimFunctionArgument
    )
    RETURN_VAL: SimFunctionArgument | None = (
        None  # The location where the return value is stored, as a SimFunctionArgument
    )
    OVERFLOW_RETURN_VAL: SimFunctionArgument | None = (
        None  # The second half of the location where a double-length return value is stored
    )
    FP_RETURN_VAL: SimFunctionArgument | None = (
        None  # The location where floating-point argument return values are stored
    )
    ARCH: type[archinfo.Arch] | None = (
        None  # The archinfo.Arch class for which this CC is most likely relevant, if related
    )
    # archinfo.Arch classes for which this CC is relevant, in addition to self.ARCH.
    # you should access cls.arches() to get a list of all arches for which this CC is relevant
    EXTRA_ARCHES: tuple[type[archinfo.Arch], ...] = ()
    CALLEE_CLEANUP = False  # Whether the callee has to deallocate the stack space for the arguments

    STACK_ALIGNMENT = 1  # the alignment requirement of the stack pointer at function start BEFORE call

    # The width in bytes of one argument slot. It can refer to an integer argument register or a stack argument slot.
    # None means using the architecture's word size.
    # Set ARG_SLOT_SIZE explicitly when the architecture's register width differs from its pointer width.
    # A good example is MIPS n32, which passes arguments in its 64-bit registers while its has 32-bit pointers.
    ARG_SLOT_SIZE: int | None = None

    # Filter candidate register arguments against this convention's own ARG_REGS/FP_ARG_REGS instead of
    # the platform-default register set. Set it on conventions that do not use the platform defaults.
    ARG_REG_SANITY_FILTER = False
    # Whether an undefined use of a caller-saved register rules this convention out. Turn it off for
    # conventions with pinned registers that are legitimately read before being written.
    STRICT_CALLER_SAVED_MATCH = True
    # Whether integer and FP argument registers share positional slots (Microsoft x64: the i-th argument goes to
    # ARG_REGS[i] or FP_ARG_REGS[i]) instead of being allocated from two independent register sequences.
    SHARED_ARG_SLOTS = False

    @classmethod
    def arg_reg_offsets(cls, arch: archinfo.Arch) -> frozenset[int]:
        """
        Every register file offset covered by this convention's argument registers.
        """
        key = (cls, type(arch), arch.name, arch.bits, arch.memory_endness)
        offsets = _ARG_REG_OFFSETS_CACHE.get(key)
        if offsets is None:
            regs = set()
            for reg_name in cls.ARG_REGS + cls.FP_ARG_REGS:
                if reg_name in arch.registers:
                    base, size = arch.registers[reg_name]
                    regs.update(range(base, base + size))
            offsets = _ARG_REG_OFFSETS_CACHE[key] = frozenset(regs)
        return offsets

    #
    # Here are several things you MAY want to override to change your cc's convention
    #

    @property
    def arg_slot_size(self) -> int:
        """
        The width in bytes of one argument slot. See ``ARG_SLOT_SIZE``.
        """
        return self.ARG_SLOT_SIZE if self.ARG_SLOT_SIZE is not None else self.arch.bytes

    @property
    def int_args(self):
        """
        Iterate through all the possible arg positions that can only be used to store integer or pointer values.

        Returns an iterator of SimFunctionArguments
        """
        if self.ARG_REGS is None:
            raise NotImplementedError
        return SerializableListIterator([SimRegArg(reg, self.arg_slot_size) for reg in self.ARG_REGS])

    @property
    def memory_args(self):
        """
        Iterate through all the possible arg positions that can be used to store any kind of argument.

        Returns an iterator of SimFunctionArguments
        """
        start = self.STACKARG_SP_BUFF + self.STACKARG_SP_DIFF
        slot = self.arg_slot_size
        return SerializableCounter(start, slot, lambda offset: SimStackArg(offset, slot))

    @property
    def fp_args(self):
        """
        Iterate through all the possible arg positions that can only be used to store floating point values.

        Returns an iterator of SimFunctionArguments
        """
        if self.FP_ARG_REGS is None:
            raise NotImplementedError
        return SerializableListIterator([SimRegArg(reg, self.arg_slot_size) for reg in self.FP_ARG_REGS])

    def is_fp_arg(self, arg):
        """
        This should take a SimFunctionArgument instance and return whether or not that argument is a floating-point
        argument.

        Returns True for MUST be a floating point arg,
                False for MUST NOT be a floating point arg,
                None for when it can be either.
        """
        if arg in self.int_args:
            return False
        if arg in self.fp_args or arg == self.FP_RETURN_VAL:
            return True
        return None

    ArgSession = ArgSession  # import this from global scope so SimCC subclasses can subclass it if they like

    def arg_session(self, ret_ty: SimType | None) -> ArgSession:
        """
        Return an arg session.

        A session provides the control interface necessary to describe how integral and floating-point arguments are
        laid out into memory. The default behavior is that there are a finite list of int-only and fp-only argument
        slots, and an infinite number of generic slots, and when an argument of a given type is requested, the most
        slot available is used. If you need different behavior, subclass ArgSession.

        You need to provide the return type of the function in order to kick off an arg layout session.
        """
        session = self.ArgSession(self)
        if ret_ty is not None and self.return_in_implicit_outparam(ret_ty):
            self.next_arg(session, SimTypePointer(SimTypeBottom()).with_arch(self.arch))
        return session

    def return_in_implicit_outparam(self, ty: SimType) -> bool:  # pylint:disable=unused-argument
        return False

    @classmethod
    def returns_hidden_result_pointer(  # pylint:disable=unused-argument
        cls, arch: archinfo.Arch, ret_facts: SimCCReturnFacts | None
    ) -> bool:
        """
        If the function returns a hidden result pointer according to `ret_facts`.
        """
        return False

    def stack_space(self, args):
        """
        :param args:        A list of SimFunctionArguments

        :returns:           The number of bytes that should be allocated on the stack to store all these args,
                            NOT INCLUDING the return address.
        """

        def stack_slots(arg):
            if isinstance(arg, SimStackArg):
                yield arg
            elif isinstance(arg, SimReferenceArgument):
                yield from stack_slots(arg.ptr_loc)
            elif isinstance(arg, SimStructArg):
                for field in arg.locs.values():
                    yield from stack_slots(field)
            elif isinstance(arg, (SimArrayArg, SimComboArg)):
                parts = arg.locs if isinstance(arg, SimArrayArg) else arg.locations
                for part in parts:
                    yield from stack_slots(part)

        end = self.STACKARG_SP_DIFF
        for arg in args:
            for slot in stack_slots(arg):
                end = max(end, slot.stack_offset + max(self.arg_slot_size, slot.size))
        return end + self.STACKARG_SP_BUFF

    def return_val(self, ty, perspective_returned=False):
        """
        The location the return value is stored, based on its type.
        """
        if ty._arch is None:
            ty = ty.with_arch(self.arch)
        if opaque_cpp_class(ty):
            assert ty.size is not None
            return self.return_val(
                SimTypeNum(ty.size, signed=False).with_arch(self.arch), perspective_returned=perspective_returned
            )
        if isinstance(ty, (SimStruct, SimUnion, SimTypeFixedSizeArray)):
            raise AngrTypeError(
                f"{self} doesn't know how to return aggregate types ({type(ty)}). Consider overriding return_val to "
                "implement its ABI logic"
            )
        if self.return_in_implicit_outparam(ty):
            if perspective_returned:
                assert self.RETURN_VAL is not None
                ptr_loc = self.RETURN_VAL
            else:
                ptr_loc = self.next_arg(self.ArgSession(self), SimTypePointer(SimTypeBottom()).with_arch(self.arch))
            return SimReferenceArgument(
                ptr_loc, SimStackArg(0, ty.size // self.arch.byte_width, is_fp=isinstance(ty, SimTypeFloat))
            )

        if isinstance(ty, SimTypeFloat) and self.FP_RETURN_VAL is not None:
            return self.FP_RETURN_VAL.refine(size=ty.size // self.arch.byte_width, arch=self.arch, is_fp=True)

        if self.RETURN_VAL is None or isinstance(ty, SimTypeBottom):
            return None
        ty_size = ty.size if ty.size is not None else self.RETURN_VAL.size * self.arch.byte_width
        if ty_size > self.RETURN_VAL.size * self.arch.byte_width:
            assert self.OVERFLOW_RETURN_VAL is not None
            # the two registers hold the value's words in address order, as an argument's do
            return SimComboArg(_least_significant_first(self.arch, [self.RETURN_VAL, self.OVERFLOW_RETURN_VAL]))
        return self.RETURN_VAL.refine(size=ty_size // self.arch.byte_width, arch=self.arch, is_fp=False)

    @property
    def return_addr(self):
        """
        The location the return address is stored.
        """
        return self.RETURN_ADDR

    def next_arg(self, session: ArgSession, arg_type: SimType) -> SimFunctionArgument:
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        if opaque_cpp_class(arg_type):
            assert arg_type.size is not None
            arg_type = SimTypeNum(arg_type.size, signed=False).with_arch(self.arch)
        if isinstance(arg_type, (SimStruct, SimUnion, SimTypeFixedSizeArray)):
            raise TypeError(
                f"{self} doesn't know how to store aggregate type {type(arg_type)}. Consider overriding next_arg to "
                "implement its ABI logic"
            )
        if isinstance(arg_type, SimTypeBottom):
            # This is usually caused by failures or mistakes during type inference
            l.warning("Function argument type cannot be BOT. Treating it as a 32-bit int.")
            arg_type = SimTypeInt().with_arch(self.arch)
        is_fp = isinstance(arg_type, SimTypeFloat)
        assert arg_type.size is not None
        size = arg_type.size // self.arch.byte_width
        try:
            arg = next(session.fp_iter) if is_fp else next(session.int_iter)
        except StopIteration:
            try:
                arg = next(session.both_iter)
            except StopIteration as err:
                raise TypeError("Accessed too many arguments - exhausted all positions?") from err

        if size > arg.size:
            if isinstance(arg, SimStackArg):
                arg_size = arg.size
                locations = [arg]
                while arg_size < size:
                    next_arg = next(session.both_iter)
                    arg_size += next_arg.size
                    locations.append(next_arg)
                return SimComboArg(locations, is_fp=is_fp)
            raise ValueError(
                f"{self} doesn't know how to store large types. Consider overriding next_arg to implement its ABI logic"
            )
        return arg.refine(size, is_fp=is_fp, arch=self.arch)

    #
    # Useful functions!
    #

    @staticmethod
    def is_fp_value(val):
        return (
            isinstance(val, (float, claripy.ast.FP))
            or (isinstance(val, claripy.ast.Base) and val.op.startswith("fp"))  # type: ignore
            or (
                isinstance(val, claripy.ast.Base)
                and val.op == "Reverse"  # type: ignore
                and val.args[0].op.startswith("fp")  # type: ignore
            )
        )

    @staticmethod
    def guess_prototype(args, prototype=None):
        """
        Come up with a plausible SimTypeFunction for the given args (as would be passed to e.g. setup_callsite).

        You can pass a variadic function prototype in the `base_type` parameter and all its arguments will be used,
        only guessing types for the variadic arguments.
        """
        if type(prototype) is str:
            prototype = parse_signature(prototype)
        elif prototype is None:
            l.warning("Guessing call prototype. Please specify prototype.")

        charp = SimTypePointer(SimTypeChar())
        result = prototype if prototype is not None else SimTypeFunction([], charp)
        for arg in args[len(result.args) :]:
            if type(arg) in (int, bytes, PointerWrapper):
                result.args += (charp,)
            elif type(arg) is float:
                result.args += (SimTypeDouble(),)
            elif isinstance(arg, claripy.ast.BV):
                result.args += (SimTypeNum(len(arg), False),)
            elif isinstance(arg, claripy.ast.FP):
                if arg.sort == claripy.FSORT_FLOAT:
                    result.args += (SimTypeFloat(),)
                elif arg.sort == claripy.FSORT_DOUBLE:
                    result.args += (SimTypeDouble(),)
                else:
                    raise TypeError("WHAT kind of floating point is this")
            else:
                raise TypeError(f"Cannot guess FFI type for {type(arg)}")

        return result

    def arg_locs(self, prototype) -> list[SimFunctionArgument]:
        if prototype._arch is None:
            prototype = prototype.with_arch(self.arch)
        session = self.arg_session(prototype.returnty)
        x87_locs = self.x87_arg_locs(prototype)
        return x87_locs + [self.next_arg(session, arg_ty) for arg_ty in prototype.args[len(x87_locs) :]]

    def x87_arg_locs(self, prototype) -> list[SimFunctionArgument]:
        """Locations of the leading arguments passed on the x87 stack."""
        return [
            SimLyingRegArg(f"st{i}", arg_ty.size // self.arch.byte_width if arg_ty.size is not None else 8)
            for i, arg_ty in enumerate(prototype.args[: self.x87_args])
        ]

    def get_args(self, state, prototype, stack_base=None):
        arg_locs = self.arg_locs(prototype)
        return [loc.get_value(state, stack_base=stack_base) for loc in arg_locs]

    def set_return_val(self, state, val, ty, stack_base=None, perspective_returned=False):
        loc = self.return_val(ty, perspective_returned=perspective_returned)
        if loc is None:
            raise ValueError("Cannot set return value - there is no return value location")
        loc.set_value(state, val, stack_base=stack_base)

    def setup_callsite(self, state, ret_addr, args, prototype, stack_base=None, alloc_base=None, grow_like_stack=True):
        """
        This function performs the actions of the caller getting ready to jump into a function.

        :param state:           The SimState to operate on
        :param ret_addr:        The address to return to when the called function finishes
        :param args:            The list of arguments that that the called function will see
        :param prototype:       The signature of the call you're making. Should include variadic args concretely.
        :param stack_base:      An optional pointer to use as the top of the stack, circa the function entry point
        :param alloc_base:      An optional pointer to use as the place to put excess argument data
        :param grow_like_stack: When allocating data at alloc_base, whether to allocate at decreasing addresses

        The idea here is that you can provide almost any kind of python type in `args` and it'll be translated to a
        binary format to be placed into simulated memory. Lists (representing arrays) must be entirely elements of the
        same type and size, while tuples (representing structs) can be elements of any type and size.
        If you'd like there to be a pointer to a given value, wrap the value in a `PointerWrapper`.

        If stack_base is not provided, the current stack pointer will be used, and it will be updated.
        If alloc_base is not provided, the stack base will be used and grow_like_stack will implicitly be True.

        grow_like_stack controls the behavior of allocating data at alloc_base. When data from args needs to be wrapped
        in a pointer, the pointer needs to point somewhere, so that data is dumped into memory at alloc_base. If you
        set alloc_base to point to somewhere other than the stack, set grow_like_stack to False so that sequential
        allocations happen at increasing addresses.
        """

        # STEP 0: clerical work

        allocator = AllocHelper(self.arch.bits)
        if type(prototype) is str:
            prototype = parse_signature(prototype, arch=self.arch)
        elif prototype._arch is None:
            prototype = prototype.with_arch(self.arch)

        #
        # STEP 1: convert all values into serialized form
        # this entails creating the vals list of simple values to store and also populating the allocator's
        # understanding of what aux data needs to be stored
        # This is also where we compute arg locations (arg_locs)
        #

        vals = [self._standardize_value(arg, ty, state, allocator.dump) for arg, ty in zip(args, prototype.args)]
        arg_locs = self.arg_locs(prototype)

        # step 1.5, gotta handle the SimReferenceArguments correctly
        for i, (loc, val) in enumerate(zip(arg_locs, vals)):
            if not isinstance(loc, SimReferenceArgument):
                continue
            dumped = allocator.dump(val, state, loc=loc.main_loc)
            vals[i] = dumped
            arg_locs[i] = loc.ptr_loc

        # step 1.75 allocate implicit outparam stuff
        if self.return_in_implicit_outparam(prototype.returnty):
            loc = self.return_val(prototype.returnty)
            assert isinstance(loc, SimReferenceArgument)
            # hack: because the allocator gives us a pointer that needs to be translated, we need to shove it into
            # the args list so it'll be translated and stored once everything is laid out
            vals.append(allocator.alloc(loc.main_loc.size))
            arg_locs.append(loc.ptr_loc)

        #
        # STEP 2: decide on memory storage locations
        # implement the contract for stack_base/alloc_base/grow_like_stack
        # after this, stack_base should be the final stack pointer, alloc_base should be the final aux storage location,
        # and the stack pointer should be updated
        #

        if stack_base is None:
            if alloc_base is None:
                alloc_size = allocator.size()
                state.regs.sp -= alloc_size
                alloc_base = state.regs.sp
                grow_like_stack = False

            state.regs.sp -= self.stack_space(arg_locs)

            # handle alignment
            alignment = (state.regs.sp + self.STACKARG_SP_DIFF) % self.STACK_ALIGNMENT
            state.regs.sp -= alignment

        else:
            state.regs.sp = stack_base

            if alloc_base is None:
                alloc_base = stack_base + self.stack_space(arg_locs)
                grow_like_stack = False

        if grow_like_stack:
            alloc_base -= allocator.size()
        if type(alloc_base) is int:
            alloc_base = claripy.BVV(alloc_base, state.arch.bits)
        elif len(alloc_base) != state.arch.bits:
            # The allocator lays its data out in pointer-width arithmetic, but the stack pointer register can be wider
            # than a pointer (MIPS n32 keeps its 32-bit stack pointer in a 64-bit register). Keep the address bits.
            alloc_base = alloc_base[state.arch.bits - 1 : 0]

        for i, val in enumerate(vals):
            vals[i] = allocator.translate(val, alloc_base)

        #
        # STEP 3: store everything!
        #

        allocator.apply(state, alloc_base)

        for loc, val in zip(arg_locs, vals):
            assert loc is not None
            loc.set_value(state, val, stack_base=stack_base)
        if self.return_addr is not None:
            self.return_addr.set_value(state, ret_addr, stack_base=stack_base)

    def teardown_callsite(self, state, return_val=None, prototype=None, force_callee_cleanup=False):
        """
        This function performs the actions of the callee as it's getting ready to return.
        It returns the address to return to.

        :param state:                   The state to mutate
        :param return_val:              The value to return
        :param prototype:                 The prototype of the given function
        :param force_callee_cleanup:    If we should clean up the stack allocation for the arguments even if it's not
                                        the callee's job to do so

        TODO: support the stack_base parameter from setup_callsite...? Does that make sense in this context?
        Maybe it could make sense by saying that you pass it in as something like the "saved base pointer" value?
        """
        if return_val is not None and prototype is not None and not isinstance(prototype.returnty, SimTypeBottom):
            self.set_return_val(state, return_val, prototype.returnty)
            # ummmmmmmm hack
            loc = self.return_val(prototype.returnty)
            if self.RETURN_VAL is not None and isinstance(loc, SimReferenceArgument):
                self.RETURN_VAL.set_value(state, loc.ptr_loc.get_value(state))

        ret_addr = self.return_addr.get_value(state) if self.return_addr is not None else None

        if state.arch.sp_offset is not None and prototype is not None:
            if force_callee_cleanup or self.CALLEE_CLEANUP:
                session = self.arg_session(prototype.returnty)
                if self.return_in_implicit_outparam(prototype.returnty):
                    extra = [cast(SimReferenceArgument, self.return_val(prototype.returnty)).ptr_loc]
                else:
                    extra = []
                state.regs.sp += self.stack_space(extra + [self.next_arg(session, x) for x in prototype.args])
            else:
                state.regs.sp += self.STACKARG_SP_DIFF

        return ret_addr

    #
    # Helper functions
    #

    @staticmethod
    def _standardize_value(arg, ty, state, alloc):
        if isinstance(arg, SimActionObject):
            return SimCC._standardize_value(arg.ast, ty, state, alloc)
        if isinstance(arg, PointerWrapper):
            if not isinstance(ty, (SimTypePointer, SimTypeReference)):
                raise TypeError(f"Type mismatch: expected {ty}, got pointer-wrapper")

            if arg.buffer:
                if isinstance(arg.value, claripy.ast.Bits):
                    real_value = arg.value.chop(state.arch.byte_width)  # type: ignore
                elif type(arg.value) in (bytes, str):
                    real_value = claripy.BVV(arg.value).chop(8)
                else:
                    raise TypeError("PointerWrapper(buffer=True) can only be used with a bitvector or a bytestring")
            else:
                sub = ty.pts_to if isinstance(ty, SimTypePointer) else ty.refs
                child_type = SimTypeArray(sub) if isinstance(arg.value, (str, bytes, list)) else sub
                try:
                    real_value = SimCC._standardize_value(arg.value, child_type, state, alloc)
                except TypeError as e:  # this is a dangerous catch...
                    raise TypeError(
                        f"Failed to store pointer-wrapped data ({e.args[0]}). "
                        "Do you want a PointerWrapper(buffer=True)?"
                    ) from None
            return alloc(real_value, state)

        if isinstance(arg, (str, bytes)):
            # sanitize the argument and request standardization again with SimTypeArray
            if isinstance(arg, str):
                arg = arg.encode()
            arg += b"\0"
            if isinstance(ty, SimTypePointer) and isinstance(ty.pts_to, SimTypeChar):
                pass
            elif (isinstance(ty, SimTypeFixedSizeArray) and isinstance(ty.elem_type, SimTypeChar)) or (
                isinstance(ty, SimTypeArray) and isinstance(ty.elem_type, SimTypeChar)
            ):
                if ty.length is not None:
                    if len(arg) > ty.length:
                        raise TypeError(f"String {arg!r} is too long for {ty}")
                    arg = arg.ljust(ty.length, b"\0")
            elif isinstance(ty, SimTypeString):
                if ty.length is not None:
                    if len(arg) > ty.length + 1:
                        raise TypeError(f"String {arg!r} is too long for {ty}")
                    arg = arg.ljust(ty.length + 1, b"\0")
            else:
                raise TypeError(f"Type mismatch: Expected {ty}, got char*")
            return SimCC._standardize_value(list(arg), SimTypeArray(SimTypeChar(), len(arg)), state, alloc)

        if isinstance(arg, list):
            if isinstance(ty, SimTypePointer):
                ref = True
                subty = ty.pts_to
            elif isinstance(ty, SimTypeReference):
                ref = True
                subty = ty.refs
            elif isinstance(ty, SimTypeArray):
                ref = True
                subty = ty.elem_type
                if ty.length is not None and len(arg) != ty.length:
                    raise TypeError(f"Array {arg!r} is the wrong length for {ty}")
            else:
                raise TypeError(f"Type mismatch: Expected {ty}, got char*")

            val = [SimCC._standardize_value(sarg, subty, state, alloc) for sarg in arg]
            if ref:
                val = alloc(val, state)
            return val

        if isinstance(arg, (tuple, dict, SimStructValue)):
            if not isinstance(ty, SimStruct):
                raise TypeError(f"Type mismatch: Expected {ty}, got {type(arg)} (i.e. struct)")
            if not isinstance(arg, SimStructValue):
                if len(arg) != len(ty.fields):
                    raise TypeError(f"Wrong number of fields in struct, expected {len(ty.fields)} got {len(arg)}")
                arg = SimStructValue(ty, arg)
            return SimStructValue(
                ty, [SimCC._standardize_value(arg[field], ty.fields[field], state, alloc) for field in ty.fields]
            )

        if isinstance(arg, int):
            if isinstance(ty, SimTypeFloat):
                return SimCC._standardize_value(float(arg), ty, state, alloc)

            return claripy.BVV(arg, ty.size)

        if isinstance(arg, float):
            if isinstance(ty, SimTypeDouble):
                sort = claripy.FSORT_DOUBLE
            elif isinstance(ty, SimTypeFloat):
                sort = claripy.FSORT_FLOAT
            else:
                raise TypeError(f"Type mismatch: expected {ty}, got float")

            return claripy.FPV(arg, sort)

        if isinstance(arg, claripy.ast.FP):
            if isinstance(ty, SimTypeFloat):
                if len(arg) != ty.size:
                    raise TypeError(f"Type mismatch: expected {ty}, got {arg.sort}")
                return arg
            if isinstance(ty, (SimTypeReg, SimTypeNum)):
                # C converts a float to an integer by truncating it
                return arg.val_to_bv(
                    ty.size,
                    getattr(ty, "signed", False),
                    claripy.fp.RM.RM_TowardsZero,  # pyright: ignore[reportAttributeAccessIssue]
                )
            raise TypeError(f"Type mismatch: expected {ty}, got {arg.sort}")

        if isinstance(arg, claripy.ast.BV):
            if isinstance(ty, (SimTypeReg, SimTypeNum)):
                if len(arg) != ty.size:
                    if arg.concrete:
                        size = ty.size
                        assert size is not None
                        return claripy.BVV(arg.concrete_value, size)
                    raise TypeError(f"Type mismatch of symbolic data: expected {ty}, got {len(arg)} bits")
                return arg
            if isinstance(ty, (SimTypeFloat)):
                raise TypeError(
                    "It's unclear how to coerce a bitvector to %s. "
                    "Do you want .raw_to_fp or .val_to_fp, and signed or unsigned?"
                )
            raise TypeError(f"Type mismatch: expected {ty}, got bitvector")

        raise TypeError(f"I don't know how to serialize {arg!r}.")

    def __repr__(self):
        if self.x87_args:
            return f"<{self.__class__.__name__} x87_args={self.x87_args}>"
        return f"<{self.__class__.__name__}>"

    def __eq__(self, other):
        return isinstance(other, self.__class__) and self.x87_args == other.x87_args

    @classmethod
    def _match(
        cls,
        arch,
        args: list[SimRegArg | SimStackArg],
        sp_delta,
        unused_hint: list[SimRegArg] | None = None,
        extra_pop: int | None = None,
        *,
        allow_unknown_cleanup: bool = False,
        ret_facts: SimCCReturnFacts | None = None,  # pylint:disable=unused-argument
    ) -> bool:
        if cls.arches() is not None and ":" not in arch.name and not isinstance(arch, cls.arches()):  # pylint:disable=isinstance-second-argument-not-valid-type
            return False
        if sp_delta != cls.STACKARG_SP_DIFF:
            return False
        if extra_pop is not None and extra_pop > 0 and not cls.CALLEE_CLEANUP:
            return False

        def _arg_ident(a: SimRegArg | SimStackArg) -> int | str:
            if isinstance(a, SimRegArg):
                return a.reg_name
            return a.stack_offset

        sample_inst = cls(arch)
        all_fp_args: set[int | str] = {_arg_ident(a) for a in sample_inst.fp_args}
        all_int_args: set[int | str] = {_arg_ident(a) for a in sample_inst.int_args}
        both_iter = sample_inst.memory_args
        max_args = cls._guess_arg_count(args, sample_inst.arg_slot_size)
        some_both_args: set[int | str] = {_arg_ident(next(both_iter)) for _ in range(max_args)}

        new_args = []
        has_stackargs = False
        for arg in args:
            arg_ident = _arg_ident(arg)
            if arg_ident not in all_fp_args and arg_ident not in all_int_args and arg_ident not in some_both_args:
                if (
                    cls.STRICT_CALLER_SAVED_MATCH
                    and (unused_hint is None or arg not in unused_hint)
                    and isinstance(arg, SimRegArg)
                    and arg.reg_name in sample_inst.CALLER_SAVED_REGS
                ):
                    # if we see an undefined use of a caller-saved register, this must not be right
                    return False
                continue
            if isinstance(arg, SimStackArg):
                has_stackargs = True
            new_args.append(arg)

        if has_stackargs and cls.CALLEE_CLEANUP:
            # a callee-cleanup convention with stack arguments should be demonstrated by stack pops in the callee
            if extra_pop is None:
                if not allow_unknown_cleanup:
                    return False
            elif extra_pop <= 0:
                return False

        # update args (e.g., drop caller-saved register arguments)
        args.clear()
        args.extend(new_args)

        return True

    @staticmethod
    def _guess_arg_count(args, stack_arg_size: int, limit: int = 64) -> int:
        stack_args = [a for a in args if isinstance(a, SimStackArg)]
        stack_arg_count = (max(a.stack_offset for a in stack_args) // stack_arg_size + 1) if stack_args else 0
        return min(limit, max(len(args), stack_arg_count))

    @staticmethod
    def find_cc(
        arch: archinfo.Arch,
        args: list[SimRegArg | SimStackArg],
        sp_delta: int,
        platform: str | None = "Linux",
        unused_hint: list[SimRegArg] | None = None,
        extra_pop: int | None = None,
        language: str | None = None,
        candidates: list[type[SimCC]] | None = None,
        ret_facts: SimCCReturnFacts | None = None,
    ) -> SimCC | None:
        """
        Pinpoint the best-fit calling convention and return the corresponding SimCC instance, or None if no fit is
        found.

        :param arch:        An ArchX instance. Can be obtained from archinfo.
        :param args:        A list of arguments. It may be updated by the first matched calling convention to
                            remove non-argument arguments.
        :param sp_delta:    The change of stack pointer before and after the call is made.
        :param extra_pop:   The number of bytes that are popped by the callee. This is used to distinguish between
                            callee-cleanup and caller-cleanup conventions. None means unknown, in which case
                            callee-cleanup conventions with stack arguments are only matched if no other convention
                            fits the arguments.
        :param language:    The source language of the binary (e.g. "go"), if known. Languages with their own ABI are
                            matched against that ABI alone.
        :param candidates:  The conventions to consider, overriding the lookup by architecture, platform and language
                            (e.g. the one Go convention a binary's Go release uses).
        :param ret_facts:   What the function's return sites say about its return value, if known.
        :return:            A calling convention instance, or None if none of the SimCC subclasses seems to fit the
                            arguments provided.
        """
        if platform is None:
            platform = "Linux"
        possible_cc_classes = candidates
        if possible_cc_classes is None:
            possible_cc_classes = _language_cc_map(CC_BY_LANGUAGE, arch.name, platform, language)
        if possible_cc_classes is None:
            if arch.name not in CC:
                return None
            if platform not in CC[arch.name]:
                # fallback to default
                platform = "default"
            possible_cc_classes = CC[arch.name][platform]
        for cc_cls in possible_cc_classes:
            if cc_cls._match(arch, args, sp_delta, unused_hint, extra_pop, ret_facts=ret_facts):
                return cc_cls(arch)
        if extra_pop is None:
            # the callee's cleanup is unknown, and only a callee-cleanup convention fits the arguments (e.g., ecx and
            # edx and stack arguments on Windows x86)
            for cc_cls in possible_cc_classes:
                if cc_cls.CALLEE_CLEANUP and cc_cls._match(
                    arch, args, sp_delta, unused_hint, extra_pop, allow_unknown_cleanup=True, ret_facts=ret_facts
                ):
                    return cc_cls(arch)
        return None

    @classmethod
    def arches(cls) -> tuple[type[archinfo.Arch], ...]:
        if cls.ARCH is not None:
            return (cls.ARCH, *cls.EXTRA_ARCHES)
        return cls.EXTRA_ARCHES

    def get_arg_info(self, state, prototype):
        """
        This is just a simple wrapper that collects the information from various locations
        prototype is as passed to self.arg_locs and self.get_args
        :param angr.SimState state: The state to evaluate and extract the values from
        :return:    A list of tuples, where the nth tuple is (type, name, location, value) of the nth argument
        """

        argument_locations = self.arg_locs(prototype)
        argument_values = self.get_args(state, prototype)

        argument_types = prototype.args
        argument_names = prototype.arg_names or ["unknown"] * len(prototype.args)
        return list(zip(argument_types, argument_names, argument_locations, argument_values))


class SimLyingRegArg(SimRegArg):
    """
    A register that LIES about the types it holds
    """

    def __init__(self, name, size=8):
        super().__init__(name, 8)
        self._real_size = size

    def get_value(self, state, **kwargs):  # pylint:disable=arguments-differ
        # val = super(SimLyingRegArg, self).get_value(state, **kwargs)
        val = state.registers.load(self.reg_name).raw_to_fp()
        if self._real_size == 4:
            val = claripy.fpToFP(claripy.fp.RM.RM_NearestTiesEven, val.raw_to_fp(), claripy.FSORT_FLOAT)  # type: ignore
        return val

    def set_value(self, state, value, **kwargs):  # pylint:disable=arguments-differ,unused-argument
        value = self.check_value_set(value, state.arch)
        if self._real_size == 4:
            value = claripy.fpToFP(
                claripy.fp.RM.RM_NearestTiesEven,  # pyright: ignore[reportAttributeAccessIssue]
                value.raw_to_fp(),
                claripy.FSORT_DOUBLE,  # type: ignore
            )
        state.registers.store(self.reg_name, value)
        # super(SimLyingRegArg, self).set_value(state, value, endness=endness, **kwargs)

    def refine(self, size, arch=None, offset=None, is_fp=None):
        return SimLyingRegArg(self.reg_name, size)

    @property
    def x87_index(self) -> int | None:
        """i for an x87 stack slot st(i), None for any other register."""
        name = self.reg_name
        if len(name) == 3 and name.startswith("st") and name[2].isdigit():
            return int(name[2])
        return None


def is_x87_stack_arg(loc: SimFunctionArgument) -> bool:
    """Whether the argument location is an x87 stack slot, whose register depends on the caller's x87 stack top."""
    return isinstance(loc, SimLyingRegArg) and loc.x87_index is not None


class SimCCUsercall(SimCC):
    def __init__(self, arch, args, ret_loc):
        super().__init__(arch)
        self.args = args
        self.ret_loc = ret_loc

    ArgSession = UsercallArgSession

    def next_arg(self, session: UsercallArgSession, arg_type):  # type: ignore[reportIncompatibleMethodOverride]
        return next(session.real_args)

    def return_val(self, ty, **kwargs):  # type: ignore  # pylint: disable=unused-argument
        return self.ret_loc


class SimCCCdecl(SimCC):
    FP_RET_WHOLE_FUNCTION_SCAN = True
    ARG_REGS = []  # All arguments are passed in stack
    FP_ARG_REGS = []
    STACKARG_SP_DIFF = 4  # Return address is pushed on to stack by call
    CALLER_SAVED_REGS = ["eax", "ecx", "edx"]
    RETURN_VAL = SimRegArg("eax", 4)
    OVERFLOW_RETURN_VAL = SimRegArg("edx", 4)
    FP_RETURN_VAL = SimLyingRegArg("st0")
    RETURN_ADDR = SimStackArg(0, 4)
    ARCH = archinfo.ArchX86

    def next_arg(self, session, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        locs_size = 0
        byte_size = arg_type.size // self.arch.byte_width if arg_type.size is not None else self.arch.bytes
        locs = []
        while locs_size < byte_size:
            locs.append(next(session.both_iter))
            locs_size += locs[-1].size

        return refine_locs_with_struct_type(self.arch, locs, arg_type)

    STRUCT_RETURN_THRESHOLD = 32

    def return_val(self, ty, perspective_returned=False):
        if ty._arch is None:
            ty = ty.with_arch(self.arch)
        if not self._returns_aggregate_by_value(ty):
            return super().return_val(ty, perspective_returned)

        if ty.size > self.STRUCT_RETURN_THRESHOLD:
            # TODO this code is duplicated a ton of places. how should it be a function?
            byte_size = ty.size // self.arch.byte_width
            referenced_locs = [SimStackArg(offset, self.arch.bytes) for offset in range(0, byte_size, self.arch.bytes)]
            referenced_loc = refine_locs_with_struct_type(self.arch, referenced_locs, ty)
            ptr_loc = self.RETURN_VAL if perspective_returned else SimStackArg(0, 4)
            assert ptr_loc is not None
            return SimReferenceArgument(ptr_loc, referenced_loc)

        return refine_locs_with_struct_type(self.arch, [self.RETURN_VAL, self.OVERFLOW_RETURN_VAL], ty)

    @staticmethod
    def _returns_aggregate_by_value(ty) -> bool:
        # SimCC refuses these aggregate kinds so that each convention supplies its own ABI layout.
        # An incomplete array or an array of unsized elements has no ABI layout.
        if isinstance(ty, SimTypeArray):
            return ty.length is not None and ty.size is not None
        return isinstance(ty, (SimStruct, SimUnion))

    def return_in_implicit_outparam(self, ty):
        if isinstance(ty, SimTypeBottom):
            return False
        return self._returns_aggregate_by_value(ty) and ty.size > self.STRUCT_RETURN_THRESHOLD


class SimCCMicrosoftCdecl(SimCCCdecl):
    STRUCT_RETURN_THRESHOLD = 64


class SimCCMicrosoftThiscall(SimCCCdecl):
    CALLEE_CLEANUP = True
    ARG_REGS = ["ecx"]
    CALLER_SAVED_REGS = ["eax", "ecx", "edx"]
    STRUCT_RETURN_THRESHOLD = 64

    def arg_locs(self, prototype) -> list[SimFunctionArgument]:
        if prototype._arch is None:
            prototype = prototype.with_arch(self.arch)
        session = self.arg_session(prototype.returnty)
        if not prototype.args:
            return []
        return [SimRegArg("ecx", self.arch.bytes)] + [self.next_arg(session, arg_ty) for arg_ty in prototype.args[1:]]  # type: ignore


class SimCCStdcall(SimCCMicrosoftCdecl):
    CALLEE_CLEANUP = True


class SimCCMicrosoftFastcall(SimCC):
    CALLEE_CLEANUP = True
    ARG_REGS = ["ecx", "edx"]  # Remaining arguments are passed in stack
    CALLER_SAVED_REGS = ["eax", "ecx", "edx"]
    STACKARG_SP_DIFF = 4  # Return address is pushed on to stack by call
    RETURN_VAL = SimRegArg("eax", 4)
    OVERFLOW_RETURN_VAL = SimRegArg("edx", 4)  # 64-bit return values use EAX:EDX, same as cdecl
    FP_RETURN_VAL = SimLyingRegArg("st0")
    RETURN_ADDR = SimStackArg(0, 4)
    ARCH = archinfo.ArchX86

    def next_arg(self, session, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)

        byte_size = arg_type.size // self.arch.byte_width if arg_type.size is not None else self.arch.bytes
        # Per the Microsoft __fastcall ABI, only the first two DWORD-or-smaller integer/pointer
        # arguments are passed in ECX/EDX. Floating-point values, __int64, and aggregates are
        # passed on the stack and do NOT consume a register slot (so a later small integer
        # argument can still land in a register).
        reg_eligible = not isinstance(arg_type, (SimTypeFloat, SimStruct, SimUnion)) and byte_size <= self.arch.bytes
        if reg_eligible:
            try:
                return next(session.int_iter).refine(byte_size, is_fp=False, arch=self.arch)
            except StopIteration:
                pass  # registers exhausted -> fall through to the stack

        locs = []
        locs_size = 0
        while locs_size < byte_size:
            locs.append(next(session.both_iter))
            locs_size += locs[-1].size
        return refine_locs_with_struct_type(self.arch, locs, arg_type)

    STRUCT_RETURN_THRESHOLD = 64

    def return_val(self, ty, perspective_returned=False):
        # __fastcall changes how arguments are passed, not how values are returned: on Windows x86 an
        # aggregate of at most eight bytes comes back in EAX:EDX and a larger one is written through a
        # hidden pointer, exactly as for __cdecl. OVERFLOW_RETURN_VAL above already states this, but
        # without an override the base class refuses every aggregate return type.
        #
        # The hidden pointer's location is taken from next_arg rather than assumed, because it is the
        # call's first argument and __fastcall passes that in ECX -- not in the stack slot that
        # SimCCCdecl.return_val hard-codes for its own convention. That is why this cannot simply
        # inherit or delegate to the cdecl implementation.
        if ty._arch is None:
            ty = ty.with_arch(self.arch)
        if not isinstance(ty, SimStruct):
            return super().return_val(ty, perspective_returned)

        if ty.size > self.STRUCT_RETURN_THRESHOLD:
            byte_size = ty.size // self.arch.byte_width
            referenced_locs = [SimStackArg(offset, self.arch.bytes) for offset in range(0, byte_size, self.arch.bytes)]
            referenced_loc = refine_locs_with_struct_type(self.arch, referenced_locs, ty)
            if perspective_returned:
                ptr_loc = self.RETURN_VAL
            else:
                ptr_loc = self.next_arg(self.ArgSession(self), SimTypePointer(SimTypeBottom()).with_arch(self.arch))
            assert ptr_loc is not None
            return SimReferenceArgument(ptr_loc, referenced_loc)

        return refine_locs_with_struct_type(self.arch, [self.RETURN_VAL, self.OVERFLOW_RETURN_VAL], ty)

    def return_in_implicit_outparam(self, ty):
        # Kept consistent with return_val: when the aggregate comes back through a hidden pointer that
        # pointer is the first argument, so it must consume ECX and push the declared arguments along.
        if isinstance(ty, SimTypeBottom):
            return False
        return isinstance(ty, SimStruct) and ty.size > self.STRUCT_RETURN_THRESHOLD


class MicrosoftAMD64ArgSession(ArgSession):
    pass


class SimCCMicrosoftAMD64(SimCC):
    FP_RET_WHOLE_FUNCTION_SCAN = True
    ARG_REGS = ["rcx", "rdx", "r8", "r9"]
    FP_ARG_REGS = ["xmm0", "xmm1", "xmm2", "xmm3"]
    CALLER_SAVED_REGS = ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"]
    STACKARG_SP_DIFF = 8  # Return address is pushed on to stack by call
    STACKARG_SP_BUFF = 32  # 32 bytes of shadow stack space
    RETURN_VAL = SimRegArg("rax", 8)
    OVERFLOW_RETURN_VAL = SimRegArg("rdx", 8)
    FP_RETURN_VAL = SimRegArg("xmm0", 32)
    RETURN_ADDR = SimStackArg(0, 8)
    ARCH = archinfo.ArchAMD64
    STACK_ALIGNMENT = 16
    SHARED_ARG_SLOTS = True

    ArgSession = MicrosoftAMD64ArgSession

    STRUCT_RETURN_THRESHOLD = 64

    @classmethod
    def _returns_wide_value(cls, arch: archinfo.Arch, ret_facts: SimCCReturnFacts | None) -> bool:
        """
        If the return sites show a value wider than the return register.
        """
        return ret_facts is not None and ret_facts.size is not None and ret_facts.size > arch.bytes

    @classmethod
    def returns_hidden_result_pointer(cls, arch: archinfo.Arch, ret_facts: SimCCReturnFacts | None) -> bool:
        # If the callee returns the hidden pointer in the return register.
        return (
            ret_facts is not None
            and cls._returns_wide_value(arch, ret_facts)
            and ret_facts.passthru_arg == cls.ARG_REGS[0]
            and not ret_facts.overflow_at_all_rets
        )

    @classmethod
    def _match(
        cls,
        arch,
        args: list[SimRegArg | SimStackArg],
        sp_delta,
        unused_hint: list[SimRegArg] | None = None,
        extra_pop: int | None = None,
        *,
        allow_unknown_cleanup: bool = False,
        ret_facts: SimCCReturnFacts | None = None,
    ) -> bool:
        if cls._returns_wide_value(arch, ret_facts):
            return False
        return super()._match(arch, args, sp_delta, unused_hint, extra_pop, allow_unknown_cleanup=allow_unknown_cleanup)

    # pylint:disable=line-too-long,missing-class-docstring,no-self-use
    def next_arg(self, session, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        try:
            int_loc = next(session.int_iter)
            fp_loc = next(session.fp_iter)
        except StopIteration:
            int_loc = fp_loc = next(session.both_iter)

        byte_size = arg_type.size // self.arch.byte_width if arg_type.size is not None else self.arch.bytes

        if isinstance(arg_type, SimTypeFloat):
            return fp_loc.refine(size=byte_size, is_fp=True, arch=self.arch)

        if byte_size <= int_loc.size:
            return int_loc.refine(size=byte_size, is_fp=False, arch=self.arch)

        referenced_locs = [SimStackArg(offset, self.arch.bytes) for offset in range(0, byte_size, self.arch.bytes)]
        referenced_loc = refine_locs_with_struct_type(self.arch, referenced_locs, arg_type)
        return SimReferenceArgument(int_loc, referenced_loc)

    def return_in_implicit_outparam(self, ty: SimType) -> bool:
        if isinstance(ty, TypeRef):
            ty = ty.type
        if isinstance(ty, (SimTypeBottom, SimTypeRef, SimTypeFloat)):
            return False
        size = ty.size
        return size is not None and size > self.STRUCT_RETURN_THRESHOLD

    def return_val(self, ty, perspective_returned=False):
        if ty._arch is None:
            ty = ty.with_arch(self.arch)

        # Unions are allocated according to the layout of the largest member
        if isinstance(ty, SimUnion):
            chosen = None
            size = None
            for subty in ty.members.values():
                if subty.size is not None and (size is None or size < subty.size):
                    chosen = subty
                    size = subty.size
            if chosen is None:
                # fallback to void*
                chosen = SimTypePointer(SimTypeBottom()).with_arch(self.arch)
            return self.return_val(chosen, perspective_returned=perspective_returned)

        if not isinstance(ty, SimStruct):
            return super().return_val(ty, perspective_returned)

        if ty.size > self.STRUCT_RETURN_THRESHOLD:
            # TODO this code is duplicated a ton of places. how should it be a function?
            byte_size = ty.size // self.arch.byte_width
            referenced_locs = [SimStackArg(offset, self.arch.bytes) for offset in range(0, byte_size, self.arch.bytes)]
            referenced_loc = refine_locs_with_struct_type(self.arch, referenced_locs, ty)
            if perspective_returned:
                ptr_loc = self.RETURN_VAL
            else:
                ptr_loc = self.next_arg(self.ArgSession(self), SimTypePointer(SimTypeBottom()).with_arch(self.arch))
            assert ptr_loc is not None
            return SimReferenceArgument(ptr_loc, referenced_loc)

        return refine_locs_with_struct_type(self.arch, [self.RETURN_VAL], ty)


class SimCCMicrosoftAMD64NoStructReturn(SimCCMicrosoftAMD64):
    """
    The Microsoft x64 convention without hidden result pointers.

    Microsoft x64 returns every value wider than 8 bytes through a hidden pointer in rcx, but rustc returns values of up to 16 bytes in rax:rdx. Under this convention such
    values come back in rax:rdx, and a hidden result pointer, when the size of its referent is unknown, is the first argument that the callee returns in rax.
    """

    @classmethod
    def _match(
        cls,
        arch,
        args: list[SimRegArg | SimStackArg],
        sp_delta,
        unused_hint: list[SimRegArg] | None = None,
        extra_pop: int | None = None,
        *,
        allow_unknown_cleanup: bool = False,
        ret_facts: SimCCReturnFacts | None = None,
    ) -> bool:
        if not cls._returns_wide_value(arch, ret_facts):
            return False
        # skip SimCCMicrosoftAMD64._match, which will reject these functions
        return super(SimCCMicrosoftAMD64, cls)._match(
            arch, args, sp_delta, unused_hint, extra_pop, allow_unknown_cleanup=allow_unknown_cleanup
        )

    def return_in_implicit_outparam(self, ty):
        if isinstance(ty, TypeRef):
            ty = ty.type
        if ty.size is not None and ty.size <= 2 * self.arch.bits:
            return False
        return super().return_in_implicit_outparam(ty)

    def return_val(self, ty, perspective_returned=False):
        if isinstance(ty, TypeRef):
            ty = ty.type
        if ty._arch is None:
            ty = ty.with_arch(self.arch)
        if (
            isinstance(ty, SimStruct)
            and ty.size is not None
            and self.STRUCT_RETURN_THRESHOLD < ty.size <= 2 * self.arch.bits
        ):
            assert self.RETURN_VAL is not None and self.OVERFLOW_RETURN_VAL is not None
            return refine_locs_with_struct_type(self.arch, [self.RETURN_VAL, self.OVERFLOW_RETURN_VAL], ty)
        return super().return_val(ty, perspective_returned)


class SimCCSyscall(SimCC):
    """
    The base class of all syscall CCs.
    """

    ERROR_REG: SimRegArg = None  # type: ignore
    SYSCALL_ERRNO_START = None

    @staticmethod
    def syscall_num(state) -> int:
        raise NotImplementedError

    def linux_syscall_update_error_reg(self, state, expr):
        # special handling for Linux syscalls: on some architectures (mips/a3, powerpc/cr0_0) a bool indicating success
        # or failure of a system call is used as an error flag (0 for success, 1 for error). we have to set this
        if state.project.simos is None or state.project.simos.name != "Linux":
            return expr
        if type(expr) is int:
            expr = claripy.BVV(expr, state.arch.bits)
        with contextlib.suppress(AttributeError):
            expr = expr.ast  # type: ignore
        nbits = self.ERROR_REG.size * state.arch.byte_width
        if self.SYSCALL_ERRNO_START is None:
            raise ValueError(f"SYSCALL_ERRNO_START is not defined for {self}")
        error_cond = claripy.UGE(expr, self.SYSCALL_ERRNO_START)
        if state.solver.is_false(error_cond):
            # guaranteed no error
            error_reg_val = claripy.BVV(0, nbits)
        elif state.solver.is_true(error_cond):
            # guaranteed error
            error_reg_val = claripy.BVV(-1, nbits)
            expr = -expr
        else:
            # both are satisfied, handle gracefully
            error_reg_val = claripy.If(error_cond, claripy.BVV(-1, nbits), 0)
            expr = claripy.If(error_cond, -expr, expr)

        self.ERROR_REG.set_value(state, error_reg_val)
        return expr

    def set_return_val(self, state, val, ty, **kwargs):  # type: ignore  # pylint:disable=arguments-differ
        if self.ERROR_REG is not None:
            val = self.linux_syscall_update_error_reg(state, val)
        super().set_return_val(state, val, ty, **kwargs)


class SimCCX86LinuxSyscall(SimCCSyscall):
    # The i386 Linux syscall ABI uses ebx-ebp. Unlike the procedure-call ABI, it
    # has no stack fallback for additional arguments.
    ARG_REGS = ["ebx", "ecx", "edx", "esi", "edi", "ebp"]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("eax", 4)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 4)
    ARCH = archinfo.ArchX86

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    def next_arg(self, session: ArgSession, arg_type: SimType) -> SimFunctionArgument:
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        if isinstance(arg_type, (SimStruct, SimUnion, SimTypeFixedSizeArray)):
            raise TypeError(f"{self} does not support aggregate syscall arguments")
        if isinstance(arg_type, SimTypeBottom):
            arg_type = SimTypeInt().with_arch(self.arch)

        assert arg_type.size is not None
        size = arg_type.size // self.arch.byte_width
        is_fp = isinstance(arg_type, SimTypeFloat)
        state = session.getstate()

        try:
            if size <= self.arch.bytes:
                return next(session.int_iter).refine(size, is_fp=is_fp, arch=self.arch)
            if size > 2 * self.arch.bytes:
                raise ValueError(f"{self} does not support syscall arguments larger than 64 bits")

            # The i386 entry points declare the halves of a 64-bit value as two
            # separate arguments, so a wide value takes the next two slots with
            # no alignment slot in between.
            locations = [next(session.int_iter), next(session.int_iter)]
        except StopIteration as err:
            session.setstate(state)
            raise TypeError("Accessed too many syscall arguments - exhausted ebx-ebp") from err

        # SimComboArg locations are least-significant first, and x86 is little-endian.
        return SimComboArg(locations, is_fp=is_fp)

    @staticmethod
    def syscall_num(state):
        return state.regs.eax


class SimCCX86FreeBSDSyscall(SimCCSyscall):
    """
    FreeBSD's i386 syscall ABI, which passes its arguments on the stack rather than in
    registers: the kernel reads them from ``tf_esp + sizeof(uint32_t)``, past the slot a
    call to a libc stub would have left the return address in, so the first argument sits
    at ``[esp+4]``.
    """

    ARG_REGS = []
    FP_ARG_REGS = []
    STACKARG_SP_DIFF = 4  # the return address slot the int 0x80 convention reads past
    RETURN_VAL = SimRegArg("eax", 4)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 4)
    ARCH = archinfo.ArchX86

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.eax


class SimCCX86WindowsSyscall(SimCCSyscall):
    # TODO: Make sure the information is correct
    ARG_REGS = ["ecx"]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("eax", 4)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 4)
    ARCH = archinfo.ArchX86

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.eax


class SimCCSystemVAMD64(SimCC):
    FP_RET_WHOLE_FUNCTION_SCAN = True
    ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    FP_ARG_REGS = ["xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"]
    STACKARG_SP_DIFF = 8  # Return address is pushed on to stack by call
    CALLER_SAVED_REGS = [
        "rdi",
        "rsi",
        "rdx",
        "rcx",
        "r8",
        "r9",
        "r10",
        "r11",
        "rax",
    ]
    RETURN_ADDR = SimStackArg(0, 8)
    RETURN_VAL = SimRegArg("rax", 8)
    OVERFLOW_RETURN_VAL = SimRegArg("rdx", 8)
    FP_RETURN_VAL = SimRegArg("xmm0", 128)
    OVERFLOW_FP_RETURN_VAL = SimRegArg("xmm1", 128)
    ARCH = archinfo.ArchAMD64
    STACK_ALIGNMENT = 16

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):
        if cls.ARCH is not None and ":" not in arch.name and not isinstance(arch, cls.ARCH):
            return False
        # if sp_delta != cls.STACKARG_SP_DIFF:
        #    return False

        sample_inst = cls(arch)
        all_fp_args = list(sample_inst.fp_args)
        all_int_args = list(sample_inst.int_args)
        both_iter = sample_inst.memory_args
        # Generate enough memory_args entries to cover all stack arg offsets.
        # Large-alignment types (e.g. long double at 16 bytes) leave gaps in the
        # consecutive 8-byte memory arg sequence, so len(args) entries may not
        # reach the highest observed stack offset.
        # A bogus stack offset (an absolute address taken for a stack slot) must not drive this walk, so the
        # number of slots is capped like SimCC._guess_arg_count; an argument beyond the cap simply does not match.
        max_stack_off = max((a.stack_offset for a in args if isinstance(a, SimStackArg)), default=-1)
        n_slots = (
            max(len(args), min(max_stack_off // sample_inst.arg_slot_size + 2, 64)) if max_stack_off >= 0 else len(args)
        )
        some_both_offsets = {next(both_iter).stack_offset for _ in range(n_slots)}

        for arg in args:
            ex_arg = arg
            # attempt to coerce the argument into a form that might show up in these lists
            if type(ex_arg) is SimRegArg:
                if ex_arg.reg_name not in arch.registers:
                    # danger!
                    # if the register name is a digit-only string, we use it as an offset
                    try:
                        regfile_offset = int(ex_arg.reg_name)
                    except ValueError:
                        return False
                else:
                    regfile_offset = arch.registers[ex_arg.reg_name][0]
                while regfile_offset not in arch.register_names:
                    regfile_offset -= 1
                ex_arg.reg_name = arch.register_names[regfile_offset]  # type: ignore
                ex_arg.reg_offset = 0

            in_mem_args = isinstance(ex_arg, SimStackArg) and ex_arg.stack_offset in some_both_offsets
            if ex_arg not in all_fp_args and ex_arg not in all_int_args and not in_mem_args:
                # For XMM sub-registers (e.g. xmm0lq resolved to ymm0), the name from register_names
                # may be the YMM base instead of the XMM name used by the CC.  Fall back to offset
                # comparison against fp_args.
                if type(ex_arg) is SimRegArg and ex_arg.reg_name in arch.registers:
                    ex_offset = arch.registers[ex_arg.reg_name][0]
                    if any(
                        type(fp) is SimRegArg
                        and fp.reg_name in arch.registers
                        and arch.registers[fp.reg_name][0] == ex_offset
                        for fp in all_fp_args
                    ):
                        continue
                if isinstance(arg, SimStackArg) and arg.stack_offset == 0:
                    continue  # ignore return address?
                return False

        return True

    # https://raw.githubusercontent.com/wiki/hjl-tools/x86-psABI/x86-64-psABI-1.0.pdf
    # section 3.2.3
    def next_arg(self, session, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        if isinstance(arg_type, RustSimEnum):
            arg_type = arg_type.as_struct_ty()
        state = session.getstate()
        classification = self._classify(arg_type)
        try:
            mapped_classes = []
            for cls in classification:
                if cls == "SSEUP":
                    mapped_classes.append(mapped_classes[-1].sse_extend(self.arch.bytes))
                elif cls == "NO_CLASS":
                    raise NotImplementedError("Bug. Report to @rhelmot")
                elif cls == "MEMORY":
                    mapped_classes.append(next(session.both_iter))
                elif cls == "INTEGER":
                    mapped_classes.append(next(session.int_iter))
                elif cls == "SSE":
                    mapped_classes.append(next(session.fp_iter))
                else:
                    raise NotImplementedError("Bug. Report to @rhelmot")
        except StopIteration:
            session.setstate(state)
            mapped_classes = [next(session.both_iter) for _ in classification]

        return refine_locs_with_struct_type(self.arch, mapped_classes, arg_type)

    def return_val(self, ty: SimType | None, perspective_returned=False):
        if ty is None:
            return None
        if ty._arch is None:
            ty = ty.with_arch(self.arch)
        # Long double is returned via ST0 (x87), not via memory or SSE.
        if isinstance(ty, SimTypeLongDouble):
            return SimLyingRegArg("st0")
        if isinstance(ty, RustSimEnum):
            ty = ty.as_struct_ty()
        classification = self._classify(ty)
        if any(cls == "MEMORY" for cls in classification):
            assert all(cls == "MEMORY" for cls in classification)
            assert ty.size is not None
            byte_size = ty.size // self.arch.byte_width
            referenced_locs = [SimStackArg(offset, self.arch.bytes) for offset in range(0, byte_size, self.arch.bytes)]
            referenced_loc = refine_locs_with_struct_type(self.arch, referenced_locs, ty)
            ptr_loc = self.RETURN_VAL if perspective_returned else SimRegArg("rdi", 8)
            assert ptr_loc is not None
            return SimReferenceArgument(ptr_loc, referenced_loc)
        mapped_classes = []
        int_iter = iter([self.RETURN_VAL, self.OVERFLOW_RETURN_VAL])
        fp_iter = iter([self.FP_RETURN_VAL, self.OVERFLOW_FP_RETURN_VAL])
        for cls in classification:
            if cls == "SSEUP":
                mapped_classes.append(mapped_classes[-1].sse_extend(self.arch.bytes))
            elif cls == "NO_CLASS":
                raise NotImplementedError("Bug. Report to @rhelmot")
            elif cls == "INTEGER":
                mapped_classes.append(next(int_iter))
            elif cls == "SSE":
                mapped_classes.append(next(fp_iter))
            else:
                raise NotImplementedError("Bug. Report to @rhelmot")

        return refine_locs_with_struct_type(self.arch, mapped_classes, ty)

    def return_in_implicit_outparam(self, ty):
        if isinstance(ty, SimTypeBottom):
            return False
        # :P
        return isinstance(self.return_val(ty), SimReferenceArgument)

    def _classify(self, ty: SimType, chunksize=None) -> list[str]:
        if chunksize is None:
            chunksize = self.arch.bytes
        # treat BOT as INTEGER
        nchunks = 1 if ty.size is None else (ty.size // self.arch.byte_width + chunksize - 1) // chunksize
        if isinstance(ty, SimTypeLongDouble):
            # x87 80-bit extended precision is passed in memory, not SSE
            return ["MEMORY"] * nchunks
        if isinstance(ty, (SimTypeFloat,)):
            return ["SSE"] + ["SSEUP"] * (nchunks - 1)
        if isinstance(ty, (SimTypeReg, SimTypeNum, SimTypeBottom, SimTypeEnum, SimTypeBitfield)):
            return ["INTEGER"] * nchunks
        if opaque_cpp_class(ty):
            return ["INTEGER"]
        if isinstance(ty, SimTypeArray) or (isinstance(ty, SimType) and isinstance(ty, NamedTypeMixin)):
            # NamedTypeMixin covers SimUnion, SimStruct, SimCppClass, and other struct-like classes
            assert ty.size is not None
            if ty.size > 512:
                return ["MEMORY"] * nchunks
            flattened = self._flatten(ty)
            if flattened is None:
                return ["MEMORY"] * nchunks
            result = ["NO_CLASS"] * nchunks
            for offset, subty_list in flattened.items():
                for subty in subty_list:
                    if isinstance(subty, RustSimEnum):
                        subty = subty.as_struct_ty()
                    if subty.size == 0:
                        continue
                    # is the smaller chunk size necessary? Genuinely unsure
                    subresult = self._classify(subty, chunksize=1)
                    idx_start = offset // chunksize
                    idx_end = (offset + ((subty.size or 0) // self.arch.byte_width) - 1) // chunksize
                    for i, idx in enumerate(range(idx_start, idx_end + 1)):
                        subclass = subresult[i * chunksize]
                        result[idx] = self._combine_classes(result[idx], subclass)
            if any(subresult == "MEMORY" for subresult in result):
                return ["MEMORY"] * nchunks
            if nchunks > 2 and (result[0] != "SSE" or any(subresult != "SSEUP" for subresult in result[1:])):
                return ["MEMORY"] * nchunks
            for i in range(1, nchunks):
                if result[i] == "SSEUP" and result[i - 1] not in ("SSE", "SSEUP"):
                    result[i] = "SSE"
            return result
        if isinstance(ty, SimTypeRef):
            # unresolved type; we must treat it as a native integer
            return ["INTEGER"]
        l.error("Ummmmm... not sure what goes here. report bug to @rhelmot")
        return ["INTEGER"]

    def _flatten(self, ty) -> dict[int, list[SimType]] | None:
        result: dict[int, list[SimType]] = defaultdict(list)
        if isinstance(ty, SimStruct):
            if ty.packed:
                return None
            for field, subty in ty.fields.items():
                offset = ty.offsets[field]
                subresult = self._flatten(subty)
                if subresult is None:
                    return None
                for suboffset, subsubty_list in subresult.items():
                    result[offset + suboffset] += subsubty_list
        elif isinstance(ty, SimTypeFixedSizeArray):
            assert ty.length is not None and ty.elem_type.size is not None
            subresult = self._flatten(ty.elem_type)
            if subresult is None:
                return None
            for suboffset, subsubty_list in subresult.items():
                for idx in range(ty.length):
                    # TODO I think we need an explicit stride field on array types
                    result[idx * ty.elem_type.size // self.arch.byte_width + suboffset] += subsubty_list
        elif isinstance(ty, SimUnion):
            for subty in ty.members.values():
                subresult = self._flatten(subty)
                if subresult is None:
                    return None
                for suboffset, subsubty_list in subresult.items():
                    result[suboffset] += subsubty_list
        else:
            result[0].append(ty)
        return result

    def _combine_classes(self, cls1, cls2):
        if cls1 == cls2:
            return cls1
        if cls1 == "NO_CLASS":
            return cls2
        if cls2 == "NO_CLASS":
            return cls1
        if cls1 == "MEMORY" or cls2 == "MEMORY":
            return "MEMORY"
        if cls1 == "INTEGER" or cls2 == "INTEGER":
            return "INTEGER"
        return "SSE"


class SimCCGoAMD64(SimCC):
    """
    Go's register-based internal ABI (ABIInternal), used by the gc toolchain on amd64 since go1.17.

    Integer arguments and results are assigned to RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11 and
    floating-point ones to X0-X14. Results restart at the beginning of the same two sequences, so a
    multi-value return comes back in RAX, RBX, ... -- model it as a struct return type.

    RDX carries the closure context pointer, R12/R13 are scratch, R14 pins the current goroutine (g)
    and X15 is a zero register; none of them are arguments. Unlike the System V ABI, Go assigns
    registers per scalar leaf rather than per eightbyte, and an aggregate that does not fit entirely
    in registers is passed wholly on the stack with the register counters rolled back.
    """

    ARG_REGS = ["rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"]
    FP_ARG_REGS = [f"xmm{i}" for i in range(15)]
    STACKARG_SP_DIFF = 8  # return address is pushed onto the stack by call
    # a call clobbers everything except RSP, RBP, R14 (g) and X15 (zero)
    CALLER_SAVED_REGS = [
        "rax",
        "rbx",
        "rcx",
        "rdx",
        "rdi",
        "rsi",
        "r8",
        "r9",
        "r10",
        "r11",
        "r12",
        "r13",
        "r15",
        *[f"xmm{i}" for i in range(15)],
    ]
    RETURN_ADDR = SimStackArg(0, 8)
    RETURN_VAL = SimRegArg("rax", 8)
    OVERFLOW_RETURN_VAL = SimRegArg("rbx", 8)
    FP_RETURN_VAL = SimRegArg("xmm0", 128)
    OVERFLOW_FP_RETURN_VAL = SimRegArg("xmm1", 128)
    ARCH = archinfo.ArchAMD64
    STACK_ALIGNMENT = 8
    ARG_REG_SANITY_FILTER = True
    # RDX/R12/R13/R14/X15 are read without being written all the time, so an undefined use of one of
    # them says nothing about whether this convention applies.
    STRICT_CALLER_SAVED_MATCH = False

    def _go_classify(self, ty: SimType) -> list[str] | None:
        """
        Flatten `ty` into one "INTEGER"/"SSE" class per scalar leaf, in Go's register assignment
        order. Returns None if the type can never be register-assigned and must go on the stack.
        """
        if isinstance(ty, SimTypeBottom):
            return ["INTEGER"]
        if isinstance(ty, SimTypeFloat):
            # only float32/float64 have a register representation
            return ["SSE"] if ty.size is not None and ty.size <= 64 else None
        if isinstance(ty, SimStruct):
            out: list[str] = []
            for field_ty in ty.fields.values():
                sub = self._go_classify(field_ty)
                if sub is None:
                    return None
                out += sub
            return out
        if isinstance(ty, SimTypeFixedSizeArray):
            # Go decomposes arrays of length 0 and 1 only; anything longer is passed on the stack
            if ty.length == 0:
                return []
            if ty.length == 1:
                return self._go_classify(ty.elem_type)
            return None
        if isinstance(ty, (SimUnion, SimTypeArray)):
            # Go has no unions, and a variable-length array is never a value type
            return None
        if ty.size is None:
            return ["INTEGER"]
        words = -(-ty.size // self.arch.bits)
        # an integral type spans at most two integer registers (e.g. a 128-bit int)
        return ["INTEGER"] * max(1, words) if words <= 2 else None

    def _go_build(self, ty: SimType, locs: Iterator[SimFunctionArgument]) -> SimFunctionArgument:
        """
        Consume one location per scalar leaf of `ty`, in the same order as :meth:`_go_classify`.
        """
        if isinstance(ty, SimStruct):
            return SimStructArg(ty, {f: self._go_build(fty, locs) for f, fty in ty.fields.items()})
        if isinstance(ty, SimTypeFixedSizeArray):
            assert ty.length is not None
            return SimArrayArg([self._go_build(ty.elem_type, locs) for _ in range(ty.length)])
        is_fp = isinstance(ty, SimTypeFloat)
        size = self.arch.bytes if ty.size is None else ty.size // self.arch.byte_width
        if size > self.arch.bytes:
            pieces = [
                next(locs).refine(self.arch.bytes, arch=self.arch, is_fp=is_fp)
                for _ in range(-(-size // self.arch.bytes))
            ]
            return SimComboArg(pieces, is_fp=is_fp)
        return next(locs).refine(max(size, 1), arch=self.arch, is_fp=is_fp)

    def _go_stack_locs(self, ty: SimType, session: ArgSession) -> list[SimFunctionArgument]:
        size = self.arch.bytes if ty.size is None else ty.size // self.arch.byte_width
        return [next(session.both_iter) for _ in range(max(1, -(-size // self.arch.bytes)))]

    def next_arg(self, session: ArgSession, arg_type: SimType) -> SimFunctionArgument:
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, SimTypeArray):
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        if arg_type._arch is None:
            arg_type = arg_type.with_arch(self.arch)

        state = session.getstate()
        classification = self._go_classify(arg_type)
        if classification is not None:
            try:
                locs = [next(session.fp_iter) if c == "SSE" else next(session.int_iter) for c in classification]
            except StopIteration:
                # Go reverts a partial register assignment and puts the whole value on the stack
                session.setstate(state)
            else:
                return self._go_build(arg_type, iter(locs))

        # stack-assigned values are laid out contiguously, so byte offsets map onto the slots directly
        return refine_locs_with_struct_type(self.arch, self._go_stack_locs(arg_type, session), arg_type)

    def return_val(self, ty: SimType | None, perspective_returned=False):
        if ty is None or isinstance(ty, SimTypeBottom):
            return None
        if ty._arch is None:
            ty = ty.with_arch(self.arch)

        classification = self._go_classify(ty)
        if (
            classification is not None
            and classification.count("INTEGER") <= len(self.ARG_REGS)
            and classification.count("SSE") <= len(self.FP_ARG_REGS)
        ):
            int_iter = iter([SimRegArg(r, self.arch.bytes) for r in self.ARG_REGS])
            fp_iter = iter([SimRegArg(r, self.arch.bytes) for r in self.FP_ARG_REGS])
            locs = [next(fp_iter) if c == "SSE" else next(int_iter) for c in classification]
            return self._go_build(ty, iter(locs))

        # stack-assigned results sit above the stack-assigned arguments in the caller's frame; we do
        # not know how much room those take here, so assume none
        size = self.arch.bytes if ty.size is None else ty.size // self.arch.byte_width
        locs = [
            SimStackArg(self.STACKARG_SP_DIFF + i * self.arch.bytes, self.arch.bytes)
            for i in range(max(1, -(-size // self.arch.bytes)))
        ]
        return refine_locs_with_struct_type(self.arch, locs, ty)

    def stack_space(self, args):
        # the caller reserves (but does not populate) spill space for every register-assigned argument
        spill = sum(self.arch.bytes for arg in args for loc in arg.get_footprint() if isinstance(loc, SimRegArg))
        return super().stack_space(args) + spill


class SimCCGoStackABI0(SimCCGoAMD64):
    """
    Go's all-stack ABI0: arguments start right above the return address (amd64, 386) or the reserved saved-LR slot
    (arm64, arm) in declaration order, and results follow them at the next word boundary. Where the results start depends on the argument sizes, which ``return_val`` does not see:
    :meth:`for_prototype` builds an instance that knows them; a bare instance assumes no arguments.
    """

    ARG_REGS = []
    FP_ARG_REGS = []
    RETURN_VAL = None
    OVERFLOW_RETURN_VAL = None
    FP_RETURN_VAL = None
    OVERFLOW_FP_RETURN_VAL = None
    ARCH = None
    STACK_ALIGNMENT = 4

    def __init__(self, arch: archinfo.Arch, args_size: int | None = None):
        super().__init__(arch)
        self.args_size = args_size

    @classmethod
    def for_prototype(cls, arch: archinfo.Arch, prototype: SimTypeFunction) -> Self:
        cc = cls(arch)
        end = cc.STACKARG_SP_DIFF
        for loc in cc.arg_locs(prototype):
            for piece in loc.get_footprint():
                if isinstance(piece, SimStackArg):
                    end = max(end, piece.stack_offset + piece.size)
        args_size = -(-(end - cc.STACKARG_SP_DIFF) // arch.bytes) * arch.bytes
        return cls(arch, args_size)

    def return_val(self, ty: SimType | None, perspective_returned=False):
        if ty is None or isinstance(ty, SimTypeBottom):
            return None
        if ty._arch is None:
            ty = ty.with_arch(self.arch)
        size = self.arch.bytes if ty.size is None else ty.size // self.arch.byte_width
        base = self.STACKARG_SP_DIFF + (self.args_size or 0)
        locs = [
            SimStackArg(base + i * self.arch.bytes, self.arch.bytes) for i in range(max(1, -(-size // self.arch.bytes)))
        ]
        return refine_locs_with_struct_type(self.arch, locs, ty)


class SimCCGoAMD64ABI0(SimCCGoStackABI0):
    """
    Go's original all-stack ABI0 on amd64: every Go function before go1.17, and the runtime's hand-written assembly
    since (the gc linker names those symbols "<name>.abi0").
    """

    STACKARG_SP_DIFF = 8
    CALLER_SAVED_REGS = SimCCGoAMD64.CALLER_SAVED_REGS
    ARCH = archinfo.ArchAMD64
    STACK_ALIGNMENT = 8


class SimCCGoAArch64(SimCCGoAMD64):
    """
    Go's register-based internal ABI on arm64 (go1.18+): integer arguments and results in R0-R15,
    floating-point ones in F0-F15, results restarting at the first register. R26 carries the closure
    context, R27 is the assembler temporary, R28 pins the current goroutine (g), R29 is the frame
    pointer and R30 the link register; none of them are arguments. Stack-assigned values start at
    8(RSP) of the caller's frame.
    """

    ARG_REGS = [f"x{i}" for i in range(16)]
    FP_ARG_REGS = [f"d{i}" for i in range(16)]
    STACKARG_SP_DIFF = 8
    CALLER_SAVED_REGS = [f"x{i}" for i in range(28)] + ["x30"] + [f"d{i}" for i in range(32)]
    RETURN_ADDR = SimRegArg("lr", 8)
    RETURN_VAL = SimRegArg("x0", 8)
    OVERFLOW_RETURN_VAL = SimRegArg("x1", 8)
    FP_RETURN_VAL = SimRegArg("d0", 8)
    OVERFLOW_FP_RETURN_VAL = SimRegArg("d1", 8)
    ARCH = archinfo.ArchAArch64
    STACK_ALIGNMENT = 16
    ARG_REG_SANITY_FILTER = True
    STRICT_CALLER_SAVED_MATCH = False

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):
        # BL pushes nothing (sp_delta 0); STACKARG_SP_DIFF is the reserved 0(RSP) slot, not a call-time SP change
        if sp_delta == 0:
            sp_delta = cls.STACKARG_SP_DIFF
        return super()._match(arch, args, sp_delta, unused_hint, extra_pop, **kwargs)


class SimCCGoAArch64ABI0(SimCCGoStackABI0, SimCCGoAArch64):
    """
    Go's all-stack ABI0 on arm64: every Go function before go1.18, and the runtime's assembly since (symbols suffixed
    with ".abi0"). Arguments start at 8(RSP), above the reserved saved-LR slot.
    """

    CALLER_SAVED_REGS = SimCCGoAArch64.CALLER_SAVED_REGS
    ARCH = archinfo.ArchAArch64
    STACK_ALIGNMENT = 16


class SimCCGoX86(SimCCGoStackABI0):
    """
    Go on 386 only ever had the all-stack ABI0: arguments start at 4(SP), above the return address.
    """

    STACKARG_SP_DIFF = 4
    CALLER_SAVED_REGS = ["eax", "ebx", "ecx", "edx", "esi", "edi", *[f"xmm{i}" for i in range(8)]]
    RETURN_ADDR = SimStackArg(0, 4)
    ARCH = archinfo.ArchX86


class SimCCGoARM(SimCCGoStackABI0):
    """
    Go on 32-bit arm only ever had the all-stack ABI0. BL leaves the return address in LR and pushes nothing, but
    0(R13) at entry is reserved for the callee's saved LR (the prologue's ``MOVW.W R14, -framesize(R13)`` stores
    it at the bottom of the new frame), so arguments start at 4(R13). R7 carries the closure context, R10 pins the
    current goroutine (g) and R11 is the linker temporary; a call clobbers every other register.
    """

    STACKARG_SP_DIFF = 4
    CALLER_SAVED_REGS = [*[f"r{i}" for i in range(10)], "r11", "r12", "lr", *[f"d{i}" for i in range(16)]]
    RETURN_ADDR = SimRegArg("lr", 4)
    ARCH = archinfo.ArchARM

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):
        # BL pushes nothing (sp_delta 0); STACKARG_SP_DIFF is the reserved saved-LR slot, not a call-time SP change
        if sp_delta == 0:
            sp_delta = cls.STACKARG_SP_DIFF
        return super()._match(arch, args, sp_delta, unused_hint, extra_pop, **kwargs)


# Go's legacy all-stack ABI0 per architecture, for symbols the gc linker suffixes with ".abi0"
GO_ABI0_CC: dict[str, type[SimCC]] = {
    "AMD64": SimCCGoAMD64ABI0,
    "AARCH64": SimCCGoAArch64ABI0,
    "X86": SimCCGoX86,
    "ARMEL": SimCCGoARM,
    "ARMHF": SimCCGoARM,
}

# Go's register-based ABIInternal per architecture
GO_REGISTER_CC: dict[str, type[SimCC]] = {
    "AMD64": SimCCGoAMD64,
    "AARCH64": SimCCGoAArch64,
}

# The first release whose gc toolchain passes arguments in registers, per architecture
GO_REGISTER_ABI_SINCE: dict[str, tuple[int, int]] = {
    "AMD64": (1, 17),
    "AARCH64": (1, 18),
}

# go1.17 enabled the register ABI on amd64 for these GOOS values only; go1.18 enabled it everywhere
_GO117_AMD64_REGABI_GOOS = frozenset({"android", "linux", "darwin", "windows"})


def go_cc_class(
    arch: str,
    versions: tuple[tuple[int, int], tuple[int, int] | None] | None = None,
    goos: str | None = None,
    abi0: bool = False,
) -> type[SimCC] | None:
    """
    The calling convention the gc toolchain uses for Go functions on ``arch``.

    Go functions were compiled with the all-stack ABI0 until the register-based ABIInternal was turned on, per
    GOARCH (internal/buildcfg/exp.go and the release notes):

    - amd64: go1.17, but only for linux, android, darwin and windows; go1.18 on every GOOS.
    - arm64, ppc64, ppc64le: go1.18. riscv64: go1.19. loong64: go1.22. s390x: go1.27.
    - 386 and 32-bit arm: never.

    angr models the register ABI on amd64 and arm64 only. Without the exact release (runtime.buildVersion or the
    build-info blob), the pclntab layout bounds it: layouts older than go1.16 mean ABI0 on both, the go1.16 layout
    (go1.16-go1.17) means ABI0 on arm64 but either ABI on amd64, and the go1.18 layout or newer means the register ABI.
    When the release cannot be pinned down, the register ABI is assumed.

    :param arch:        The architecture name.
    :param versions:    The (oldest, newest) Go releases (``(major, minor)``) the binary may have been built with, as
                        returned by :func:`angr.go.utils.version.go_version_range`; newest is None when unbounded.
    :param goos:        The binary's GOOS, if known.
    :param abi0:        The function is an ABI0 symbol (the linker suffixes those with ".abi0").
    :return:            The convention class, or None if angr has no Go convention for ``arch``.
    """
    arch = arch if arch in GO_ABI0_CC else unify_arch_name(arch)
    abi0_cc = GO_ABI0_CC.get(arch)
    reg_cc = GO_REGISTER_CC.get(arch)
    if abi0 or reg_cc is None:
        return abi0_cc
    if versions is None:
        # unknown release: assume a modern one
        return reg_cc
    oldest, newest = versions
    since = GO_REGISTER_ABI_SINCE[arch]
    if newest is not None and newest < since:
        return abi0_cc
    if arch == "AMD64" and oldest == newest == (1, 17) and goos is not None and goos not in _GO117_AMD64_REGABI_GOOS:
        return abi0_cc
    # the release may predate the register ABI only when the range straddles its introduction (e.g. the go1.16 pclntab
    # layout covers both go1.16 and go1.17 on amd64): keep the modern default there
    return reg_cc


def go_cc_class_for_project(project, abi0: bool = False) -> type[SimCC] | None:
    """
    :func:`go_cc_class` for the project's architecture, Go release and GOOS. The release is identified once per
    project.
    """
    return go_cc_class(project.arch.name, versions=project.go_version_range, goos=project.goos, abi0=abi0)


class SimCCAMD64LinuxSyscall(SimCCSyscall):
    ARG_REGS = ["rdi", "rsi", "rdx", "r10", "r8", "r9"]
    RETURN_VAL = SimRegArg("rax", 8)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 8)
    ARCH = archinfo.ArchAMD64
    CALLER_SAVED_REGS = ["rax", "rcx", "r11"]

    @staticmethod
    def _match(arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # type: ignore # pylint: disable=unused-argument
        # doesn't appear anywhere but syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.rax


class SimCCAMD64WindowsSyscall(SimCCSyscall):
    # TODO: Make sure the information is correct
    ARG_REGS = ["rcx"]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("rax", 8)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 8)
    ARCH = archinfo.ArchAMD64

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.rax


class SimCCARM(SimCC):
    ARG_REGS = ["r0", "r1", "r2", "r3"]
    FP_ARG_REGS = []  # regular arg regs are used as fp arg regs
    CALLER_SAVED_REGS = ["r0", "r1", "r2", "r3"]
    RETURN_ADDR = SimRegArg("lr", 4)
    RETURN_VAL = SimRegArg("r0", 4)
    OVERFLOW_RETURN_VAL = SimRegArg("r1", 4)
    ARCH = archinfo.ArchARM

    # https://github.com/ARM-software/abi-aa/blob/60a8eb8c55e999d74dac5e368fc9d7e36e38dda4/aapcs32/aapcs32.rst#parameter-passing
    def next_arg(self, session, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        state = session.getstate()
        classification = self._classify(arg_type)
        try:
            mapped_classes = []
            for cls in classification:
                if cls == "DOUBLEP":
                    if session.getstate()[1] % 2 == 1:  # doubles must start on an even register
                        next(session.int_iter)

                    if session.getstate()[1] == len(self.ARG_REGS) - 2:
                        mapped_classes.append(next(session.int_iter))
                        mapped_classes.append(next(session.both_iter))
                    else:
                        try:
                            mapped_classes.append(next(session.int_iter))
                            mapped_classes.append(next(session.int_iter))
                        except StopIteration:
                            mapped_classes.append(next(session.both_iter))
                            mapped_classes.append(next(session.both_iter))
                elif cls == "NO_CLASS":
                    raise NotImplementedError("Bug. Report to @rhelmot")
                elif cls == "MEMORY":
                    mapped_classes.append(next(session.both_iter))
                elif cls in {"INTEGER", "SINGLEP"}:
                    try:
                        mapped_classes.append(next(session.int_iter))
                    except StopIteration:
                        mapped_classes.append(next(session.both_iter))
                else:
                    raise NotImplementedError("Bug. Report to @rhelmot")
        except StopIteration:
            session.setstate(state)
            mapped_classes = [next(session.both_iter) for _ in classification]

        return refine_locs_with_struct_type(self.arch, mapped_classes, arg_type)

    def _classify(self, ty, chunksize=None):
        if chunksize is None:
            chunksize = self.arch.bytes
        # treat BOT as INTEGER
        nchunks = 1 if isinstance(ty, SimTypeBottom) else (ty.size // self.arch.byte_width + chunksize - 1) // chunksize
        if isinstance(
            ty, (SimTypeInt, SimTypeChar, SimTypeBool, SimTypePointer, SimTypeNum, SimTypeBottom, SimTypeReference)
        ):
            return ["INTEGER"] * nchunks
        if isinstance(ty, (SimTypeFloat,)):
            if ty.size == 64:
                return ["DOUBLEP"]
            if ty.size == 32:
                return ["SINGLEP"]
            return ["NO_CLASS"]
        if isinstance(ty, (SimStruct, SimTypeFixedSizeArray, SimUnion)):
            flattened = self._flatten(ty)
            if flattened is None:
                return ["MEMORY"] * nchunks
            result = ["NO_CLASS"] * nchunks
            for offset, subty_list in flattened.items():
                for subty in subty_list:
                    assert subty.size is not None
                    # is the smaller chunk size necessary? Genuinely unsure
                    subresult = self._classify(subty, chunksize=1)
                    idx_start = offset // chunksize
                    idx_end = (offset + ((subty.size or 0) // self.arch.byte_width) - 1) // chunksize
                    if idx_end >= len(result):
                        result.extend(["NO_CLASS"] * (idx_end + 1 - len(result)))
                    for i, idx in enumerate(range(idx_start, idx_end + 1)):
                        subclass = subresult[i * chunksize]
                        result[idx] = self._combine_classes(result[idx], subclass)
            return result
        if isinstance(ty, SimTypeRef):
            # unresolved type; we must treat it as a native integer
            return ["INTEGER"]
        l.error("Ummmmm... not sure what goes here. report bug to @rhelmot")
        return ["INTEGER"]

    def _combine_classes(self, cls1, cls2):
        if cls1 == cls2:
            return cls1
        if cls1 == "NO_CLASS":
            return cls2
        if cls2 == "NO_CLASS":
            return cls1
        if cls1 == "MEMORY" or cls2 == "MEMORY":
            return "MEMORY"
        if cls1 == "INTEGER" or cls2 == "INTEGER":
            return "INTEGER"
        return "SSE"

    def _flatten(self, ty) -> dict[int, list[SimType]] | None:
        result: dict[int, list[SimType]] = defaultdict(list)
        if isinstance(ty, SimStruct):
            if ty.packed:
                return None
            for field, subty in ty.fields.items():
                offset = ty.offsets[field]
                subresult = self._flatten(subty)
                if subresult is None:
                    return None
                for suboffset, subsubty_list in subresult.items():
                    result[offset + suboffset] += subsubty_list
            if not result:
                # the struct is empty (because somehow we do not know its members), so we treat it as a single INTEGER
                # at offset 0
                result[0].append(SimTypeInt().with_arch(self.arch))
        elif isinstance(ty, SimTypeFixedSizeArray):
            assert ty.length is not None and ty.elem_type.size is not None
            subresult = self._flatten(ty.elem_type)
            if subresult is None:
                return None
            for suboffset, subsubty_list in subresult.items():
                for idx in range(ty.length):
                    # TODO I think we need an explicit stride field on array types
                    result[idx * ty.elem_type.size // self.arch.byte_width + suboffset] += subsubty_list
        elif isinstance(ty, SimUnion):
            for subty in ty.members.values():
                subresult = self._flatten(subty)
                if subresult is None:
                    return None
                for suboffset, subsubty_list in subresult.items():
                    result[suboffset] += subsubty_list
        else:
            result[0].append(ty)
        return result


class SimCCARMHF(SimCCARM):
    ARG_REGS = ["r0", "r1", "r2", "r3"]
    FP_ARG_REGS = [f"s{i}" for i in range(16)]  # regular arg regs are used as fp arg regs
    FP_RETURN_VAL = SimRegArg("s0", 32)
    CALLER_SAVED_REGS = []
    RETURN_ADDR = SimRegArg("lr", 4)
    RETURN_VAL = SimRegArg("r0", 4)
    OVERFLOW_RETURN_VAL = SimRegArg("r1", 4)
    ARCH = archinfo.ArchARMHF
    EXTRA_ARCHES = (archinfo.ArchARMCortexM,)

    def next_arg(self, session: ArgSession, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        state = session.getstate()
        classification = self._classify(arg_type)
        try:
            mapped_classes = []
            for cls in classification:
                if cls == "DOUBLEP":
                    if session.getstate()[1] % 2 == 1:  # doubles must start on an even register
                        next(session.int_iter)

                    if session.getstate()[1] == len(self.ARG_REGS) - 2:
                        mapped_classes.append(next(session.int_iter))
                        mapped_classes.append(next(session.both_iter))
                    else:
                        try:
                            mapped_classes.append(next(session.int_iter))
                            mapped_classes.append(next(session.int_iter))
                        except StopIteration:
                            mapped_classes.append(next(session.both_iter))
                            mapped_classes.append(next(session.both_iter))
                elif cls == "NO_CLASS":
                    raise NotImplementedError("Bug. Report to @rhelmot")
                elif cls == "MEMORY":
                    mapped_classes.append(next(session.both_iter))
                elif cls == "INTEGER":
                    try:
                        mapped_classes.append(next(session.int_iter))
                    except StopIteration:
                        mapped_classes.append(next(session.both_iter))
                elif cls == "SINGLEP":
                    try:
                        mapped_classes.append(next(session.fp_iter))
                    except StopIteration:
                        mapped_classes.append(next(session.both_iter))
                else:
                    raise NotImplementedError("Bug. Report to @rhelmot")
        except StopIteration:
            session.setstate(state)
            mapped_classes = [next(session.both_iter) for _ in classification]

        return refine_locs_with_struct_type(self.arch, mapped_classes, arg_type)


class SimCCARMLinuxSyscall(SimCCSyscall):
    # The ARM Linux syscall ABI uses r0-r6. Unlike the procedure-call ABI, it
    # has no stack fallback for additional arguments.
    ARG_REGS = ["r0", "r1", "r2", "r3", "r4", "r5", "r6"]
    FP_ARG_REGS = []
    RETURN_ADDR = SimRegArg("ip_at_syscall", 4)
    RETURN_VAL = SimRegArg("r0", 4)
    ARCH = archinfo.ArchARM

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    def next_arg(self, session: ArgSession, arg_type: SimType) -> SimFunctionArgument:
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        if isinstance(arg_type, (SimStruct, SimUnion, SimTypeFixedSizeArray)):
            raise TypeError(f"{self} does not support aggregate syscall arguments")
        if isinstance(arg_type, SimTypeBottom):
            arg_type = SimTypeInt().with_arch(self.arch)

        assert arg_type.size is not None
        size = arg_type.size // self.arch.byte_width
        is_fp = isinstance(arg_type, SimTypeFloat)
        state = session.getstate()

        try:
            if size <= self.arch.bytes:
                return next(session.int_iter).refine(size, is_fp=is_fp, arch=self.arch)
            if size > 2 * self.arch.bytes:
                raise ValueError(f"{self} does not support syscall arguments larger than 64 bits")

            # A 64-bit value must start in an even-numbered register. The
            # skipped odd register is an ABI padding slot, not an argument.
            if session.int_iter.getstate() % 2 == 1:
                next(session.int_iter)
            locations = [next(session.int_iter), next(session.int_iter)]
        except StopIteration as err:
            session.setstate(state)
            raise TypeError("Accessed too many syscall arguments - exhausted r0-r6") from err

        # SimComboArg locations are least-significant first. Big-endian ARM
        # stores the high word in the lower-numbered register.
        if self.arch.register_endness == archinfo.Endness.BE:
            locations.reverse()
        return SimComboArg(locations, is_fp=is_fp)

    @staticmethod
    def syscall_num(state):  # type: ignore
        if ((state.regs.ip_at_syscall & 1) == 1).is_true():
            insn = state.mem[state.regs.ip_at_syscall - 3].short.resolved
            is_svc = ((insn & 0xFF00) == 0xDF00).is_true()
            svc_num = insn & 0xFF
        else:
            insn = state.mem[state.regs.ip_at_syscall - 4].dword.resolved
            is_svc = ((insn & 0x0F000000) == 0x0F000000).is_true()
            svc_num = insn & 0xFFFFFF
        if not is_svc:
            l.error("ARM syscall number being queried at an address which is not an SVC")
            return claripy.BVV(0, 32)

        if len(svc_num) == 32 and (svc_num > 0x900000).is_true() and (svc_num < 0x90FFFF).is_true():
            return svc_num - 0x900000
        return state.regs.r7


class SimCCARMWindowsSyscall(SimCCSyscall):
    """
    The system call convention of Windows on 32-bit ARM.

    An ntdll stub loads the service index into r12 and traps with svc #1; arguments follow the ordinary ARM
    convention. See https://codemachine.com/articles/arm_assembler_primer.html.
    """

    ARG_REGS = ["r0", "r1", "r2", "r3"]
    FP_ARG_REGS = []
    RETURN_ADDR = SimRegArg("ip_at_syscall", 4)
    RETURN_VAL = SimRegArg("r0", 4)
    ARCH = archinfo.ArchARM

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.r12


class SimCCAArch64(SimCC):
    ARG_REGS = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    # AAPCS64: each floating-point argument takes one of v0-v7 (s/d for float/double)
    FP_ARG_REGS = ["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"]
    RETURN_ADDR = SimRegArg("lr", 8)
    RETURN_VAL = SimRegArg("x0", 8)
    FP_RETURN_VAL = SimRegArg("d0", 8)
    INDIRECT_RETURN_PTR = SimRegArg("x8", 8)
    ARCH = archinfo.ArchAArch64

    # https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst#parameter-passing
    def next_arg(self, session: ArgSession, arg_type: SimType) -> SimFunctionArgument:
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if not isinstance(arg_type, (SimStruct, SimUnion)) or opaque_cpp_class(arg_type):
            return super().next_arg(session, arg_type)

        if self._passed_by_reference(arg_type):
            ptr_loc = super().next_arg(session, SimTypePointer(SimTypeBottom()).with_arch(self.arch))
            return SimReferenceArgument(ptr_loc, self._referenced_loc(arg_type))

        # We do not use the remaining registers after a composite goes to the stack
        hfa_members = self._hfa_members(arg_type)
        if hfa_members is not None:
            try:
                fp_regs = [next(session.fp_iter) for _ in hfa_members]
            except StopIteration:
                return self._composite_on_stack(session, arg_type)
            return self._hfa_loc(arg_type, iter(fp_regs))

        if arg_type.alignment == 16 and session.int_iter.getstate() % 2 == 1:
            next(session.int_iter)
        try:
            int_regs = [next(session.int_iter) for _ in range(self._composite_words(arg_type))]
        except StopIteration:
            return self._composite_on_stack(session, arg_type)
        return refine_locs_with_struct_type(self.arch, int_regs, arg_type)

    def return_val(self, ty, perspective_returned=False):
        if ty._arch is None:
            ty = ty.with_arch(self.arch)
        if isinstance(ty, TypeRef):
            ty = ty.type
        if not isinstance(ty, (SimStruct, SimUnion)) or opaque_cpp_class(ty):
            return super().return_val(ty, perspective_returned=perspective_returned)

        if self._passed_by_reference(ty):
            return SimReferenceArgument(self.INDIRECT_RETURN_PTR, self._referenced_loc(ty))
        hfa_members = self._hfa_members(ty)
        if hfa_members is not None:
            return self._hfa_loc(ty, (SimRegArg(reg, self.arch.bytes) for reg in self.FP_ARG_REGS))
        int_regs = [SimRegArg(reg, self.arch.bytes) for reg in self.ARG_REGS[: self._composite_words(ty)]]
        return refine_locs_with_struct_type(self.arch, int_regs, ty)

    def _composite_words(self, ty: SimStruct | SimUnion) -> int:
        # We give a composite without known members one word
        return max(1, (ty.size // self.arch.byte_width + self.arch.bytes - 1) // self.arch.bytes)

    def _passed_by_reference(self, ty: SimStruct | SimUnion) -> bool:
        """
        :return: True if the caller passes a pointer to a copy of the composite. False otherwise.
        """
        if isinstance(ty, SimCppClass) and ty.vtable_ptrs:
            return True
        return self._hfa_members(ty) is None and self._composite_words(ty) > 2

    def _referenced_loc(self, ty: SimStruct | SimUnion) -> SimFunctionArgument:
        locs = [SimStackArg(i * self.arch.bytes, self.arch.bytes) for i in range(self._composite_words(ty))]
        return refine_locs_with_struct_type(self.arch, locs, ty)

    def _composite_on_stack(self, session: ArgSession, ty: SimStruct | SimUnion) -> SimFunctionArgument:
        if ty.alignment == 16:
            session.both_iter.setstate((session.both_iter.getstate() + 15) // 16 * 16)
        locs = [next(session.both_iter) for _ in range(self._composite_words(ty))]
        return refine_locs_with_struct_type(self.arch, locs, ty)

    def _hfa_members(self, ty: SimType) -> list[SimTypeFloat] | None:
        """
        Return the members of a homogeneous floating-point aggregate. None if `ty` is not a homogeneous floating-point
        aggregate.
        """
        members = self._fp_members(ty)
        if members is None or not 1 <= len(members) <= 4:
            return None
        if any(member.size != members[0].size for member in members) or members[0].size * len(members) != ty.size:
            return None
        return members

    def _fp_members(self, ty: SimType) -> list[SimTypeFloat] | None:
        if isinstance(ty, SimTypeFloat):
            return [ty] if ty.size <= self.arch.bits else None
        if isinstance(ty, SimStruct):
            submembers = [self._fp_members(subty) for subty in ty.fields.values()]
        elif isinstance(ty, SimTypeFixedSizeArray) and ty.length is not None and ty.length <= 4:
            submembers = [self._fp_members(ty.elem_type)] * ty.length
        else:
            return None
        members = []
        for submember in submembers:
            if submember is None:
                return None
            members += submember
        return members

    def _hfa_loc(self, ty: SimType, fp_regs: Iterator[SimRegArg]) -> SimFunctionArgument:
        if isinstance(ty, SimStruct):
            return SimStructArg(ty, {name: self._hfa_loc(subty, fp_regs) for name, subty in ty.fields.items()})
        if isinstance(ty, SimTypeFixedSizeArray):
            assert ty.length is not None
            return SimArrayArg([self._hfa_loc(ty.elem_type, fp_regs) for _ in range(ty.length)])
        assert ty.size is not None
        return next(fp_regs).refine(ty.size // self.arch.byte_width, is_fp=True, arch=self.arch)


class SimCCAArch64LinuxSyscall(SimCCSyscall):
    # TODO: Make sure all the information is correct
    ARG_REGS = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    FP_ARG_REGS = []  # TODO: ???
    RETURN_VAL = SimRegArg("x0", 8)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 8)
    ARCH = archinfo.ArchAArch64

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.x8


class SimCCAArch64WindowsSyscall(SimCCSyscall):
    """
    The system call convention of Windows on AArch64.

    An ntdll stub is a bare "svc #index; ret": Windows encodes the service index in the SVC immediate rather than
    in a register, and the kernel recovers it from ESR_EL1 as the low 12 bits. Arguments follow the ordinary AArch64
    convention. See https://gracefulbits.wordpress.com/2018/07/26/system-call-dispatching-for-windows-on-arm64/.
    """

    ARG_REGS = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("x0", 8)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 8)
    ARCH = archinfo.ArchAArch64

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):  # type: ignore
        insn = state.mem[state.regs.ip_at_syscall - 4].dword.resolved
        if not ((insn & 0xFFE0001F) == 0xD4000001).is_true():
            l.error("AArch64 syscall number being queried at an address which is not an SVC")
            return claripy.BVV(0, 64)
        return ((insn >> 5) & 0xFFF).zero_extend(32)


class SimCCRISCV64(SimCC):
    _XLEN = 8  # Bytes
    ARG_REGS = [f"a{i}" for i in range(8)]
    FP_ARG_REGS = [f"fa{i}" for i in range(8)]
    FP_RETURN_VAL = SimRegArg("fa0", _XLEN)
    RETURN_VAL = SimRegArg("a0", _XLEN)
    RETURN_ADDR = SimRegArg("ra", _XLEN)
    CALLER_SAVED_REGS = ["ra"] + [f"a{i}" for i in range(8)] + [f"t{i}" for i in range(7)]
    STACK_ALIGNMENT = 16
    ARCH = archinfo.ArchRISCV64

    # https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/master/riscv-cc.adoc
    def next_arg(self, session, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        # TODO: Implement variable parameter passing
        # EXAMPLE:
        # struct F1 {float a, int b};
        # struct F2 {double a, float b, int c};
        # func(struct F1, struct F2, float a, int b);
        saved_full_state = session.getstate()

        classification = self._classify(arg_type)

        if "REFERENCE" in classification:
            arg_size = arg_type.size if arg_type.size is not None else 0
            slot_count = (arg_size + self.arch.bits - 1) // self.arch.bits
            referenced_locs = [SimStackArg(i * 8, 8) for i in range(slot_count)]
            main_loc = refine_locs_with_struct_type(self.arch, referenced_locs, arg_type)
            try:
                ptr_loc = next(session.int_iter)
            except StopIteration:
                ptr_loc = next(session.both_iter)
            return SimReferenceArgument(ptr_loc, main_loc)

        try:
            mapped = {"INTEGER": session.int_iter, "FLOAT": session.fp_iter}
            if isinstance(arg_type, SimStruct):  # struct
                is_flattened = any(c == "FLOAT" for c in classification)
                locs_dict = {}

                if is_flattened:  # The type of faN + aN
                    # struct {float a, int b} => {fa0, a0}
                    sorted_fields = sorted(arg_type.fields.items(), key=lambda item: arg_type.offsets[item[0]])
                    for i, (name, field_ty) in enumerate(sorted_fields):
                        cls = classification[i]

                        reg = next(session.fp_iter) if cls == "FLOAT" else next(session.int_iter)

                        is_field_fp = isinstance(field_ty, (SimTypeFloat, SimTypeDouble))
                        field_size_bits = field_ty.size if field_ty.size is not None else 0
                        locs_dict[name] = reg.refine(size=field_size_bits // 8, arch=self.arch, is_fp=is_field_fp)
                    return SimStructArg(arg_type, locs_dict)
                # The type of aN, a(N+1), ...
                # struct {double a, float b, int c} => {a1, a2}
                raw_locs = [next(mapped[cls]) for cls in classification]

                # upper
                bytes_per_reg = self.arch.bytes
                arg_size_bits = arg_type.size if arg_type.size is not None else 0
                arg_bytes = (arg_size_bits + self.arch.byte_width - 1) // self.arch.byte_width
                n_slots_needed = (arg_bytes + bytes_per_reg - 1) // bytes_per_reg

                if len(raw_locs) > n_slots_needed:
                    session.setstate(saved_full_state)
                    locs_to_use = [next(session.int_iter) for _ in range(n_slots_needed)]
                else:
                    locs_to_use = raw_locs

                for name, field_ty in arg_type.fields.items():
                    offset = arg_type.offsets[name]
                    field_size = (field_ty.size or 0) // 8

                    reg_idx = offset // self.arch.bytes
                    reg_offset = offset % self.arch.bytes

                    if reg_idx < len(locs_to_use):
                        base_reg = locs_to_use[reg_idx]

                        locs_dict[name] = base_reg.refine(
                            size=field_size,
                            offset=reg_offset,
                            arch=self.arch,
                            is_fp=False,  # i don't know if it's ok to set false
                        )
                return SimStructArg(arg_type, locs_dict)
            # int, float, union
            # float a => fa1
            # int b => a3
            raw_locs = [next(mapped[cls]) for cls in classification]
            return refine_locs_with_struct_type(self.arch, raw_locs, arg_type)
        except StopIteration:  # on stack
            session.setstate(saved_full_state)
            return self._allocate_on_stack(session, arg_type)

    def _allocate_on_stack(self, session, arg_type):
        required_align = self.arch.bytes
        current_offset = session.both_iter.getstate()
        aligned_offset = (current_offset + required_align - 1) // required_align * required_align

        session.both_iter.setstate(aligned_offset)

        size_bits = arg_type.size
        n_slots = (size_bits + self.arch.bits - 1) // self.arch.bits
        locs = [next(session.both_iter) for _ in range(n_slots)]
        return refine_locs_with_struct_type(self.arch, locs, arg_type)

    def _flatten(self, ty) -> dict[int, list] | None:
        result = defaultdict(list)
        if isinstance(ty, SimStruct):
            for field, subty in ty.fields.items():
                offset = ty.offsets[field]
                subresult = self._flatten(subty)
                if subresult is None:
                    return None
                for suboffset, subty_list in subresult.items():
                    result[offset + suboffset] += subty_list
        elif isinstance(ty, SimTypeFixedSizeArray):
            subresult = self._flatten(ty.elem_type)
            if subresult is None:
                return None

            if ty.elem_type.size is None:
                return None

            stride = ty.elem_type.size // self.arch.byte_width

            if ty.length is None:
                return None

            for idx in range(ty.length):
                for suboffset, subty_list in subresult.items():
                    result[idx * stride + suboffset] += subty_list
        else:
            result[0].append(ty)
        return result

    def _classify(self, arg_type):
        if isinstance(arg_type, (SimTypeFloat, SimTypeDouble)):
            return ["FLOAT"]

        size_bits = arg_type.size
        # > 2 * _XLEN (Bytes)
        # REFERENCE from psABI:
        # Scalars wider than 2 * XLEN bits are passed by reference
        # and are replaced in the argument list with the address.
        if size_bits > 2 * self.arch.bits:
            return ["REFERENCE"]

        if isinstance(arg_type, (SimStruct, SimTypeFixedSizeArray)):
            flat_map = self._flatten(arg_type)
            if flat_map is not None:
                all_types = [t for tys in flat_map.values() for t in tys]

                if 1 <= len(all_types) <= 2 and any(isinstance(t, (SimTypeFloat, SimTypeDouble)) for t in all_types):
                    res = []
                    for off in sorted(flat_map.keys()):
                        for t in flat_map[off]:
                            if isinstance(t, (SimTypeFloat, SimTypeDouble)):
                                res.append("FLOAT")
                            else:
                                res.append("INTEGER")
                    return res
        n_slots = (size_bits + self.arch.bits - 1) // self.arch.bits
        return ["INTEGER"] * n_slots


class SimCCRISCV64LinuxSyscall(SimCCSyscall):
    # reference: https://elixir.bootlin.com/linux/v6.13/source/arch/riscv/kernel/traps.c#L318
    _XLEN = 8  # Bytes
    ARG_REGS = [f"a{i}" for i in range(6)]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("a0", _XLEN)
    RETURN_ADDR = SimRegArg("ip_at_syscall", _XLEN)
    ARCH = archinfo.ArchRISCV64

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.a7


class SimCCO32(SimCC):
    ARG_REGS = ["a0", "a1", "a2", "a3"]
    FP_ARG_REGS = [
        "f12",
        "f13",
        "f14",
        "f15",
    ]  # Note double precision args are split between f12-f13, f14-f15 and single precision only use f12 and f14
    STACKARG_SP_BUFF = 16
    CALLER_SAVED_REGS = ["t9", "gp"]
    RETURN_ADDR = SimRegArg("ra", 4)
    RETURN_VAL = SimRegArg("v0", 4)
    OVERFLOW_RETURN_VAL = SimRegArg("v1", 4)
    ARCH = archinfo.ArchMIPS32

    # http://math-atlas.sourceforge.net/devel/assembly/mipsabi32.pdf Section 3-17
    def next_arg(self, session, arg_type):
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        state = session.getstate()
        classification = self._classify(arg_type)
        try:
            mapped_classes = []
            can_use_fp = True
            for idx, cls in enumerate(classification):
                if cls == "DOUBLEP":
                    # A double in 32-bit FPRs is an even/odd pair whose even register holds the low word on either
                    # byte order. refine_locs_with_struct_type takes locations in address order, and on big-endian
                    # the high word comes first in memory, so the odd register is listed first there.
                    pair = [next(session.fp_iter), next(session.fp_iter)]
                    if self.arch.memory_endness == archinfo.Endness.BE:
                        pair.reverse()
                    mapped_classes.extend(pair)
                    if isinstance(arg_type, SimStruct) and idx < 2 and can_use_fp:
                        next(session.fp_iter)  # consume next two fp regs since it's double precision
                        next(session.fp_iter)
                elif cls == "NO_CLASS":
                    raise NotImplementedError("Bug. Report to @rhelmot")
                elif cls == "MEMORY":
                    mapped_classes.append(next(session.both_iter))
                    can_use_fp = False
                elif cls == "INTEGER":
                    mapped_classes.append(next(session.int_iter))
                    can_use_fp = False
                elif cls == "SINGLEP":
                    if isinstance(arg_type, SimStruct):
                        if idx < 2 and can_use_fp:
                            mapped_classes.append(next(session.fp_iter))
                            next(session.int_iter)  # Need to take up the arg slot
                        else:
                            mapped_classes.append(next(session.both_iter))
                    else:
                        mapped_classes.append(next(session.fp_iter))
                        next(session.fp_iter)  # consume f13 or f15 since it's single precision

                else:
                    raise NotImplementedError("Bug. Report to @rhelmot")
        except StopIteration:
            session.setstate(state)
            mapped_classes = [next(session.both_iter) for _ in classification]

        return refine_locs_with_struct_type(self.arch, mapped_classes, arg_type)

    def _classify(self, ty, chunksize=None):
        if chunksize is None:
            chunksize = self.arch.bytes
        # treat BOT as INTEGER
        nchunks = 1 if isinstance(ty, SimTypeBottom) else (ty.size // self.arch.byte_width + chunksize - 1) // chunksize
        if isinstance(ty, (SimTypeInt, SimTypeChar, SimTypePointer, SimTypeNum, SimTypeBottom, SimTypeReference)):
            return ["INTEGER"] * nchunks
        if isinstance(ty, (SimTypeFloat,)):
            if ty.size == 64:
                return ["DOUBLEP"]
            if ty.size == 32:
                return ["SINGLEP"]
            return ["NO_CLASS"]
        if isinstance(ty, (SimStruct, SimTypeFixedSizeArray, SimUnion)):
            flattened = self._flatten(ty)
            if flattened is None:
                return ["MEMORY"] * nchunks
            result = ["NO_CLASS"] * nchunks
            for offset, subty_list in flattened.items():
                for subty in subty_list:
                    assert subty.size is not None
                    # is the smaller chunk size necessary? Genuinely unsure
                    subresult = self._classify(subty, chunksize=1)
                    idx_start = offset // chunksize
                    idx_end = (offset + ((subty.size or 0) // self.arch.byte_width) - 1) // chunksize
                    for i, idx in enumerate(range(idx_start, idx_end + 1)):
                        subclass = subresult[i * chunksize]
                        result[idx] = self._combine_classes(result[idx], subclass)
            return result
        if isinstance(ty, SimTypeRef):
            # unresolved type; we must treat it as a native integer
            return ["INTEGER"]
        l.error("Ummmmm... not sure what goes here. report bug to @rhelmot")
        return ["INTEGER"]

    def _combine_classes(self, cls1, cls2):
        if cls1 == cls2:
            return cls1
        if cls1 == "NO_CLASS":
            return cls2
        if cls2 == "NO_CLASS":
            return cls1
        if cls1 == "MEMORY" or cls2 == "MEMORY":
            return "MEMORY"
        if cls1 == "INTEGER" or cls2 == "INTEGER":
            return "INTEGER"
        return "SSE"

    def _flatten(self, ty) -> dict[int, list[SimType]] | None:
        result: dict[int, list[SimType]] = defaultdict(list)
        if isinstance(ty, SimStruct):
            if ty.packed:
                return None
            for field, subty in ty.fields.items():
                offset = ty.offsets[field]
                subresult = self._flatten(subty)
                if subresult is None:
                    return None
                for suboffset, subsubty_list in subresult.items():
                    result[offset + suboffset] += subsubty_list
        elif isinstance(ty, SimTypeFixedSizeArray):
            assert ty.length is not None and ty.elem_type.size is not None
            subresult = self._flatten(ty.elem_type)
            if subresult is None:
                return None
            for suboffset, subsubty_list in subresult.items():
                for idx in range(ty.length):
                    # TODO I think we need an explicit stride field on array types
                    result[idx * ty.elem_type.size // self.arch.byte_width + suboffset] += subsubty_list
        elif isinstance(ty, SimUnion):
            for subty in ty.members.values():
                subresult = self._flatten(subty)
                if subresult is None:
                    return None
                for suboffset, subsubty_list in subresult.items():
                    result[suboffset] += subsubty_list
        else:
            result[0].append(ty)
        return result


class SimCCO32LinuxSyscall(SimCCSyscall):
    # TODO: Make sure all the information is correct
    ARG_REGS = ["a0", "a1", "a2", "a3"]
    FP_ARG_REGS = []  # TODO: ???
    # the kernel reads the fifth argument and later arguments from sp+16
    STACKARG_SP_BUFF = 16
    RETURN_VAL = SimRegArg("v0", 4)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 4)
    ARCH = archinfo.ArchMIPS32

    ERROR_REG = SimRegArg("a3", 4)
    SYSCALL_ERRNO_START = -1133

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.v0


class SimCCN64(SimCC):
    ARG_REGS = ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    CALLER_SAVED_REGS = ["t9", "gp"]
    FP_ARG_REGS = []  # TODO: ???
    STACKARG_SP_BUFF = 32
    RETURN_ADDR = SimRegArg("ra", 8)
    RETURN_VAL = SimRegArg("v0", 8)
    ARCH = archinfo.ArchMIPS64


SimCCO64 = SimCCN64  # compatibility


class SimCCN32(SimCCN64):
    """
    n32 passes its arguments like n64 does and differs only in the width of a pointer.
    """

    ARCH = archinfo.ArchMIPSN32
    ARG_SLOT_SIZE = 8


class SimCCN64LinuxSyscall(SimCCSyscall):
    ARG_REGS = ["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    FP_ARG_REGS = []  # TODO: ???
    RETURN_VAL = SimRegArg("v0", 8)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 8)
    ARCH = archinfo.ArchMIPS64

    ERROR_REG = SimRegArg("a3", 8)
    SYSCALL_ERRNO_START = -1133

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.v0


class SimCCN32LinuxSyscall(SimCCN64LinuxSyscall):
    ARCH = archinfo.ArchMIPSN32
    ARG_SLOT_SIZE = 8


class SimCCPowerPC(SimCC):
    ARG_REGS = ["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    FP_ARG_REGS = ["fpr1", "fpr2", "fpr3", "fpr4", "fpr5", "fpr6", "fpr7", "fpr8"]
    STACKARG_SP_BUFF = 8
    RETURN_ADDR = SimRegArg("lr", 4)
    RETURN_VAL = SimRegArg("r3", 4)
    OVERFLOW_RETURN_VAL = SimRegArg("r4", 4)
    FP_RETURN_VAL = SimLyingRegArg("fpr1")  # single-precision values travel as doubles
    ARCH = archinfo.ArchPPC32


class SimCCPowerPCLinuxSyscall(SimCCSyscall):
    # TODO: Make sure all the information is correct
    ARG_REGS = ["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("r3", 4)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 4)
    ARCH = archinfo.ArchPPC32

    ERROR_REG = SimRegArg("cr0_0", 1)
    SYSCALL_ERRNO_START = -515

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.r0


class SimCCPowerPC64(SimCC):
    ARG_REGS = ["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    FP_ARG_REGS = [f"fpr{i}" for i in range(1, 14)]
    STACKARG_SP_BUFF = 0x70
    RETURN_ADDR = SimRegArg("lr", 8)
    RETURN_VAL = SimRegArg("r3", 8)
    FP_RETURN_VAL = SimLyingRegArg("fpr1")  # single-precision values travel as doubles
    ARCH = archinfo.ArchPPC64

    # ELFv2: https://openpowerfoundation.org/specifications/64bitelfabi/ section 2.2.3
    # ELFv1: https://refspecs.linuxfoundation.org/ELF/ppc64/PPC-elf64abi.html section 3.2.3
    def next_arg(self, session: ArgSession, arg_type: SimType) -> SimFunctionArgument:
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, (SimTypeArray, SimTypeFixedSizeArray)):  # hack, as in SimCC.next_arg
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        if arg_type._arch is None:
            arg_type = arg_type.with_arch(self.arch)
        if opaque_cpp_class(arg_type):
            # A class sim_type could not resolve has a size and no members. Pass it as an integer of
            # that size, which is what SimCCSystemVAMD64._classify calls it: refine_locs_with_struct_type
            # would lay it out as a 32-bit int whatever its size.
            assert arg_type.size is not None
            arg_type = SimTypeNum(arg_type.size, signed=False).with_arch(self.arch)
        aggregate = isinstance(arg_type, (SimStruct, SimUnion))
        wide_integer = (
            isinstance(arg_type, (SimTypeReg, SimTypeNum))
            and not isinstance(arg_type, SimTypeFloat)
            and arg_type.size is not None
            and arg_type.size > self.arch.bits
        )
        if arg_type.size is None or not (aggregate or wide_integer):
            # A scalar that fits one doubleword, any floating-point value, and a type with no layout of
            # its own (a string, whose size is a placeholder) are placed by the base class as before.
            return super().next_arg(session, arg_type)

        # An integer wider than a doubleword, and any struct or union, is passed by value in as many
        # consecutive doublewords of the parameter save area as it needs. The first eight are r3-r10
        # and the rest are memory, and an argument may take the last register and carry on into memory.
        size = (arg_type.size + self.arch.byte_width - 1) // self.arch.byte_width
        if aggregate and not size:
            # Only "each parameter of a non-zero size is allocated to at least one doubleword", so an
            # empty aggregate takes none, as it does in SimCCSystemVAMD64.
            return refine_locs_with_struct_type(self.arch, [], arg_type)
        alignment = self._aggregate_alignment(arg_type) if aggregate else 1
        # The size of an aggregate "is always a multiple of the alignment of the object", which includes
        # its tail padding. SimUnion's size leaves that padding out (union {int; char[5]} is 5 bytes to it
        # and 8 to C), and SimStruct's did too before SimStruct.size learned to add it, so round the size
        # up here; a size that already includes the padding is unchanged. Without it every later argument
        # lands a doubleword early and a short aggregate sits at the wrong end of its doubleword on
        # big-endian.
        size = (size + alignment - 1) // alignment * alignment
        first = self._next_doubleword(session)
        if alignment > self.arch.bytes and self._save_area_index(first) % 2:
            # An aggregate is aligned by its own alignment, so one that needs more than a doubleword
            # starts on an even one and the doubleword before it is skipped.
            first = self._next_doubleword(session)
        locs = [first] + [self._next_doubleword(session) for _ in range(self._doublewords(size) - 1)]
        if not aggregate:
            # the doublewords are in address order
            return SimComboArg(_least_significant_first(self.arch, locs))
        # An aggregate smaller than a doubleword sits in the least-significant bits of it, which is the
        # highest-addressed bytes on big-endian. One a doubleword or wider is padded at its tail and starts
        # at offset 0.
        big_endian = self.arch.memory_endness == archinfo.Endness.BE
        offset = self.arch.bytes - size if big_endian and size < self.arch.bytes else 0
        return refine_locs_with_struct_type(self.arch, locs, arg_type, offset=offset)

    def _doublewords(self, size: int) -> int:
        """How many doublewords of the parameter save area an argument of ``size`` bytes occupies."""
        return (size + self.arch.bytes - 1) // self.arch.bytes

    @staticmethod
    def _aggregate_alignment(arg_type: SimType) -> int:
        """An aggregate's alignment in bytes, which its size is rounded up to.

        It also decides whether the aggregate starts on an even doubleword: gcc's
        ``rs6000_function_arg_boundary`` returns 128 for an aggregate aligned to more than 64 bits, and
        ``PARM_BOUNDARY`` for a scalar, which is why only an aggregate is asked. An aggregate none of
        whose members can say how it is aligned (its alignment is NotImplemented) is taken as
        byte-aligned.
        """
        alignment = arg_type.alignment
        return alignment if isinstance(alignment, int) and alignment > 0 else 1

    def _save_area_index(self, loc: SimFunctionArgument) -> int:
        """Which doubleword of the parameter save area a location is, counting from zero."""
        if isinstance(loc, SimRegArg):
            return self.ARG_REGS.index(loc.reg_name)
        assert isinstance(loc, SimStackArg)
        offset = loc.stack_offset - self.STACKARG_SP_BUFF - self.STACKARG_SP_DIFF
        return len(self.ARG_REGS) + offset // self.arch.bytes

    def _next_doubleword(self, session: ArgSession) -> SimFunctionArgument:
        """The next doubleword of the parameter save area: a register while there is one, then memory."""
        try:
            return next(session.int_iter)
        except StopIteration:
            return next(session.both_iter)


class SimCCPowerPC64LinuxSyscall(SimCCSyscall):
    # TODO: Make sure all the information is correct
    ARG_REGS = ["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("r3", 8)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 8)
    ARCH = archinfo.ArchPPC64

    ERROR_REG = SimRegArg("cr0_0", 1)
    SYSCALL_ERRNO_START = -515

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.r0


class SimCCSoot(SimCC):
    ARCH = archinfo.ArchSoot
    ARG_REGS = []

    def setup_callsite(self, state, ret_addr, args, prototype, stack_base=None, alloc_base=None, grow_like_stack=True):
        angr.engines.SootMixin.setup_callsite(state, args, ret_addr)

    @staticmethod
    def guess_prototype(args, prototype=None):
        # uhhhhhhhhhhhhhhhh
        return None


class SimCCUnknown(SimCC):
    """
    Represent an unknown calling convention.
    """

    @staticmethod
    def _match(arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # type: ignore  # pylint: disable=unused-argument
        # It always returns True
        return True

    def __repr__(self):
        return f"<SimCCUnknown - {self.arch.name}>"


class SimCCS390X(SimCC):
    ARG_REGS = ["r2", "r3", "r4", "r5", "r6"]
    FP_ARG_REGS = ["f0", "f2", "f4", "f6"]
    STACKARG_SP_BUFF = 0xA0
    RETURN_ADDR = SimRegArg("r14", 8)
    RETURN_VAL = SimRegArg("r2", 8)
    FP_RETURN_VAL = SimRegArg("f0", 8)
    ARCH = archinfo.ArchS390X

    def _next_arg_scalar(self, session, arg_type):
        loc = super().next_arg(session, arg_type)
        return self._fpr_short_in_high_half(loc)

    @staticmethod
    def _fpr_short_in_high_half(loc):
        # a short float occupies the leftmost (lower-addressed) 32 bits of an FPR, not the big-endian low half
        if isinstance(loc, SimRegArg) and loc.is_fp and loc.reg_offset != 0:
            return SimRegArg(loc.reg_name, loc.size, 0, is_fp=True, clear_entire_reg=loc.clear_entire_reg)
        return loc

    def return_val(self, ty, perspective_returned=False):
        return self._fpr_short_in_high_half(super().return_val(ty, perspective_returned=perspective_returned))

    def next_arg(self, session, arg_type):
        # zSeries ELF ABI: values wider than 8 bytes (long double, __int128) and aggregates whose size is not 1, 2, 4
        # or 8 are passed by reference: the caller passes a pointer to its own copy in the next GPR or stack slot.
        if isinstance(arg_type, TypeRef):
            arg_type = arg_type.type
        if isinstance(arg_type, SimTypeArray):
            arg_type = SimTypePointer(arg_type.elem_type).with_arch(self.arch)
        if isinstance(arg_type, SimTypeBottom):
            return self._next_arg_scalar(session, arg_type)
        if arg_type.size is None:
            return self._next_arg_scalar(session, arg_type)
        byte_size = arg_type.size // self.arch.byte_width
        is_aggregate = isinstance(arg_type, (SimStruct, SimUnion, SimTypeFixedSizeArray))
        if is_aggregate and byte_size in (1, 2, 4, 8):
            return self._next_arg_scalar(session, SimTypeNum(arg_type.size, signed=False).with_arch(self.arch))
        if not is_aggregate and byte_size <= self.arch.bytes:
            return self._next_arg_scalar(session, arg_type)

        try:
            ptr_loc = next(session.int_iter)
        except StopIteration:
            ptr_loc = next(session.both_iter)
        ptr_loc = ptr_loc.refine(size=self.arch.bytes, is_fp=False, arch=self.arch)
        referenced_locs = [SimStackArg(offset, self.arch.bytes) for offset in range(0, byte_size, self.arch.bytes)]
        referenced_loc = refine_locs_with_struct_type(self.arch, referenced_locs, arg_type)
        return SimReferenceArgument(ptr_loc, referenced_loc)


class SimCCS390XLinuxSyscall(SimCCSyscall):
    ARG_REGS = ["r2", "r3", "r4", "r5", "r6", "r7"]
    FP_ARG_REGS = []
    RETURN_VAL = SimRegArg("r2", 8)
    RETURN_ADDR = SimRegArg("ip_at_syscall", 8)
    ARCH = archinfo.ArchS390X

    @classmethod
    def _match(cls, arch, args, sp_delta, unused_hint=None, extra_pop=None, **kwargs):  # pylint: disable=unused-argument
        # never appears anywhere except syscalls
        return False

    @staticmethod
    def syscall_num(state):
        return state.regs.r1


CC: dict[str, dict[str, list[type[SimCC]]]] = {
    "AMD64": {
        "default": [SimCCSystemVAMD64],
        "Linux": [SimCCSystemVAMD64],
        "Win32": [SimCCMicrosoftAMD64, SimCCMicrosoftAMD64NoStructReturn],
    },
    "X86": {
        "default": [SimCCCdecl],
        "Linux": [SimCCCdecl],
        "CGC": [SimCCCdecl],
        "Win32": [SimCCStdcall, SimCCMicrosoftCdecl, SimCCMicrosoftFastcall, SimCCMicrosoftThiscall],
    },
    "ARMEL": {
        "default": [SimCCARM],
        "Linux": [SimCCARM],
    },
    "ARMHF": {
        "default": [SimCCARMHF, SimCCARM],
        "Linux": [SimCCARMHF, SimCCARM],
    },
    "ARMCortexM": {
        "default": [SimCCARMHF, SimCCARM],
        "Linux": [SimCCARMHF, SimCCARM],
    },
    "MIPS32": {
        "default": [SimCCO32],
        "Linux": [SimCCO32],
    },
    "MIPS64": {
        "default": [SimCCN64],
        "Linux": [SimCCN64],
    },
    "MIPSN32": {
        "default": [SimCCN32],
        "Linux": [SimCCN32],
    },
    "PPC32": {
        "default": [SimCCPowerPC],
        "Linux": [SimCCPowerPC],
    },
    "PPC64": {
        "default": [SimCCPowerPC64],
        "Linux": [SimCCPowerPC64],
    },
    "AARCH64": {
        "default": [SimCCAArch64],
        "Linux": [SimCCAArch64],
    },
    "S390X": {
        "default": [SimCCS390X],
        "Linux": [SimCCS390X],
    },
    "RISCV64": {"default": [SimCCRISCV64], "Linux": [SimCCRISCV64]},
}


DEFAULT_CC: dict[str, dict[str, type[SimCC]]] = {
    "AMD64": {"Linux": SimCCSystemVAMD64, "Win32": SimCCMicrosoftAMD64, "UEFI": SimCCMicrosoftAMD64},
    "X86": {"Linux": SimCCCdecl, "CGC": SimCCCdecl, "Win32": SimCCMicrosoftCdecl, "UEFI": SimCCMicrosoftCdecl},
    "ARMEL": {"Linux": SimCCARM, "UEFI": SimCCARM},
    "ARMHF": {"Linux": SimCCARMHF},
    "ARMCortexM": {"Linux": SimCCARMHF},
    "MIPS32": {"Linux": SimCCO32},
    "MIPS64": {"Linux": SimCCN64},
    "MIPSN32": {"Linux": SimCCN32},
    "PPC32": {"Linux": SimCCPowerPC},
    "PPC64": {"Linux": SimCCPowerPC64},
    "AARCH64": {"Linux": SimCCAArch64, "UEFI": SimCCAArch64},
    "Soot": {"Linux": SimCCSoot},
    "AVR8": {"Linux": SimCCUnknown},
    "MSP": {"Linux": SimCCUnknown},
    "S390X": {"Linux": SimCCS390X},
    "RISCV64": {"Linux": SimCCRISCV64, "UEFI": SimCCRISCV64},
}


# Conventions that only apply to binaries written in a particular language, keyed by
# language -> architecture -> platform. These are deliberately kept out of CC/DEFAULT_CC so that they
# are never considered for binaries of other languages.
CC_BY_LANGUAGE: dict[str, dict[str, dict[str, list[type[SimCC]]]]] = {
    "go": {
        "AMD64": {
            "default": [SimCCGoAMD64],
            "Linux": [SimCCGoAMD64],
            "Win32": [SimCCGoAMD64],
        },
        "AARCH64": {
            "default": [SimCCGoAArch64],
            "Linux": [SimCCGoAArch64],
            "Win32": [SimCCGoAArch64],
        },
        "X86": {
            "default": [SimCCGoX86],
            "Linux": [SimCCGoX86],
            "Win32": [SimCCGoX86],
        },
        "ARMEL": {
            "default": [SimCCGoARM],
            "Linux": [SimCCGoARM],
            "Win32": [SimCCGoARM],
        },
        "ARMHF": {
            "default": [SimCCGoARM],
            "Linux": [SimCCGoARM],
            "Win32": [SimCCGoARM],
        },
    },
}

DEFAULT_CC_BY_LANGUAGE: dict[str, dict[str, dict[str, type[SimCC]]]] = {
    "go": {
        "AMD64": {
            "default": SimCCGoAMD64,
            "Linux": SimCCGoAMD64,
            "Win32": SimCCGoAMD64,
        },
        "AARCH64": {
            "default": SimCCGoAArch64,
            "Linux": SimCCGoAArch64,
            "Win32": SimCCGoAArch64,
        },
        "X86": {
            "default": SimCCGoX86,
            "Linux": SimCCGoX86,
            "Win32": SimCCGoX86,
        },
        "ARMEL": {
            "default": SimCCGoARM,
            "Linux": SimCCGoARM,
            "Win32": SimCCGoARM,
        },
        "ARMHF": {
            "default": SimCCGoARM,
            "Linux": SimCCGoARM,
            "Win32": SimCCGoARM,
        },
    },
}


def register_default_cc_by_language(language: str, arch: str, cc: type[SimCC], platform: str = "Linux"):
    DEFAULT_CC_BY_LANGUAGE.setdefault(language, {}).setdefault(arch, {})[platform] = cc
    ccs = CC_BY_LANGUAGE.setdefault(language, {}).setdefault(arch, {}).setdefault(platform, [])
    if cc not in ccs:
        ccs.append(cc)


def _language_cc_map[T](
    registry: dict[str, dict[str, dict[str, T]]], arch: str, platform: str, language: str | None
) -> T | None:
    """
    Look up a language-specific calling convention entry, falling back to the "default" platform.
    """
    if language is None:
        return None
    by_arch = registry.get(language)
    if by_arch is None:
        return None
    entry = by_arch.get(arch) or by_arch.get(unify_arch_name(arch))
    if entry is None:
        return None
    return entry.get(platform) or entry.get("default")


def register_default_cc(arch: str, cc: type[SimCC], platform: str = "Linux"):
    if arch not in DEFAULT_CC:
        DEFAULT_CC[arch] = {}
    DEFAULT_CC[arch][platform] = cc
    if arch not in CC:
        CC[arch] = {}
    if platform not in CC[arch]:
        CC[arch][platform] = [cc]
        if platform != "default":
            CC[arch]["default"] = [cc]
    else:
        if cc not in CC[arch][platform]:
            CC[arch][platform].append(cc)


ARCH_NAME_ALIASES = {
    "X86": ["x8632"],
    "AMD64": ["x86-64", "x86_64", "x8664"],
    "ARMEL": [],
    "ARMHF": [],
    "ARMCortexM": [],
    "AARCH64": ["arm64", "aarch64"],
    "MIPS32": [],
    "MIPS64": [],
    "MIPSN32": ["mipsn32"],
    "PPC32": ["powerpc32"],
    "PPC64": ["powerpc64"],
    "RISCV64": ["riscv64"],
    "Soot": [],
    "AVR8": ["avr8"],
    "MSP": [],
    "S390X": [],
}

ALIAS_TO_ARCH_NAME = {}
for k, vs in ARCH_NAME_ALIASES.items():
    for v in vs:
        ALIAS_TO_ARCH_NAME[v] = k


def default_cc(
    arch: str,
    platform: str | None = "Linux",
    language: str | None = None,
    syscall: bool = False,
    default: type[SimCC] | None = None,
) -> type[SimCC] | None:
    """
    Return the default calling convention for a given architecture, platform, and language combination.

    :param arch:        The architecture name.
    :param platform:    The platform name (e.g., "Linux" or "Win32").
    :param language:    The programming language name (e.g., "go").
    :param syscall:     Return syscall convention (True), or normal calling convention (False, default).
    :param default:     The default calling convention to return if nothing fits.
    :return:            A default calling convention class if we can find one for the architecture, platform, and
                        language combination, or the default if nothing fits.
    """

    if platform is None:
        platform = "Linux"

    if not syscall:
        lang_cc = _language_cc_map(DEFAULT_CC_BY_LANGUAGE, arch, platform, language)
        if lang_cc is not None:
            return lang_cc

    cc_map = SYSCALL_CC if syscall else DEFAULT_CC

    if arch in cc_map:
        if platform not in cc_map[arch]:
            if default is not None:
                return default
            if "Linux" in cc_map[arch]:
                return cc_map[arch]["Linux"]
            if "default" in cc_map[arch]:
                return cc_map[arch]["default"]
        return cc_map[arch][platform]

    alias = unify_arch_name(arch)
    if alias not in cc_map or platform not in cc_map[alias]:
        return default
    return cc_map[alias][platform]


def project_language(project) -> str | None:
    """
    The source language to pick a calling convention for, or None when there is no confident answer.

    A language-specific ABI reinterprets every argument and return value in the binary, so a detection that rests on
    something as thin as a single matching symbol name is not acted upon.
    """
    if project is None or not project.language_is_certain:
        return None
    languages = project.languages()
    return languages[0] if languages else None


def default_cc_for_project(project, syscall: bool = False, default: type[SimCC] | None = None) -> type[SimCC] | None:
    """
    Return the default calling convention for a project, taking its architecture, platform and detected source
    language into account.
    """
    if project is None:
        return default
    language = project_language(project)
    if language == "go" and not syscall:
        go_cc = go_cc_class_for_project(project)
        if go_cc is not None:
            return go_cc
    return default_cc(
        project.arch.name,
        platform=project.simos.name if project.simos is not None else None,
        language=language,
        syscall=syscall,
        default=default,
    )


def unify_arch_name(arch: str) -> str:
    """
    Return the unified architecture name.

    :param arch:    The architecture name.
    :return:        A unified architecture name.
    """

    if ":" in arch:
        # Sleigh architecture names
        chunks = arch.lower().split(":")
        if len(chunks) >= 3:
            arch_base, _, bits = chunks[:3]

            if arch_base in ALIAS_TO_ARCH_NAME:
                return ALIAS_TO_ARCH_NAME[arch_base]

            base_with_bits = f"{arch_base}{bits}"
            if base_with_bits in ALIAS_TO_ARCH_NAME:
                return ALIAS_TO_ARCH_NAME[base_with_bits]

    return arch


SYSCALL_CC: dict[str, dict[str, type[SimCCSyscall]]] = {
    "X86": {
        "default": SimCCX86LinuxSyscall,
        "Linux": SimCCX86LinuxSyscall,
        "FreeBSD": SimCCX86FreeBSDSyscall,
        "Win32": SimCCX86WindowsSyscall,
        "CGC": SimCCX86LinuxSyscall,
    },
    "AMD64": {
        "default": SimCCAMD64LinuxSyscall,
        "Linux": SimCCAMD64LinuxSyscall,
        # FreeBSD takes the number in rax and the arguments in rdi, rsi, rdx, r10, r8, r9,
        # exactly where Linux does.
        "FreeBSD": SimCCAMD64LinuxSyscall,
        "Win32": SimCCAMD64WindowsSyscall,
    },
    "ARMEL": {
        "default": SimCCARMLinuxSyscall,
        "Linux": SimCCARMLinuxSyscall,
        "Win32": SimCCARMWindowsSyscall,
    },
    "ARMCortexM": {
        # FIXME: TODO: This is wrong.  Fill in with a real CC when we support CM syscalls
        "default": SimCCARMLinuxSyscall,
    },
    "ARMHF": {
        "default": SimCCARMLinuxSyscall,
        "Linux": SimCCARMLinuxSyscall,
        "Win32": SimCCARMWindowsSyscall,
    },
    "AARCH64": {
        "default": SimCCAArch64LinuxSyscall,
        "Linux": SimCCAArch64LinuxSyscall,
        # FreeBSD takes the number in x8 and the arguments from x0 on, exactly where Linux
        # does.
        "FreeBSD": SimCCAArch64LinuxSyscall,
        "Win32": SimCCAArch64WindowsSyscall,
    },
    "MIPS32": {
        "default": SimCCO32LinuxSyscall,
        "Linux": SimCCO32LinuxSyscall,
    },
    "MIPS64": {
        "default": SimCCN64LinuxSyscall,
        "Linux": SimCCN64LinuxSyscall,
    },
    "MIPSN32": {
        "default": SimCCN32LinuxSyscall,
        "Linux": SimCCN32LinuxSyscall,
    },
    "PPC32": {
        "default": SimCCPowerPCLinuxSyscall,
        "Linux": SimCCPowerPCLinuxSyscall,
    },
    "PPC64": {
        "default": SimCCPowerPC64LinuxSyscall,
        "Linux": SimCCPowerPC64LinuxSyscall,
    },
    "S390X": {
        "default": SimCCS390XLinuxSyscall,
        "Linux": SimCCS390XLinuxSyscall,
    },
    "RISCV64": {
        "default": SimCCRISCV64LinuxSyscall,
        "Linux": SimCCRISCV64LinuxSyscall,
    },
}


def register_syscall_cc(arch, os, cc):
    if arch not in SYSCALL_CC:
        SYSCALL_CC[arch] = {}
    SYSCALL_CC[arch][os] = cc


CC_NAMES = {}

cls_queue = [SimCC]
while cls_queue:
    cls_ = cls_queue.pop()
    if cls_ is not SimCC and cls_.__name__ not in CC_NAMES:
        CC_NAMES[cls_.__name__] = cls_
    if cls_.__subclasses__():
        cls_queue.extend(cls_.__subclasses__())


SyscallCC = SYSCALL_CC
DefaultCC = DEFAULT_CC


# Names used for the statically-linked MSVC stack-probe helper across toolchains.
_STACK_PROBE_NAMES = frozenset(
    {"__chkstk", "_chkstk", "__alloca_probe", "_alloca_probe", "___chkstk_ms", "__chkstk_ms"}
)


def is_stack_probe(func: Function) -> bool:
    """
    Return True if ``func`` is a Windows stack-probe / alloca-probe helper (``__chkstk`` / ``__alloca_probe``).
    """
    if func.info.get("is_alloca_probe", False) is True:
        return True
    return func.name in _STACK_PROBE_NAMES  # fallback


def call_clobbered_regs(cc: SimCC, target: Function | None, arch: archinfo.Arch) -> list[str]:
    """
    Return the caller-saved (clobbered) register names for a call to ``target`` under calling convention ``cc``.

    This function is aware of special behaviors of functions, such as stack-probe callees (``__chkstk`` /
    ``__alloca_probe``). Future logic for other special functions may be added to this function as needed.
    """
    if target is not None and target.name == "_security_check_cookie" and arch.name in {"X86", "AMD64"}:
        return []
    if target is not None and is_stack_probe(target):
        return ["rax"] if arch.name == "AMD64" else ["eax"] if arch.name == "X86" else []
    return list(cc.CALLER_SAVED_REGS)
