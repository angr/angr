"""
This module contains symbolic implementations of VEX operations.
"""

# pylint:disable=no-member
from __future__ import annotations

import collections
import itertools
import logging
import math
import operator
import re
from functools import partial

import pyvex

from angr import claripy
from angr.errors import SimOperationError, SimValueError, SimZeroDivisionException, UnsupportedIROpError
from angr.state_plugins.sim_action_object import SimActionObject

l = logging.getLogger(name=__name__)


#
# The more sane approach
#

OP_ATTRS_PATTERN = re.compile(
    r"^Iop_"
    r"(?P<generic_name>\D+?)??"
    r"(?P<from_type>[IFDV])??"
    r"(?P<from_signed>[US])??"
    r"(?P<from_size>\d+)??"
    r"(?P<from_signed_back>[US])??"
    # this screws up CmpLE: r'(?P<e_flag>E)??'
    r"("
    r"(?P<from_side>HL|HI|L|LO|lo)??"
    r"(?P<conversion>to|as)"
    r"(?P<to_type>Int|I|F|D|V)??"
    r"(?P<to_size>\d+)??"
    r"(?P<to_signed>[US])??"
    r")??"
    # special logic for SetV128lo32/64
    r"("
    r"(?P<set_side>lo)"
    r"(?P<set_size>\d+)"
    r")??"
    r"(?P<vector_info>\d+U?S?F?0?x\d+)??"
    r"(?P<rounding_mode>_R([ZPNM])|_DEP)?$"
)


def op_attrs(p):
    m = OP_ATTRS_PATTERN.match(p)

    if not m:
        return None
    attrs = m.groupdict()

    attrs["from_signed"] = attrs["from_signed_back"] if attrs["from_signed"] is None else attrs["from_signed"]
    attrs.pop("from_signed_back", None)
    if attrs["rounding_mode"] is not None:
        attrs["rounding_mode"] = attrs["rounding_mode"].lstrip("_")
    if attrs["generic_name"] == "CmpOR":
        assert attrs["from_type"] == "D"
        attrs["generic_name"] = "CmpORD"
        attrs["from_type"] = None

    # fix up vector stuff
    vector_info = attrs.pop("vector_info", None)
    if vector_info:
        vm = re.match(
            r"^(?P<vector_size>\d+)?"
            r"(?P<vector_signed>[US])?"
            r"(?P<vector_type>[FD])?"
            r"(?P<vector_zero>0)?"
            r"x"
            r"(?P<vector_count>\d+)?$",
            vector_info,
        )
        attrs.update(vm.groupdict())

    return attrs


all_operations = list(pyvex.irop_enums_to_ints.keys())
operations: dict[str, SimIROp] = {}
classified = set()
unclassified = set()
unsupported = set()
explicit_attrs = {
    "Iop_64x4toV256": {
        "generic_name": "64x4",
        "to_size": 256,
    },
    "Iop_Yl2xF64": {
        "generic_name": "Yl2x",
        "to_size": 64,
    },
    "Iop_Yl2xp1F64": {
        "generic_name": "Yl2xp1",
        "to_size": 64,
    },
    "Iop_V256to64_0": {
        "generic_name": "unpack",
        "to_size": 64,
    },
    "Iop_V256to64_1": {
        "generic_name": "unpack",
        "to_size": 64,
    },
    "Iop_V256to64_2": {
        "generic_name": "unpack",
        "to_size": 64,
    },
    "Iop_V256to64_3": {
        "generic_name": "unpack",
        "to_size": 64,
    },
    "Iop_V256toV128_0": {
        "generic_name": "unpack",
        "to_size": 128,
    },
    "Iop_V256toV128_1": {
        "generic_name": "unpack",
        "to_size": 128,
    },
    "Iop_SliceV128": {
        "generic_name": "slice",
        "to_size": 128,
    },
    # AVX-512: the trailing _N stops these matching the generic pattern
    **{
        f"Iop_V512to64_{_i}": {
            "generic_name": "unpack",
            "to_size": 64,
        }
        for _i in range(8)
    },
    **{
        f"Iop_V512toV256_{_i}": {
            "generic_name": "unpack",
            "to_size": 256,
        }
        for _i in range(2)
    },
    "Iop_Reverse32sIn64_x2": {
        "generic_name": "reverse",
        "to_size": 128,
    },
}

for _vec_lanewidth in (8, 16, 32, 64):
    for _vec_width in (64, 128):
        _vec_count = _vec_width // _vec_lanewidth
        if _vec_count <= 1:
            continue

        # the regex thinks the I is an integral descriptor
        explicit_attrs[f"Iop_InterleaveHI{_vec_lanewidth}x{_vec_count}"] = {
            "generic_name": "InterleaveHI",
            "to_size": _vec_width,
            "vector_size": _vec_lanewidth,
            "vector_count": _vec_count,
        }


def make_operations():
    for p in all_operations:
        if p in ("Iop_INVALID", "Iop_LAST"):
            continue

        try:
            attrs = explicit_attrs[p]
        except KeyError:
            attrs = op_attrs(p)

        if attrs is None:
            unclassified.add(p)
        else:
            classified.add(p)
            try:
                operations[p] = SimIROp(p, **attrs)
            except SimOperationError:
                unsupported.add(p)

    l.debug(
        "%d matched (%d supported) and %d unmatched operations", len(classified), len(operations), len(unclassified)
    )


arithmetic_operation_map = {
    "Add": "__add__",
    "Sub": "__sub__",
    "Mul": "__mul__",
    "Div": "__floordiv__",
    "Neg": "Neg",
    "Abs": "Abs",
    "Mod": "__mod__",
}
shift_operation_map = {
    "Shl": "__lshift__",
    "Shr": "LShR",
    "Sar": "__rshift__",
}
bitwise_operation_map = {
    "Xor": "__xor__",
    "Or": "__or__",
    "And": "__and__",
    "Not": "__invert__",
}

operation_map = {}
operation_map.update(arithmetic_operation_map)
operation_map.update(shift_operation_map)
operation_map.update(bitwise_operation_map)

rm_map = {
    0: claripy.fp.RM.RM_NearestTiesEven,
    1: claripy.fp.RM.RM_TowardsNegativeInf,
    2: claripy.fp.RM.RM_TowardsPositiveInf,
    3: claripy.fp.RM.RM_TowardsZero,
    4: claripy.fp.RM.RM_NearestTiesAwayFromZero,
}


def translate_rm(rm_num):
    if rm_num.symbolic:
        l.warning("symbolic rounding mode found, using default")
        return claripy.fp.RM.default()
    rm = rm_map.get(rm_num.concrete_value)
    if rm is None:
        raise UnsupportedIROpError(f"unsupported rounding mode {rm_num.concrete_value}")
    return rm


generic_names = set()
conversions = collections.defaultdict(list)
unsupported_conversions = []
add_operations = []
other_operations = []
vector_operations = []
fp_ops = set()
common_unsupported_generics = collections.Counter()


# AVX-512 ops that parse into something the generic machinery would happily
# execute, but with the wrong semantics. Blocking them here turns a silently
# wrong result into an UnsupportedIROpError (which BYPASS_UNSUPPORTED_IROP can
# still turn into a fresh symbol).
UNSUPPORTED_EVEX_OPS = frozenset(
    # Float compares returning an opmask. The generic float-compare handler
    # produces a full-width vector, not the mask libVEX declares, and the
    # 32 AVX predicates have NaN behaviour the generic path does not model.
    [f"Iop_Cmp32Fx{n}" for n in (4, 8, 16)] + [f"Iop_Cmp64Fx{n}" for n in (2, 4, 8)]
)


def supports_vector(f):
    f.supports_vector = True
    return f


class SimIROp:
    """
    A symbolic version of a Vex IR operation.
    """

    __slots__ = (
        "_calculate",
        "_conversion",
        "_float",
        "_from_side",
        "_from_signed",
        "_from_size",
        "_from_type",
        "_generic_name",
        "_output_size_bits",
        "_output_type",
        "_rounding_mode",
        "_set_side",
        "_set_size",
        "_to_signed",
        "_to_size",
        "_to_type",
        "_vector_count",
        "_vector_signed",
        "_vector_size",
        "_vector_type",
        "_vector_zero",
        "name",
        "op_attrs",
    )

    def __init__(self, name, **attrs):
        if name in UNSUPPORTED_EVEX_OPS:
            raise SimOperationError(f"{name} is not implemented")
        self.name = name
        self.op_attrs = attrs

        self._generic_name: str = None
        self._from_size = None
        self._from_side = None
        self._from_type = None
        self._from_signed = None
        self._to_size = None
        self._to_type = None
        self._to_signed = None
        self._set_side = None
        self._set_size = None
        self._conversion = None
        self._vector_size = None
        self._vector_signed = None
        self._vector_type = None
        self._vector_zero = None
        self._vector_count = None

        self._rounding_mode = None

        for k, v in self.op_attrs.items():
            if v is not None and ("size" in k or "count" in k):
                v = int(v)
            setattr(self, f"_{k}", v)

        # determine the output size
        # pylint:disable=no-member
        self._output_type = pyvex.get_op_retty(name)
        # pylint:enable=no-member
        if self._output_type == "Ity_INVALID":
            # libVEX has no type signature for this op (e.g. an enum member the
            # lifter never emits); it cannot be executed
            raise SimOperationError(f"libVEX reports no type for op {name}")
        self._output_size_bits = pyvex.const.get_type_size(self._output_type)

        size_check = (
            self._to_size is None
            or (self._to_size * 2 if self._generic_name == "DivMod" else self._to_size) == self._output_size_bits
        )
        if not size_check:
            raise SimOperationError("VEX output size doesn't match detected output size")

        #
        # Some categorization
        #

        generic_names.add(self._generic_name)
        if self._conversion is not None:
            conversions[(self._from_type, self._from_signed, self._to_type, self._to_signed)].append(self)

        if len({self._vector_type, self._from_type, self._to_type} & {"F", "D"}) != 0:
            self._float = True

            if len({self._vector_type, self._from_type, self._to_type} & {"D"}) != 0:
                # fp_ops.add(self.name)
                raise UnsupportedIROpError("BCD ops aren't supported")
        else:
            self._float = False

        #
        # Now determine the operation
        #

        self._calculate = None

        # is it explicitly implemented?
        if hasattr(self, "_op_" + name):
            self._calculate = getattr(self, "_op_" + name)
        # if the generic name is None and there's a conversion present, this is a standard
        # widening or narrowing or sign-extension
        elif self._generic_name is None and self._conversion:
            # convert int to float
            if self._float and self._from_type == "I":
                self._calculate = self._op_int_to_fp

            # convert float to differently-sized float
            elif self._from_type == "F" and self._to_type == "F":
                self._calculate = self._op_fp_to_fp

            elif self._from_type == "F" and self._to_type == "I":
                self._calculate = self._op_fp_to_int

            # this concatenates the args into the high and low halves of the result
            elif self._from_side == "HL":
                self._calculate = self._op_concat

            elif self._from_size is None or self._to_size is None:
                raise SimOperationError(f"unsupported conversion signature {name}")

            # this just returns the high half of the first arg
            elif self._from_size > self._to_size and self._from_side == "HI":
                self._calculate = self._op_hi_half

            # this just returns the high half of the first arg
            elif self._from_size > self._to_size and self._from_side in ("L", "LO"):
                self._calculate = self._op_lo_half

            elif self._from_size > self._to_size and self._from_side is None:
                self._calculate = self._op_extract

            elif self._from_size < self._to_size and self.is_signed:
                self._calculate = self._op_sign_extend

            elif self._from_size < self._to_size and not self.is_signed:
                self._calculate = self._op_zero_extend

            else:
                l.error("%s is an unexpected conversion operation configuration", self)
                assert False

        elif self._float and self._vector_zero:
            # /* --- lowest-lane-only scalar FP --- */
            # A specific implementation wins: x86's MINSS/MAXSS are not fp.min/fp.max
            f = getattr(self, "_op_fgeneric_" + self._generic_name, None)
            if f is None:
                f = getattr(claripy, "fp" + self._generic_name, None)
                if f is not None:
                    f = partial(f, claripy.fp.RM.default())  # always? really?

            if f is None:
                raise SimOperationError(f"no fp implementation found for operation {self._generic_name}")

            self._calculate = partial(self._auto_vectorize, f)

        # other conversions
        elif self._conversion and self._generic_name not in {"Round", "Reinterp", "QNarrowBin"}:
            if self._generic_name == "DivMod":
                self._calculate = self._op_divmod
            else:
                unsupported_conversions.append(self.name)
                common_unsupported_generics[self._generic_name] += 1

        # generic bitwise
        elif self._generic_name in bitwise_operation_map:
            assert self._from_side is None
            self._calculate = self._op_mapped

        # generic mapping operations
        elif self._generic_name in arithmetic_operation_map or self._generic_name in shift_operation_map:
            assert self._from_side is None

            if self._float and self._vector_count is None:
                self._calculate = self._op_float_mapped
            elif not self._float and self._vector_count is not None:
                self._calculate = self._op_vector_mapped
            elif self._float and self._vector_count is not None:
                self._calculate = self._op_vector_float_mapped
            else:
                self._calculate = self._op_mapped

        # TODO: clean up this mess
        # specifically-implemented generics
        elif self._float and hasattr(self, f"_op_fgeneric_{self._generic_name}"):
            calculate = getattr(self, f"_op_fgeneric_{self._generic_name}")
            if self._vector_size is not None and not hasattr(calculate, "supports_vector"):
                # NOTE: originally this branch just marked the op as unsupported but I think we can do better
                # "marking unsupported" seems to include adding the op to the vector_operations list? why
                self._calculate = partial(self._auto_vectorize, calculate)
            else:
                self._calculate = calculate

        elif not self._float and hasattr(self, f"_op_generic_{self._generic_name}"):
            calculate = getattr(self, f"_op_generic_{self._generic_name}")
            if self._vector_size is not None and not hasattr(calculate, "supports_vector"):
                # NOTE: same as above
                self._calculate = partial(self._auto_vectorize, calculate)
            else:
                self._calculate = calculate

        else:
            common_unsupported_generics[self._generic_name] += 1
            other_operations.append(name)

        # if we're here and calculate is None, we don't support this
        if self._calculate is None:
            raise UnsupportedIROpError(f"no calculate function identified for {self.name}")

    def __repr__(self):
        return f"<SimIROp {self.name}>"

    def _dbg_print_attrs(self):
        print(f"Operation: {self.name}")
        for k, v in self.op_attrs.items():
            if v is not None and v != "":
                print(f"... {k}: {v}")

    def calculate(self, *args):
        # calculate may recieve SimActionObjects (if AST_DEPS is enabled) or
        # claripy expressions, so we need to unpack the SAOs before passing them
        # to claripy.
        unpacked_args = []
        for arg in args:
            if isinstance(arg, SimActionObject):
                unpacked_args.append(arg.to_claripy())
            elif isinstance(arg, claripy.ast.Base):
                unpacked_args.append(arg)
            else:
                raise SimOperationError(f"Unsupported argument type {type(arg)}")
        args = unpacked_args

        if not self._float:
            args = tuple(arg.raw_to_bv() for arg in args)

        try:
            if self._vector_size is None:
                return self.extend_size(self._calculate(args))
            return self._calculate(args)
        except (ZeroDivisionError, claripy.ClaripyZeroDivisionError) as e:
            raise SimZeroDivisionException("divide by zero!") from e
        except (TypeError, ValueError, SimValueError, claripy.ClaripyError) as e:
            raise SimOperationError(f"{self.name}._calculate() raised exception") from e

    def extend_size(self, o):
        cur_size = o.size()
        target_size = self._output_size_bits
        if self._vector_count is not None:
            # phrased this awkward way to account for vectorized widening multiply
            target_size //= self._vector_count
        if cur_size == target_size:
            return o
        if cur_size < target_size:
            ext_size = target_size - cur_size
            if (
                self._to_signed == "S"
                or (self._to_signed is None and self._from_signed == "S")
                or (self._to_signed is None and self._vector_signed == "S")
            ):
                return claripy.SignExt(ext_size, o)
            return claripy.ZeroExt(ext_size, o)

        # if cur_size > target_size:
        # it should never happen!
        raise SimOperationError(f"output of {self.name} is too big")

    @property
    def is_signed(self):
        return self._from_signed == "S" or self._vector_signed == "S"

    #
    # The actual operation handlers go here.
    #

    # pylint:disable=no-self-use,unused-argument
    def _op_mapped(self, args):
        if self._from_size is not None:
            sized_args = []
            for a in args:
                s = a.size()
                if s == self._from_size:
                    sized_args.append(a)
                elif s < self._from_size:
                    if self.is_signed:
                        sized_args.append(claripy.SignExt(self._from_size - s, a))
                    else:
                        sized_args.append(claripy.ZeroExt(self._from_size - s, a))
                elif s > self._from_size:
                    raise SimOperationError(f"operation {self.name} received too large an argument")
        else:
            sized_args = args

        if self._generic_name in operation_map:  # bitwise/arithmetic/shift operations
            o = operation_map[self._generic_name]
        else:
            raise SimOperationError(f"op_mapped called with invalid mapping, for {self.name}")

        if o == "__floordiv__" and self.is_signed:
            # yikes!!!!!!!
            return claripy.SDiv(*sized_args)
        if o == "__mod__" and self.is_signed:
            return claripy.SMod(*sized_args)
        if o == "Abs":
            return claripy.If(sized_args[0].SLT(0), -sized_args[0], sized_args[0])

        return getattr(claripy.ast.BV, o)(*sized_args)

    def _translate_rm(self, rm_num):
        return translate_rm(rm_num)

    NO_RM = {"Neg", "Abs"}

    def _op_float_mapped(self, args):
        op = getattr(claripy, "fp" + self._generic_name)

        if self._generic_name in self.NO_RM:
            return op(*args)

        rm = self._translate_rm(args[0])
        return op(rm, *args[1:])

    def _op_vector_mapped(self, args):
        chopped_args = (
            [claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, a) for a in args]
            for i in reversed(range(self._vector_count))
        )
        return claripy.Concat(*(self._op_mapped(ca) for ca in chopped_args))

    def _op_vector_float_mapped(self, args):
        no_rm_arg = self._generic_name in self.NO_RM
        rm_part = [] if no_rm_arg else [args[0]]
        # wtf is up with these guys
        if not no_rm_arg and self.name in {"Iop_Add32Fx2", "Iop_Sub32Fx2", "Iop_Mul32Fx2", "Iop_PwAdd32Fx2"}:
            no_rm_arg = True
            rm_part = [claripy.BVV(0, 8)]

        chopped_args = (
            [
                claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, a).raw_to_fp()
                for a in (args if no_rm_arg else args[1:])
            ]
            for i in reversed(range(self._vector_count))
        )
        return claripy.Concat(*(self._op_float_mapped(rm_part + ca).raw_to_bv() for ca in chopped_args))

    @supports_vector
    def _op_generic_Dup(self, args):
        """
        Vector duplication

        Iop_Dup8x8
        Iop_Dup8x16
        Iop_Dup16x4
        Iop_Dup16x8
        Iop_Dup32x2
        Iop_Dup32x4
        """
        arg_num = len(args)
        if arg_num != 1:
            raise SimOperationError(f"expect exactly one vector to be duplicated, got {arg_num}")
        # Duplicate the vector for this many times
        vector_count = self._vector_count
        # Keep a copy of the vector to be duplicated
        elem = args[0]
        # Do the duplication
        expr = elem
        for _ in range(1, vector_count):
            expr = claripy.Concat(elem, expr)
        return expr

    def _op_concat(self, args):
        return claripy.Concat(*args)

    @staticmethod
    def _op_Iop_SliceV128(args):
        left, right, imm = args
        assert imm.op == "BVV"
        imm = imm.args[0]
        return claripy.Concat(left, right)[127 + imm * 8 : imm * 8]

    @staticmethod
    def _op_Iop_Reverse32sIn64_x2(args):
        arg = args[0]
        return claripy.Concat(arg[95:64], arg[127:96], arg[31:0], arg[63:32])

    def _op_hi_half(self, args):
        return claripy.Extract(args[0].size() - 1, args[0].size() // 2, args[0])

    def _op_lo_half(self, args):
        return claripy.Extract(args[0].size() // 2 - 1, 0, args[0])

    def _op_extract(self, args):
        return claripy.Extract(self._to_size - 1, 0, args[0])

    def _op_sign_extend(self, args):
        return claripy.SignExt(self._to_size - args[0].size(), args[0])

    def _op_zero_extend(self, args):
        return claripy.ZeroExt(self._to_size - args[0].size(), args[0])

    def vector_args(self, args):
        """
        Yields each of the individual lane pairs from the arguments, in
        order from most significan to least significant
        """
        for i in reversed(range(self._vector_count)):
            pieces = []
            for vec in args:
                piece = vec[(i + 1) * self._vector_size - 1 : i * self._vector_size]
                if self._float:
                    piece = piece.raw_to_fp()
                pieces.append(piece)
            yield pieces

    @supports_vector
    def _op_generic_GetElem(self, args):
        """
        Transfers one byte/half-word/word of a vector to a general-purpose register.

        NOTE: the index should starts from the least significant bits.
        For example, index 0 for Iop_GetElem32x2 returns the low half of a vector

        Iop_GetElem8x8
        Iop_GetElem16x4
        Iop_GetElem32x2
        Iop_GetElem8x16
        Iop_GetElem16x8
        Iop_GetElem32x4
        Iop_GetElem64x2
        """
        # Size of the element
        vector_size = self._vector_size
        # Vector count
        vector_count = self._vector_count
        # Extension register value, element index
        dReg, index = args
        # Chopped elements; there should be `vector_count` elements in total
        elements = dReg.chop(vector_size)

        # Handle the index as symbolic
        expr = elements[vector_count - 1]
        for i in range(vector_count - 2, -1, -1):
            # Iterate through the element from the second from LSB to the first from the MSB
            expr = claripy.If(index == vector_count - i - 1, elements[i], expr)
            # Example output: <BV32 if index == 0x1 then d0[63:32] else d0[31:0]>
        return expr

    @supports_vector
    def _op_generic_SetElem(self, args):
        """
        Transfers one byte/half-word/word to a vector from a general-purpose register.

        NOTE: the index should starts from the least significant bits.
        For example, index 0 for Iop_SetElem32x2 sets the low half of a vector

        Iop_SetElem8x8
        Iop_SetElem16x4
        Iop_SetElem32x2
        Iop_SetElem8x16
        Iop_SetElem16x8
        Iop_SetElem32x4
        Iop_SetElem64x2
        """
        # Size of the element
        vector_size = self._vector_size
        # Element count
        vector_count = self._vector_count
        # Extension register value, element index, element to set
        dReg, index, element = args
        # Chopped elements; there should be `vector_count` elements in total
        elements = dReg.chop(vector_size)

        # Generate new elements
        new_elements = (claripy.If(vector_count - 1 - i == index, element, elements[i]) for i in range(vector_count))
        return claripy.Concat(*new_elements)

    def _op_generic_Mull(self, args):
        op1, op2 = args
        op1 = self.extend_size(op1)
        op2 = self.extend_size(op2)
        return op1 * op2

    def _op_generic_Clz(self, args):
        """Count the leading zeroes"""
        piece_size = len(args[0])
        wtf_expr = claripy.BVV(piece_size, piece_size)
        for a in range(piece_size):
            bit = claripy.Extract(a, a, args[0])
            wtf_expr = claripy.If(bit == 1, claripy.BVV(piece_size - a - 1, piece_size), wtf_expr)
        return wtf_expr

    def _op_generic_Ctz(self, args):
        """Count the trailing zeroes"""
        piece_size = len(args[0])
        wtf_expr = claripy.BVV(piece_size, piece_size)
        for a in reversed(range(piece_size)):
            bit = claripy.Extract(a, a, args[0])
            wtf_expr = claripy.If(bit == 1, claripy.BVV(a, piece_size), wtf_expr)
        return wtf_expr

    # Valgrind 3.27 renamed the scalar Clz/Ctz ops to ClzNat/CtzNat (result at zero is undefined either way)
    _op_generic_ClzNat = _op_generic_Clz
    _op_generic_CtzNat = _op_generic_Ctz

    def _op_generic_PopCount(self, args):
        """Count the set bits"""
        piece_size = len(args[0])
        res = claripy.BVV(0, piece_size)
        for a in range(piece_size):
            res += claripy.Extract(a, a, args[0]).zero_extend(piece_size - 1)
        return res

    def generic_minmax(self, args, cmp_op):
        res_comps = []
        for i in reversed(range(self._vector_count)):
            a_comp = claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, args[0])
            b_comp = claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, args[1])
            res_comps.append(claripy.If(cmp_op(a_comp, b_comp), a_comp, b_comp))
        return claripy.Concat(*res_comps)

    @supports_vector
    def _op_generic_Min(self, args):
        return self.generic_minmax(args, claripy.SLT if self.is_signed else claripy.ULT)

    @supports_vector
    def _op_generic_Max(self, args):
        return self.generic_minmax(args, claripy.SGT if self.is_signed else claripy.UGT)

    @supports_vector
    def _op_generic_GetMSBs(self, args):
        size = self._vector_count * self._vector_size
        bits = [claripy.Extract(i, i, args[0]) for i in range(size - 1, 6, -8)]
        return claripy.Concat(*bits)

    @supports_vector
    def _op_generic_InterleaveLO(self, args):
        s = self._vector_size
        c = self._vector_count
        left_vector = [args[0][(i + 1) * s - 1 : i * s] for i in range(c // 2)]
        right_vector = [args[1][(i + 1) * s - 1 : i * s] for i in range(c // 2)]
        return claripy.Concat(*itertools.chain.from_iterable(zip(reversed(left_vector), reversed(right_vector))))

    @supports_vector
    def _op_generic_InterleaveHI(self, args):
        s = self._vector_size
        c = self._vector_count
        left_vector = [args[0][(i + 1) * s - 1 : i * s] for i in range(c // 2, c)]
        right_vector = [args[1][(i + 1) * s - 1 : i * s] for i in range(c // 2, c)]
        return claripy.Concat(*itertools.chain.from_iterable(zip(reversed(left_vector), reversed(right_vector))))

    def generic_compare(self, args, comparison):
        if self._vector_size is not None:
            res_comps = []
            for i in reversed(range(self._vector_count)):
                a_comp = claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, args[0])
                b_comp = claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, args[1])
                res_comps.append(
                    claripy.If(
                        comparison(a_comp, b_comp),
                        claripy.BVV(-1, self._vector_size),
                        claripy.BVV(0, self._vector_size),
                    )
                )
            return claripy.Concat(*res_comps)
        return claripy.If(comparison(args[0], args[1]), claripy.BVV(1, 1), claripy.BVV(0, 1))

    @supports_vector
    def _op_generic_CmpEQ(self, args):
        return self.generic_compare(args, operator.eq)

    _op_generic_CasCmpEQ = _op_generic_CmpEQ

    def _op_generic_CmpNE(self, args):
        return self.generic_compare(args, operator.ne)

    _op_generic_ExpCmpNE = _op_generic_CmpNE
    _op_generic_CasCmpNE = _op_generic_CmpNE

    @supports_vector
    def _op_generic_CmpNEZ(self, args):
        assert len(args) == 1
        args = [args[0], claripy.BVV(0, args[0].size())]
        return self.generic_compare(args, operator.ne)  # TODO: Is this the correct action for scalars?

    @supports_vector
    def _op_generic_CmpGT(self, args):
        return self.generic_compare(args, claripy.SGT if self.is_signed else claripy.UGT)

    @supports_vector
    def _op_generic_CmpGE(self, args):
        return self.generic_compare(args, claripy.SGE if self.is_signed else claripy.UGE)

    @supports_vector
    def _op_generic_CmpLT(self, args):
        return self.generic_compare(args, claripy.SLT if self.is_signed else claripy.ULT)

    @supports_vector
    def _op_generic_CmpLE(self, args):
        return self.generic_compare(args, claripy.SLE if self.is_signed else claripy.ULE)

    def _op_generic_CmpORD(self, args):
        x = args[0]
        y = args[1]
        s = self._from_size
        cond = claripy.SLT(x, y) if self.is_signed else claripy.ULT(x, y)
        return claripy.If(x == y, claripy.BVV(0x2, s), claripy.If(cond, claripy.BVV(0x8, s), claripy.BVV(0x4, s)))

    def generic_shift_thing(self, args, op):
        if self._vector_size is not None:
            shifted = []
            if args[1].length != self._vector_size:
                shift_by = args[1].zero_extend(self._vector_size - args[1].length)
            else:
                shift_by = args[1]
            for i in reversed(range(self._vector_count)):
                left = claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, args[0])
                shifted.append(op(left, shift_by))
            return claripy.Concat(*shifted)
        raise SimOperationError("you done fucked")

    @supports_vector
    def _op_generic_ShlN(self, args):
        return self.generic_shift_thing(args, operator.lshift)

    @supports_vector
    def _op_generic_ShrN(self, args):
        return self.generic_shift_thing(args, claripy.LShR)

    @supports_vector
    def _op_generic_SarN(self, args):
        return self.generic_shift_thing(args, operator.rshift)

    @supports_vector
    def _op_generic_HAdd(self, args):
        """
        Halving add, for some ARM NEON instructions.
        """
        components = []
        for a, b in self.vector_args(args):
            if self.is_signed:
                a = a.sign_extend(self._vector_size)
                b = b.sign_extend(self._vector_size)
            else:
                a = a.zero_extend(self._vector_size)
                b = b.zero_extend(self._vector_size)
            components.append((a + b)[self._vector_size : 1])
        return claripy.Concat(*components)

    @supports_vector
    def _op_generic_HSub(self, args):
        """
        Halving subtract, for some ARM NEON instructions.
        """
        components = []
        for a, b in self.vector_args(args):
            if self.is_signed:
                a = a.sign_extend(self._vector_size)
                b = b.sign_extend(self._vector_size)
            else:
                a = a.zero_extend(self._vector_size)
                b = b.zero_extend(self._vector_size)
            components.append((a - b)[self._vector_size : 1])
        return claripy.Concat(*components)

    @supports_vector
    def _op_generic_QAdd(self, args):
        """
        Saturating add.
        """
        components = []
        for a, b in self.vector_args(args):
            top_a = a[self._vector_size - 1]
            top_b = b[self._vector_size - 1]
            res = a + b
            top_r = res[self._vector_size - 1]
            if self.is_signed:
                big_top_r = (~top_r).zero_extend(self._vector_size - 1)
                cap = (claripy.BVV(-1, self._vector_size) // 2) + big_top_r
                cap_cond = ((~(top_a ^ top_b)) & (top_a ^ top_r)) == 1
            else:
                cap = claripy.BVV(-1, self._vector_size)
                cap_cond = claripy.ULT(res, a)
            components.append(claripy.If(cap_cond, cap, res))
        return claripy.Concat(*components)

    @supports_vector
    def _op_generic_QSub(self, args):
        """
        Saturating subtract.
        """
        components = []
        for a, b in self.vector_args(args):
            top_a = a[self._vector_size - 1]
            top_b = b[self._vector_size - 1]
            res = a - b
            top_r = res[self._vector_size - 1]
            if self.is_signed:
                big_top_r = (~top_r).zero_extend(self._vector_size - 1)
                cap = (claripy.BVV(-1, self._vector_size) // 2) + big_top_r
                cap_cond = ((top_a ^ top_b) & (top_a ^ top_r)) == 1
            else:
                cap = claripy.BVV(0, self._vector_size)
                cap_cond = claripy.UGT(res, a)
            components.append(claripy.If(cap_cond, cap, res))
        return claripy.Concat(*components)

    def _op_divmod(self, args):
        if self.is_signed:
            quotient = args[0].SDiv(claripy.SignExt(self._from_size - self._to_size, args[1]))
            remainder = args[0].SMod(claripy.SignExt(self._from_size - self._to_size, args[1]))
            quotient_size = self._to_size
            remainder_size = self._to_size
            return claripy.Concat(
                claripy.Extract(remainder_size - 1, 0, remainder), claripy.Extract(quotient_size - 1, 0, quotient)
            )
        quotient = args[0] // claripy.ZeroExt(self._from_size - self._to_size, args[1])
        remainder = args[0] % claripy.ZeroExt(self._from_size - self._to_size, args[1])
        quotient_size = self._to_size
        remainder_size = self._to_size
        return claripy.Concat(
            claripy.Extract(remainder_size - 1, 0, remainder), claripy.Extract(quotient_size - 1, 0, quotient)
        )

    # pylint:enable=no-self-use,unused-argument

    # FP!
    def _op_int_to_fp(self, args):
        # I32StoF64 and the deprecated vector forms (I32StoF32x4_DEP) carry no rounding-mode operand
        rm_exists = (self._from_size != 32 or self._to_size != 64) and not self.name.endswith("_DEP")
        rm = self._translate_rm(args[0] if rm_exists else claripy.BVV(0, 32))
        arg = args[1 if rm_exists else 0]
        signed = self._from_signed != "U"

        if not self._vector_size:
            return arg.val_to_fp(claripy.fp.FSort.from_size(self._output_size_bits), signed=signed, rm=rm)
        lane_sort = claripy.fp.FSort.from_size(self._vector_size)
        return claripy.Concat(
            *[lane.val_to_fp(lane_sort, signed=signed, rm=rm).raw_to_bv() for lane in arg.chop(self._vector_size)]
        )

    def _op_fp_to_fp(self, args):
        output_type, operand_types = pyvex.expr.op_arg_types(self.name)
        if len(args) != len(operand_types):
            raise SimOperationError(f"{self.name} expected {len(operand_types)} operands, got {len(args)}")

        # VEX identifies a rounding-mode operand by its type, not by the conversion widths.
        if operand_types[0] == "Ity_I32":
            rm = self._translate_rm(args[0])
            value_args = args[1:]
            value_types = operand_types[1:]
        else:
            rm = claripy.fp.RM.default()
            value_args = args
            value_types = operand_types

        if (
            len(value_args) != 1
            or value_types[0] not in ("Ity_F32", "Ity_F64")
            or output_type
            not in (
                "Ity_F32",
                "Ity_F64",
            )
        ):
            raise UnsupportedIROpError(f"unsupported floating-point conversion {self.name}")

        return value_args[0].raw_to_fp().to_fp(claripy.fp.FSort.from_size(self._output_size_bits), rm=rm)

    def _op_fp_to_int(self, args):
        if self.name.endswith("_RZ"):
            rm = claripy.fp.RM.RM_TowardsZero
            arg = args[0]
        elif self.name.endswith("_RN"):
            rm = claripy.fp.RM.RM_NearestTiesEven
            arg = args[0]
        elif self.name.endswith("_RM"):
            rm = claripy.fp.RM.RM_TowardsNegativeInf
            arg = args[0]
        elif self.name.endswith("_RP"):
            rm = claripy.fp.RM.RM_TowardsPositiveInf
            arg = args[0]
        else:
            rm = self._translate_rm(args[0])
            arg = args[1]

        if not self._vector_size:
            return self._compute_fp_to_int(rm, arg.raw_to_fp(), self._to_size)
        vector_args = arg.chop(self._vector_size)
        return claripy.Concat(
            *[self._compute_fp_to_int(rm, varg.raw_to_fp(), self._vector_size) for varg in vector_args]
        )

    def _compute_fp_to_int(self, rm, arg, to_size):
        # the sign marker follows the target size (F64toI32S) or the lane size (F32toI32Sx4)
        if self._to_signed == "S" or self._vector_signed == "S":
            return claripy.fpToSBV(rm, arg, to_size)
        return claripy.fpToUBV(rm, arg, to_size)

    def _op_fgeneric_Cmp(self, args):  # pylint:disable=no-self-use
        # see https://github.com/angr/vex/blob/master/pub/libvex_ir.h#L580
        a, b = args[0].raw_to_fp(), args[1].raw_to_fp()
        return claripy.ite_cases(
            (
                (claripy.fpLT(a, b), claripy.BVV(0x01, 32)),
                (claripy.fpGT(a, b), claripy.BVV(0x00, 32)),
                (claripy.fpEQ(a, b), claripy.BVV(0x40, 32)),
            ),
            claripy.BVV(0x45, 32),
        )

    @staticmethod
    def _fp_vector_comparison(cmp, a0, a1):
        # for cmpps_eq stuff, i.e. Iop_CmpEQ32Fx4
        return claripy.If(cmp(a0, a1), claripy.BVV(-1, len(a0)), claripy.BVV(0, len(a0)))

    def _op_fgeneric_CmpEQ(self, a0, a1):
        return self._fp_vector_comparison(claripy.fpEQ, a0, a1)

    def _op_fgeneric_CmpLE(self, a0, a1):
        return self._fp_vector_comparison(claripy.fpLEQ, a0, a1)

    def _op_fgeneric_CmpLT(self, a0, a1):
        return self._fp_vector_comparison(claripy.fpLT, a0, a1)

    def _auto_vectorize(self, f, args, rm=None, rm_passed=False):
        if rm is not None:
            rm = self._translate_rm(rm)
            if rm_passed:
                f = partial(f, rm)

        if self._vector_size is None:
            return f(args)

        if self._vector_zero:
            chopped = [arg[(self._vector_size - 1) : 0].raw_to_fp() for arg in args]
            result = f(*chopped).raw_to_bv()
            return claripy.Concat(args[0][(args[0].length - 1) : self._vector_size], result)
        # I'm changing this behavior because I think this branch was never used otherwise
        # before it only chopped the first argument but I'm going to make it chop all of them
        result = []
        for lane_args in self.vector_args(args):
            if self._float:
                # HACK HACK HACK
                # this is such a weird divergence. why do the fp generics take several args and the int generics
                # take a list?
                result.append(f(*lane_args).raw_to_bv())
            else:
                result.append(f(lane_args))
        return claripy.Concat(*result)

    @staticmethod
    def _fgeneric_minmax(cmp_op, a, b):
        a, b = a.raw_to_fp(), b.raw_to_fp()
        return claripy.If(cmp_op(a, b), a, b)

    def _op_fgeneric_Min(self, a, b):
        return self._fgeneric_minmax(claripy.fpLT, a, b)

    def _op_fgeneric_Max(self, a, b):
        return self._fgeneric_minmax(claripy.fpGT, a, b)

    def _op_fgeneric_Reinterp(self, args):
        if self._to_type == "I":
            # Reinterpreting a register bitcast must retain NaN payload bits;
            # SMT's FP-to-IEEE conversion leaves a NaN encoding unspecified.
            if args[0].op == "bvToFP":
                return args[0].args[0]
            return args[0].raw_to_bv()
        if self._to_type == "F":
            return args[0].raw_to_fp()
        raise SimOperationError("unsupported Reinterp _to_type")

    @supports_vector
    def _op_fgeneric_Round(self, args):
        if self._vector_size is not None:
            rm = {
                "RM": claripy.fp.RM.RM_TowardsNegativeInf,
                "RP": claripy.fp.RM.RM_TowardsPositiveInf,
                "RN": claripy.fp.RM.RM_NearestTiesEven,
                "RZ": claripy.fp.RM.RM_TowardsZero,
            }[self._rounding_mode]

            rounded = []
            for i in reversed(range(self._vector_count)):
                # pylint:disable=no-member
                left = claripy.Extract((i + 1) * self._vector_size - 1, i * self._vector_size, args[0]).raw_to_fp()
                rounded.append(claripy.fpRoundToIntegral(rm, left).raw_to_bv())
            return claripy.Concat(*rounded)
        return claripy.fpRoundToIntegral(self._translate_rm(args[0]), args[1].raw_to_fp())

    def _op_fgeneric_RSqrtEst(self, arg):  # pylint:disable=no-self-use
        return claripy.BVS("RSqrtEst", arg.size())

    def _generic_pack_saturation(self, args, src_size, dst_size, src_signed, dst_signed):
        """
        Generic pack with saturation.
        Split args in chunks of src_size and then pack them into saturated chunks of dst_size bits.
        Then chunks are concatenated.

        So far as I know plain saturating conversion should only ever have to be performed on vectors.
        """
        if src_size <= 0 or dst_size <= 0:
            raise SimOperationError(f"Can't pack from or to zero or negative size: {self.name}")
        if src_size < dst_size:
            raise SimOperationError(f"Can't pack from small size into larger size: {self.name}")
        result = None

        max_value = 2**dst_size - 1
        if dst_signed:
            max_value >>= 1
        min_value = 0 if not dst_signed or not src_signed else -(2 ** (dst_size - 1))

        gt = claripy.SGT if src_signed else claripy.UGT
        lt = claripy.SLT if src_signed else claripy.ULT

        for v in args:
            for src_value in v.chop(src_size):
                dst_value = claripy.If(
                    gt(src_value, max_value),
                    max_value,
                    claripy.If(lt(src_value, min_value), min_value, src_value[dst_size - 1 : 0]),
                )
                result = dst_value if result is None else self._op_concat((result, dst_value))
        return result

    @supports_vector
    def _op_generic_QNarrowBin(self, args):
        return self._generic_pack_saturation(
            args, self._from_size, self._vector_size, self._from_signed == "S", self._vector_signed == "S"
        )

    def _op_Iop_64x4toV256(self, args):
        return self._op_concat(args)

    @staticmethod
    def _op_Iop_V256to64_0(args):
        return args[0][63:0]

    @staticmethod
    def _op_Iop_V256to64_1(args):
        return args[0][127:64]

    @staticmethod
    def _op_Iop_V256to64_2(args):
        return args[0][191:128]

    @staticmethod
    def _op_Iop_V256to64_3(args):
        return args[0][255:192]

    @staticmethod
    def _op_Iop_V256toV128_0(args):
        return args[0][127:0]

    @staticmethod
    def _op_Iop_V256toV128_1(args):
        return args[0][255:128]

    # ------------------------------------------------------------------
    # AVX-512 (EVEX) operations
    #
    # These ops come from the AVX-512 lifter and are not expressible with
    # the generic machinery: several return an opmask (a bit per vector
    # element, in an I64) rather than a vector, and several take the
    # incoming writemask as their first argument.
    # ------------------------------------------------------------------

    @staticmethod
    def _op_Iop_V256HLtoV512(args):
        return claripy.Concat(args[0], args[1])

    @staticmethod
    def _op_Iop_V512toV256_0(args):
        return args[0][255:0]

    @staticmethod
    def _op_Iop_V512toV256_1(args):
        return args[0][511:256]

    def _op_evex_expand_bits(self, args):
        """ExpandBitsTo{V128,V256,V512,Int}: widen each mask bit to a whole element.

        args: (mask:I64, element width code:I8), where the width code is
        log2(width in bytes): 0 -> 8 bits, 1 -> 16, 2 -> 32, 3 -> 64.
        """
        mask, width_code = args
        if not isinstance(width_code, claripy.ast.Base) or width_code.op != "BVV":
            raise SimOperationError(f"{self.name} requires a concrete element width")
        elem_bits = 8 << (width_code.args[0] & 3)
        count = self._output_size_bits // elem_bits
        # lane 0 is the least significant, so build most-significant first
        lanes = [
            claripy.If(
                claripy.Extract(i, i, mask) == 1,
                claripy.BVV(-1, elem_bits),
                claripy.BVV(0, elem_bits),
            )
            for i in reversed(range(count))
        ]
        return claripy.Concat(*lanes)

    def _op_evex_mask_cmp(self, args):
        """Cmp<size><sign>x<count>: integer compare producing an opmask.

        args: (destination opmask, src1, src2, imm8 predicate). The first
        argument is the destination register read back as a source -- an
        artefact of how the instruction table lists operands. libVEX's own
        implementation ignores it, and the lifter applies the EVEX writemask
        with a separate And64, so it is ignored here too.

        Predicates (imm8 & 7): 0 EQ, 1 LT, 2 LE, 3 FALSE, 4 NEQ, 5 GE,
        6 GT, 7 TRUE -- all with the op's own signedness.
        """
        _dst, src1, src2, imm8 = args
        if not isinstance(imm8, claripy.ast.Base) or imm8.op != "BVV":
            raise SimOperationError(f"{self.name} requires a concrete predicate")
        pred = imm8.args[0] & 7
        signed = self._vector_signed == "S"
        elem_bits = self._vector_size
        count = self._vector_count
        assert elem_bits is not None and count is not None

        bits = []
        for i in range(count):
            a = src1[(i + 1) * elem_bits - 1 : i * elem_bits]
            b = src2[(i + 1) * elem_bits - 1 : i * elem_bits]
            if pred == 0:
                cond = a == b
            elif pred == 1:
                cond = a.SLT(b) if signed else a.ULT(b)
            elif pred == 2:
                cond = a.SLE(b) if signed else a.ULE(b)
            elif pred == 3:
                cond = claripy.false()
            elif pred == 4:
                cond = a != b
            elif pred == 5:
                cond = a.SGE(b) if signed else a.UGE(b)
            elif pred == 6:
                cond = a.SGT(b) if signed else a.UGT(b)
            else:
                cond = claripy.true()
            bits.append(claripy.If(cond, claripy.BVV(1, 1), claripy.BVV(0, 1)))

        return claripy.ZeroExt(64 - count, claripy.Concat(*reversed(bits)))

    def _op_evex_mask_test(self, args):
        """Test/TestN<size>x<count>: opmask from a bitwise AND of two vectors.

        args: (destination opmask, src1, src2). As with the compares, the
        first argument is the destination read back as a source and is not
        part of the operation; the EVEX writemask is applied separately by
        the lifter.
        """
        _dst, src1, src2 = args
        negate = self._generic_name == "TestN"
        elem_bits = self._vector_size
        count = self._vector_count
        assert elem_bits is not None and count is not None

        bits = []
        for i in range(count):
            a = src1[(i + 1) * elem_bits - 1 : i * elem_bits]
            b = src2[(i + 1) * elem_bits - 1 : i * elem_bits]
            zero = claripy.BVV(0, elem_bits)
            cond = (a & b) == zero if negate else (a & b) != zero
            bits.append(claripy.If(cond, claripy.BVV(1, 1), claripy.BVV(0, 1)))

        return claripy.ZeroExt(64 - count, claripy.Concat(*reversed(bits)))

    def _op_evex_ternlog(self, args):
        """Ternlog32x16/64x8: bitwise ternary logic from an 8-bit truth table.

        For each bit position, index the imm8 truth table with
        (a << 2) | (b << 1) | c, matching _mm512_ternarylogic_epi32.
        """
        a, b, c, imm8 = args
        if not isinstance(imm8, claripy.ast.Base) or imm8.op != "BVV":
            raise SimOperationError(f"{self.name} requires a concrete truth table")
        table = imm8.args[0] & 0xFF

        # OR together the minterms the table selects; each minterm is the
        # bitwise AND of the three sources in their true or complemented form.
        width = self._output_size_bits
        result = claripy.BVV(0, width)
        for idx in range(8):
            if not (table >> idx) & 1:
                continue
            term = ~a if not (idx >> 2) & 1 else a
            term = term & (~b if not (idx >> 1) & 1 else b)
            term = term & (~c if not idx & 1 else c)
            result = result | term
        return result

    def _op_evex_perm(self, args):
        """Perm<size>x<count>: full-vector variable permute (VPERM*).

        args: (index vector, value vector). Lane i of the result is the
        lane of the value vector selected by the low bits of index lane i.
        """
        index, value = args
        elem_bits = self._vector_size
        count = self._vector_count
        assert elem_bits is not None and count is not None
        sel_bits = count.bit_length() - 1

        lanes = []
        for i in range(count):
            sel = index[(i + 1) * elem_bits - 1 : i * elem_bits][sel_bits - 1 : 0]
            lane = value[elem_bits - 1 : 0]
            for j in range(1, count):
                lane = claripy.If(
                    sel == j,
                    value[(j + 1) * elem_bits - 1 : j * elem_bits],
                    lane,
                )
            lanes.append(lane)
        return claripy.Concat(*reversed(lanes))

    def _op_evex_permi2(self, args):
        """PermI<size>x<count>: two-source variable permute (VPERMI2*/VPERMT2*).

        args: (index vector, src1 vector, src2 vector). Lane i of the result
        selects from [src1, src2] using the low bits of index lane i.
        """
        index, src1, src2 = args
        elem_bits = self._vector_size
        count = self._vector_count
        assert elem_bits is not None and count is not None
        sel_bits = (2 * count).bit_length() - 1

        table = [src1[(j + 1) * elem_bits - 1 : j * elem_bits] for j in range(count)] + [
            src2[(j + 1) * elem_bits - 1 : j * elem_bits] for j in range(count)
        ]
        lanes = []
        for i in range(count):
            sel = index[(i + 1) * elem_bits - 1 : i * elem_bits][sel_bits - 1 : 0]
            if sel.concrete:
                lanes.append(table[sel.concrete_value])
            else:
                lane = table[0]
                for j in range(1, 2 * count):
                    lane = claripy.If(sel == j, table[j], lane)
                lanes.append(lane)
        return claripy.Concat(*reversed(lanes))

    def _op_Iop_MAddF64(self, args):
        """
        Fused multiply-add: arg1 * arg2 + arg3, rounded once by the rounding mode in arg0.
        """
        return claripy.fpFMA(self._translate_rm(args[0]), args[1].raw_to_fp(), args[2].raw_to_fp(), args[3].raw_to_fp())

    def _op_Iop_MSubF64(self, args):
        """
        Fused multiply-subtract: arg1 * arg2 - arg3, rounded once by the rounding mode in arg0.
        """
        return claripy.fpFMA(
            self._translate_rm(args[0]), args[1].raw_to_fp(), args[2].raw_to_fp(), claripy.fpNeg(args[3].raw_to_fp())
        )

    _op_Iop_MAddF32 = _op_Iop_MAddF64
    _op_Iop_MSubF32 = _op_Iop_MSubF64

    @supports_vector
    def _op_generic_MulHi(self, args):
        """
        Sign-extend double each lane, multiply each lane, and store only the high half of the result
        """
        if self._vector_signed == "S":
            lanes_0 = [lane.sign_extend(self._vector_size) for lane in args[0].chop(self._vector_size)]
            lanes_1 = [lane.sign_extend(self._vector_size) for lane in args[1].chop(self._vector_size)]
        else:
            lanes_0 = [lane.zero_extend(self._vector_size) for lane in args[0].chop(self._vector_size)]
            lanes_1 = [lane.zero_extend(self._vector_size) for lane in args[1].chop(self._vector_size)]
        mulres = [a * b for a, b in zip(lanes_0, lanes_1)]
        highparts = [x.chop(self._vector_size)[0] for x in mulres]
        return claripy.Concat(*highparts)

    @supports_vector
    def _op_generic_Perm(self, args):
        ordered_0 = list(reversed(args[0].chop(self._vector_size)))
        ordered_1 = list(reversed(args[1].chop(self._vector_size)))
        res = []
        nbits = int(math.log2(self._vector_count))
        for pword in ordered_1:
            switch = pword[nbits - 1 : 0]
            switched = claripy.ite_cases([(switch == i, v) for i, v in enumerate(ordered_0[:-1])], ordered_0[-1])
            res.append(switched)

        return claripy.Concat(*reversed(res))

    @supports_vector
    def _op_generic_PermOrZero(self, args):
        ordered_0 = list(reversed(args[0].chop(self._vector_size)))
        ordered_1 = list(reversed(args[1].chop(self._vector_size)))
        res = []
        nbits = int(math.log2(self._vector_count))
        for pword in ordered_1:
            switch = pword[nbits - 1 : 0]
            kill = pword[self._vector_size - 1]
            switched = claripy.ite_cases([(switch == i, v) for i, v in enumerate(ordered_0[:-1])], ordered_0[-1])
            killed = claripy.If(kill == 1, 0, switched)
            res.append(killed)

        return claripy.Concat(*reversed(res))

    @supports_vector
    def _op_generic_CatEvenLanes(self, args):
        vec_0 = args[0].chop(self._vector_size)
        vec_1 = args[1].chop(self._vector_size)
        return claripy.Concat(*(vec_0[1::2] + vec_1[1::2]))

    @supports_vector
    def _op_generic_CatOddLanes(self, args):
        vec_0 = args[0].chop(self._vector_size)
        vec_1 = args[1].chop(self._vector_size)
        return claripy.Concat(*(vec_0[::2] + vec_1[::2]))

    def _op_generic_Set(self, args):
        if self._set_side != "lo":
            raise NotImplementedError(f"Unsupported set_side {self._set_side}")
        if self._set_size in {32, 64}:
            if self._set_size != args[1].size():
                raise SimOperationError(f"Unexpected args[1] size {args[1].size()}")
            return claripy.Concat(args[0][args[0].size() - 1 : self._set_size], args[1])
        raise NotImplementedError(f"Unsupported set_size {self._set_size}")

    # def _op_Iop_Yl2xF64(self, args):
    #   rm = self._translate_rm(args[0])
    #   arg2_bv = args[2].raw_to_bv()
    #   # IEEE754 double looks like this:
    #   # SEEEEEEEEEEEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
    #   # thus, we extract the exponent bits, re-bias them, then
    #   # (signed) convert them back into an FP value for the integer
    #   # part of the log. then we make the approximation that log2(x)
    #   # = x - 1 for 1.0 <= x < 2.0 to account for the mantissa.

    #   # the bias for doubles is 1023
    #   arg2_exp = (arg2_bv[62:52] - 1023).val_to_fp(claripy.fp.FSORT_DOUBLE, signed=True, rm=rm)
    #   arg2_mantissa = claripy.Concat(claripy.BVV(int('001111111111', 2), 12), arg2_bv[51:0]).raw_to_fp()
    #   # this is the hacky approximation:
    #   log2_arg2_mantissa = claripy.fpSub(rm, arg2_mantissa, claripy.FPV(1.0, claripy.fp.FSORT_DOUBLE))
    #   return claripy.fpMul(rm, args[1].raw_to_fp(), claripy.fpAdd(rm, arg2_exp, log2_arg2_mantissa))

    # def _op_Iop_Yl2xp1F64(self, args):
    #   rm_raw, arg1, arg2 = args
    #   rm = self._translate_rm(rm_raw)
    #   arg2_p1 = claripy.fpAdd(rm, arg2.raw_to_fp(), claripy.FPV(1.0, claripy.fp.FSORT_DOUBLE))
    #   return self._op_Iop_Yl2xF64((rm_raw, arg1, arg2_p1))

    @staticmethod
    def pow(rm, arg, n):
        out = claripy.FPV(1.0, arg.sort)
        for _ in range(n):
            out = claripy.fpMul(rm, arg, out)
        return out

    # def _op_Iop_SinF64(self, args):
    #   rm, arg = args
    #   rm = self._translate_rm(rm)
    #   rounds = 15
    #   accumulator = claripy.FPV(0.0, arg.sort)
    #   factorialpart = 1.0
    #   for i in range(1, rounds + 1):
    #       term = claripy.fpDiv(rm, self.pow(rm, arg, 2*i - 1), claripy.FPV(float(factorialpart), arg.sort))
    #       factorialpart *= ((i*2) + 1) * (i*2)
    #       if i % 2 == 1:
    #           accumulator = claripy.fpAdd(rm, accumulator, term)
    #       else:
    #           accumulator = claripy.fpSub(rm, accumulator, term)

    #   return accumulator

    # def _op_Iop_CosF64(self, args):
    #   rm, arg = args
    #   rm = self._translate_rm(rm)
    #   rounds = 20
    #   accumulator = claripy.FPV(1.0, arg.sort)
    #   factorialpart = 2.0
    #   for i in range(1, rounds + 1):
    #       term = claripy.fpDiv(rm, self.pow(rm, arg, 2*i), claripy.FPV(float(factorialpart), arg.sort))
    #       factorialpart *= (i*2 + 1) * (i*2 + 2)
    #       if i % 2 == 1:
    #           accumulator = claripy.fpSub(rm, accumulator, term)
    #       else:
    #           accumulator = claripy.fpAdd(rm, accumulator, term)

    #   return accumulator


#
# Op Handler
#


def _bind_evex_handlers():
    """Point the AVX-512 op families at their explicit implementations.

    SimIROp dispatches on ``_op_<name>`` before anything else, so binding the
    shared implementation under each concrete op name is enough to claim it.
    """
    # pylint:disable=protected-access
    families = [
        (
            ["Iop_ExpandBitsToV128", "Iop_ExpandBitsToV256", "Iop_ExpandBitsToV512", "Iop_ExpandBitsToInt"],
            SimIROp._op_evex_expand_bits,
        ),
        (
            [
                f"Iop_Cmp{w}{s}x{c}"
                for w, counts in ((8, (16, 32, 64)), (16, (8, 16, 32)), (32, (4, 8, 16)), (64, (2, 4, 8)))
                for c in counts
                for s in ("S", "U")
            ],
            SimIROp._op_evex_mask_cmp,
        ),
        (
            [
                f"Iop_{t}{w}x{c}"
                for t in ("Test", "TestN")
                for w, counts in ((8, (16, 32, 64)), (16, (8, 16, 32)), (32, (4, 8, 16)), (64, (2, 4, 8)))
                for c in counts
            ],
            SimIROp._op_evex_mask_test,
        ),
        (["Iop_Ternlog32x16", "Iop_Ternlog64x8"], SimIROp._op_evex_ternlog),
        (
            [
                f"Iop_Perm{w}x{c}"
                for w, counts in ((8, (32, 64)), (16, (8, 16, 32)), (32, (16,)), (64, (4, 8)))
                for c in counts
            ],
            SimIROp._op_evex_perm,
        ),
        (
            [
                f"Iop_PermI{w}x{c}"
                for w, counts in ((8, (16, 32, 64)), (16, (8, 16, 32)), (32, (4, 8, 16)), (64, (2, 4, 8)))
                for c in counts
            ],
            SimIROp._op_evex_permi2,
        ),
    ]
    for names, impl in families:
        for name in names:
            setattr(SimIROp, f"_op_{name}", impl)

    # the eight 64-bit slices of a ZMM register
    for _i in range(8):

        def _slice(args, _i=_i):
            return args[0][(_i + 1) * 64 - 1 : _i * 64]

        setattr(SimIROp, f"_op_Iop_V512to64_{_i}", staticmethod(_slice))


_bind_evex_handlers()


def vexop_to_simop(op, extended=True, fp=True):
    res = operations.get(op)
    if res is None and op in unsupported:
        # Already classified as unsupported at import time. Re-deriving it here
        # would raise SimOperationError, which is the "this op errored"
        # signal; these ops are simply not implemented, so say so -- that is
        # what BYPASS_UNSUPPORTED_IROP keys off.
        raise UnsupportedIROpError(f"Operation {op} is not supported")
    if res is None and extended:
        attrs = op_attrs(op)
        if attrs is None:
            raise UnsupportedIROpError(f"Operation {op} not implemented")
        res = SimIROp(op, **attrs)
    if res is None:
        raise UnsupportedIROpError("Operation not implemented")
    if res._float and not fp:
        raise UnsupportedIROpError("Floating point support disabled")
    return res


make_operations()
