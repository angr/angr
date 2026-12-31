"""AIL Expression classes.

AIL expression instances are ``angr.rustylib.ailment.Expression`` -- a single Rust pyclass wrapping the
``AilExpression`` enum. The per-variant classes in this module (``Const``, ``BinaryOp``, ``Load``, ...) are Python-side
*marker* classes:

* Each marker's ``__new__`` calls one of the ``Expression._new_*`` factory static methods and returns the resulting
  ``Expression`` instance.

* A metaclass on each marker makes ``isinstance(x, Const)`` work by dispatching on the variant tag
  (``Expression.kind``). The ``_AilMarkerMeta`` checks the tag.

* For static type checkers each marker name is aliased to the ``Expression`` pyclass itself.

* Python-side subclassing of these markers is not supported.
"""

# pylint:disable=import-error,no-name-in-module
from __future__ import annotations

from typing import TYPE_CHECKING, Any

from angr.rustylib.ailment import BinaryOpKind, ConvertType, UnaryOpKind, VirtualVariableCategory

if TYPE_CHECKING:
    # Static typing story: at runtime every marker below produces (and
    # every ``isinstance`` matches) ``angr.rustylib.ailment.Expression``
    # instances -- the marker classes never appear in an instance's MRO.
    # For the type checker each marker name therefore *is* the Expression
    # pyclass; annotations like ``-> Const`` mean "an Expression whose
    # variant is Const" and all variant accessors come from the
    # Expression stub.
    from angr.rustylib.ailment import (
        ITE,
        Array,
        Atom,
        BasePointerOffset,
        BinaryOp,
        Call,
        ComboRegister,
        Const,
        Convert,
        DirtyExpression,
        Expression,
        Extract,
        FunctionLikeMacro,
        Insert,
        IRegister,
        Let,
        Load,
        Macro,
        MultiStatementExpression,
        Op,
        Phi,
        Register,
        Reinterpret,
        RustEnum,
        StackBaseOffset,
        StringLiteral,
        Struct,
        Symbol,
        Tmp,
        UnaryOp,
        VEXCCallExpression,
        VirtualVariable,
    )
else:
    from angr.rustylib.ailment import Expression as _Expression  # pylint:disable=import-error
    from angr.rustylib.ailment import ExpressionKind as EK  # pylint:disable=import-error

    class _AilMarkerMeta(type):
        """Metaclass for the Expression marker classes.

        ``_kind`` (class attr) is the variant tag this marker matches.

        ``__instancecheck__`` returns True iff the instance is an ``Expression`` whose ``kind`` is in ``_kinds``.
        """

        _kind: EK
        _kinds: frozenset[EK]
        _match_kinds: frozenset[EK]
        _match_kind_single: EK | None

        def __init__(cls, name, bases, namespace, **kwargs):
            super().__init__(name, bases, namespace, **kwargs)
            # Precompute the kind-match set so ``__instancecheck__`` can do a
            # single set-membership test instead of two ``getattr`` calls per
            # check. Hot in the decompiler (~1.1M marker isinstance() calls
            # per ``Decompiler(doit)``).
            kinds = namespace.get("_kinds")
            if kinds is None:
                kind = namespace.get("_kind")
                if kind is not None:
                    cls._match_kinds = frozenset({kind})
            else:
                cls._match_kinds = kinds if isinstance(kinds, frozenset) else frozenset(kinds)
            if hasattr(cls, "_match_kinds"):
                # Single-kind markers (the overwhelming majority) let
                # ``__instancecheck__`` compare the kind directly instead of
                # a frozenset membership test.
                cls._match_kind_single = next(iter(cls._match_kinds)) if len(cls._match_kinds) == 1 else None

        def __instancecheck__(cls, instance: Any) -> bool:
            # Only marker classes use variant-tag dispatch. ``type(x) is``
            # (the rustlib ``Expression`` is a final pyclass) is a C-level
            # identity check, cheaper than the inner ``isinstance`` frame;
            # single-kind markers then compare ``kind`` directly. Hot: ~1M+ marker ``isinstance()`` calls / decompile.
            if type(instance) is not _Expression:
                return False
            kind = instance.kind
            k = cls._match_kind_single
            if k is not None:
                return kind == k
            return kind in cls._match_kinds

        def __subclasscheck__(cls, subclass: type) -> bool:
            # Markers don't support being subclassed. Reflexive equality
            # only -- ``issubclass(cls, cls)`` is True, anything else False.
            return subclass is cls

        def __call__(cls, *args, **kwargs):
            # Normalize ``idx=None`` to 0 -- the constructors accept
            # ``Optional[int]`` for ``idx`` while the fat-enum factories use
            # plain ``i64``; doing the coercion once in the metaclass keeps
            # the per-marker ``__new__`` bodies clean.
            if args and args[0] is None:
                args = (0, *args[1:])
            return type.__call__(cls, *args, **kwargs)

    class Const(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Const``.

        ``Const(idx, value, bits, **tags)`` returns an ``Expression`` --
        the marker class is not in the instance's MRO.
        """

        _kind = EK.Const

        def __new__(cls, idx, value, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_const(idx, value, bits, **tags)

    class Tmp(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Tmp``."""

        _kind = EK.Tmp

        def __new__(cls, idx, tmp_idx, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_tmp(idx, tmp_idx, bits, **tags)

    class Register(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Register``."""

        _kind = EK.Register

        def __new__(cls, idx, reg_offset, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_register(idx, reg_offset, bits, **tags)

    class ComboRegister(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``ComboRegister``."""

        _kind = EK.ComboRegister

        def __new__(cls, idx, registers, *, bits=None, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_combo_register(idx, registers, bits=bits, **tags)

    class IRegister(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``IRegister``: a register addressed through a VEX
        GetI/PutI register array as ``array_base + (((ix + array_bias) % array_nElems) << array_shift)``."""

        _kind = EK.IRegister

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            reg_offset,
            bits,
            *,
            array_base=0,
            array_bias=0,
            array_nElems=1,
            array_shift=0,
            **tags,
        ) -> _Expression:
            return _Expression._new_iregister(
                idx,
                reg_offset,
                bits,
                array_base=array_base,
                array_bias=array_bias,
                array_nElems=array_nElems,
                array_shift=array_shift,
                **tags,
            )

    class Phi(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Phi``."""

        _kind = EK.Phi

        def __new__(cls, idx, bits, src_and_vvars, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_phi(idx, bits, src_and_vvars, **tags)

    class VirtualVariable(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``VirtualVariable``."""

        _kind = EK.VirtualVariable

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            varid,
            bits,
            category,
            oident=None,
            reg_vvars=None,
            **tags,
        ) -> _Expression:
            return _Expression._new_virtual_variable(
                idx,
                varid,
                bits,
                category,
                oident=oident,
                reg_vvars=reg_vvars,
                **tags,
            )

    class UnaryOp(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``UnaryOp``."""

        _kind = EK.UnaryOp

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            op,
            operand,
            bits=None,
            **tags,
        ) -> _Expression:
            return _Expression._new_unary_op(idx, op, operand, bits=bits, **tags)

    class Convert(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Convert``."""

        _kind = EK.Convert

        # Class-level sentinels. Analyses test
        # ``expr.from_type == Convert.TYPE_INT`` so these need to live on
        # the marker class.
        TYPE_INT = ConvertType.TYPE_INT
        TYPE_FP = ConvertType.TYPE_FP

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            from_bits,
            to_bits,
            is_signed,
            operand,
            from_type=None,
            to_type=None,
            rounding_mode=None,
            vector_count=None,
            **tags,
        ) -> _Expression:
            return _Expression._new_convert(
                idx,
                from_bits,
                to_bits,
                is_signed,
                operand,
                from_type=from_type,
                to_type=to_type,
                rounding_mode=rounding_mode,
                vector_count=vector_count,
                **tags,
            )

    class Reinterpret(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Reinterpret``."""

        _kind = EK.Reinterpret

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            from_bits,
            from_type,
            to_bits,
            to_type,
            operand,
            **tags,
        ) -> _Expression:
            return _Expression._new_reinterpret(idx, from_bits, from_type, to_bits, to_type, operand, **tags)

    _BINOP_FIXED_BITS = {
        BinaryOpKind.CmpF: 32,
        BinaryOpKind.CmpEQ: 1,
        BinaryOpKind.CmpNE: 1,
        BinaryOpKind.CmpLT: 1,
        BinaryOpKind.CmpGE: 1,
        BinaryOpKind.CmpLE: 1,
        BinaryOpKind.CmpGT: 1,
        BinaryOpKind.CmpEQF: 1,
        BinaryOpKind.CmpNEF: 1,
        BinaryOpKind.CmpLTF: 1,
        BinaryOpKind.CmpGEF: 1,
        BinaryOpKind.CmpLEF: 1,
        BinaryOpKind.CmpGTF: 1,
        BinaryOpKind.CmpUN: 1,
        BinaryOpKind.ExpCmpNE: 1,
        BinaryOpKind.Carry: 8,
        BinaryOpKind.SCarry: 8,
        BinaryOpKind.SBorrow: 8,
    }

    def _binop_bits_for(op, operands):
        fixed = _BINOP_FIXED_BITS.get(op)
        if fixed is not None:
            return fixed
        op0_bits = operands[0].bits if not isinstance(operands[0], int) else operands[1].bits
        if op == BinaryOpKind.Concat:
            return op0_bits + operands[1].bits
        if op == BinaryOpKind.Mull:
            return op0_bits * 2
        return op0_bits

    class BinaryOp(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``BinaryOp``."""

        _kind = EK.BinaryOp

        # Analyses (notably ``negate``) consult this to flip comparison ops.
        COMPARISON_NEGATION = {
            BinaryOpKind.CmpEQ: BinaryOpKind.CmpNE,
            BinaryOpKind.CmpNE: BinaryOpKind.CmpEQ,
            BinaryOpKind.CmpLT: BinaryOpKind.CmpGE,
            BinaryOpKind.CmpGE: BinaryOpKind.CmpLT,
            BinaryOpKind.CmpLE: BinaryOpKind.CmpGT,
            BinaryOpKind.CmpGT: BinaryOpKind.CmpLE,
            BinaryOpKind.CmpEQF: BinaryOpKind.CmpNEF,
            BinaryOpKind.CmpNEF: BinaryOpKind.CmpEQF,
            BinaryOpKind.CmpLTF: BinaryOpKind.CmpGEF,
            BinaryOpKind.CmpGEF: BinaryOpKind.CmpLTF,
            BinaryOpKind.CmpLEF: BinaryOpKind.CmpGTF,
            BinaryOpKind.CmpGTF: BinaryOpKind.CmpLEF,
        }

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            op,
            operands,
            signed=False,
            *,
            bits=None,
            rounding_mode=None,
            vector_count=None,
            vector_size=None,
            **tags,
        ) -> _Expression:
            if bits is None:
                bits = _binop_bits_for(op, operands)
            return _Expression._new_binary_op(
                idx,
                op,
                operands,
                signed,
                bits=bits,
                rounding_mode=rounding_mode,
                vector_count=vector_count,
                vector_size=vector_size,
                **tags,
            )

    class ITE(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``ITE``."""

        _kind = EK.ITE

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            cond,
            iftrue,
            iffalse,
            **tags,
        ) -> _Expression:
            return _Expression._new_ite(idx, cond, iftrue, iffalse, **tags)

    class Extract(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Extract``."""

        _kind = EK.Extract

        def __new__(cls, idx, bits, base, offset, endness, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_extract(idx, bits, base, offset, endness, **tags)

    class Insert(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Insert``."""

        _kind = EK.Insert

        def __new__(cls, idx, base, offset, value, endness, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_insert(idx, base, offset, value, endness, **tags)

    class StringLiteral(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``StringLiteral``."""

        _kind = EK.StringLiteral

        def __new__(cls, idx, data, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_string_literal(idx, data, bits, **tags)

    class Symbol(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Symbol``: a named entity with no address, such as an
        intrinsic or a SimProcedure. It is the target of a call that does not go through an address:
        ``Call(idx, Symbol(None, "memcpy"), args)``."""

        _kind = EK.Symbol

        def __new__(cls, idx, name, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_symbol(idx, name, **tags)

    class BasePointerOffset(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``BasePointerOffset``.

        ``isinstance`` also matches ``StackBaseOffset`` instances to preserve the former
        subclass relationship.
        """

        _kind = EK.BasePointerOffset
        _kinds = frozenset({EK.BasePointerOffset, EK.StackBaseOffset})

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            bits,
            base,
            offset,
            **tags,
        ) -> _Expression:
            return _Expression._new_base_pointer_offset(idx, bits, base, offset, **tags)

    class StackBaseOffset(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``StackBaseOffset``."""

        _kind = EK.StackBaseOffset

        def __new__(cls, idx, bits, offset, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_stack_base_offset(idx, bits, offset, **tags)

    class Call(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Call``.

        ``isinstance`` also matches ``Macro`` / ``FunctionLikeMacro``
        instances to preserve the former subclass relationships.
        """

        _kind = EK.Call
        _kinds = frozenset({EK.Call, EK.Macro, EK.FunctionLikeMacro})

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            target,
            args=None,
            bits=None,
            arg_vvars=None,
            **tags,
        ) -> _Expression:
            return _Expression._new_call(
                idx,
                target,
                args=args,
                bits=bits,
                arg_vvars=arg_vvars,
                **tags,
            )

    class Struct(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Struct``."""

        _kind = EK.Struct

        def __new__(cls, idx, name, fields, field_offsets, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_struct(idx, name, fields, field_offsets, bits, **tags)

    class RustEnum(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``RustEnum``."""

        _kind = EK.RustEnum

        def __new__(cls, idx, name, fields, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_rust_enum(idx, name, fields, bits, **tags)

    class Array(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Array``."""

        _kind = EK.Array

        def __new__(cls, idx, elements, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_array(idx, elements, bits, **tags)

    class Let(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Let``."""

        _kind = EK.Let

        def __new__(cls, idx, defs, src, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_let(idx, defs, src, **tags)

    class Macro(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Macro`` (abstract).

        Also matches ``FunctionLikeMacro`` instances to preserve the
        ``isinstance(x, Macro)`` -> True relationship of the former
        class hierarchy.
        """

        _kind = EK.Macro
        _kinds = frozenset({EK.Macro, EK.FunctionLikeMacro})

        def __new__(cls, idx, name, delimiter="()", **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_macro(idx, name, delimiter=delimiter, **tags)

    class FunctionLikeMacro(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``FunctionLikeMacro``."""

        _kind = EK.FunctionLikeMacro

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            name,
            args,
            bits=None,
            delimiter="()",
            **tags,
        ) -> _Expression:
            return _Expression._new_function_like_macro(idx, name, args, bits=bits, delimiter=delimiter, **tags)

    class DirtyExpression(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``DirtyExpression``."""

        _kind = EK.DirtyExpression

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            callee,
            operands,
            *,
            guard=None,
            mfx=None,
            maddr=None,
            msize=None,
            bits,
            **tags,
        ) -> _Expression:
            return _Expression._new_dirty_expression(
                idx,
                callee,
                operands,
                guard=guard,
                mfx=mfx,
                maddr=maddr,
                msize=msize,
                bits=bits,
                **tags,
            )

    class VEXCCallExpression(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``VEXCCallExpression``."""

        _kind = EK.VEXCCallExpression

        def __new__(cls, idx, callee, operands, bits, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_vex_ccall_expression(idx, callee, operands, bits, **tags)

    class MultiStatementExpression(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``MultiStatementExpression``."""

        _kind = EK.MultiStatementExpression

        def __new__(cls, idx, stmts, expr, **tags) -> _Expression:  # type: ignore[misc]
            return _Expression._new_multi_statement_expression(idx, stmts, expr, **tags)

    class Load(metaclass=_AilMarkerMeta):
        """Marker for ``Expression`` instances whose variant is ``Load``."""

        _kind = EK.Load

        def __new__(  # type: ignore[misc]
            cls,
            idx,
            addr,
            size,
            endness,
            *,
            guard=None,
            alt=None,
            **tags,
        ) -> _Expression:
            return _Expression._new_load(idx, addr, size, endness, guard=guard, alt=alt, **tags)


if not TYPE_CHECKING:

    class _ExpressionMeta(type):
        _MEMBERS = (
            Const,
            Tmp,
            Register,
            ComboRegister,
            IRegister,
            VirtualVariable,
            Phi,
            UnaryOp,
            BinaryOp,
            Convert,
            Reinterpret,
            Load,
            ITE,
            Extract,
            Insert,
            Call,
            DirtyExpression,
            VEXCCallExpression,
            MultiStatementExpression,
            BasePointerOffset,
            StackBaseOffset,
            StringLiteral,
            Symbol,
            Struct,
            RustEnum,
            Array,
            Let,
            Macro,
            FunctionLikeMacro,
        )

        def __instancecheck__(cls, instance):
            if cls.__dict__.get("_is_expression_marker"):
                return isinstance(instance, cls._MEMBERS) or type.__instancecheck__(cls, instance)
            return type.__instancecheck__(cls, instance)

        def __subclasscheck__(cls, subclass):
            if cls.__dict__.get("_is_expression_marker"):
                return subclass is cls or issubclass(subclass, cls._MEMBERS)
            return type.__subclasscheck__(cls, subclass)

    class Expression(metaclass=_ExpressionMeta):  # pylint:disable=function-redefined
        """Marker for ``isinstance(x, Expression)`` checks.

        Real AIL expression instances are ``angr.rustylib.ailment.Expression``
        (a single fat-enum pyclass). The per-variant markers (Const,
        BinaryOp, ...) dispatch on the variant tag via metaclass
        ``__instancecheck__``.
        """

        _is_expression_marker = True

        def __init__(self, idx=None, *_extra, **tags):  # pylint:disable=keyword-arg-before-vararg
            self.idx = idx
            self.tags = tags

        @staticmethod
        def from_bytes(data: bytes):
            """Deserialize an Expression from bytes."""
            from angr.rustylib.ailment import (  # pylint:disable=import-error,import-outside-toplevel
                Expression as _RustExpression,
            )

            return _RustExpression.from_bytes(data)

    class _AtomMeta(type):
        """Metaclass that makes ``isinstance(x, Atom)`` match any atom marker."""

        _MEMBERS = (Const, Tmp, Register, ComboRegister, IRegister, VirtualVariable, Phi)

        def __instancecheck__(cls, instance):
            return isinstance(instance, cls._MEMBERS)

        def __subclasscheck__(cls, subclass):
            return issubclass(subclass, cls._MEMBERS) or subclass is cls

    class Atom(metaclass=_AtomMeta):  # pylint:disable=function-redefined
        """Marker class for ``isinstance(x, Atom)`` checks."""

    class _OpMeta(type):
        """``isinstance(x, Op)`` matches any op-shaped expression (UnaryOp,
        BinaryOp, Convert, Reinterpret, Let)."""

        _MEMBERS = (UnaryOp, BinaryOp, Convert, Reinterpret, Let)

        def __instancecheck__(cls, instance):
            return isinstance(instance, cls._MEMBERS)

        def __subclasscheck__(cls, subclass):
            return issubclass(subclass, cls._MEMBERS) or subclass is cls

    class Op(metaclass=_OpMeta):  # pylint:disable=function-redefined
        """Marker for ``isinstance(x, Op)`` checks."""


# The operations on floating-point values. CmpF, the three-way comparison, is not one of them: it yields an integer
# condition code and is handled as an integer op.
FLOAT_OPS: frozenset[UnaryOpKind | BinaryOpKind] = frozenset(
    {
        # arithmetic
        BinaryOpKind.AddF,
        BinaryOpKind.SubF,
        BinaryOpKind.MulF,
        BinaryOpKind.DivF,
        UnaryOpKind.NegF,
        UnaryOpKind.AbsF,
        BinaryOpKind.MaxF,
        BinaryOpKind.MinF,
        UnaryOpKind.Sqrt,
        UnaryOpKind.RSqrtEstF,
        UnaryOpKind.RoundF,
        BinaryOpKind.Scale,
        BinaryOpKind.PRem,
        BinaryOpKind.PRem1,
        # comparisons and classification
        BinaryOpKind.CmpEQF,
        BinaryOpKind.CmpNEF,
        BinaryOpKind.CmpLTF,
        BinaryOpKind.CmpLEF,
        BinaryOpKind.CmpGTF,
        BinaryOpKind.CmpGEF,
        BinaryOpKind.CmpUN,
        UnaryOpKind.SignBit,
        # trigonometric, exponential and logarithmic functions
        UnaryOpKind.Sin,
        UnaryOpKind.Cos,
        UnaryOpKind.Tan,
        BinaryOpKind.Atan2,
        UnaryOpKind.Exp2,
        UnaryOpKind.Log2,
        # lane-wise vector operations
        BinaryOpKind.AddFV,
        BinaryOpKind.SubFV,
        BinaryOpKind.MulFV,
        BinaryOpKind.DivFV,
        BinaryOpKind.MaxFV,
        BinaryOpKind.MinFV,
        UnaryOpKind.SqrtV,
        BinaryOpKind.CmpEQFV,
        BinaryOpKind.CmpNEFV,
        BinaryOpKind.CmpLTFV,
        BinaryOpKind.CmpLEFV,
        BinaryOpKind.CmpGTFV,
        BinaryOpKind.CmpGEFV,
        BinaryOpKind.CmpUNV,
    }
)

# The comparisons: integer, floating-point and lane-wise.
COMPARISON_OPS: frozenset[BinaryOpKind] = frozenset(
    {
        BinaryOpKind.CmpEQ,
        BinaryOpKind.CmpNE,
        BinaryOpKind.CmpLT,
        BinaryOpKind.CmpLE,
        BinaryOpKind.CmpGT,
        BinaryOpKind.CmpGE,
        BinaryOpKind.CmpORD,
        BinaryOpKind.CmpF,
        BinaryOpKind.CmpEQF,
        BinaryOpKind.CmpNEF,
        BinaryOpKind.CmpLTF,
        BinaryOpKind.CmpLEF,
        BinaryOpKind.CmpGTF,
        BinaryOpKind.CmpGEF,
        BinaryOpKind.CmpUN,
        BinaryOpKind.CmpEQV,
        BinaryOpKind.CmpNEV,
        BinaryOpKind.CmpLTV,
        BinaryOpKind.CmpLEV,
        BinaryOpKind.CmpGTV,
        BinaryOpKind.CmpGEV,
        BinaryOpKind.CmpUNV,
        BinaryOpKind.CmpEQFV,
        BinaryOpKind.CmpNEFV,
        BinaryOpKind.CmpLTFV,
        BinaryOpKind.CmpLEFV,
        BinaryOpKind.CmpGTFV,
        BinaryOpKind.CmpGEFV,
    }
)

# The lane-wise vector operations.
VECTOR_OPS: frozenset[BinaryOpKind] = frozenset(
    {
        BinaryOpKind.AddV,
        BinaryOpKind.SubV,
        BinaryOpKind.MulV,
        BinaryOpKind.MullV,
        BinaryOpKind.MulHiV,
        BinaryOpKind.DivV,
        BinaryOpKind.MaxV,
        BinaryOpKind.MinV,
        BinaryOpKind.QAddV,
        BinaryOpKind.QSubV,
        BinaryOpKind.HAddV,
        BinaryOpKind.HSubV,
        BinaryOpKind.ShlV,
        BinaryOpKind.ShrV,
        BinaryOpKind.SarV,
        BinaryOpKind.ShlNV,
        BinaryOpKind.ShrNV,
        BinaryOpKind.SarNV,
        BinaryOpKind.RolNV,
        BinaryOpKind.RorNV,
        BinaryOpKind.CmpEQV,
        BinaryOpKind.CmpNEV,
        BinaryOpKind.CmpLTV,
        BinaryOpKind.CmpLEV,
        BinaryOpKind.CmpGTV,
        BinaryOpKind.CmpGEV,
        BinaryOpKind.CmpUNV,
        BinaryOpKind.AddFV,
        BinaryOpKind.SubFV,
        BinaryOpKind.MulFV,
        BinaryOpKind.DivFV,
        BinaryOpKind.MaxFV,
        BinaryOpKind.MinFV,
        BinaryOpKind.CmpEQFV,
        BinaryOpKind.CmpNEFV,
        BinaryOpKind.CmpLTFV,
        BinaryOpKind.CmpLEFV,
        BinaryOpKind.CmpGTFV,
        BinaryOpKind.CmpGEFV,
        BinaryOpKind.InterleaveLOV,
        BinaryOpKind.InterleaveHIV,
        BinaryOpKind.CatEvenLanesV,
        BinaryOpKind.CatOddLanesV,
        BinaryOpKind.PermV,
        BinaryOpKind.PermOrZeroV,
        BinaryOpKind.GetElemV,
        BinaryOpKind.QNarrowBinV,
    }
)

_LOGICAL_DUAL = {BinaryOpKind.LogicalAnd: BinaryOpKind.LogicalOr, BinaryOpKind.LogicalOr: BinaryOpKind.LogicalAnd}


def _negates_without_not(expr: Expression) -> bool:
    """True when negate() can rewrite expr without wrapping any leaf in a Not."""
    if isinstance(expr, UnaryOp):
        return expr.op == UnaryOpKind.Not
    if isinstance(expr, BinaryOp):
        if expr.op in BinaryOp.COMPARISON_NEGATION:
            return True
        if expr.op in _LOGICAL_DUAL:
            return all(_negates_without_not(operand) for operand in expr.operands)
    return False


def negate(expr: Expression, manager) -> Expression:
    """Negate a comparison or boolean expression."""
    if isinstance(expr, UnaryOp) and expr.op == UnaryOpKind.Not:
        return expr.operand
    if isinstance(expr, BinaryOp):
        if expr.op in BinaryOp.COMPARISON_NEGATION:
            return BinaryOp(
                expr.idx,
                BinaryOp.COMPARISON_NEGATION[expr.op],
                expr.operands,
                signed=expr.signed,
                bits=expr.bits,
                rounding_mode=expr.rounding_mode,
                **dict(expr.tags),
            )
        if expr.op in _LOGICAL_DUAL and _negates_without_not(expr):
            # De Morgan, only when every leaf negates into a plain comparison
            return BinaryOp(
                expr.idx,
                _LOGICAL_DUAL[expr.op],
                [negate(operand, manager) for operand in expr.operands],
                signed=expr.signed,
                bits=expr.bits,
                **dict(expr.tags),
            )
    return UnaryOp(manager.next_atom(), UnaryOpKind.Not, expr, **dict(expr.tags))


__all__ = [
    "COMPARISON_OPS",
    "FLOAT_OPS",
    "ITE",
    "VECTOR_OPS",
    "Array",
    "Atom",
    "BasePointerOffset",
    "BinaryOp",
    "BinaryOpKind",
    "Call",
    "ComboRegister",
    "Const",
    "Convert",
    "ConvertType",
    "DirtyExpression",
    "Expression",
    "Extract",
    "FunctionLikeMacro",
    "IRegister",
    "Insert",
    "Let",
    "Load",
    "Macro",
    "MultiStatementExpression",
    "Op",
    "Phi",
    "Register",
    "Reinterpret",
    "RustEnum",
    "StackBaseOffset",
    "StringLiteral",
    "Struct",
    "Symbol",
    "Tmp",
    "UnaryOp",
    "UnaryOpKind",
    "VEXCCallExpression",
    "VirtualVariable",
    "VirtualVariableCategory",
    "negate",
]
