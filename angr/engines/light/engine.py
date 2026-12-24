# pylint:disable=no-self-use,unused-argument
from __future__ import annotations

import logging
import re
from abc import abstractmethod
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, ClassVar, Protocol, TypeVar, cast

import pyvex
from pyvex.expr import IRExpr

from angr import ailment, claripy
from angr.block import Block
from angr.code_location import CodeLocation
from angr.engines.engine import SimEngine
from angr.engines.vex.claripy.irop import SimOperationError, UnsupportedIROpError, vexop_to_simop
from angr.misc.ux import once

if TYPE_CHECKING:
    from angr.project import Project

_l = logging.getLogger(__name__)


class BlockProtocol(Protocol):
    """
    The minimum protocol that a block an engine can process should adhere to.
    Requires just an addr attribute.
    """

    addr: int


class IRTop(pyvex.expr.IRExpr):
    """
    A dummy IRExpr used for intra-engine communication and code-reuse.
    """

    def __init__(self, ty: str):
        super().__init__()
        self.ty = ty

    def result_type(self, tyenv):
        return self.ty


class SimEngineLight[StateType, DataType_co, BlockType: BlockProtocol, ResultType](SimEngine[StateType, ResultType]):
    """
    A full-featured engine base class, suitable for static analysis
    """

    # local variables
    block: BlockType
    _call_stack: list[Any]
    state: StateType

    stmt_idx: int
    ins_addr: int
    tmps: dict[int, DataType_co]

    def __init__(self, project: Project, logger=None):
        self.l = logger or logging.getLogger(self.__module__ + "." + self.__class__.__name__)
        super().__init__(project)

    @abstractmethod
    def process(self, state: StateType, *, block: BlockType | None = None, **kwargs) -> ResultType: ...

    def lift(self, state: StateType) -> BlockType:
        raise TypeError(f"{type(self)} requires `block` to be passed to `process`")

    #
    # Helper methods
    #

    def _codeloc(self, block_only=False, context=None):
        return CodeLocation(
            self.block.addr,
            None if block_only else self.stmt_idx,
            ins_addr=None if block_only else self.ins_addr,
            context=context,
        )

    @abstractmethod
    def _top(self, bits: int) -> DataType_co: ...

    @abstractmethod
    def _is_top(self, expr: Any) -> bool: ...

    @staticmethod
    def sp_offset(bits: int, offset: int) -> claripy.ast.BV:
        base = claripy.BVS("SpOffset", bits, explicit_name=True)
        if offset:
            base += offset
        return base

    @staticmethod
    def extract_offset_to_sp(spoffset_expr: claripy.ast.Base) -> int | None:
        """
        Extract the offset to the original stack pointer.

        :param spoffset_expr:   The claripy AST to parse.
        :return:                The offset to the original stack pointer, or None if `spoffset_expr` is not a supported
                                type of SpOffset expression.
        """

        if "SpOffset" in spoffset_expr.variables:
            # Local variable
            if spoffset_expr.op == "BVS":
                return 0
            if spoffset_expr.op == "__add__":
                if len(spoffset_expr.args) == 1:
                    # Unexpected but fine
                    return 0
                if isinstance(spoffset_expr.args[1], claripy.ast.Base) and spoffset_expr.args[1].op == "BVV":
                    return cast(int, spoffset_expr.args[1].args[0])
            elif spoffset_expr.op == "__sub__":
                if len(spoffset_expr.args) == 1:
                    # Unexpected but fine
                    return 0
                if isinstance(spoffset_expr.args[1], claripy.ast.Base) and spoffset_expr.args[1].op == "BVV":
                    return -cast(int, spoffset_expr.args[1].args[0]) & (
                        (1 << cast(claripy.ast.BV, spoffset_expr).size()) - 1
                    )
        return None


T = TypeVar("T")


def longest_prefix_lookup[T](haystack: str, mapping: dict[str, T]) -> T | None:
    for l in reversed(range(len(haystack) + 1)):
        handler = mapping.get(haystack[:l])
        if handler is not None:
            return handler
    return None


# noinspection PyPep8Naming
_VEX_HANDLER_PREFIXES = (
    "_handle_unop_",
    "_handle_binop_",
    "_handle_binopv_",
    "_handle_triop_",
    "_handle_qop_",
    "_handle_ccall_",
    "_handle_dirty_",
)
_vex_handler_name_cache: dict[type, dict[str, list[str]]] = {}


def _vex_handler_names(cls: type) -> dict[str, list[str]]:
    """
    Handler method names of a SimEngineLightVEX subclass grouped by prefix. Engines are instantiated per analysis
    run, so the dir() scan is cached per class.
    """
    names = _vex_handler_name_cache.get(cls)
    if names is None:
        names = {prefix: [] for prefix in _VEX_HANDLER_PREFIXES}
        for name in dir(cls):
            for prefix in _VEX_HANDLER_PREFIXES:
                if name.startswith(prefix):
                    names[prefix].append(name)
                    break
        _vex_handler_name_cache[cls] = names
    return names


_VEX_STMT_HANDLER_NAMES = {
    f"Ist_{name}": f"_handle_stmt_{name}"
    for name in (
        "WrTmp",
        "Put",
        "PutI",
        "Store",
        "StoreG",
        "LoadG",
        "CAS",
        "LLSC",
        "MBE",
        "Exit",
        "NoOp",
        "IMark",
        "AbiHint",
        "Dirty",
    )
}
_VEX_EXPR_HANDLER_NAMES = {
    name: f"_handle_expr_{name}"
    for name in (
        "IRTop",
        "VECRET",
        "GSPTR",
        "RdTmp",
        "DataSensitiveRdTmp",
        "Get",
        "GetI",
        "Load",
        "ITE",
        "Unop",
        "Binop",
        "Triop",
        "Qop",
        "CCall",
        "Const",
    )
}
# Handler name prefixes and the attributes that their decorators set, in the order of the op tables
_VEX_OP_HANDLER_ATTRS = (
    ("_handle_unop_", "unop_handler"),
    ("_handle_binop_", "binop_handler"),
    ("_handle_binopv_", "binopv_handler"),
    ("_handle_triop_", "triop_handler"),
    ("_handle_qop_", "qop_handler"),
    ("_handle_ccall_", "ccall_handler"),
    ("_handle_dirty_", "dirty_handler"),
)
_vex_handler_table_cache: dict[type, tuple[dict[str, Callable[..., Any]], ...]] = {}


def _vex_handler_tables(cls: type) -> tuple[dict[str, Callable[..., Any]], ...]:
    """
    Return the handler tables of a SimEngineLightVEX subclass. The tables are for statements, expressions, and each
    op kind in `_VEX_OP_HANDLER_ATTRS`. Each handler is a plain function that takes the engine as the first argument.
    """
    tables = _vex_handler_table_cache.get(cls)
    if tables is None:
        names = _vex_handler_names(cls)
        op_tables = []
        for prefix, attr in _VEX_OP_HANDLER_ATTRS:
            table = {}
            for name in names[prefix]:
                handler = getattr(cls, name)
                if not getattr(handler, attr, False):
                    raise TypeError(f"Handle {handler} is not validated for {attr}")
                table[name.split("_", 3)[-1]] = handler
            op_tables.append(table)
        tables = (
            {key: getattr(cls, name) for key, name in _VEX_STMT_HANDLER_NAMES.items()},
            {key: getattr(cls, name) for key, name in _VEX_EXPR_HANDLER_NAMES.items()},
            *op_tables,
        )
        _vex_handler_table_cache[cls] = tables
    return tables


class SimEngineLightVEX[StateType, DataType_co, ResultType, StmtDataType](
    SimEngineLight[StateType, DataType_co, Block, ResultType]
):
    """
    A mixin for doing static analysis on VEX
    """

    tyenv: pyvex.IRTypeEnv

    @staticmethod
    def unop_handler(f: Callable[[T, pyvex.expr.Unop], DataType_co]) -> Callable[[T, pyvex.expr.Unop], DataType_co]:
        f.unop_handler = True
        return f

    @staticmethod
    def binop_handler(f: Callable[[T, pyvex.expr.Binop], DataType_co]) -> Callable[[T, pyvex.expr.Binop], DataType_co]:
        f.binop_handler = True
        return f

    @staticmethod
    def binopv_handler(
        f: Callable[[T, int, int, pyvex.expr.Binop], DataType_co],
    ) -> Callable[[T, int, int, pyvex.expr.Binop], DataType_co]:
        f.binopv_handler = True
        return f

    @staticmethod
    def triop_handler(f: Callable[[T, pyvex.expr.Triop], DataType_co]) -> Callable[[T, pyvex.expr.Triop], DataType_co]:
        f.triop_handler = True
        return f

    @staticmethod
    def qop_handler(f: Callable[[T, pyvex.expr.Qop], DataType_co]) -> Callable[[T, pyvex.expr.Qop], DataType_co]:
        f.qop_handler = True
        return f

    @staticmethod
    def ccall_handler(f: Callable[[T, pyvex.expr.CCall], DataType_co]) -> Callable[[T, pyvex.expr.CCall], DataType_co]:
        f.ccall_handler = True
        return f

    @staticmethod
    def dirty_handler(
        f: Callable[[T, pyvex.stmt.Dirty], StmtDataType],
    ) -> Callable[[T, pyvex.stmt.Dirty], StmtDataType]:
        f.dirty_handler = True
        return f

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # All instances of a class share these handler tables. Bound methods would make each engine a reference cycle.
        (
            self._stmt_handlers,
            self._expr_handlers,
            self._unop_handlers,
            self._binop_handlers,
            self._binopv_handlers,
            self._triop_handlers,
            self._qop_handlers,
            self._ccall_handlers,
            self._dirty_handlers,
        ) = _vex_handler_tables(type(self))

    def process(
        self, state: StateType, *, block: Block | None = None, whitelist: set[int] | None = None, **kwargs
    ) -> ResultType:
        # initialize local variables
        self.tmps = {}

        if block is None:
            block = self.lift(state)
        self.block = block
        self.state = state
        self.arch = self.project.arch
        self.tyenv = block.vex.tyenv
        self.stmt_idx = -1
        self.ins_addr = -1

        result = self._process_block(whitelist=whitelist)
        del self.stmt_idx
        del self.ins_addr
        del self.tmps
        del self.block
        del self.state
        del self.tyenv
        return result

    def _process_block(self, whitelist: set[int] | None = None) -> ResultType:
        result = []
        for stmt_idx, stmt in enumerate(self.block.vex.statements):
            if whitelist is not None and stmt_idx not in whitelist:
                continue
            self.stmt_idx = stmt_idx

            if type(stmt) is pyvex.IRStmt.IMark:
                # Note that we cannot skip IMarks as they are used later to trigger observation events
                # The bug caused by skipping IMarks is reported at https://github.com/angr/angr/pull/1150
                self.ins_addr = stmt.addr + stmt.delta

            result.append(self._stmt(stmt))

        return self._process_block_end(result, whitelist)

    def _stmt(self, stmt: pyvex.stmt.IRStmt) -> StmtDataType:
        return self._stmt_handlers[stmt.tag](self, stmt)

    @abstractmethod
    def _process_block_end(self, stmt_result: list[StmtDataType], whitelist: set[int] | None) -> ResultType: ...

    #
    # Statement handlers
    #

    @abstractmethod
    def _handle_stmt_WrTmp(self, stmt: pyvex.stmt.WrTmp) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_Put(self, stmt: pyvex.stmt.Put) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_PutI(self, stmt: pyvex.stmt.PutI) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_Store(self, stmt: pyvex.stmt.Store) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_StoreG(self, stmt: pyvex.stmt.StoreG) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_LoadG(self, stmt: pyvex.stmt.LoadG) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_CAS(self, stmt: pyvex.stmt.CAS) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_LLSC(self, stmt: pyvex.stmt.LLSC) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_MBE(self, stmt: pyvex.stmt.MBE) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_Exit(self, stmt: pyvex.stmt.Exit) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_NoOp(self, stmt: pyvex.stmt.NoOp) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_IMark(self, stmt: pyvex.stmt.IMark) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_AbiHint(self, stmt: pyvex.stmt.AbiHint) -> StmtDataType: ...

    def _handle_stmt_Dirty(self, stmt: pyvex.stmt.Dirty) -> StmtDataType:
        handler = longest_prefix_lookup(stmt.cee.name, self._dirty_handlers)
        if handler is not None:
            return handler(self, stmt)

        if once(stmt.cee.name) and self.l is not None:
            self.l.error("Unsupported Dirty %s.", stmt.cee.name)
        if stmt.tmp in (-1, 0xFFFFFFFF):
            return self._handle_stmt_NoOp(pyvex.stmt.NoOp())
        return self._handle_stmt_WrTmp(pyvex.stmt.WrTmp(stmt.tmp, IRTop(self.tyenv.lookup(stmt.tmp))))

    #
    # Expression handlers
    #

    def _expr(self, expr: IRExpr) -> DataType_co:
        handler = type(expr).__name__
        return self._expr_handlers[handler](self, expr)

    # not generated by vex
    def _handle_expr_IRTop(self, expr: IRTop) -> DataType_co:
        return self._top(pyvex.get_type_size(expr.result_type(self.tyenv)))

    @abstractmethod
    def _handle_expr_VECRET(self, expr: pyvex.expr.VECRET) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_GSPTR(self, expr: pyvex.expr.GSPTR) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_RdTmp(self, expr: pyvex.expr.RdTmp) -> DataType_co: ...

    def _handle_expr_DataSensitiveRdTmp(self, expr) -> DataType_co:
        return self._handle_expr_RdTmp(expr)

    @abstractmethod
    def _handle_expr_Get(self, expr: pyvex.expr.Get) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_GetI(self, expr: pyvex.expr.GetI) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Load(self, expr: pyvex.expr.Load) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_ITE(self, expr: pyvex.expr.ITE) -> DataType_co: ...

    def _handle_expr_Unop(self, expr: pyvex.expr.Unop) -> DataType_co:
        handler = None
        assert expr.op.startswith("Iop_")
        handler = longest_prefix_lookup(expr.op[4:], self._unop_handlers)
        if handler is not None:
            return handler(self, expr)

        # All conversions are handled by the Conversion handler
        try:
            simop = vexop_to_simop(expr.op)
        except (UnsupportedIROpError, SimOperationError):
            simop = None

        result_size = pyvex.get_type_size(expr.result_type(self.tyenv))
        if simop is not None and "Reinterp" not in expr.op and simop.op_attrs.get("conversion", None):
            # SimOp reads these sizes off the operation's name, so for a lane-wise conversion they are
            # lane widths: Iop_F32toI32Sx4_RZ says 32 bits for a 128-bit operand, and the vector forms
            # have no to_size at all. _handle_conversion converts a single scalar value.
            from_size, to_size = simop._from_size, simop._to_size
            operand_size = pyvex.get_type_size(expr.args[0].result_type(self.tyenv))
            if from_size == operand_size and to_size == result_size:
                return self._handle_conversion(from_size, to_size, simop.is_signed, expr.args[0])

        if once(expr.op) and self.l is not None:
            self.l.info("Unsupported Unop %s.", expr.op)
        return self._handle_unsupported_op(expr.args, result_size)

    @abstractmethod
    def _handle_conversion(self, from_size: int, to_size: int, signed: bool, operand: IRExpr) -> DataType_co: ...

    def _handle_expr_Binop(self, expr: pyvex.expr.Binop) -> DataType_co:
        assert expr.op.startswith("Iop_")

        # vector information
        # Matches integer vectors (Add32x4, CmpLT32Sx4), packed float vectors
        # (Add32Fx4), and scalar-in-vector float ops (Add32F0x4, CmpLT32F0x4).
        m = re.match(r"Iop_[^\d]+(\d+)(?:[SU]|F0?)?x(\d+)", expr.op)
        if m is not None:
            vector_size = int(m.group(1))
            vector_count = int(m.group(2))
            handler_v = longest_prefix_lookup(expr.op[4:], self._binopv_handlers)
            if handler_v is not None:
                return handler_v(self, vector_size, vector_count, expr)

        handler = longest_prefix_lookup(expr.op[4:], self._binop_handlers)
        if handler is not None:
            return handler(self, expr)

        if once(expr.op) and self.l is not None:
            self.l.info("Unsupported Binop %s.", expr.op)
        return self._handle_unsupported_op(expr.args, pyvex.get_type_size(expr.result_type(self.tyenv)))

    def _handle_expr_Triop(self, expr: pyvex.expr.Triop) -> DataType_co:
        assert expr.op.startswith("Iop_")
        handler = longest_prefix_lookup(expr.op[4:], self._triop_handlers)
        if handler is not None:
            return handler(self, expr)

        # should we try dispatching some triops with roundingmode as binops?

        if once(expr.op) and self.l is not None:
            self.l.info("Unsupported Triop %s.", expr.op)
        return self._handle_unsupported_op(expr.args, pyvex.get_type_size(expr.result_type(self.tyenv)))

    def _handle_expr_Qop(self, expr: pyvex.expr.Qop) -> DataType_co:
        assert expr.op.startswith("Iop_")
        handler = longest_prefix_lookup(expr.op[4:], self._qop_handlers)
        if handler is not None:
            return handler(self, expr)

        if once(expr.op) and self.l is not None:
            self.l.info("Unsupported Qop %s.", expr.op)
        return self._handle_unsupported_op(expr.args, pyvex.get_type_size(expr.result_type(self.tyenv)))

    def _handle_expr_CCall(self, expr: pyvex.expr.CCall) -> DataType_co:  # pylint:disable=useless-return
        handler = longest_prefix_lookup(expr.cee.name, self._ccall_handlers)
        if handler is not None:
            return handler(self, expr)

        if once(expr.cee.name) and self.l is not None:
            self.l.info("Unsupported CCall %s.", expr.cee.name)
        return self._handle_unsupported_op(expr.args, pyvex.get_type_size(expr.result_type(self.tyenv)))

    def _handle_unsupported_op(self, args, bits: int) -> DataType_co:  # pylint:disable=unused-argument
        """
        Get the result of an operation that this engine has no handler for. Engines that track uses override this
        method to visit the operands.
        """
        return self._top(bits)

    @abstractmethod
    def _handle_expr_Const(self, expr: pyvex.expr.Const) -> DataType_co: ...


class SimEngineNostmtVEX[StateType, DataType_co, ResultType](
    SimEngineLightVEX[StateType, DataType_co, ResultType, None]
):
    """
    A base class of SimEngineLightVEX that has default handlers for statements if they just need to return None, so you
    don't have to implement every single statement handler as ``return None``.
    """

    def _handle_stmt_WrTmp(self, stmt):
        pass

    def _handle_stmt_Put(self, stmt):
        pass

    def _handle_stmt_PutI(self, stmt):
        pass

    def _handle_stmt_Store(self, stmt):
        pass

    def _handle_stmt_StoreG(self, stmt):
        pass

    def _handle_stmt_LoadG(self, stmt):
        pass

    def _handle_stmt_CAS(self, stmt):
        pass

    def _handle_stmt_LLSC(self, stmt):
        pass

    def _handle_stmt_MBE(self, stmt):
        pass

    def _handle_stmt_Exit(self, stmt):
        pass

    def _handle_stmt_NoOp(self, stmt):
        pass

    def _handle_stmt_IMark(self, stmt):
        pass

    def _handle_stmt_AbiHint(self, stmt):
        pass


_AIL_STMT_HANDLER_NAMES: dict[str, str] = {
    "Assignment": "_handle_stmt_Assignment",
    "CAS": "_handle_stmt_CAS",
    "WeakAssignment": "_handle_stmt_WeakAssignment",
    "Store": "_handle_stmt_Store",
    "Jump": "_handle_stmt_Jump",
    "ConditionalJump": "_handle_stmt_ConditionalJump",
    "SideEffectStatement": "_handle_stmt_SideEffectStatement",
    "Return": "_handle_stmt_Return",
    "DirtyStatement": "_handle_stmt_DirtyStatement",
    "Label": "_handle_stmt_Label",
}
_AIL_EXPR_HANDLER_NAMES: dict[str, str] = {
    "Atom": "_handle_expr_Atom",
    "Const": "_handle_expr_Const",
    "Tmp": "_handle_expr_Tmp",
    "VirtualVariable": "_handle_expr_VirtualVariable",
    "Phi": "_handle_expr_Phi",
    "Op": "_handle_expr_Op",
    "UnaryOp": "_handle_expr_UnaryOp",
    "BinaryOp": "_handle_expr_BinaryOp",
    "Convert": "_handle_expr_Convert",
    "Reinterpret": "_handle_expr_Reinterpret",
    "Load": "_handle_expr_Load",
    "Register": "_handle_expr_Register",
    # the default IRegister handler yields None
    "IRegister": "_handle_expr_IRegister",
    "ITE": "_handle_expr_ITE",
    "Extract": "_handle_expr_Extract",
    "Insert": "_handle_expr_Insert",
    "Call": "_handle_expr_Call",
    "DirtyExpression": "_handle_expr_DirtyExpression",
    "VEXCCallExpression": "_handle_expr_VEXCCallExpression",
    "MultiStatementExpression": "_handle_expr_MultiStatementExpression",
    "BasePointerOffset": "_handle_expr_BasePointerOffset",
    "StackBaseOffset": "_handle_expr_StackBaseOffset",
    "StringLiteral": "_handle_expr_StringLiteral",
    "Struct": "_handle_expr_Struct",
    "Array": "_handle_expr_Array",
    "RustEnum": "_handle_expr_RustEnum",
    "Let": "_handle_expr_Let",
    "FunctionLikeMacro": "_handle_expr_FunctionLikeMacro",
    "ComboRegister": "_handle_expr_ComboRegister",
}
_AIL_UNOP_HANDLER_NAMES: dict[ailment.UnaryOpKind, str] = {
    ailment.UnaryOpKind.Abs: "_handle_unop_Abs",
    ailment.UnaryOpKind.AbsF: "_handle_unop_AbsF",
    ailment.UnaryOpKind.Not: "_handle_unop_Not",
    ailment.UnaryOpKind.Neg: "_handle_unop_Neg",
    ailment.UnaryOpKind.NegF: "_handle_unop_NegF",
    ailment.UnaryOpKind.BitwiseNeg: "_handle_unop_BitwiseNeg",
    ailment.UnaryOpKind.Reference: "_handle_unop_Reference",
    ailment.UnaryOpKind.Dereference: "_handle_unop_Dereference",
    ailment.UnaryOpKind.Clz: "_handle_unop_Clz",
    ailment.UnaryOpKind.Ctz: "_handle_unop_Ctz",
    # libVEX 3.27+ renamed the scalar Clz/Ctz ops to ClzNat/CtzNat (result at zero is defined for the
    # Nat variants; the approximation used here is the same)
    ailment.UnaryOpKind.ClzNat: "_handle_unop_Clz",
    ailment.UnaryOpKind.CtzNat: "_handle_unop_Ctz",
    ailment.UnaryOpKind.GetMSBs: "_handle_unop_GetMSBs",
    ailment.UnaryOpKind.Sqrt: "_handle_unop_Sqrt",
    ailment.UnaryOpKind.RSqrtEst: "_handle_unop_RSqrtEst",
}
_AIL_BINOP_HANDLER_NAMES: dict[ailment.BinaryOpKind, str] = {
    ailment.BinaryOpKind.Add: "_handle_binop_Add",
    ailment.BinaryOpKind.AddF: "_handle_binop_AddF",
    ailment.BinaryOpKind.AddV: "_handle_binop_AddV",
    ailment.BinaryOpKind.Sub: "_handle_binop_Sub",
    ailment.BinaryOpKind.SubF: "_handle_binop_SubF",
    ailment.BinaryOpKind.SubV: "_handle_binop_SubV",
    ailment.BinaryOpKind.Mul: "_handle_binop_Mul",
    ailment.BinaryOpKind.Mull: "_handle_binop_Mull",
    ailment.BinaryOpKind.MulF: "_handle_binop_MulF",
    ailment.BinaryOpKind.MulV: "_handle_binop_MulV",
    ailment.BinaryOpKind.MulHiV: "_handle_binop_MulHiV",
    ailment.BinaryOpKind.Div: "_handle_binop_Div",
    ailment.BinaryOpKind.DivF: "_handle_binop_DivF",
    ailment.BinaryOpKind.DivV: "_handle_binop_DivV",
    ailment.BinaryOpKind.Mod: "_handle_binop_Mod",
    ailment.BinaryOpKind.Xor: "_handle_binop_Xor",
    ailment.BinaryOpKind.And: "_handle_binop_And",
    ailment.BinaryOpKind.LogicalAnd: "_handle_binop_LogicalAnd",
    ailment.BinaryOpKind.Or: "_handle_binop_Or",
    ailment.BinaryOpKind.LogicalOr: "_handle_binop_LogicalOr",
    ailment.BinaryOpKind.Shl: "_handle_binop_Shl",
    ailment.BinaryOpKind.Shr: "_handle_binop_Shr",
    ailment.BinaryOpKind.Sar: "_handle_binop_Sar",
    ailment.BinaryOpKind.CmpF: "_handle_binop_CmpF",
    ailment.BinaryOpKind.CmpEQ: "_handle_binop_CmpEQ",
    ailment.BinaryOpKind.CmpNE: "_handle_binop_CmpNE",
    ailment.BinaryOpKind.CmpLT: "_handle_binop_CmpLT",
    ailment.BinaryOpKind.CmpLE: "_handle_binop_CmpLE",
    ailment.BinaryOpKind.CmpGT: "_handle_binop_CmpGT",
    ailment.BinaryOpKind.CmpGE: "_handle_binop_CmpGE",
    ailment.BinaryOpKind.CmpEQF: "_handle_binop_CmpEQF",
    ailment.BinaryOpKind.CmpNEF: "_handle_binop_CmpNEF",
    ailment.BinaryOpKind.CmpLTF: "_handle_binop_CmpLTF",
    ailment.BinaryOpKind.CmpLEF: "_handle_binop_CmpLEF",
    ailment.BinaryOpKind.CmpGTF: "_handle_binop_CmpGTF",
    ailment.BinaryOpKind.CmpGEF: "_handle_binop_CmpGEF",
    ailment.BinaryOpKind.CmpORD: "_handle_binop_CmpORD",
    ailment.BinaryOpKind.Concat: "_handle_binop_Concat",
    ailment.BinaryOpKind.Ror: "_handle_binop_Ror",
    ailment.BinaryOpKind.Rol: "_handle_binop_Rol",
    ailment.BinaryOpKind.Carry: "_handle_binop_Carry",
    ailment.BinaryOpKind.SCarry: "_handle_binop_SCarry",
    ailment.BinaryOpKind.SBorrow: "_handle_binop_SBorrow",
    ailment.BinaryOpKind.InterleaveLOV: "_handle_binop_InterleaveLOV",
    ailment.BinaryOpKind.InterleaveHIV: "_handle_binop_InterleaveHIV",
    ailment.BinaryOpKind.CasCmpEQ: "_handle_binop_CasCmpEQ",
    ailment.BinaryOpKind.CasCmpNE: "_handle_binop_CasCmpNE",
    ailment.BinaryOpKind.ExpCmpNE: "_handle_binop_ExpCmpNE",
    ailment.BinaryOpKind.SarNV: "_handle_binop_SarNV",
    ailment.BinaryOpKind.ShrNV: "_handle_binop_ShrNV",
    ailment.BinaryOpKind.RolNV: "_handle_binop_RolNV",
    ailment.BinaryOpKind.RorNV: "_handle_binop_RorNV",
    ailment.BinaryOpKind.ShlNV: "_handle_binop_ShlNV",
    ailment.BinaryOpKind.CmpEQV: "_handle_binop_CmpEQV",
    ailment.BinaryOpKind.CmpNEV: "_handle_binop_CmpNEV",
    ailment.BinaryOpKind.CmpGEV: "_handle_binop_CmpGEV",
    ailment.BinaryOpKind.CmpGTV: "_handle_binop_CmpGTV",
    ailment.BinaryOpKind.CmpLEV: "_handle_binop_CmpLEV",
    ailment.BinaryOpKind.CmpLTV: "_handle_binop_CmpLTV",
    ailment.BinaryOpKind.MinV: "_handle_binop_MinV",
    ailment.BinaryOpKind.MaxV: "_handle_binop_MaxV",
    ailment.BinaryOpKind.HAddV: "_handle_binop_HAddV",
    ailment.BinaryOpKind.MinF: "_handle_binop_MinF",
    ailment.BinaryOpKind.MaxF: "_handle_binop_MaxF",
    ailment.BinaryOpKind.QAddV: "_handle_binop_QAddV",
    ailment.BinaryOpKind.QSubV: "_handle_binop_QSubV",
    ailment.BinaryOpKind.QNarrowBinV: "_handle_binop_QNarrowBinV",
    ailment.BinaryOpKind.PermV: "_handle_binop_PermV",
    ailment.BinaryOpKind.Set: "_handle_binop_Set",
}
_ail_handler_table_cache: dict[type, tuple[dict[Any, Callable[..., Any]], ...]] = {}


def _ail_handler_tables(cls: type[SimEngineLightAIL]) -> tuple[dict[Any, Callable[..., Any]], ...]:
    """
    Return the statement, expression, unop, and binop handler tables of a SimEngineLightAIL subclass. Each handler
    is a plain function that takes the engine as the first argument.
    """
    tables = _ail_handler_table_cache.get(cls)
    if tables is None:
        stmt, expr, unop, binop = (
            {key: getattr(cls, name) for key, name in names.items()}
            for names in (
                cls._stmt_handler_names,
                _AIL_EXPR_HANDLER_NAMES,
                _AIL_UNOP_HANDLER_NAMES,
                _AIL_BINOP_HANDLER_NAMES,
            )
        )
        for attr, handlers in (
            ("ail_unop_handler", {*unop.values(), cls._handle_unop_Default}),
            ("ail_binop_handler", {*binop.values(), cls._handle_binop_Default}),
        ):
            for handler in handlers:
                if not getattr(handler, attr, False):
                    raise TypeError(f"Handler {handler} is not decorated with {attr}")
            for name in dir(cls):
                method = getattr(cls, name)
                if getattr(method, attr, False) and method not in handlers:
                    raise TypeError(f"Method {cls.__name__}.{name} is decorated with {attr} but is not a handler")
        tables = stmt, expr, unop, binop
        _ail_handler_table_cache[cls] = tables
    return tables


def ail_unop_handler[HandlerT: Callable[[Any, ailment.UnaryOp], Any]](f: HandlerT) -> HandlerT:
    f.__dict__["ail_unop_handler"] = True
    return f


def ail_binop_handler[HandlerT: Callable[[Any, ailment.BinaryOp], Any]](f: HandlerT) -> HandlerT:
    f.__dict__["ail_binop_handler"] = True
    return f


# noinspection PyPep8Naming
class SimEngineLightAIL[StateType, DataType_co, StmtDataType, ResultType](
    SimEngineLight[StateType, DataType_co, ailment.Block, ResultType],
):
    """
    A mixin for doing static analysis on AIL
    """

    # A dict of statement kind names -> handler method names. Subclasses that handle more statement kinds extend it.
    _stmt_handler_names: ClassVar[dict[str, str]] = _AIL_STMT_HANDLER_NAMES

    def __init__(self, *args, **kwargs):
        # All instances of a class share these handler tables. Bound methods would make each engine a reference cycle.
        self._stmt_handlers, self._expr_handlers, self._unop_handlers, self._binop_handlers = _ail_handler_tables(
            type(self)
        )
        super().__init__(*args, **kwargs)

    def _stmt_diverges(self, result: StmtDataType) -> bool:
        return False

    def process(
        self, state: StateType, *, block: ailment.Block | None = None, whitelist: set[int] | None = None, **kwargs
    ) -> ResultType:
        self.tmps = {}
        if block is None:
            block = self.lift(state)
        self.block = block
        self.state = state
        self.stmt_idx = 0
        self.ins_addr = 0

        stmt_data = self._process_stmts(whitelist=whitelist)
        result = self._process_block_end(block, stmt_data, whitelist)
        del self.tmps
        del self.block
        del self.state
        del self.stmt_idx
        del self.ins_addr
        return result

    @abstractmethod
    def _process_block_end(
        self, block: ailment.Block, stmt_data: list[StmtDataType], whitelist: set[int] | None
    ) -> ResultType: ...

    #
    # Helper methods
    #

    def _codeloc(self, block_only=False, context=None):
        return CodeLocation(
            self.block.addr,
            None if block_only else self.stmt_idx,
            ins_addr=None if block_only else self.ins_addr,
            context=context,
            block_idx=self.block.idx,
        )

    #
    # Statements
    #

    def _process_stmts(self, whitelist: set[int] | None) -> list[StmtDataType]:
        result = []

        for stmt_idx, stmt in enumerate(self.block.statements):
            if whitelist is not None and stmt_idx not in whitelist:
                continue

            self.stmt_idx = stmt_idx
            self.ins_addr = stmt.tags.get("ins_addr")
            stmt_result = self._stmt(stmt)
            result.append(stmt_result)
            if self._stmt_diverges(stmt_result):
                break

        return result

    def _stmt(self, stmt: ailment.statement.Statement) -> StmtDataType:
        # Every AIL Statement is the universal pyclass; the variant tag is exposed as ``stmt.kind_name``.
        return self._stmt_handlers[stmt.kind_name](self, stmt)

    @abstractmethod
    def _handle_stmt_Assignment(self, stmt: ailment.statement.Assignment) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_CAS(self, stmt: ailment.statement.CAS) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_WeakAssignment(self, stmt: ailment.statement.WeakAssignment) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_Store(self, stmt: ailment.statement.Store) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_Jump(self, stmt: ailment.statement.Jump) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_ConditionalJump(self, stmt: ailment.statement.ConditionalJump) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_SideEffectStatement(self, stmt: ailment.statement.SideEffectStatement) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_Return(self, stmt: ailment.statement.Return) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_DirtyStatement(self, stmt: ailment.statement.DirtyStatement) -> StmtDataType: ...

    @abstractmethod
    def _handle_stmt_Label(self, stmt: ailment.statement.Label) -> StmtDataType: ...

    #
    # Expressions
    #

    def _expr(self, expr: ailment.Expression) -> DataType_co:
        expr_type_name = getattr(expr, "kind_name", None) or type(expr).__name__
        return self._expr_handlers[expr_type_name](self, expr)

    def _handle_expr_Atom(self, expr: ailment.expression.Atom) -> DataType_co:
        raise TypeError("We should never see raw Atoms")

    @abstractmethod
    def _handle_expr_Const(self, expr: ailment.expression.Const) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Tmp(self, expr: ailment.expression.Tmp) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_VirtualVariable(self, expr: ailment.expression.VirtualVariable) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Phi(self, expr: ailment.expression.Phi) -> DataType_co: ...

    def _handle_expr_Op(self, expr: ailment.expression.Op) -> DataType_co:
        raise TypeError("We should never see raw Ops")

    def _handle_expr_UnaryOp(self, expr: ailment.expression.UnaryOp) -> DataType_co:
        handler = self._unop_handlers.get(expr.op)
        if handler is None:
            return self._handle_unop_Default(expr)
        return handler(self, expr)

    def _handle_expr_BinaryOp(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        handler = self._binop_handlers.get(expr.op)
        if handler is None:
            return self._handle_binop_Default(expr)
        return handler(self, expr)

    @ail_unop_handler
    def _handle_unop_Default(self, expr: ailment.expression.UnaryOp) -> DataType_co:
        # an operation this engine has no handler for (e.g., a vector op): its value is unknown
        _l.debug("Unsupported unary operation %s", expr.op)
        return cast(DataType_co, None)

    @ail_binop_handler
    def _handle_binop_Default(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        _l.debug("Unsupported binary operation %s", expr.op)
        return cast(DataType_co, None)

    @abstractmethod
    def _handle_expr_Convert(self, expr: ailment.expression.Convert) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Reinterpret(self, expr: ailment.expression.Reinterpret) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Load(self, expr: ailment.expression.Load) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Register(self, expr: ailment.expression.Register) -> DataType_co: ...

    def _handle_expr_IRegister(self, expr: ailment.expression.IRegister) -> DataType_co | None:
        self._expr(expr.reg_offset)
        return None

    @abstractmethod
    def _handle_expr_ITE(self, expr: ailment.expression.ITE) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Extract(self, expr: ailment.expression.Extract) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Insert(self, expr: ailment.expression.Insert) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_Call(self, expr: ailment.expression.Call) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_DirtyExpression(self, expr: ailment.expression.DirtyExpression) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_VEXCCallExpression(self, expr: ailment.expression.VEXCCallExpression) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_MultiStatementExpression(
        self, expr: ailment.expression.MultiStatementExpression
    ) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_BasePointerOffset(self, expr: ailment.expression.BasePointerOffset) -> DataType_co: ...

    @abstractmethod
    def _handle_expr_StackBaseOffset(self, expr: ailment.expression.StackBaseOffset) -> DataType_co: ...

    def _handle_expr_StringLiteral(self, expr):
        return self._top(expr.bits)

    def _handle_expr_Struct(self, expr) -> DataType_co:
        for field in expr.fields.values():
            self._expr(field)
        return self._top(expr.bits)

    def _handle_expr_Array(self, expr) -> DataType_co:
        for element in expr.elements:
            self._expr(element)
        return self._top(expr.bits)

    def _handle_expr_RustEnum(self, expr) -> DataType_co:
        for child_expr in expr.fields:
            self._expr(child_expr)
        return self._top(expr.bits)

    def _handle_expr_Let(self, expr) -> DataType_co:
        return self._top(expr.bits)

    def _handle_expr_FunctionLikeMacro(self, expr) -> DataType_co:
        for arg in expr.args:
            self._expr(arg)
        return self._top(expr.bits)

    def _handle_expr_ComboRegister(self, expr) -> DataType_co:
        for reg in expr.registers:
            self._expr(reg)
        return self._top(expr.bits)

    #
    # UnOps
    #

    @ail_unop_handler
    def _handle_unop_Abs(self, expr: ailment.expression.UnaryOp) -> DataType_co:
        self._expr(expr.operand)
        return self._top(expr.bits)

    # The floating-point operations below go to the default handler unless an engine handles them.

    @ail_unop_handler
    def _handle_unop_AbsF(self, expr: ailment.expression.UnaryOp) -> DataType_co:
        return self._handle_unop_Default(expr)

    @ail_unop_handler
    def _handle_unop_NegF(self, expr: ailment.expression.UnaryOp) -> DataType_co:
        return self._handle_unop_Default(expr)

    @ail_binop_handler
    def _handle_binop_CmpEQF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_Default(expr)

    @ail_binop_handler
    def _handle_binop_CmpNEF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_Default(expr)

    @ail_binop_handler
    def _handle_binop_CmpLTF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_Default(expr)

    @ail_binop_handler
    def _handle_binop_CmpLEF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_Default(expr)

    @ail_binop_handler
    def _handle_binop_CmpGTF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_Default(expr)

    @ail_binop_handler
    def _handle_binop_CmpGEF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_Default(expr)

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_Not(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_Neg(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_BitwiseNeg(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_Reference(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_Dereference(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_Clz(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_Ctz(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_GetMSBs(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_Sqrt(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    @ail_unop_handler
    @abstractmethod
    def _handle_unop_RSqrtEst(self, expr: ailment.expression.UnaryOp) -> DataType_co: ...

    #
    # BinOps
    #
    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Add(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_AddF(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_AddV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Sub(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_SubF(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_SubV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Mul(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Mull(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_MulF(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_MulV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_MulHiV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Div(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_DivF(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_DivV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Mod(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Xor(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_And(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_LogicalAnd(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Or(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_LogicalOr(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Shl(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Shr(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Sar(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpF(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpEQ(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpNE(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpLT(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpLE(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpGT(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpGE(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpORD(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Concat(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Ror(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Rol(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Carry(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_SCarry(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_SBorrow(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_InterleaveLOV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_InterleaveHIV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CasCmpEQ(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CasCmpNE(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_ExpCmpNE(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_SarNV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_ShrNV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_RolNV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_RorNV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_ShlNV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpEQV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpNEV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpGEV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpGTV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpLEV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_CmpLTV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_MinV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_MaxV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    def _handle_binop_MinF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_MinV(expr)

    @ail_binop_handler
    def _handle_binop_MaxF(self, expr: ailment.expression.BinaryOp) -> DataType_co:
        return self._handle_binop_MaxV(expr)

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_HAddV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_QAddV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_QSubV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_QNarrowBinV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_PermV(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...

    @ail_binop_handler
    @abstractmethod
    def _handle_binop_Set(self, expr: ailment.expression.BinaryOp) -> DataType_co: ...


class SimEngineNostmtAIL[StateType, DataType_co, StmtDataType, ResultType](
    SimEngineLightAIL[StateType, DataType_co, StmtDataType | None, ResultType],
):
    """
    A base class of SimEngineLightAIL that has default handlers for statements if they just need to return None, so you
    don't have to implement every single statement handler as ``return None``.
    """

    def _handle_stmt_Assignment(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_WeakAssignment(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_CAS(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_Store(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_Jump(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_ConditionalJump(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_SideEffectStatement(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_Return(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_DirtyStatement(self, stmt) -> StmtDataType | None:
        pass

    def _handle_stmt_Label(self, stmt) -> StmtDataType | None:
        pass


class SimEngineNoexprAIL[StateType, DataType_co, StmtDataType, ResultType](
    SimEngineLightAIL[StateType, DataType_co | None, StmtDataType, ResultType],
):
    """
    A base class of SimEngineLightAIL that has default handlers for expressions if they just need to return None, so you
    don't have to implement every single expression handler as ``return None``.
    """

    def _handle_expr_Atom(self, expr: ailment.expression.Atom) -> DataType_co | None:
        pass

    def _handle_expr_Const(self, expr: ailment.expression.Const) -> DataType_co | None:
        pass

    def _handle_expr_Tmp(self, expr: ailment.expression.Tmp) -> DataType_co | None:
        pass

    def _handle_expr_VirtualVariable(self, expr: ailment.expression.VirtualVariable) -> DataType_co | None:
        pass

    def _handle_expr_Phi(self, expr: ailment.expression.Phi) -> DataType_co | None:
        pass

    def _handle_expr_Convert(self, expr: ailment.expression.Convert) -> DataType_co | None:
        pass

    def _handle_expr_Reinterpret(self, expr: ailment.expression.Reinterpret) -> DataType_co | None:
        pass

    def _handle_expr_Load(self, expr: ailment.expression.Load) -> DataType_co | None:
        pass

    def _handle_expr_Register(self, expr: ailment.expression.Register) -> DataType_co | None:
        pass

    def _handle_expr_IRegister(self, expr: ailment.expression.IRegister) -> DataType_co | None:
        self._expr(expr.reg_offset)

    def _handle_expr_ITE(self, expr: ailment.expression.ITE) -> DataType_co | None:
        pass

    def _handle_expr_Insert(self, expr: ailment.expression.Insert) -> DataType_co | None:
        pass

    def _handle_expr_Extract(self, expr: ailment.expression.Extract) -> DataType_co | None:
        pass

    def _handle_expr_Call(self, expr: ailment.expression.Call) -> DataType_co | None:
        pass

    def _handle_expr_DirtyExpression(self, expr: ailment.expression.DirtyExpression) -> DataType_co | None:
        pass

    def _handle_expr_VEXCCallExpression(self, expr: ailment.expression.VEXCCallExpression) -> DataType_co | None:
        pass

    def _handle_expr_MultiStatementExpression(
        self, expr: ailment.expression.MultiStatementExpression
    ) -> DataType_co | None:
        pass

    def _handle_expr_BasePointerOffset(self, expr: ailment.expression.BasePointerOffset) -> DataType_co | None:
        pass

    def _handle_expr_StackBaseOffset(self, expr: ailment.expression.StackBaseOffset) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_Not(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_Neg(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_BitwiseNeg(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_Reference(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_Dereference(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_GetMSBs(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_Sqrt(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_RSqrtEst(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Add(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_AddF(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_AddV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Sub(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_SubF(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_SubV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Mul(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Mull(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_MulF(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_MulV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_MulHiV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Div(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_DivF(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_DivV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Mod(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Xor(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_And(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_LogicalAnd(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Or(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_LogicalOr(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Shl(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Shr(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Sar(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpF(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpEQ(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpNE(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpLT(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpLE(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpGT(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpGE(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpORD(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Concat(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Ror(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Rol(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Carry(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_SCarry(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_SBorrow(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_InterleaveLOV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_InterleaveHIV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CasCmpEQ(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CasCmpNE(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_ExpCmpNE(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_SarNV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_ShrNV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_RolNV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_RorNV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_ShlNV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpEQV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpNEV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpGEV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpGTV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpLEV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_CmpLTV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_MinV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_MaxV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_HAddV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_QAddV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_QSubV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_QNarrowBinV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_PermV(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_binop_handler
    def _handle_binop_Set(self, expr: ailment.expression.BinaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_Clz(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass

    @ail_unop_handler
    def _handle_unop_Ctz(self, expr: ailment.expression.UnaryOp) -> DataType_co | None:
        pass
