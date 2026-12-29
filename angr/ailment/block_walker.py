# pylint:disable=unused-argument,no-self-use
from __future__ import annotations

from abc import abstractmethod
from collections import OrderedDict
from collections.abc import Callable
from typing import Any, ClassVar, NamedTuple, cast, final

from angr.rustylib.ailment import Expression as _RustExpression  # pylint:disable=import-error
from angr.rustylib.ailment import Statement as _RustStatement  # pylint:disable=import-error

from . import Block
from .expression import (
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
from .statement import (
    CAS,
    Assignment,
    ConditionalJump,
    DirtyStatement,
    IncompleteSwitchCaseHeadStatement,
    Jump,
    Label,
    NoOp,
    Return,
    SideEffectStatement,
    Statement,
    Store,
    WeakAssignment,
)

_DEFAULT_STMT_HANDLER_TYPES = {
    Assignment,
    WeakAssignment,
    CAS,
    SideEffectStatement,
    Store,
    ConditionalJump,
    Jump,
    Return,
    DirtyStatement,
    IncompleteSwitchCaseHeadStatement,
}

_DEFAULT_EXPR_HANDLER_TYPES = {
    Call,
    Load,
    BinaryOp,
    UnaryOp,
    Convert,
    ITE,
    DirtyExpression,
    VEXCCallExpression,
    Tmp,
    Register,
    ComboRegister,
    IRegister,
    Reinterpret,
    Const,
    MultiStatementExpression,
    VirtualVariable,
    Phi,
    Extract,
    Insert,
    RustEnum,
    Struct,
    Array,
    FunctionLikeMacro,
    StringLiteral,
}


def _dispatch_key(obj):
    """Resolve a handler-dict key for ``obj``."""
    # Fast path: fat-enum instances are the overwhelming majority of dispatches (e.g., ~4M on ``doit``).
    t = type(obj)
    if t is _RustExpression:
        return _EXPR_KIND_TO_MARKER.get(obj.kind, _RustExpression)
    if t is _RustStatement:
        return _STMT_KIND_TO_MARKER.get(obj.kind, _RustStatement)
    # Slow path: pure-Python instances may not expose ``kind``.
    kind = getattr(obj, "kind", None)
    if kind is None:
        return type(obj)
    return _KIND_TO_MARKER.get(kind, type(obj))


_EXPR_MARKERS = (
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
    StringLiteral,
    Struct,
    RustEnum,
    Array,
    Let,
    Macro,
    FunctionLikeMacro,
    BasePointerOffset,
    StackBaseOffset,
    Symbol,
)
_STMT_MARKERS = (
    Assignment,
    WeakAssignment,
    Store,
    Jump,
    ConditionalJump,
    SideEffectStatement,
    Return,
    CAS,
    DirtyStatement,
    Label,
    NoOp,
    IncompleteSwitchCaseHeadStatement,
)
_EXPR_KIND_TO_MARKER: dict = {}
_STMT_KIND_TO_MARKER: dict = {}
_KIND_TO_MARKER: dict = {}
_marker = None
_kind_attr = None
for _marker in _EXPR_MARKERS:
    _kind_attr = _marker.__dict__.get("_kind")
    if _kind_attr is not None:
        _EXPR_KIND_TO_MARKER.setdefault(_kind_attr, _marker)
        _KIND_TO_MARKER.setdefault(_kind_attr, _marker)
for _marker in _STMT_MARKERS:
    _kind_attr = _marker.__dict__.get("_kind")
    if _kind_attr is not None:
        _STMT_KIND_TO_MARKER.setdefault(_kind_attr, _marker)
        # _KIND_TO_MARKER may have an EK collision here -- skip if so.
        if _kind_attr not in _KIND_TO_MARKER:
            _KIND_TO_MARKER.setdefault(_kind_attr, _marker)
del _marker, _kind_attr


def _kind_of(marker: type) -> Any:
    """
    Return the variant tag of a marker class. The type stubs do not declare it, so it is read from the class the way
    the tables above read it.
    """
    return marker.__dict__["_kind"]


# Recursive dispatch costs several Python frames for each level of an expression tree, so a deep but finite expression
# can exhaust the interpreter's recursion limit. Once this many `_handle_expr` calls of one walker are running, the
# walker walks each expression below them with an explicit stack instead (see `AILBlockWalker._walk_deep_expr`).
# Expressions that are not this deep keep the faster recursive walk.
_EXPR_WORKLIST_MIN_NESTING = 64
_MSE_KIND = _kind_of(MultiStatementExpression)
# How many times AILBlockRewriter dispatches an expression that its handlers keep rewriting
_MAX_DISPATCHES = 16


@final
class _ExprHandled(NamedTuple):
    """
    Returned by `_enter_expr` when the hook has produced the result for an expression itself: the expression is not
    dispatched to its handler and its children are not walked.
    """

    result: Any


def _with_expr_hooks(handle_expr: Callable, enter: bool, leave: bool) -> Callable:
    """
    Wrap the `_handle_expr` of a walker class so that every expression goes through `_enter_expr` before it is handled
    and through `_leave_expr` after. Only the hooks that the class overrides are called.
    """

    if enter and leave:

        def _handle_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block) -> Any:
            entered = self._enter_expr(expr_idx, expr, stmt_idx, stmt, block)
            if type(entered) is _ExprHandled:
                return entered.result
            result = handle_expr(self, expr_idx, entered, stmt_idx, stmt, block)
            return self._leave_expr(expr_idx, expr, result, stmt_idx, stmt, block)

    elif enter:

        def _handle_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block) -> Any:
            entered = self._enter_expr(expr_idx, expr, stmt_idx, stmt, block)
            if type(entered) is _ExprHandled:
                return entered.result
            return handle_expr(self, expr_idx, entered, stmt_idx, stmt, block)

    else:

        def _handle_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block) -> Any:
            result = handle_expr(self, expr_idx, expr, stmt_idx, stmt, block)
            return self._leave_expr(expr_idx, expr, result, stmt_idx, stmt, block)

    _handle_expr.without_hooks = handle_expr  # type: ignore[attr-defined]
    return _handle_expr


#
# How the explicit-stack walk takes an expression or a statement apart: its children, with the index that its default
# handler walks each with, in walk order
#


def _binary_op_children(expr_idx: int, expr: BinaryOp) -> list[tuple[int, Expression]]:
    op0, op1 = expr.operands
    return [(0, op0), (1, op1)]


def _load_children(expr_idx: int, expr: Load) -> list[tuple[int, Expression]]:
    return [(0, expr.addr)]


def _unary_op_children(expr_idx: int, expr: UnaryOp) -> list[tuple[int, Expression]]:
    return [(0, expr.operand)]


def _conversion_children(expr_idx: int, expr: Convert | Reinterpret) -> list[tuple[int, Expression]]:
    # Convert and Reinterpret walk their operand with their own index
    return [(expr_idx, expr.operand)]


def _ite_children(expr_idx: int, expr: ITE) -> list[tuple[int, Expression]]:
    return [(0, expr.cond), (1, expr.iftrue), (2, expr.iffalse)]


def _call_children(expr_idx: int, expr: Call) -> list[tuple[int, Expression]]:
    target = expr.target
    children = [] if isinstance(target, Symbol) else [(-1, target)]
    args = expr.args
    if args:
        children += enumerate(args)
    return children


def _iregister_children(expr_idx: int, expr: IRegister) -> list[tuple[int, Expression]]:
    return [(0, expr.reg_offset)]


def _dirty_expression_children(expr_idx: int, expr: DirtyExpression) -> list[tuple[int, Expression]]:
    operands = expr.operands
    children = list(enumerate(operands))
    guard = expr.guard
    if guard is not None:
        children.append((len(operands) + 1, guard))
    return children


def _dirty_expression_rewrite_children(expr_idx: int, expr: DirtyExpression) -> list[tuple[int, Expression]]:
    # AILBlockRewriter walks every operand with index 0 and the guard with index 2
    children = [(0, operand) for operand in expr.operands]
    guard = expr.guard
    if guard is not None:
        children.append((2, guard))
    return children


def _operands_children(expr_idx: int, expr: VEXCCallExpression) -> list[tuple[int, Expression]]:
    return list(enumerate(expr.operands))


def _extract_children(expr_idx: int, expr: Extract) -> list[tuple[int, Expression]]:
    return [(0, expr.base), (1, expr.offset)]


def _insert_children(expr_idx: int, expr: Insert) -> list[tuple[int, Expression]]:
    return [(0, expr.base), (1, expr.offset), (2, expr.value)]


def _rust_enum_children(expr_idx: int, expr: RustEnum) -> list[tuple[int, Expression]]:
    return list(enumerate(expr.fields))


def _struct_children(expr_idx: int, expr: Struct) -> list[tuple[int, Expression]]:
    return list(enumerate(expr.fields.values()))


def _array_children(expr_idx: int, expr: Array) -> list[tuple[int, Expression]]:
    return list(enumerate(expr.elements))


def _macro_children(expr_idx: int, expr: FunctionLikeMacro) -> list[tuple[int, Expression]]:
    args = expr.args
    return list(enumerate(args)) if args else []


# The expressions that the explicit-stack walk takes apart itself, besides MultiStatementExpression. Any other
# expression is dispatched as usual; the children of the others (Phi, ComboRegister) are never more than one level deep.
_WALK_CHILDREN: dict = {
    _kind_of(BinaryOp): _binary_op_children,
    _kind_of(Load): _load_children,
    _kind_of(UnaryOp): _unary_op_children,
    _kind_of(Convert): _conversion_children,
    _kind_of(Reinterpret): _conversion_children,
    _kind_of(ITE): _ite_children,
    _kind_of(Call): _call_children,
    _kind_of(IRegister): _iregister_children,
    _kind_of(DirtyExpression): _dirty_expression_children,
    _kind_of(VEXCCallExpression): _operands_children,
    _kind_of(Extract): _extract_children,
    _kind_of(Insert): _insert_children,
    _kind_of(RustEnum): _rust_enum_children,
    _kind_of(Struct): _struct_children,
    _kind_of(Array): _array_children,
    _kind_of(FunctionLikeMacro): _macro_children,
}
_REWRITE_CHILDREN: dict = {**_WALK_CHILDREN, _kind_of(DirtyExpression): _dirty_expression_rewrite_children}
_WORKLIST_EXPR_TYPES = (
    MultiStatementExpression,
    BinaryOp,
    Load,
    UnaryOp,
    Convert,
    Reinterpret,
    ITE,
    Call,
    IRegister,
    DirtyExpression,
    VEXCCallExpression,
    Extract,
    Insert,
    RustEnum,
    Struct,
    Array,
    FunctionLikeMacro,
)


def _assignment_children(stmt: Assignment | WeakAssignment) -> list[tuple[int, Expression]]:
    return [(0, stmt.dst), (1, stmt.src)]


def _cas_children(stmt: CAS) -> list[tuple[int, Expression]]:
    children = [(0, stmt.addr), (1, stmt.data_lo)]
    data_hi = stmt.data_hi
    if data_hi is not None:
        children.append((2, data_hi))
    children.append((3, stmt.expd_lo))
    expd_hi = stmt.expd_hi
    if expd_hi is not None:
        children.append((4, expd_hi))
    children.append((5, stmt.old_lo))
    old_hi = stmt.old_hi
    if old_hi is not None:
        children.append((6, old_hi))
    return children


def _side_effect_children(stmt: SideEffectStatement) -> list[tuple[int, Expression]]:
    return [(0, stmt.expr)]


def _side_effect_rewrite_children(stmt: SideEffectStatement) -> list[tuple[int, Expression]]:
    # AILBlockRewriter walks the expression that receives the return value too
    children = [(0, stmt.expr)]
    ret_expr = stmt.ret_expr
    if ret_expr is not None:
        children.append((-1, ret_expr))
    return children


def _store_children(stmt: Store) -> list[tuple[int, Expression]]:
    children = [(0, stmt.addr), (1, stmt.data)]
    guard = stmt.guard
    if guard is not None:
        children.append((2, guard))
    return children


def _jump_children(stmt: Jump) -> list[tuple[int, Expression]]:
    return [(0, stmt.target)]


def _conditional_jump_children(stmt: ConditionalJump) -> list[tuple[int, Expression]]:
    children = [(0, stmt.condition)]
    true_target = stmt.true_target
    if true_target is not None:
        children.append((1, true_target))
    false_target = stmt.false_target
    if false_target is not None:
        children.append((2, false_target))
    return children


def _return_children(stmt: Return) -> list[tuple[int, Expression]]:
    ret_exprs = stmt.ret_exprs
    return list(enumerate(ret_exprs)) if ret_exprs else []


def _dirty_statement_children(stmt: DirtyStatement) -> list[tuple[int, Expression]]:
    return [(0, stmt.dirty)]


def _switch_head_children(stmt: IncompleteSwitchCaseHeadStatement) -> list[tuple[int, Expression]]:
    return [(0, stmt.switch_variable)]


_STMT_WALK_CHILDREN: dict = {
    _kind_of(Assignment): _assignment_children,
    _kind_of(WeakAssignment): _assignment_children,
    _kind_of(CAS): _cas_children,
    _kind_of(SideEffectStatement): _side_effect_children,
    _kind_of(Store): _store_children,
    _kind_of(Jump): _jump_children,
    _kind_of(ConditionalJump): _conditional_jump_children,
    _kind_of(Return): _return_children,
    _kind_of(DirtyStatement): _dirty_statement_children,
    _kind_of(IncompleteSwitchCaseHeadStatement): _switch_head_children,
}
_STMT_REWRITE_CHILDREN: dict = {**_STMT_WALK_CHILDREN, _kind_of(SideEffectStatement): _side_effect_rewrite_children}


def _own_handlers(namespace: dict) -> tuple[dict, dict]:
    """
    Return kind -> handler for the handlers in the namespace of a base walker class that the explicit-stack walk can
    stand in for, expressions first and then statements.
    """
    return (
        {_kind_of(t): namespace[f"_handle_{t.__name__}"] for t in _WORKLIST_EXPR_TYPES},
        {_kind_of(t): namespace[f"_handle_{t.__name__}"] for t in _DEFAULT_STMT_HANDLER_TYPES},
    )


# Returned by `_settle_deep_expr` when the expression of a frame was rewritten into one that the frame walks next
_RESTARTED: Any = object()


class AILBlockWalker[ExprType, StmtType, BlockType]:
    """
    Walks all statements and expressions of an AIL node and construct arbitrary values based on them.

    Handlers that are passed to the constructor or assigned to `stmt_handlers` and `expr_handlers` replace the default
    handler tables. Otherwise, `stmt_handlers` and `expr_handlers` hold per-instance overrides of the `_handle_*`
    methods of the class.
    Overriding handler methods in a new class is the fastest approach.

    A subclass that needs to see every expression should override `_enter_expr` and `_leave_expr` rather than
    `_handle_expr`. The default handlers can then walk deep expression trees without recursion (see
    `_EXPR_WORKLIST_MIN_NESTING`); a class that overrides `_handle_expr` is always walked recursively.
    """

    _default_stmt_funcs: dict[type, Callable]
    _default_expr_funcs: dict[type, Callable]
    # kind -> handler shadows of the default tables, for zero-frame
    # single-lookup dispatch of Rust nodes that use the default handler set.
    _default_stmt_funcs_by_kind: dict
    _default_expr_funcs_by_kind: dict
    # Expression types that a subclass handles in addition to `_DEFAULT_EXPR_HANDLER_TYPES`
    _extra_expr_handler_types: ClassVar[tuple[type, ...]] = ()
    # The parts of `_worklist_base_funcs_by_kind` and `_worklist_base_stmt_funcs_by_kind` that a class can use: empty if
    # the class overrides `_handle_expr` (or `_handle_stmt`), and without the kinds whose handler it overrides.
    _worklist_funcs_by_kind: ClassVar[dict]
    _worklist_stmt_funcs_by_kind: ClassVar[dict]
    _worklist_base_funcs_by_kind: ClassVar[dict]
    _worklist_base_stmt_funcs_by_kind: ClassVar[dict]
    # How many `_handle_expr` calls of this walker are running
    _expr_nesting: int = 0

    def __init__(self, stmt_handlers=None, expr_handlers=None):
        self._stmt_handlers: dict[type, Callable[[int, Any, Block | None], StmtType]] | None = stmt_handlers or None
        self._expr_handlers: dict[type, Callable[[int, Any, int, Statement | None, Block | None], ExprType]] | None = (
            expr_handlers or None
        )
        # Handlers added through `stmt_handlers` and `expr_handlers`. The methods of the class handle all other types.
        self._stmt_overrides: dict[type, Callable[[int, Any, Block | None], StmtType]] | None = None
        self._expr_overrides: dict[type, Callable[[int, Any, int, Statement | None, Block | None], ExprType]] | None = (
            None
        )

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        if "_handle_expr" not in cls.__dict__:
            enter = cls._enter_expr is not AILBlockWalker._enter_expr
            leave = cls._leave_expr is not AILBlockWalker._leave_expr
            if enter or leave:
                # only the classes that define expression hooks pay for calling them
                handle_expr = getattr(cls._handle_expr, "without_hooks", cls._handle_expr)
                cls._handle_expr = _with_expr_hooks(handle_expr, enter, leave)
        cls.rebuild_default_handler_funcs()

    @classmethod
    def rebuild_default_handler_funcs(cls) -> None:
        cls._default_stmt_funcs = {t: getattr(cls, f"_handle_{t.__name__}") for t in _DEFAULT_STMT_HANDLER_TYPES}
        cls._default_expr_funcs = {
            t: getattr(cls, f"_handle_{t.__name__}")
            for t in (*_DEFAULT_EXPR_HANDLER_TYPES, *cls._extra_expr_handler_types)
        }
        cls._default_stmt_funcs_by_kind = {
            k: f for t, f in cls._default_stmt_funcs.items() if (k := t.__dict__.get("_kind")) is not None
        }
        cls._default_expr_funcs_by_kind = {
            k: f for t, f in cls._default_expr_funcs.items() if (k := t.__dict__.get("_kind")) is not None
        }
        if getattr(cls._handle_expr, "without_hooks", cls._handle_expr) is cls._worklist_handle_expr:
            cls._worklist_funcs_by_kind = {
                k: f for k, f in cls._worklist_base_funcs_by_kind.items() if cls._default_expr_funcs_by_kind.get(k) is f
            }
        else:
            cls._worklist_funcs_by_kind = {}
        if cls._handle_stmt is AILBlockWalker._handle_stmt:
            cls._worklist_stmt_funcs_by_kind = {
                k: f
                for k, f in cls._worklist_base_stmt_funcs_by_kind.items()
                if cls._default_stmt_funcs_by_kind.get(k) is f
            }
        else:
            cls._worklist_stmt_funcs_by_kind = {}

    @property
    def stmt_handlers(self) -> dict[type, Callable[[int, Any, Block | None], StmtType]]:
        if self._stmt_handlers is not None:
            return self._stmt_handlers
        if self._stmt_overrides is None:
            self._stmt_overrides = {}
        return self._stmt_overrides

    @stmt_handlers.setter
    def stmt_handlers(self, value) -> None:
        self._stmt_handlers = value

    @property
    def expr_handlers(self) -> dict[type, Callable[[int, Any, int, Statement | None, Block | None], ExprType]]:
        if self._expr_handlers is not None:
            return self._expr_handlers
        if self._expr_overrides is None:
            self._expr_overrides = {}
        return self._expr_overrides

    @expr_handlers.setter
    def expr_handlers(self, value) -> None:
        self._expr_handlers = value

    def reset(self) -> None:
        """
        Reset per-walk state variables so that this walker can be reused for another walk. Subclasses that updates
        state across a walk must override this to clear that state.
        """

    def walk(self, block: Block) -> BlockType:
        i = 0
        results = []
        while i < len(block.statements):
            stmt = block.statements[i]
            results.append(self._handle_stmt(i, stmt, block))
            i += 1
        return self._handle_block_end(results, block)

    @abstractmethod
    def _handle_block_end(self, stmt_results: list[StmtType], block: Block) -> BlockType:
        raise NotImplementedError

    def walk_statement(self, stmt: Statement, block: Block | None = None, stmt_idx: int = 0) -> StmtType:
        return self._handle_stmt(stmt_idx, stmt, block)

    def walk_expression(
        self,
        expr: Expression,
        stmt_idx: int | None = None,
        stmt: Statement | None = None,
        block: Block | None = None,
    ) -> ExprType:
        return self._handle_expr(0, expr, stmt_idx or 0, stmt, block)

    def _handle_stmt(self, stmt_idx: int, stmt: Statement, block: Block | None) -> StmtType:
        # Inline the stmt-side dispatch (~1M/decompile): skip the ``_dispatch_key`` frame and dispatch on ``kind``
        # directly.
        handlers = self._stmt_handlers
        if handlers is None:
            overrides = self._stmt_overrides
            if overrides:
                handler = overrides.get(_STMT_KIND_TO_MARKER.get(stmt.kind, _RustStatement))
                if handler is not None:
                    return handler(stmt_idx, stmt, block)
            func = self._default_stmt_funcs_by_kind.get(stmt.kind)
            if func is None:
                return self._stmt_top(stmt_idx, stmt, block)
            return func(self, stmt_idx, stmt, block)
        handler = handlers.get(_STMT_KIND_TO_MARKER.get(stmt.kind, _RustStatement))
        if handler is None:
            return self._stmt_top(stmt_idx, stmt, block)
        return handler(stmt_idx, stmt, block)

    def _handle_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        nesting = self._expr_nesting
        if nesting >= _EXPR_WORKLIST_MIN_NESTING and self._worklist_handler(expr) is not None:
            return self._walk_deep_expr(expr_idx, expr, stmt_idx, stmt, block)
        self._expr_nesting = nesting + 1
        try:
            # Inline the expr-side dispatch: a Rust expression (the common case) dispatches on ``kind``
            # with no ``_dispatch_key`` frame and no redundant stmt-side check.
            handlers = self._expr_handlers
            if handlers is None:
                overrides = self._expr_overrides
                if overrides:
                    handler = overrides.get(
                        _EXPR_KIND_TO_MARKER.get(expr.kind, _RustExpression)
                        if type(expr) is _RustExpression
                        else _dispatch_key(expr)
                    )
                    if handler is not None:
                        return handler(expr_idx, expr, stmt_idx, stmt, block)
                if type(expr) is _RustExpression:
                    func = self._default_expr_funcs_by_kind.get(expr.kind)
                else:
                    func = self._default_expr_funcs.get(_dispatch_key(expr))
                if func is None:
                    return self._top(expr_idx, expr, stmt_idx, stmt, block)
                return func(self, expr_idx, expr, stmt_idx, stmt, block)
            if type(expr) is _RustExpression:
                key = _EXPR_KIND_TO_MARKER.get(expr.kind, _RustExpression)
            else:
                key = _dispatch_key(expr)
            handler = handlers.get(key)
            if handler is None:
                return self._top(expr_idx, expr, stmt_idx, stmt, block)
            return handler(expr_idx, expr, stmt_idx, stmt, block)
        finally:
            self._expr_nesting = nesting

    def _enter_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression | _ExprHandled:
        """
        Called for every expression before it is dispatched to its handler, in a class that overrides this method or
        `_leave_expr`.

        :return:    The expression to dispatch instead of `expr` (normally `expr` itself), or an `_ExprHandled` with the
                    result to use for `expr` without dispatching it or walking its children.
        """
        return expr

    def _leave_expr(
        self,
        expr_idx: int,
        expr: Expression,
        result: ExprType,
        stmt_idx: int,
        stmt: Statement | None,
        block: Block | None,
    ) -> ExprType:
        """
        Called with the result of handling `expr`, the expression that `_handle_expr` was given, in a class that
        overrides this method or `_enter_expr`. It is not called when `_enter_expr` returned an `_ExprHandled`.

        :return:    The result to use for `expr`.
        """
        return result

    def _worklist_handler(self, expr: Expression) -> Callable | None:
        """
        Return the handler of `expr` if it is a default handler that the explicit-stack walk stands in for.
        """
        if type(expr) is not _RustExpression or self._expr_handlers is not None:
            return None
        func = self._worklist_funcs_by_kind.get(expr.kind)
        if func is not None and self._expr_overrides and _EXPR_KIND_TO_MARKER.get(expr.kind) in self._expr_overrides:
            return None
        return func

    def _worklist_stmt_handler(self, stmt: Statement) -> Callable | None:
        """
        Return the handler of `stmt` if it is a default handler that the explicit-stack walk stands in for.
        """
        if type(stmt) is not _RustStatement or self._stmt_handlers is not None:
            return None
        func = self._worklist_stmt_funcs_by_kind.get(stmt.kind)
        if func is not None and self._stmt_overrides and _STMT_KIND_TO_MARKER.get(stmt.kind) in self._stmt_overrides:
            return None
        return func

    def _walk_deep_expr(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        """
        Walk `expr` the way the default handlers do, with an explicit stack instead of recursion. Each expression below
        `expr`, and each statement of a MultiStatementExpression below it, that the default handler of the class
        handles is walked on the same stack; any other expression or statement is passed to `_handle_expr` or
        `_handle_stmt` as usual. Expressions, statements and hooks are visited in the same order as by the recursive
        walk, and `expr` itself is dispatched once: the `_handle_expr` that called this does the rest.
        """
        handle_expr = self._worklist_handle_expr
        root = _DeepFrame(expr_idx, None, expr, stmt_idx, stmt, block, False)
        self._start_deep_expr(root)
        stack = [root]
        while True:
            frame = stack[-1]
            pos = frame.pos
            if pos < len(frame.children):
                frame.pos = pos + 1
                child_idx, child = frame.children[pos]
                if pos < frame.n_stmts:
                    if self._worklist_stmt_handler(child) is None:
                        frame.results.append(self._handle_stmt(child_idx, child, None))
                    else:
                        # the expressions of a statement are walked with its index, itself and no block
                        child_frame = _DeepFrame(child_idx, None, child, child_idx, child, None, True)
                        self._start_deep_stmt(child_frame)
                        stack.append(child_frame)
                    continue
                c_stmt_idx, c_stmt, c_block = frame.stmt_idx, frame.stmt, frame.block
                entered = self._enter_expr(child_idx, child, c_stmt_idx, c_stmt, c_block)
                if type(entered) is _ExprHandled:
                    frame.results.append(entered.result)
                elif self._worklist_handler(entered) is None:
                    result = handle_expr(child_idx, entered, c_stmt_idx, c_stmt, c_block)
                    frame.results.append(self._leave_expr(child_idx, child, result, c_stmt_idx, c_stmt, c_block))
                else:
                    child_frame = _DeepFrame(child_idx, child, entered, c_stmt_idx, c_stmt, c_block, False)
                    self._start_deep_expr(child_frame)
                    stack.append(child_frame)
                continue

            result = self._finish_deep_frame(frame)
            if frame is root:
                return result
            if not frame.is_stmt:
                result = self._settle_deep_expr(frame, result)
                if result is _RESTARTED:
                    continue
                result = self._leave_expr(frame.idx, frame.original, result, frame.stmt_idx, frame.stmt, frame.block)
            stack.pop()
            stack[-1].results.append(result)

    def _start_deep_expr(self, frame: _DeepFrame) -> None:
        """
        Start walking the expression of `frame` like its default handler does: list its children, the statements of a
        MultiStatementExpression first.
        """
        expr = frame.current
        frame.pos = 0
        frame.results = []
        if expr.kind == _MSE_KIND:
            stmts = expr.stmts
            frame.children = [*enumerate(stmts), (0, expr.expr)]
            frame.n_stmts = len(stmts)
        else:
            frame.children = _WALK_CHILDREN[expr.kind](frame.idx, expr)
            frame.n_stmts = 0

    def _start_deep_stmt(self, frame: _DeepFrame) -> None:
        """
        Start walking the statement of `frame` like its default handler does: list its expressions.
        """
        frame.children = _STMT_WALK_CHILDREN[frame.current.kind](frame.current)

    def _finish_deep_frame(self, frame: _DeepFrame) -> Any:
        """
        Return what the default handler returns for the expression or statement of `frame` once its children are
        walked.
        """
        if frame.is_stmt:
            return self._stmt_top(frame.stmt_idx, frame.current, None)
        return self._top(frame.idx, frame.current, frame.stmt_idx, frame.stmt, frame.block)

    def _settle_deep_expr(self, frame: _DeepFrame, result: ExprType) -> ExprType:
        """
        Do what the `_handle_expr` of the class does with the result of dispatching the expression of `frame`, or
        return `_RESTARTED` after setting up `frame` to walk another expression.
        """
        return result

    @abstractmethod
    def _top(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        raise NotImplementedError

    @abstractmethod
    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None) -> StmtType:
        raise NotImplementedError

    #
    # Default handlers
    #

    def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.dst, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.src, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_WeakAssignment(self, stmt_idx: int, stmt: WeakAssignment, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.dst, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.src, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_CAS(self, stmt_idx: int, stmt: CAS, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.addr, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.data_lo, stmt_idx, stmt, block)
        if stmt.data_hi is not None:
            self._handle_expr(2, stmt.data_hi, stmt_idx, stmt, block)
        self._handle_expr(3, stmt.expd_lo, stmt_idx, stmt, block)
        if stmt.expd_hi is not None:
            self._handle_expr(4, stmt.expd_hi, stmt_idx, stmt, block)
        self._handle_expr(5, stmt.old_lo, stmt_idx, stmt, block)
        if stmt.old_hi is not None:
            self._handle_expr(6, stmt.old_hi, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_SideEffectStatement(self, stmt_idx: int, stmt: SideEffectStatement, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.expr, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_Store(self, stmt_idx: int, stmt: Store, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.addr, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.data, stmt_idx, stmt, block)
        if stmt.guard is not None:
            self._handle_expr(2, stmt.guard, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_Jump(self, stmt_idx: int, stmt: Jump, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.target, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_ConditionalJump(self, stmt_idx: int, stmt: ConditionalJump, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.condition, stmt_idx, stmt, block)
        if stmt.true_target is not None:
            self._handle_expr(1, stmt.true_target, stmt_idx, stmt, block)
        if stmt.false_target is not None:
            self._handle_expr(2, stmt.false_target, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_Return(self, stmt_idx: int, stmt: Return, block: Block | None) -> StmtType:
        if stmt.ret_exprs:
            for i, ret_expr in enumerate(stmt.ret_exprs):
                self._handle_expr(i, ret_expr, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_DirtyStatement(self, stmt_idx: int, stmt: DirtyStatement, block: Block | None) -> StmtType:
        self._handle_expr(0, stmt.dirty, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_IncompleteSwitchCaseHeadStatement(
        self, stmt_idx: int, stmt: IncompleteSwitchCaseHeadStatement, block: Block | None
    ) -> StmtType:
        self._handle_expr(0, stmt.switch_variable, stmt_idx, stmt, block)
        return self._stmt_top(stmt_idx, stmt, block)

    def _handle_Load(
        self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(0, expr.addr, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Call(
        self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        if not isinstance(expr.target, Symbol):
            self._handle_expr(-1, expr.target, stmt_idx, stmt, block)
        if expr.args:
            for i, arg in enumerate(expr.args):
                self._handle_expr(i, arg, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_BinaryOp(
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        ops = expr.operands
        self._handle_expr(0, ops[0], stmt_idx, stmt, block)
        self._handle_expr(1, ops[1], stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_UnaryOp(
        self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(0, expr.operand, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Convert(
        self, expr_idx: int, expr: Convert, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(expr_idx, expr.operand, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Reinterpret(
        self, expr_idx: int, expr: Reinterpret, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(expr_idx, expr.operand, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_ITE(
        self, expr_idx: int, expr: ITE, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(0, expr.cond, stmt_idx, stmt, block)
        self._handle_expr(1, expr.iftrue, stmt_idx, stmt, block)
        self._handle_expr(2, expr.iffalse, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Tmp(
        self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Register(
        self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_IRegister(
        self, expr_idx: int, expr: IRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(0, expr.reg_offset, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Const(
        self, expr_idx: int, expr: Const, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VirtualVariable(
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Phi(
        self, expr_idx: int, expr: Phi, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        for idx, (_, vvar) in enumerate(expr.src_and_vvars):
            if vvar is not None:
                self._handle_expr(idx, vvar, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_MultiStatementExpression(
        self, expr_idx, expr: MultiStatementExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        for idx, stmt_ in enumerate(expr.stmts):
            self._handle_stmt(idx, stmt_, None)
        self._handle_expr(0, expr.expr, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        ops = expr.operands
        for idx, operand in enumerate(ops):
            self._handle_expr(idx, operand, stmt_idx, stmt, block)
        guard = expr.guard
        if guard is not None:
            self._handle_expr(len(ops) + 1, guard, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        for idx, operand in enumerate(expr.operands):
            self._handle_expr(idx, operand, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Extract(
        self, expr_idx: int, expr: Extract, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(0, expr.base, stmt_idx, stmt, block)
        self._handle_expr(1, expr.offset, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Insert(
        self, expr_idx: int, expr: Insert, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> ExprType:
        self._handle_expr(0, expr.base, stmt_idx, stmt, block)
        self._handle_expr(1, expr.offset, stmt_idx, stmt, block)
        self._handle_expr(2, expr.value, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_RustEnum(
        self, expr_idx: int, expr: RustEnum, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        for idx, field in enumerate(expr.fields):
            self._handle_expr(idx, field, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Struct(self, expr_idx: int, expr: Struct, stmt_idx: int, stmt: Statement | None, block: Block | None):
        for idx, field in enumerate(expr.fields.values()):
            self._handle_expr(idx, field, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_Array(self, expr_idx: int, expr: Array, stmt_idx: int, stmt: Statement | None, block: Block | None):
        for idx, ele in enumerate(expr.elements):
            self._handle_expr(idx, ele, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_FunctionLikeMacro(
        self, expr_idx: int, expr: FunctionLikeMacro, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        if expr.args:
            for i, arg in enumerate(expr.args):
                self._handle_expr(i, arg, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_StringLiteral(
        self, expr_idx: int, expr: StringLiteral, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    def _handle_ComboRegister(
        self, expr_idx: int, expr: ComboRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        for idx, reg in enumerate(expr.registers):
            self._handle_expr(idx, reg, stmt_idx, stmt, block)
        return self._top(expr_idx, expr, stmt_idx, stmt, block)

    # Set by each base class: its own `_handle_expr` without hooks, and kind -> its own handlers of the expressions and
    # statements that the explicit-stack walk can stand in for
    _worklist_handle_expr: ClassVar[Callable] = _handle_expr
    _worklist_base_funcs_by_kind, _worklist_base_stmt_funcs_by_kind = _own_handlers(locals())


# __init_subclass__ only runs for subclasses; build the base class's default handler tables explicitly.
AILBlockWalker.rebuild_default_handler_funcs()


class AILBlockViewer(AILBlockWalker[None, None, None]):
    """
    Walks all statements and expressions of an AIL node and do nothing.
    """

    def _top(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        return None

    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None):
        return None

    def _handle_block_end(self, stmt_results: list[None], block: Block):
        return None

    # Duplicate all handlers for performance...

    def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Block | None):
        self._handle_expr(0, stmt.dst, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.src, stmt_idx, stmt, block)

    def _handle_WeakAssignment(self, stmt_idx: int, stmt: WeakAssignment, block: Block | None):
        self._handle_expr(0, stmt.dst, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.src, stmt_idx, stmt, block)

    def _handle_CAS(self, stmt_idx: int, stmt: CAS, block: Block | None):
        self._handle_expr(0, stmt.addr, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.data_lo, stmt_idx, stmt, block)
        if stmt.data_hi is not None:
            self._handle_expr(2, stmt.data_hi, stmt_idx, stmt, block)
        self._handle_expr(3, stmt.expd_lo, stmt_idx, stmt, block)
        if stmt.expd_hi is not None:
            self._handle_expr(4, stmt.expd_hi, stmt_idx, stmt, block)
        self._handle_expr(5, stmt.old_lo, stmt_idx, stmt, block)
        if stmt.old_hi is not None:
            self._handle_expr(6, stmt.old_hi, stmt_idx, stmt, block)

    def _handle_SideEffectStatement(self, stmt_idx: int, stmt: SideEffectStatement, block: Block | None):
        self._handle_expr(0, stmt.expr, stmt_idx, stmt, block)

    def _handle_Store(self, stmt_idx: int, stmt: Store, block: Block | None):
        self._handle_expr(0, stmt.addr, stmt_idx, stmt, block)
        self._handle_expr(1, stmt.data, stmt_idx, stmt, block)
        if stmt.guard is not None:
            self._handle_expr(2, stmt.guard, stmt_idx, stmt, block)

    def _handle_Jump(self, stmt_idx: int, stmt: Jump, block: Block | None):
        self._handle_expr(0, stmt.target, stmt_idx, stmt, block)

    def _handle_ConditionalJump(self, stmt_idx: int, stmt: ConditionalJump, block: Block | None):
        self._handle_expr(0, stmt.condition, stmt_idx, stmt, block)
        if stmt.true_target is not None:
            self._handle_expr(1, stmt.true_target, stmt_idx, stmt, block)
        if stmt.false_target is not None:
            self._handle_expr(2, stmt.false_target, stmt_idx, stmt, block)

    def _handle_Return(self, stmt_idx: int, stmt: Return, block: Block | None):
        if stmt.ret_exprs:
            for i, ret_expr in enumerate(stmt.ret_exprs):
                self._handle_expr(i, ret_expr, stmt_idx, stmt, block)

    def _handle_DirtyStatement(self, stmt_idx: int, stmt: DirtyStatement, block: Block | None):
        self._handle_expr(0, stmt.dirty, stmt_idx, stmt, block)

    def _handle_IncompleteSwitchCaseHeadStatement(
        self, stmt_idx: int, stmt: IncompleteSwitchCaseHeadStatement, block: Block | None
    ):
        self._handle_expr(0, stmt.switch_variable, stmt_idx, stmt, block)

    def _handle_Load(self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.addr, stmt_idx, stmt, block)

    def _handle_Call(self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if not isinstance(expr.target, Symbol):
            self._handle_expr(-1, expr.target, stmt_idx, stmt, block)
        if expr.args:
            for i, arg in enumerate(expr.args):
                self._handle_expr(i, arg, stmt_idx, stmt, block)

    def _handle_BinaryOp(
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        ops = expr.operands
        self._handle_expr(0, ops[0], stmt_idx, stmt, block)
        self._handle_expr(1, ops[1], stmt_idx, stmt, block)

    def _handle_UnaryOp(self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.operand, stmt_idx, stmt, block)

    def _handle_Convert(self, expr_idx: int, expr: Convert, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(expr_idx, expr.operand, stmt_idx, stmt, block)

    def _handle_Reinterpret(
        self, expr_idx: int, expr: Reinterpret, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self._handle_expr(expr_idx, expr.operand, stmt_idx, stmt, block)

    def _handle_ITE(self, expr_idx: int, expr: ITE, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.cond, stmt_idx, stmt, block)
        self._handle_expr(1, expr.iftrue, stmt_idx, stmt, block)
        self._handle_expr(2, expr.iffalse, stmt_idx, stmt, block)

    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None):
        return None

    def _handle_Register(
        self, expr_idx: int, expr: Register, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return None

    def _handle_IRegister(
        self, expr_idx: int, expr: IRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        self._handle_expr(0, expr.reg_offset, stmt_idx, stmt, block)

    def _handle_ComboRegister(
        self, expr_idx: int, expr: ComboRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        for idx, reg in enumerate(expr.registers):
            self._handle_expr(idx, reg, stmt_idx, stmt, block)

    def _handle_Const(self, expr_idx: int, expr: Const, stmt_idx: int, stmt: Statement | None, block: Block | None):
        return None

    def _handle_VirtualVariable(
        self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return None

    def _handle_Phi(self, expr_idx: int, expr: Phi, stmt_idx: int, stmt: Statement | None, block: Block | None):
        for idx, (_, vvar) in enumerate(expr.src_and_vvars):
            if vvar is not None:
                self._handle_expr(idx, vvar, stmt_idx, stmt, block)

    def _handle_MultiStatementExpression(
        self, expr_idx, expr: MultiStatementExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        for idx, stmt_ in enumerate(expr.stmts):
            self._handle_stmt(idx, stmt_, None)
        self._handle_expr(0, expr.expr, stmt_idx, stmt, block)

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        ops = expr.operands
        for idx, operand in enumerate(ops):
            self._handle_expr(idx, operand, stmt_idx, stmt, block)
        guard = expr.guard
        if guard is not None:
            self._handle_expr(len(ops) + 1, guard, stmt_idx, stmt, block)

    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        for idx, operand in enumerate(expr.operands):
            self._handle_expr(idx, operand, stmt_idx, stmt, block)

    def _handle_Extract(self, expr_idx: int, expr: Extract, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.base, stmt_idx, stmt, block)
        self._handle_expr(1, expr.offset, stmt_idx, stmt, block)

    def _handle_Insert(self, expr_idx: int, expr: Insert, stmt_idx: int, stmt: Statement | None, block: Block | None):
        self._handle_expr(0, expr.base, stmt_idx, stmt, block)
        self._handle_expr(1, expr.offset, stmt_idx, stmt, block)
        self._handle_expr(2, expr.value, stmt_idx, stmt, block)

    def _handle_RustEnum(
        self, expr_idx: int, expr: RustEnum, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        for idx, field in enumerate(expr.fields):
            self._handle_expr(idx, field, stmt_idx, stmt, block)

    def _handle_Struct(self, expr_idx: int, expr: Struct, stmt_idx: int, stmt: Statement | None, block: Block | None):
        for idx, field in enumerate(expr.fields.values()):
            self._handle_expr(idx, field, stmt_idx, stmt, block)

    def _handle_Array(self, expr_idx: int, expr: Array, stmt_idx: int, stmt: Statement | None, block: Block | None):
        for idx, ele in enumerate(expr.elements):
            self._handle_expr(idx, ele, stmt_idx, stmt, block)

    def _handle_FunctionLikeMacro(
        self, expr_idx: int, expr: FunctionLikeMacro, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        if expr.args:
            for i, arg in enumerate(expr.args):
                self._handle_expr(i, arg, stmt_idx, stmt, block)

    def _handle_StringLiteral(
        self, expr_idx: int, expr: StringLiteral, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        pass

    def _finish_deep_frame(self, frame: _DeepFrame) -> None:
        return None

    _worklist_base_funcs_by_kind, _worklist_base_stmt_funcs_by_kind = _own_handlers(locals())


class AILBlockRewriter(AILBlockWalker[Expression, Statement, Block]):
    """
    Walks all statements and expressions of an AIL node, and rebuilds expressions, statements, or blocks if needed.

    If you need a pure walker without rebuilding, use AILBlockViewer instead.

    :ivar update_block: True if the block should be updated in place, False if a new block should be created and
                        returned as the result of walk().
    :ivar replace_phi_stmt: True if you want _handle_Phi be called and vvars potentially replaced; False otherwise.
                            Default to False because in the most majority cases you do not want vvars in a Phi
                            variable be replaced.
    """

    def __init__(
        self, stmt_handlers=None, expr_handlers=None, update_block: bool = True, replace_phi_stmt: bool = False
    ):
        super().__init__(stmt_handlers=stmt_handlers, expr_handlers=expr_handlers)
        self._update_block = update_block
        self._replace_phi_stmt = replace_phi_stmt

    def _top(
        self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        return expr

    def _stmt_top(self, stmt_idx: int, stmt: Statement, block: Block | None) -> Statement:
        return stmt

    def _handle_block_end(self, stmt_results: list[Statement], block: Block) -> Block:
        if all(new is None or new is old for new, old in zip(stmt_results, block.statements)):
            return block
        statements = [new or old for new, old in zip(stmt_results, block.statements)]
        if not self._update_block:
            return block.copy(statements=statements)
        block.statements = statements
        return block

    #
    # Default handlers
    #

    def _handle_Assignment(self, stmt_idx: int, stmt: Assignment, block: Block | None) -> Statement:
        dst_in = stmt.dst
        dst = self._handle_expr(0, dst_in, stmt_idx, stmt, block)
        assert isinstance(dst, Atom)
        changed = dst != dst_in

        src_in = stmt.src
        src = self._handle_expr(1, src_in, stmt_idx, stmt, block)
        changed |= src != src_in

        if changed:
            return Assignment(stmt.idx, dst, src, **stmt.tags)
        return stmt

    def _handle_WeakAssignment(self, stmt_idx: int, stmt: WeakAssignment, block: Block | None) -> Statement:
        dst_in = stmt.dst
        dst = self._handle_expr(0, dst_in, stmt_idx, stmt, block)
        assert isinstance(dst, Atom)
        changed = dst != dst_in

        src_in = stmt.src
        src = self._handle_expr(1, src_in, stmt_idx, stmt, block)
        changed |= src != src_in

        if changed:
            return WeakAssignment(stmt.idx, dst, src, **stmt.tags)
        return stmt

    def _handle_CAS(self, stmt_idx: int, stmt: CAS, block: Block | None) -> Statement:
        addr_in = stmt.addr
        addr = self._handle_expr(0, addr_in, stmt_idx, stmt, block)
        changed = addr != addr_in

        data_lo_in = stmt.data_lo
        data_lo = self._handle_expr(1, data_lo_in, stmt_idx, stmt, block)
        changed |= data_lo != data_lo_in

        data_hi = None
        data_hi_in = stmt.data_hi
        if data_hi_in is not None:
            data_hi = self._handle_expr(2, data_hi_in, stmt_idx, stmt, block)
            changed |= data_hi != data_hi_in

        expd_lo_in = stmt.expd_lo
        expd_lo = self._handle_expr(3, expd_lo_in, stmt_idx, stmt, block)
        changed |= expd_lo != expd_lo_in

        expd_hi = None
        expd_hi_in = stmt.expd_hi
        if expd_hi_in is not None:
            expd_hi = self._handle_expr(4, expd_hi_in, stmt_idx, stmt, block)
            changed |= expd_hi != expd_hi_in

        old_lo_in = stmt.old_lo
        old_lo = self._handle_expr(5, old_lo_in, stmt_idx, stmt, block)
        assert isinstance(old_lo, Atom)
        changed |= old_lo != old_lo_in

        old_hi = None
        old_hi_in = stmt.old_hi
        if old_hi_in is not None:
            old_hi = self._handle_expr(6, old_hi_in, stmt_idx, stmt, block)
            assert isinstance(old_hi, Atom)
            changed |= old_hi != old_hi_in

        if changed:
            return CAS(
                stmt.idx,
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                stmt.endness,
                **stmt.tags,
            )
        return stmt

    def _handle_SideEffectStatement(self, stmt_idx: int, stmt: SideEffectStatement, block: Block | None) -> Statement:
        expr_in = stmt.expr
        new_expr = self._handle_expr(0, expr_in, stmt_idx, stmt, block)
        changed = new_expr != expr_in

        new_ret_expr = None
        ret_expr_in = stmt.ret_expr
        if ret_expr_in is not None:
            new_ret_expr = self._handle_expr(-1, ret_expr_in, stmt_idx, stmt, block)
            if new_ret_expr is not None and new_ret_expr != ret_expr_in:
                changed = True

        if changed:
            # ``FunctionLikeMacro`` is included because it is a Call-shaped expression that may legitimately replace a
            # Call inside a SideEffectStatement (e.g. format_macro_simplifier rewrites ``stmt.expr`` from a Call to
            # ``format!(...)``). Before the ailment Rust flatten, FunctionLikeMacro inherited from Call via the pyclass
            # hierarchy and matched ``isinstance(_, Call)`` automatically; after the flatten the union must be explicit.
            side_effect_expr: Call = new_expr if isinstance(new_expr, (Call, FunctionLikeMacro)) else expr_in
            return SideEffectStatement(
                stmt.idx,
                side_effect_expr,
                ret_expr=new_ret_expr,
                fp_ret_expr=stmt.fp_ret_expr,
                **stmt.tags,
            )
        return stmt

    def _handle_Store(self, stmt_idx: int, stmt: Store, block: Block | None) -> Statement:
        addr_in = stmt.addr
        addr = self._handle_expr(0, addr_in, stmt_idx, stmt, block)
        changed = addr != addr_in

        data_in = stmt.data
        data = self._handle_expr(1, data_in, stmt_idx, stmt, block)
        changed |= data != data_in

        guard_in = stmt.guard
        guard = None if guard_in is None else self._handle_expr(2, guard_in, stmt_idx, stmt, block)
        changed |= guard != guard_in

        if changed:
            return Store(
                stmt.idx,
                addr,
                data,
                stmt.size,
                stmt.endness,
                guard=guard,
                **stmt.tags,
            )
        return stmt

    def _handle_Jump(self, stmt_idx: int, stmt: Jump, block: Block | None) -> Statement:
        target_in = stmt.target
        target = self._handle_expr(0, target_in, stmt_idx, stmt, block)
        changed = target != target_in

        if changed:
            return Jump(
                stmt.idx,
                target,
                target_idx=stmt.target_idx,
                **stmt.tags,
            )
        return stmt

    def _handle_ConditionalJump(self, stmt_idx: int, stmt: ConditionalJump, block: Block | None) -> Statement:
        condition_in = stmt.condition
        condition = self._handle_expr(0, condition_in, stmt_idx, stmt, block)
        changed = condition != condition_in

        true_target = None
        true_target_in = stmt.true_target
        if true_target_in is not None:
            true_target = self._handle_expr(1, true_target_in, stmt_idx, stmt, block)
            changed |= true_target != true_target_in

        false_target = None
        false_target_in = stmt.false_target
        if false_target_in is not None:
            false_target = self._handle_expr(2, false_target_in, stmt_idx, stmt, block)
            changed |= false_target != false_target_in

        if changed:
            return ConditionalJump(
                stmt.idx,
                condition,
                true_target,
                false_target,
                true_target_idx=stmt.true_target_idx,
                false_target_idx=stmt.false_target_idx,
                **stmt.tags,
            )
        return stmt

    def _handle_Return(self, stmt_idx: int, stmt: Return, block: Block | None) -> Statement:
        ret_exprs_in = stmt.ret_exprs
        if ret_exprs_in:
            new_ret_exprs = [
                self._handle_expr(idx, expr, stmt_idx, stmt, block) for idx, expr in enumerate(ret_exprs_in)
            ]
            changed = any(old != new for new, old in zip(new_ret_exprs, ret_exprs_in))

            if changed:
                return Return(stmt.idx, new_ret_exprs, **stmt.tags)
        return stmt

    def _handle_DirtyStatement(self, stmt_idx: int, stmt: DirtyStatement, block: Block | None) -> Statement:
        dirty_in = stmt.dirty
        dirty = self._handle_expr(0, dirty_in, stmt_idx, stmt, block)
        assert isinstance(dirty, DirtyExpression)
        changed = dirty != dirty_in

        if changed:
            return DirtyStatement(stmt.idx, dirty, **stmt.tags)
        return stmt

    def _handle_IncompleteSwitchCaseHeadStatement(
        self, stmt_idx: int, stmt: IncompleteSwitchCaseHeadStatement, block: Block | None
    ) -> Statement:
        switch_variable_in = stmt.switch_variable
        switch_variable = self._handle_expr(0, switch_variable_in, stmt_idx, stmt, block)
        if switch_variable != switch_variable_in:
            return IncompleteSwitchCaseHeadStatement(stmt.idx, switch_variable, stmt.case_addrs, **stmt.tags)
        return stmt

    #
    # Expression handlers

    def _handle_expr(self, expr_idx: int, expr: Expression, stmt_idx: int, stmt: Statement | None, block: Block | None):
        for _ in range(_MAX_DISPATCHES):  # limit the number of iterations to avoid infinite loops
            result = super()._handle_expr(expr_idx, expr, stmt_idx, stmt, block)
            if result is expr:
                return expr
            if isinstance(result, Expression) and isinstance(expr, Expression) and result.likes(expr):
                return result
            expr = result
        return expr

    def _start_deep_expr(self, frame: _DeepFrame) -> None:
        expr = frame.current
        frame.pos = 0
        frame.results = []
        frame.statements = None
        if expr.kind == _MSE_KIND:
            if (
                type(self)._handle_MultiStatementExpression_stmts
                is AILBlockRewriter._handle_MultiStatementExpression_stmts
            ):
                stmts = expr.stmts
                frame.children = [*enumerate(stmts), (0, expr.expr)]
                frame.n_stmts = len(stmts)
            else:
                # the class rewrites the statements its own way
                frame.statements = self._handle_MultiStatementExpression_stmts(expr, frame.block)
                frame.children = [(0, expr.expr)]
                frame.n_stmts = 0
        else:
            frame.children = _REWRITE_CHILDREN[expr.kind](frame.idx, expr)
            frame.n_stmts = 0

    def _start_deep_stmt(self, frame: _DeepFrame) -> None:
        frame.children = _STMT_REWRITE_CHILDREN[frame.current.kind](frame.current)

    def _finish_deep_frame(self, frame: _DeepFrame) -> Expression | Statement:
        # Each read of a child makes a new Python object, and comparing two of them compares the trees, so the
        # rewritten children are compared with the objects that were walked
        current, children, results = frame.current, frame.children, frame.results
        if frame.is_stmt:
            return _REBUILD_STMT[current.kind](current, children, results)
        if current.kind != _MSE_KIND:
            return _REBUILD_EXPR[current.kind](current, children, results)
        n_stmts = frame.n_stmts
        if frame.statements is not None:
            new_statements, stmts_changed = frame.statements
        else:
            new_statements = results[:n_stmts]
            stmts_changed = any(new is not old for new, (_, old) in zip(new_statements, children))
        return self._rebuild_MultiStatementExpression(
            current, new_statements, stmts_changed, children[n_stmts][1], results[n_stmts]
        )

    def _settle_deep_expr(self, frame: _DeepFrame, result: Expression) -> Expression:
        # dispatch the result again until it settles, like _handle_expr
        while True:
            current = frame.current
            if (
                result is current
                or (isinstance(result, Expression) and isinstance(current, Expression) and result.likes(current))
                or frame.dispatches == _MAX_DISPATCHES
            ):
                return result
            frame.dispatches += 1
            frame.current = result
            if self._worklist_handler(result) is not None:
                self._start_deep_expr(frame)
                return _RESTARTED
            result = super()._handle_expr(frame.idx, result, frame.stmt_idx, frame.stmt, frame.block)

    def _handle_Load(
        self, expr_idx: int, expr: Load, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        addr_in = expr.addr
        addr = self._handle_expr(0, addr_in, stmt_idx, stmt, block)
        changed = addr != addr_in

        if changed:
            return Load(expr.idx, addr, expr.size, expr.endness, guard=expr.guard, alt=expr.alt, **expr.tags)
        return expr

    def _handle_ComboRegister(
        self, expr_idx: int, expr: ComboRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        changed = False
        new_regs = []

        for idx, reg in enumerate(expr.registers):
            new_reg = self._handle_expr(idx, reg, stmt_idx, stmt, block)
            if new_reg and new_reg is not reg:
                changed = True
                new_regs.append(new_reg)
            else:
                new_regs.append(reg)

        if changed:
            return ComboRegister(expr.idx, new_regs, bits=expr.bits, **expr.tags)

        return expr

    def _handle_Call(
        self, expr_idx: int, expr: Call, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        changed = False

        target_in = expr.target
        if isinstance(target_in, Symbol):
            new_target = target_in
        else:
            new_target = self._handle_expr(-1, target_in, stmt_idx, stmt, block)
            changed |= new_target != target_in

        args_in = expr.args
        new_args = None
        if args_in is not None:
            new_args = [self._handle_expr(idx, arg, stmt_idx, stmt, block) for idx, arg in enumerate(args_in)]
            changed |= any(old is not new for new, old in zip(new_args, args_in))

        if changed:
            return Call(expr.idx, new_target, new_args, bits=expr.bits, arg_vvars=expr.arg_vvars, **expr.tags)
        return expr

    def _handle_BinaryOp(
        self, expr_idx: int, expr: BinaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        ops = expr.operands
        op0_in, op1_in = ops[0], ops[1]
        operand_0 = self._handle_expr(0, op0_in, stmt_idx, stmt, block)
        changed = operand_0 != op0_in

        operand_1 = self._handle_expr(1, op1_in, stmt_idx, stmt, block)
        changed |= operand_1 != op1_in

        if changed:
            return BinaryOp(
                expr.idx,
                expr.op,
                (operand_0, operand_1),
                expr.signed,
                bits=expr.bits,
                rounding_mode=expr.rounding_mode,
                vector_count=expr.vector_count,
                vector_size=expr.vector_size,
                **expr.tags,
            )
        return expr

    def _handle_UnaryOp(
        self, expr_idx: int, expr: UnaryOp, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        operand_in = expr.operand
        new_operand = self._handle_expr(0, operand_in, stmt_idx, stmt, block)
        changed = new_operand != operand_in

        if changed:
            return UnaryOp(expr.idx, expr.op, new_operand, bits=expr.bits, **expr.tags)
        return expr

    def _handle_IRegister(
        self, expr_idx: int, expr: IRegister, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        reg_offset_in = expr.reg_offset
        new_reg_offset = self._handle_expr(0, reg_offset_in, stmt_idx, stmt, block)
        if new_reg_offset != reg_offset_in:
            return IRegister(
                expr.idx,
                new_reg_offset,
                expr.bits,
                array_base=expr.array_base,
                array_bias=expr.array_bias,
                array_nElems=expr.array_nElems,
                array_shift=expr.array_shift,
                **expr.tags,
            )
        return expr

    def _handle_Convert(
        self, expr_idx: int, expr: Convert, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        operand_in = expr.operand
        new_operand = self._handle_expr(expr_idx, operand_in, stmt_idx, stmt, block)
        changed = new_operand != operand_in

        if changed:
            return Convert(
                expr.idx,
                expr.from_bits,
                expr.to_bits,
                expr.is_signed,
                new_operand,
                from_type=expr.from_type,
                to_type=expr.to_type,
                rounding_mode=expr.rounding_mode,
                vector_count=expr.vector_count,
                **expr.tags,
            )
        return expr

    def _handle_Reinterpret(
        self, expr_idx: int, expr: Reinterpret, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        operand_in = expr.operand
        new_operand = self._handle_expr(expr_idx, operand_in, stmt_idx, stmt, block)
        changed = new_operand != operand_in

        if changed:
            return Reinterpret(
                expr.idx, expr.from_bits, expr.from_type, expr.to_bits, expr.to_type, new_operand, **expr.tags
            )
        return expr

    def _handle_ITE(
        self, expr_idx: int, expr: ITE, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        cond_in = expr.cond
        cond = self._handle_expr(0, cond_in, stmt_idx, stmt, block)
        changed = cond != cond_in

        iftrue_in = expr.iftrue
        iftrue = self._handle_expr(1, iftrue_in, stmt_idx, stmt, block)
        changed |= iftrue != iftrue_in

        iffalse_in = expr.iffalse
        iffalse = self._handle_expr(2, iffalse_in, stmt_idx, stmt, block)
        changed |= iffalse != iffalse_in

        if changed:
            return ITE(expr.idx, cond, iftrue, iffalse, **expr.tags)
        return expr

    def _handle_Phi(
        self, expr_idx: int, expr: Phi, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        if not self._replace_phi_stmt:
            # fallback to the read-only version
            super()._handle_Phi(expr_idx, expr, stmt_idx, stmt, block)
            return expr

        src_and_vvars_in = expr.src_and_vvars
        src_and_vvars = [
            (src, self._handle_expr(idx, vvar, stmt_idx, stmt, block) if vvar is not None else None)
            for idx, (src, vvar) in enumerate(src_and_vvars_in)
        ]
        changed = any(new != old for (_, new), (_, old) in zip(src_and_vvars, src_and_vvars_in))

        if changed:
            assert all(vvar is None or isinstance(vvar, VirtualVariable) for _, vvar in src_and_vvars)
            return Phi(
                expr.idx,
                expr.bits,
                cast(list[tuple[tuple[int, int | None], VirtualVariable | None]], src_and_vvars),
                **expr.tags,
            )
        return expr

    def _handle_DirtyExpression(
        self, expr_idx: int, expr: DirtyExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        operands_in = expr.operands
        new_operands = [self._handle_expr(0, operand, stmt_idx, stmt, block) for operand in operands_in]
        changed = any(new != old for new, old in zip(new_operands, operands_in))

        new_guard = None
        guard_in = expr.guard
        if guard_in is not None:
            new_guard = self._handle_expr(2, guard_in, stmt_idx, stmt, block)
            changed |= new_guard != guard_in

        if changed:
            return DirtyExpression(
                expr.idx,
                expr.callee,
                new_operands,
                guard=new_guard,
                mfx=expr.mfx,
                maddr=expr.maddr,
                msize=expr.msize,
                bits=expr.bits,
                **expr.tags,
            )
        return expr

    def _handle_VEXCCallExpression(
        self, expr_idx: int, expr: VEXCCallExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        operands_in = expr.operands
        new_operands = [
            self._handle_expr(idx, operand, stmt_idx, stmt, block) for idx, operand in enumerate(operands_in)
        ]
        changed = any(new is not old for new, old in zip(new_operands, operands_in))

        if changed:
            return VEXCCallExpression(expr.idx, expr.callee, new_operands, expr.bits, **expr.tags)
        return expr

    def _handle_MultiStatementExpression(
        self, expr_idx, expr: MultiStatementExpression, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        new_statements, stmts_changed = self._handle_MultiStatementExpression_stmts(expr, block)
        expr_in = expr.expr
        new_expr = self._handle_expr(0, expr_in, stmt_idx, stmt, block)
        return self._rebuild_MultiStatementExpression(expr, new_statements, stmts_changed, expr_in, new_expr)

    def _handle_MultiStatementExpression_stmts(
        self, expr: MultiStatementExpression, block: Block | None
    ) -> tuple[list[Statement], bool]:
        """
        Rewrite the statements of a MultiStatementExpression, and tell whether any of them changed. Override this
        rather than the handler, so that deep expressions are still rewritten without recursion.
        """
        stmts_in = expr.stmts
        new_statements = [self._handle_stmt(idx, stmt_, None) for idx, stmt_ in enumerate(stmts_in)]
        return new_statements, any(new is not old for new, old in zip(new_statements, stmts_in))

    def _rebuild_MultiStatementExpression(
        self,
        expr: MultiStatementExpression,
        new_statements: list[Statement],
        stmts_changed: bool,
        expr_in: Expression,
        new_expr: Expression,
    ) -> Expression:
        """
        Return the result for a MultiStatementExpression from its rewritten statements and its expression `expr_in`
        rewritten into `new_expr`. Override this rather than the handler, so that deep expressions are still rewritten
        without recursion.
        """
        if stmts_changed or new_expr != expr_in:
            return MultiStatementExpression(expr.idx, new_statements, new_expr, **expr.tags)
        return expr

    def _handle_Extract(
        self, expr_idx: int, expr: Extract, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        base_in = expr.base
        offset_in = expr.offset
        new_base = self._handle_expr(0, base_in, stmt_idx, stmt, block)
        new_offset = self._handle_expr(1, offset_in, stmt_idx, stmt, block)

        if new_base != base_in or new_offset != offset_in:
            return Extract(expr.idx, expr.bits, new_base, new_offset, expr.endness, **expr.tags)
        return expr

    def _handle_Insert(
        self, expr_idx: int, expr: Insert, stmt_idx: int, stmt: Statement | None, block: Block | None
    ) -> Expression:
        base_in = expr.base
        offset_in = expr.offset
        value_in = expr.value
        new_base = self._handle_expr(0, base_in, stmt_idx, stmt, block)
        new_offset = self._handle_expr(1, offset_in, stmt_idx, stmt, block)
        new_value = self._handle_expr(2, value_in, stmt_idx, stmt, block)

        if new_base != base_in or new_offset != offset_in or new_value != value_in:
            return Insert(expr.idx, new_base, new_offset, new_value, expr.endness, **expr.tags)
        return expr

    def _handle_RustEnum(
        self, expr_idx: int, expr: RustEnum, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        changed = False
        new_fields = []
        for idx, field in enumerate(expr.fields):
            new_field = self._handle_expr(idx, field, stmt_idx, stmt, block)
            if new_field is not None and new_field is not field:
                changed = True
                new_fields.append(new_field)
            else:
                new_fields.append(field)

        if changed:
            return RustEnum(expr.idx, expr.name, new_fields, expr.bits, **expr.tags)
        return expr

    def _handle_StringLiteral(
        self, expr_idx: int, expr: StringLiteral, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        return expr

    def _handle_Struct(self, expr_idx: int, expr: Struct, stmt_idx: int, stmt: Statement | None, block: Block | None):
        changed = False
        new_fields = OrderedDict()
        for idx, (offset, field) in enumerate(expr.fields.items()):
            new_field = self._handle_expr(idx, field, stmt_idx, stmt, block)
            if new_field is not None and new_field is not field:
                changed = True
                new_fields[offset] = new_field
            else:
                new_fields[offset] = field

        if changed:
            return Struct(expr.idx, expr.name, new_fields, expr.field_offsets, expr.bits, **expr.tags)
        return expr

    def _handle_Array(self, expr_idx: int, expr: Array, stmt_idx: int, stmt: Statement | None, block: Block | None):
        changed = False
        new_elements = []
        for idx, ele in enumerate(expr.elements):
            new_ele = self._handle_expr(idx, ele, stmt_idx, stmt, block)
            if new_ele is not None and new_ele is not ele:
                changed = True
                new_elements.append(new_ele)
            else:
                new_elements.append(ele)

        if changed:
            return Array(expr.idx, new_elements, expr.bits, **expr.tags)
        return expr

    def _handle_FunctionLikeMacro(
        self, expr_idx: int, expr: FunctionLikeMacro, stmt_idx: int, stmt: Statement | None, block: Block | None
    ):
        changed = False

        new_args = None
        if expr.args is not None:
            i = 0
            new_args = []
            while i < len(expr.args):
                arg = expr.args[i]
                new_arg = self._handle_expr(i, arg, stmt_idx, stmt, block)
                if new_arg is not None and new_arg is not arg:
                    if not changed:
                        # initialize new_args
                        new_args = list(expr.args[:i])
                    new_args.append(new_arg)
                    changed = True
                else:
                    if changed:
                        new_args.append(arg)
                i += 1

        if changed:
            return FunctionLikeMacro(
                expr.idx, expr.name, new_args, bits=expr.bits, delimiter=expr.delimiter, **expr.tags
            )
        return expr

    _worklist_handle_expr = _handle_expr
    _worklist_base_funcs_by_kind, _worklist_base_stmt_funcs_by_kind = _own_handlers(locals())


#
# How the explicit-stack walk of AILBlockRewriter rebuilds an expression or a statement from its children, the
# expressions they were rewritten into, and their results; each does what the default handler does
#


def _changed(children: list[tuple[int, Expression]], results: list) -> bool:
    return any(new != old for new, (_, old) in zip(results, children))


def _rebuild_binary_op(expr: BinaryOp, children: list, results: list) -> Expression:
    if _changed(children, results):
        return BinaryOp(
            expr.idx,
            expr.op,
            (results[0], results[1]),
            expr.signed,
            bits=expr.bits,
            rounding_mode=expr.rounding_mode,
            vector_count=expr.vector_count,
            vector_size=expr.vector_size,
            **expr.tags,
        )
    return expr


def _rebuild_load(expr: Load, children: list, results: list) -> Expression:
    if _changed(children, results):
        return Load(expr.idx, results[0], expr.size, expr.endness, guard=expr.guard, alt=expr.alt, **expr.tags)
    return expr


def _rebuild_unary_op(expr: UnaryOp, children: list, results: list) -> Expression:
    if _changed(children, results):
        return UnaryOp(expr.idx, expr.op, results[0], bits=expr.bits, **expr.tags)
    return expr


def _rebuild_convert(expr: Convert, children: list, results: list) -> Expression:
    if _changed(children, results):
        return Convert(
            expr.idx,
            expr.from_bits,
            expr.to_bits,
            expr.is_signed,
            results[0],
            from_type=expr.from_type,
            to_type=expr.to_type,
            rounding_mode=expr.rounding_mode,
            vector_count=expr.vector_count,
            **expr.tags,
        )
    return expr


def _rebuild_reinterpret(expr: Reinterpret, children: list, results: list) -> Expression:
    if _changed(children, results):
        return Reinterpret(
            expr.idx, expr.from_bits, expr.from_type, expr.to_bits, expr.to_type, results[0], **expr.tags
        )
    return expr


def _rebuild_ite(expr: ITE, children: list, results: list) -> Expression:
    if _changed(children, results):
        return ITE(expr.idx, results[0], results[1], results[2], **expr.tags)
    return expr


def _rebuild_call(expr: Call, children: list, results: list) -> Expression:
    target = expr.target
    changed = False
    first_arg = 0
    if not isinstance(target, Symbol):
        target = results[0]
        changed = target != children[0][1]
        first_arg = 1
    new_args = None
    if expr.args is not None:
        new_args = results[first_arg:]
        changed |= any(new is not old for new, (_, old) in zip(new_args, children[first_arg:]))
    if changed:
        return Call(expr.idx, target, new_args, bits=expr.bits, arg_vvars=expr.arg_vvars, **expr.tags)
    return expr


def _rebuild_iregister(expr: IRegister, children: list, results: list) -> Expression:
    if _changed(children, results):
        return IRegister(
            expr.idx,
            results[0],
            expr.bits,
            array_base=expr.array_base,
            array_bias=expr.array_bias,
            array_nElems=expr.array_nElems,
            array_shift=expr.array_shift,
            **expr.tags,
        )
    return expr


def _rebuild_dirty_expression(expr: DirtyExpression, children: list, results: list) -> Expression:
    n_operands = len(expr.operands)
    new_guard = results[n_operands] if len(results) > n_operands else None
    if _changed(children, results):
        return DirtyExpression(
            expr.idx,
            expr.callee,
            results[:n_operands],
            guard=new_guard,
            mfx=expr.mfx,
            maddr=expr.maddr,
            msize=expr.msize,
            bits=expr.bits,
            **expr.tags,
        )
    return expr


def _rebuild_vex_ccall(expr: VEXCCallExpression, children: list, results: list) -> Expression:
    if any(new is not old for new, (_, old) in zip(results, children)):
        return VEXCCallExpression(expr.idx, expr.callee, results, expr.bits, **expr.tags)
    return expr


def _rebuild_extract(expr: Extract, children: list, results: list) -> Expression:
    if _changed(children, results):
        return Extract(expr.idx, expr.bits, results[0], results[1], expr.endness, **expr.tags)
    return expr


def _rebuild_insert(expr: Insert, children: list, results: list) -> Expression:
    if _changed(children, results):
        return Insert(expr.idx, results[0], results[1], results[2], expr.endness, **expr.tags)
    return expr


def _kept_or_rewritten(children: list, results: list) -> tuple[list, bool]:
    """
    The rewritten fields of a RustEnum, Struct or Array, or arguments of a FunctionLikeMacro: a field whose result is
    None is kept.
    """
    new_fields = [old if new is None or new is old else new for new, (_, old) in zip(results, children)]
    return new_fields, any(new is not None and new is not old for new, (_, old) in zip(results, children))


def _rebuild_rust_enum(expr: RustEnum, children: list, results: list) -> Expression:
    new_fields, changed = _kept_or_rewritten(children, results)
    if changed:
        return RustEnum(expr.idx, expr.name, new_fields, expr.bits, **expr.tags)
    return expr


def _rebuild_struct(expr: Struct, children: list, results: list) -> Expression:
    new_fields, changed = _kept_or_rewritten(children, results)
    if changed:
        fields = OrderedDict(zip(expr.fields.keys(), new_fields))
        return Struct(expr.idx, expr.name, fields, expr.field_offsets, expr.bits, **expr.tags)
    return expr


def _rebuild_array(expr: Array, children: list, results: list) -> Expression:
    new_elements, changed = _kept_or_rewritten(children, results)
    if changed:
        return Array(expr.idx, new_elements, expr.bits, **expr.tags)
    return expr


def _rebuild_macro(expr: FunctionLikeMacro, children: list, results: list) -> Expression:
    new_args, changed = _kept_or_rewritten(children, results)
    if changed:
        return FunctionLikeMacro(expr.idx, expr.name, new_args, bits=expr.bits, delimiter=expr.delimiter, **expr.tags)
    return expr


_REBUILD_EXPR: dict = {
    _kind_of(BinaryOp): _rebuild_binary_op,
    _kind_of(Load): _rebuild_load,
    _kind_of(UnaryOp): _rebuild_unary_op,
    _kind_of(Convert): _rebuild_convert,
    _kind_of(Reinterpret): _rebuild_reinterpret,
    _kind_of(ITE): _rebuild_ite,
    _kind_of(Call): _rebuild_call,
    _kind_of(IRegister): _rebuild_iregister,
    _kind_of(DirtyExpression): _rebuild_dirty_expression,
    _kind_of(VEXCCallExpression): _rebuild_vex_ccall,
    _kind_of(Extract): _rebuild_extract,
    _kind_of(Insert): _rebuild_insert,
    _kind_of(RustEnum): _rebuild_rust_enum,
    _kind_of(Struct): _rebuild_struct,
    _kind_of(Array): _rebuild_array,
    _kind_of(FunctionLikeMacro): _rebuild_macro,
}


def _rebuild_assignment(stmt: Assignment, children: list, results: list) -> Statement:
    dst, src = results
    assert isinstance(dst, Atom)
    if _changed(children, results):
        return Assignment(stmt.idx, dst, src, **stmt.tags)
    return stmt


def _rebuild_weak_assignment(stmt: WeakAssignment, children: list, results: list) -> Statement:
    dst, src = results
    assert isinstance(dst, Atom)
    if _changed(children, results):
        return WeakAssignment(stmt.idx, dst, src, **stmt.tags)
    return stmt


def _rebuild_cas(stmt: CAS, children: list, results: list) -> Statement:
    new = dict(zip((idx for idx, _ in children), results))
    assert isinstance(new[5], Atom)
    if 6 in new:
        assert isinstance(new[6], Atom)
    if _changed(children, results):
        return CAS(
            stmt.idx,
            new[0],
            new[1],
            new.get(2),
            new[3],
            new.get(4),
            new[5],
            new.get(6),
            stmt.endness,
            **stmt.tags,
        )
    return stmt


def _rebuild_side_effect(stmt: SideEffectStatement, children: list, results: list) -> Statement:
    expr_in = children[0][1]
    new_expr = results[0]
    changed = new_expr != expr_in
    new_ret_expr = None
    if len(results) > 1:
        new_ret_expr = results[1]
        if new_ret_expr is not None and new_ret_expr != children[1][1]:
            changed = True
    if changed:
        side_effect_expr = new_expr if isinstance(new_expr, (Call, FunctionLikeMacro)) else expr_in
        return SideEffectStatement(
            stmt.idx, side_effect_expr, ret_expr=new_ret_expr, fp_ret_expr=stmt.fp_ret_expr, **stmt.tags
        )
    return stmt


def _rebuild_store(stmt: Store, children: list, results: list) -> Statement:
    if _changed(children, results):
        guard = results[2] if len(results) > 2 else None
        return Store(stmt.idx, results[0], results[1], stmt.size, stmt.endness, guard=guard, **stmt.tags)
    return stmt


def _rebuild_jump(stmt: Jump, children: list, results: list) -> Statement:
    if _changed(children, results):
        return Jump(stmt.idx, results[0], target_idx=stmt.target_idx, **stmt.tags)
    return stmt


def _rebuild_conditional_jump(stmt: ConditionalJump, children: list, results: list) -> Statement:
    if _changed(children, results):
        new = dict(zip((idx for idx, _ in children), results))
        return ConditionalJump(
            stmt.idx,
            new[0],
            new.get(1),
            new.get(2),
            true_target_idx=stmt.true_target_idx,
            false_target_idx=stmt.false_target_idx,
            **stmt.tags,
        )
    return stmt


def _rebuild_return(stmt: Return, children: list, results: list) -> Statement:
    if _changed(children, results):
        return Return(stmt.idx, results, **stmt.tags)
    return stmt


def _rebuild_dirty_statement(stmt: DirtyStatement, children: list, results: list) -> Statement:
    dirty = results[0]
    assert isinstance(dirty, DirtyExpression)
    if _changed(children, results):
        return DirtyStatement(stmt.idx, dirty, **stmt.tags)
    return stmt


def _rebuild_switch_head(stmt: IncompleteSwitchCaseHeadStatement, children: list, results: list) -> Statement:
    if _changed(children, results):
        return IncompleteSwitchCaseHeadStatement(stmt.idx, results[0], stmt.case_addrs, **stmt.tags)
    return stmt


_REBUILD_STMT: dict = {
    _kind_of(Assignment): _rebuild_assignment,
    _kind_of(WeakAssignment): _rebuild_weak_assignment,
    _kind_of(CAS): _rebuild_cas,
    _kind_of(SideEffectStatement): _rebuild_side_effect,
    _kind_of(Store): _rebuild_store,
    _kind_of(Jump): _rebuild_jump,
    _kind_of(ConditionalJump): _rebuild_conditional_jump,
    _kind_of(Return): _rebuild_return,
    _kind_of(DirtyStatement): _rebuild_dirty_statement,
    _kind_of(IncompleteSwitchCaseHeadStatement): _rebuild_switch_head,
}


class _DeepFrame:
    """
    One expression or statement on the stack of `AILBlockWalker._walk_deep_expr`.
    """

    __slots__ = (
        "block",
        "children",
        "current",
        "dispatches",
        "idx",
        "is_stmt",
        "n_stmts",
        "original",
        "pos",
        "results",
        "statements",
        "stmt",
        "stmt_idx",
    )

    # current is a statement when is_stmt is set and an expression otherwise, and original is None only for the first
    # frame and for statements; the type checker cannot follow either, so both are typed loosely
    original: Any
    current: Any

    def __init__(
        self,
        idx: int,
        original: Expression | None,
        current: Expression | Statement,
        stmt_idx: int,
        stmt: Statement | None,
        block: Block | None,
        is_stmt: bool,
    ):
        # the index the expression or statement is walked with
        self.idx = idx
        # the expression given to _handle_expr; None for the expression the walk started from and for a statement
        self.original = original
        # the expression being dispatched or the statement, and how many times the expression or the expressions it was
        # rewritten from were dispatched
        self.current = current
        self.dispatches = 1
        # what the expressions below are walked with: an expression passes on what it was walked with, and a statement
        # passes its index and itself, with no block
        self.stmt_idx = stmt_idx
        self.stmt = stmt
        self.block = block
        self.is_stmt = is_stmt
        # the children with the index each is walked with, in walk order (the first `n_stmts` are statements), how many
        # of them were walked, and their results
        self.children: list[tuple[int, Any]] = []
        self.n_stmts = 0
        self.pos = 0
        self.results: list = []
        # the rewritten statements of a MultiStatementExpression and whether any changed, when the AILBlockRewriter
        # class rewrites them its own way
        self.statements: tuple[list[Statement], bool] | None = None
