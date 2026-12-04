"""Type stubs for ``angr.rustylib.claripy.solver``."""

from collections.abc import Iterable, Sequence
from typing import Any

from angr.rustylib.claripy.ast.base import Base
from angr.rustylib.claripy.ast.bool import Bool
from angr.rustylib.claripy.ast.bv import BV

class Solver:
    timeout: int | None
    def __init__(
        self,
        timeout: int | None = None,
        track: bool = False,
        fresh_solver_for_single_eval: bool = False,
        packed_batch_eval: bool = False,
    ) -> None: ...
    def blank_copy(self) -> Solver: ...
    @property
    def constraints(self) -> list[Bool]: ...
    @property
    def variables(self) -> set[str]: ...
    def split(self) -> list[Solver]: ...
    def branch(self) -> Solver: ...
    def merge(
        self,
        others: Sequence[Solver],
        merge_conditions: Sequence[Bool],
        common_ancestor: Solver | None = None,
    ) -> tuple[bool, Solver]: ...
    def add(self, exprs: Bool | bool | Iterable[Bool | bool]) -> list[Bool]: ...
    def simplify(self) -> None: ...
    def downsize(self) -> None: ...
    def to_smt2(self) -> str: ...
    def satisfiable(
        self, extra_constraints: Sequence[Bool | bool] | None = None, exact: bool | None = None
    ) -> bool: ...
    def unsat_core(self, extra_constraints: Sequence[Bool | bool] | None = None) -> list[int]: ...
    def eval_to_ast(
        self,
        expr: Base,
        n: int,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> list[Base]: ...
    def eval(
        self,
        expr: Base,
        n: int,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> list[Any]: ...
    def eval_unique(
        self,
        expr: Base,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> list[Any]: ...
    def batch_eval(
        self,
        exprs: Sequence[Base],
        n: int,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> list[tuple[Any, ...]]: ...
    def solution(
        self,
        expr: Base | bool | int,
        value: Any,
        extra_constraints: Sequence[Bool] | None = None,
        exact: bool | None = None,
    ) -> bool: ...
    def is_true(
        self,
        expr: Bool | bool,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> bool: ...
    def is_false(
        self,
        expr: Bool | bool,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> bool: ...
    def has_true(
        self,
        expr: Bool,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> bool: ...
    def has_false(
        self,
        expr: Bool,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
    ) -> bool: ...
    def min(
        self,
        expr: BV,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
        signed: bool = False,
    ) -> int: ...
    def max(
        self,
        expr: BV,
        extra_constraints: Sequence[Bool | bool] | None = None,
        exact: bool | None = None,
        signed: bool = False,
    ) -> int: ...
    def add_replacement(self, old: Base, new: Base) -> None: ...
    def clear_replacements(self) -> None: ...
    def apply_replacements(self, expr: Base) -> Base: ...
    def get_replacement(self, expr: Base) -> Base | None: ...
    @property
    def replacements(self) -> dict[int, Base]: ...  # the key is `Base.hash()`, not `hash()`
    @property
    def replacement_count(self) -> int: ...
    @property
    def signature(self) -> tuple[int, int]: ...  # (constraints hash, replacements hash)
    def import_replacements(self, other: Solver) -> None: ...
    @property
    def ignore_annotations(self) -> bool: ...
    @ignore_annotations.setter
    def ignore_annotations(self, value: bool) -> None: ...
    @property
    def fresh_solver_for_single_eval(self) -> bool:
        """
        Whether `eval(expr, 1)` solves on a fresh z3 solver. By default, the value comes from the model of the
        persistent z3 solver, which also answers `satisfiable` and `batch_eval(exprs, 1)`. The two solvers can
        select different values for an expression with several solutions.

        The flag only applies to `eval(expr, 1)`. See `packed_batch_eval` for the other evaluations.

        Branches, blank copies, splits, merges and pickles of the solver keep the flag. Solvers without a z3
        backend ignore the flag.
        """

    @fresh_solver_for_single_eval.setter
    def fresh_solver_for_single_eval(self, value: bool) -> None: ...
    @property
    def packed_batch_eval(self) -> bool:
        """
        Whether the solver enumerates several values on a packed bitvector. By default, the solver enumerates the
        values of `eval(expr, n)` and the rows of `batch_eval(exprs, n)` on one z3 solver with a blocking clause
        for each row, and it answers a row from its cached models when it can. With the flag, `eval(expr, n)` with
        `n != 1` excludes the found values inside a `push` scope of a fresh z3 solver, and `batch_eval(exprs, n)`
        packs the expressions into one bitvector and enumerates the values of the bitvector.

        The flag does not apply to `eval(expr, 1)`. See `fresh_solver_for_single_eval`.

        Branches, blank copies, splits, merges and pickles of the solver keep the flag. Solvers without a z3
        backend ignore the flag.
        """

    @packed_batch_eval.setter
    def packed_batch_eval(self, value: bool) -> None: ...
    def __getstate__(self) -> tuple[Any, ...]: ...
    def __setstate__(self, state: tuple[Any, ...]) -> None: ...

class SolverConcrete(Solver):
    def __init__(self) -> None: ...

class SolverZ3(Solver):
    def __init__(self) -> None: ...

class SolverCacheless(Solver):
    def __init__(
        self,
        timeout: int | None = None,
        track: bool = False,
        fresh_solver_for_single_eval: bool = False,
        packed_batch_eval: bool = False,
    ) -> None: ...

class SolverVSA(Solver):
    def __init__(self) -> None: ...

class SolverHybrid(Solver):
    def __init__(
        self,
        timeout: int | None = None,
        track: bool = False,
        approximate_first: bool = False,
        fresh_solver_for_single_eval: bool = False,
        packed_batch_eval: bool = False,
    ) -> None: ...

class SolverReplacement(Solver):
    def __init__(
        self,
        auto_replace: bool = True,
        timeout: int | None = None,
        ignore_annotations: bool = False,
        fresh_solver_for_single_eval: bool = False,
        packed_batch_eval: bool = False,
    ) -> None: ...

class SolverComposite(Solver):
    def __init__(
        self,
        timeout: int | None = None,
        track: bool = False,
        fresh_solver_for_single_eval: bool = False,
        packed_batch_eval: bool = False,
    ) -> None: ...

__all__ = [
    "Solver",
    "SolverCacheless",
    "SolverComposite",
    "SolverConcrete",
    "SolverHybrid",
    "SolverReplacement",
    "SolverVSA",
    "SolverZ3",
]
