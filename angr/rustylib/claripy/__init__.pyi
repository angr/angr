"""Type stubs for ``angr.rustylib.claripy`` (aliased at runtime as ``angr.claripy``)."""

from . import annotation, ast, errors, fp, solver, vsa
from .annotation import (
    Annotation,
    RegionAnnotation,
    SimplificationAvoidanceAnnotation,
    StridedIntervalAnnotation,
    UninitializedAnnotation,
)
from .ast.base import Base
from .ast.bits import Bits
from .ast.bool import (
    And,
    Bool,
    BoolS,
    BoolV,
    If,
    Not,
    Or,
    false,
    ite_cases,
    ite_dict,
    reverse_ite_cases,
    true,
    xor,
)
from .ast.bv import (
    BV,
    BVS,
    BVV,
    ESI,
    SGE,
    SGT,
    SI,
    SLE,
    SLT,
    UGE,
    UGT,
    ULE,
    ULT,
    VS,
    Add,
    AShR,
    Concat,
    Eq_,
    Extract,
    LShR,
    Mul,
    Reverse,
    RotateLeft,
    RotateRight,
    SDiv,
    ShL,
    SignExt,
    SMod,
    Sub,
    UDiv,
    UMod,
    ZeroExt,
    intersection,
    union,
    widen,
)
from .ast.fp import (
    FP,
    FPS,
    FPV,
    FSORT_DOUBLE,
    FSORT_FLOAT,
    fpAbs,
    fpAdd,
    fpDiv,
    fpEQ,
    fpFMA,
    fpFP,
    fpGEQ,
    fpGT,
    fpIsInf,
    fpIsNaN,
    fpLEQ,
    fpLT,
    fpMax,
    fpMin,
    fpMul,
    fpNeg,
    fpRoundToIntegral,
    fpSqrt,
    fpSub,
    fpToFP,
    fpToFPUnsigned,
    fpToIEEEBV,
    fpToSBV,
    fpToUBV,
)
from .ast.strings import (
    IntToStr,
    StrConcat,
    StrContains,
    StrEq,
    StrIndexOf,
    String,
    StringS,
    StringV,
    StrIsDigit,
    StrLen,
    StrNeq,
    StrPrefixOf,
    StrReplace,
    StrSubstr,
    StrSuffixOf,
    StrToInt,
)
from .errors import (
    ClaripyError,
    ClaripyFrontendError,
    ClaripyOperationError,
    ClaripySolverInterruptError,
    ClaripyTypeError,
    ClaripyZeroDivisionError,
    InvalidExtractBounds,
    UnsatError,
)
from .solver import (
    Solver,
    SolverCacheless,
    SolverComposite,
    SolverConcrete,
    SolverHybrid,
    SolverReplacement,
    SolverVSA,
    SolverZ3,
)

type _BVLike = BV | int | Bool | bytes | str

def Neq(lhs: _BVLike, rhs: _BVLike) -> Bool: ...
def simplify[T: Base](expr: T) -> T: ...
def replace[T: Base](expr: T, old: Base, new: Base) -> T: ...
def excavate_ite[T: Base](expr: T) -> T: ...
def minimize_boolean(expr: Bool, max_predicates: int = 8) -> Bool: ...
def is_true(expr: Bool | bool) -> bool: ...
def is_false(expr: Bool | bool) -> bool: ...
def get_linear_simplification() -> bool: ...
def set_linear_simplification(enabled: bool) -> bool:
    """
    Enable or disable linear simplification for every AST of the process, and return the previous setting.
    Linear simplification is disabled by default.

    Linear simplification changes two rewrites of the simplifier.

    - Linear term cancellation. The simplifier flattens a chain of additions, subtractions, negations and
      multiplications by a constant into a sum of terms with coefficients and merges equal terms, so `x + x`
      becomes `x * 2` and `(k - (c + y)) + y + c` becomes `k`.
    - Wide arithmetic under an extract. Without linear simplification, `(a + b)[n:0]` always becomes
      `a[n:0] + b[n:0]`. With linear simplification, the simplifier keeps the wide sum unless every operand
      is a leaf or a zero or sign extension.

    Expressions that were built under the other setting keep their structure until they are simplified again.
    """

class linear_simplification:
    """
    A context manager that sets linear simplification to `enabled`, and restores the previous setting on exit.
    """

    def __init__(self, enabled: bool = True) -> None: ...
    def __enter__(self) -> None: ...
    def __exit__(self, *args: object) -> bool: ...

def get_fresh_solver_for_single_eval() -> bool: ...
def set_fresh_solver_for_single_eval(enabled: bool) -> bool:
    """
    Turn the evaluation of single values on a fresh z3 solver on or off for the whole process, and return the
    previous setting. The setting is off by default.

    While the setting is on, `eval(expr, 1)` of every solver solves on a fresh z3 solver, whatever the
    `fresh_solver_for_single_eval` flag of the solver is. Every solver that is created or unpickled during this
    time gets the flag, so the solver keeps this behavior after the setting is turned off.
    """

class fresh_solver_for_single_eval:
    """
    A context manager that sets the process-wide evaluation of single values on a fresh z3 solver to `enabled`,
    and restores the previous setting on exit. See `set_fresh_solver_for_single_eval`.
    """

    def __init__(self, enabled: bool = True) -> None: ...
    def __enter__(self) -> None: ...
    def __exit__(self, *args: object) -> bool: ...

def get_packed_batch_eval() -> bool: ...
def set_packed_batch_eval(enabled: bool) -> bool:
    """
    Turn the packed enumeration of several values on or off for the whole process, and return the previous
    setting. The setting is off by default.

    While the setting is on, every solver evaluates as a solver with the `packed_batch_eval` flag does, whatever
    the flag of the solver is. See `Solver.packed_batch_eval`. Every solver that is created or unpickled during
    this time gets the flag, so the solver keeps this behavior after the setting is turned off.
    """

class packed_batch_eval:
    """
    A context manager that sets the process-wide packed enumeration of several values to `enabled`, and restores
    the previous setting on exit. See `set_packed_batch_eval`.
    """

    def __init__(self, enabled: bool = True) -> None: ...
    def __enter__(self) -> None: ...
    def __exit__(self, *args: object) -> bool: ...

__all__ = [
    "BV",
    "BVS",
    "BVV",
    "ESI",
    "FP",
    "FPS",
    "FPV",
    "FSORT_DOUBLE",
    "FSORT_FLOAT",
    "SGE",
    "SGT",
    "SI",
    "SLE",
    "SLT",
    "UGE",
    "UGT",
    "ULE",
    "ULT",
    "VS",
    "AShR",
    "Add",
    "And",
    "Annotation",
    "Base",
    "Bits",
    "Bool",
    "BoolS",
    "BoolV",
    "ClaripyError",
    "ClaripyFrontendError",
    "ClaripyOperationError",
    "ClaripySolverInterruptError",
    "ClaripyTypeError",
    "ClaripyZeroDivisionError",
    "Concat",
    "Eq_",
    "Extract",
    "If",
    "IntToStr",
    "InvalidExtractBounds",
    "LShR",
    "Mul",
    "Neq",
    "Not",
    "Or",
    "RegionAnnotation",
    "Reverse",
    "RotateLeft",
    "RotateRight",
    "SDiv",
    "SMod",
    "ShL",
    "SignExt",
    "SimplificationAvoidanceAnnotation",
    "Solver",
    "SolverCacheless",
    "SolverComposite",
    "SolverConcrete",
    "SolverHybrid",
    "SolverReplacement",
    "SolverVSA",
    "SolverZ3",
    "StrConcat",
    "StrContains",
    "StrEq",
    "StrIndexOf",
    "StrIsDigit",
    "StrLen",
    "StrNeq",
    "StrPrefixOf",
    "StrReplace",
    "StrSubstr",
    "StrSuffixOf",
    "StrToInt",
    "StridedIntervalAnnotation",
    "String",
    "StringS",
    "StringV",
    "Sub",
    "UDiv",
    "UMod",
    "UninitializedAnnotation",
    "UnsatError",
    "ZeroExt",
    "annotation",
    "ast",
    "errors",
    "excavate_ite",
    "false",
    "fp",
    "fpAbs",
    "fpAdd",
    "fpDiv",
    "fpEQ",
    "fpFMA",
    "fpFP",
    "fpGEQ",
    "fpGT",
    "fpIsInf",
    "fpIsNaN",
    "fpLEQ",
    "fpLT",
    "fpMax",
    "fpMin",
    "fpMul",
    "fpNeg",
    "fpRoundToIntegral",
    "fpSqrt",
    "fpSub",
    "fpToFP",
    "fpToFPUnsigned",
    "fpToIEEEBV",
    "fpToSBV",
    "fpToUBV",
    "fresh_solver_for_single_eval",
    "get_fresh_solver_for_single_eval",
    "get_linear_simplification",
    "get_packed_batch_eval",
    "intersection",
    "is_false",
    "is_true",
    "ite_cases",
    "ite_dict",
    "linear_simplification",
    "minimize_boolean",
    "packed_batch_eval",
    "replace",
    "reverse_ite_cases",
    "set_fresh_solver_for_single_eval",
    "set_linear_simplification",
    "set_packed_batch_eval",
    "simplify",
    "solver",
    "true",
    "union",
    "vsa",
    "widen",
    "xor",
]
