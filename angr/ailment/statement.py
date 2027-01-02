"""AIL Statement classes.

Mirror of ``angr.ailment.expression``: the per-variant classes are Rust subclasses of ``rustylib.ailment.Statement``.
"""

# pylint:disable=import-error,no-name-in-module
from __future__ import annotations

from angr.rustylib.ailment import (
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

__all__ = [
    "CAS",
    "Assignment",
    "ConditionalJump",
    "DirtyStatement",
    "IncompleteSwitchCaseHeadStatement",
    "Jump",
    "Label",
    "NoOp",
    "Return",
    "SideEffectStatement",
    "Statement",
    "Store",
    "WeakAssignment",
]
