from __future__ import annotations

import logging

from angr.rustylib.ailment import BinaryOpKind, ExpressionKind, UnaryOpKind

from . import expression, statement
from .block import Block
from .block_walker import AILBlockRewriter, AILBlockViewer, AILBlockWalker
from .converter_common import Converter
from .expression import BinaryOp, Const, Expression, IRegister, Register, Tmp, UnaryOp
from .manager import Manager
from .statement import Assignment, NoOp, Statement

log = logging.getLogger(__name__)

# REALLY BAD
Expr = expression
Stmt = statement

available_converters: set[str] = set()

type Address = tuple[int, int]

try:
    import pyvex

    from .converter_vex import VEXIRSBConverter

    available_converters.add("vex")
except ImportError:
    log.debug("Could not import VEXIRSBConverter", exc_info=True)
    VEXIRSBConverter = None

try:
    from angr.engines import pcode

    from .converter_pcode import PCodeIRSBConverter

    available_converters.add("pcode")
except ImportError:
    log.debug("Could not import PCodeIRSBConverter", exc_info=True)
    PCodeIRSBConverter = None


class IRSBConverter(Converter):
    @staticmethod
    def convert(irsb, manager):  # pylint:disable=arguments-differ
        """
        Convert the given IRSB to an AIL block

        :param irsb:    The IRSB to convert
        :param manager: The manager to use
        :return:        Returns the converted block
        """

        if "pcode" in available_converters and isinstance(irsb, pcode.lifter.IRSB):
            return PCodeIRSBConverter.convert(irsb, manager)
        if "vex" in available_converters and isinstance(irsb, pyvex.IRSB):
            return VEXIRSBConverter.convert(irsb, manager)
        raise ValueError(f"No converter available for {type(irsb)}")


__all__ = [
    "AILBlockRewriter",
    "AILBlockViewer",
    "AILBlockWalker",
    "Assignment",
    "BinaryOp",
    "BinaryOpKind",
    "Block",
    "Const",
    "Expr",
    "Expression",
    "ExpressionKind",
    "IRSBConverter",
    "IRegister",
    "Manager",
    "NoOp",
    "PCodeIRSBConverter",
    "Register",
    "Statement",
    "Stmt",
    "Tmp",
    "UnaryOp",
    "UnaryOpKind",
    "VEXIRSBConverter",
    "available_converters",
    "expression",
    "statement",
]
