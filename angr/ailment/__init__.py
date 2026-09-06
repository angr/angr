from __future__ import annotations

import logging

import pyvex

from angr.engines.pcode.lifter import IRSB as PCodeIRSB
from angr.rustylib.ailment import INVALID_ADDR, BinaryOpKind, ExpressionKind, UnaryOpKind, VEXIRSBConverter

from . import expression, statement
from .block import Block
from .block_walker import AILBlockRewriter, AILBlockViewer, AILBlockWalker
from .converter_common import Converter
from .converter_pcode import PCodeIRSBConverter
from .expression import BinaryOp, Const, Expression, IRegister, Register, Tmp, UnaryOp
from .manager import Manager
from .statement import Assignment, NoOp, Statement

log = logging.getLogger(__name__)

# REALLY BAD
Expr = expression
Stmt = statement

type Address = tuple[int, int]


class IRSBConverter(Converter):
    @staticmethod
    def convert(irsb, manager):  # pylint:disable=arguments-differ
        """
        Convert the given IRSB to an AIL block

        :param irsb:    The IRSB to convert
        :param manager: The manager to use
        :return:        Returns the converted block
        """

        if isinstance(irsb, PCodeIRSB):
            return PCodeIRSBConverter.convert(irsb, manager)
        if isinstance(irsb, pyvex.IRSB):
            return VEXIRSBConverter.convert(irsb, manager)
        raise ValueError(f"No converter available for {type(irsb)}")


__all__ = [
    "INVALID_ADDR",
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
    "expression",
    "statement",
]
