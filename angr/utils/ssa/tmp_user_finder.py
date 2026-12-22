from __future__ import annotations

from angr.ailment import AILBlockViewer
from angr.ailment.block import Block
from angr.ailment.expression import Tmp
from angr.ailment.statement import Statement


class TmpUserFinder(AILBlockViewer):
    """
    Find out whether a statement reads a given Tmp.
    """

    def __init__(self, tmp_idx: int):
        super().__init__()
        self.tmp_idx = tmp_idx
        self.found = False

    def _handle_Tmp(self, expr_idx: int, expr: Tmp, stmt_idx: int, stmt: Statement | None, block: Block | None):
        if expr.tmp_idx == self.tmp_idx:
            self.found = True
