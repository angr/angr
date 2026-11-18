from __future__ import annotations

from angr.ailment.expression import BinaryOp, Convert

from .base import PeepholeOptimizationExprBase
from .division_proof import prove_division
from .known_bits import block_defs_resolver, known_bits


class OptimizedDivisionSimplifier(PeepholeOptimizationExprBase):
    """
    Restore a division by a constant that a compiler lowered to a multiplication by a magic number, shifts and, for a
    signed division, a sign correction.
    Examples are `(x * M) >> s`, the add-back form and `hi(x * M) >> s - (x >> 31)`.
    We only replace the sequence when `division_proof` proves that the sequence is the division on the whole range of
    the dividend.
    """

    __slots__ = ()

    NAME = "Simplify optimized division expressions, e.g., (N * a) >> M => a / N1"
    expr_classes = (Convert, BinaryOp)

    def optimize(  # pylint:disable=unused-argument
        self, expr: Convert | BinaryOp, stmt_idx: int | None = None, block=None, block_defs=None, **kwargs
    ):
        known_zeros = None
        if block_defs is not None:
            resolver = block_defs_resolver(block_defs)
            tmps = block_defs.tmps

            def known_zeros(x):
                return known_bits(x, resolver, tmps=tmps)[0]

        return prove_division(expr, self.manager, known_zeros)
