from __future__ import annotations

from angr.ailment.expression import ITE, BinaryOp, BinaryOpKind, Call, Const, Convert, UnaryOp, UnaryOpKind
from angr.utils.ail import is_side_effect_free

from .base import PeepholeOptimizationExprBase

_BSWAPS = {"__builtin_bswap16": 16, "__builtin_bswap32": 32, "__builtin_bswap64": 64}


def _bswap(value: int, bits: int) -> int:
    return int.from_bytes((value & ((1 << bits) - 1)).to_bytes(bits // 8, "little"), "big")


class ConstBswap(PeepholeOptimizationExprBase):
    """
    `__builtin_bswapN(C)` ==> the swapped constant.
    `__builtin_bswapN(c ? A : B)` ==> `c ? bswap(A) : bswap(B)`.
    """

    __slots__ = ()

    NAME = "bswap of a constant"
    expr_classes = (Call,)

    def optimize(self, expr: Call, **kwargs):
        bits = _BSWAPS.get(expr.target) if isinstance(expr.target, str) else None
        if bits is None or expr.bits != bits or not expr.args or len(expr.args) != 1:
            return None
        arg = expr.args[0]
        if arg.bits != bits:
            return None
        if isinstance(arg, Const) and isinstance(arg.value, int):
            return Const(expr.idx, _bswap(arg.value_int, bits), bits, **expr.tags)
        if (
            isinstance(arg, ITE)
            and isinstance(arg.iftrue, Const)
            and isinstance(arg.iffalse, Const)
            and isinstance(arg.iftrue.value, int)
            and isinstance(arg.iffalse.value, int)
        ):
            return ITE(
                expr.idx,
                arg.cond,
                Const(self.manager.next_atom(), _bswap(arg.iftrue.value_int, bits), bits),
                Const(self.manager.next_atom(), _bswap(arg.iffalse.value_int, bits), bits),
                **expr.tags,
            )
        return None


class ConstRotate(PeepholeOptimizationExprBase):
    """
    `C1 rol C2` / `C1 ror C2` ==> the rotated constant. The count is taken modulo the width.
    """

    __slots__ = ()

    NAME = "rotate of constants"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op not in {BinaryOpKind.Rol, BinaryOpKind.Ror}:
            return None
        a, b = expr.operands
        if not (isinstance(a, Const) and isinstance(b, Const)):
            return None
        if not (isinstance(a.value, int) and isinstance(b.value, int)):
            return None
        bits = expr.bits
        mask = (1 << bits) - 1
        n = b.value_int % bits
        if expr.op == BinaryOpKind.Ror:
            n = (bits - n) % bits
        v = a.value_int & mask
        return Const(expr.idx, ((v << n) | (v >> (bits - n))) & mask, bits, **expr.tags)


class ExpCmpNEToCmpNE(PeepholeOptimizationExprBase):
    """
    `ExpCmpNE(a, b)` ==> `a != b`.
    The value of VEX's ExpCmpNE is the value of CmpNE.
    """

    __slots__ = ()

    NAME = "ExpCmpNE => CmpNE"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != BinaryOpKind.ExpCmpNE:
            return None
        return BinaryOp(expr.idx, BinaryOpKind.CmpNE, list(expr.operands), expr.signed, bits=expr.bits, **expr.tags)


class ConstBitwiseNeg(PeepholeOptimizationExprBase):
    """
    `~C` ==> the complemented constant.
    """

    __slots__ = ()

    NAME = "~C => constant"
    expr_classes = (UnaryOp,)

    def optimize(self, expr: UnaryOp, **kwargs):
        if expr.op != UnaryOpKind.BitwiseNeg or not (
            isinstance(expr.operand, Const) and isinstance(expr.operand.value, int)
        ):
            return None
        if expr.operand.bits != expr.bits:
            return None
        return Const(expr.idx, ~expr.operand.value_int & ((1 << expr.bits) - 1), expr.bits, **expr.tags)


class XorAllOnes(PeepholeOptimizationExprBase):
    """
    `x ^ allones` ==> `~x`.
    """

    __slots__ = ()

    NAME = "x ^ allones => ~x"
    expr_classes = (BinaryOp,)

    def optimize(self, expr: BinaryOp, **kwargs):
        if expr.op != BinaryOpKind.Xor or expr.vector_count:
            return None
        for x, c in (expr.operands, expr.operands[::-1]):
            if isinstance(c, Const) and c.value == (1 << expr.bits) - 1 and x.bits == expr.bits:
                if isinstance(x, Const):
                    return None
                return UnaryOp(expr.idx, UnaryOpKind.BitwiseNeg, x, bits=expr.bits, **expr.tags)
        return None


class ConstFlagHelper(PeepholeOptimizationExprBase):
    """
    `__CFADD__(C1, C2)` / `__OFADD__(C1, C2)` / `__OFSUB__(C1, C2)` ==> the value of the flag.
    The flag is computed at the width of the operands.
    """

    __slots__ = ()

    NAME = "flag helper of constants"
    expr_classes = (Call,)

    def optimize(self, expr: Call, **kwargs):
        if expr.target not in {"__CFADD__", "__OFADD__", "__OFSUB__"} or not expr.args or len(expr.args) != 2:
            return None
        a, b = expr.args
        if not (isinstance(a, Const) and isinstance(b, Const)):
            return None
        if not (isinstance(a.value, int) and isinstance(b.value, int)):
            return None
        bits = a.bits
        if bits != b.bits or bits not in {8, 16, 32, 64}:
            return None
        mask = (1 << bits) - 1
        x, y = a.value_int & mask, b.value_int & mask
        if expr.target == "__CFADD__":
            flag = x + y > mask
        else:
            sign = 1 << (bits - 1)
            sx, sy = x - ((x & sign) << 1), y - ((y & sign) << 1)
            r = sx + sy if expr.target == "__OFADD__" else sx - sy
            flag = not -sign <= r < sign
        return Const(expr.idx, int(flag), expr.bits, **expr.tags)


class CarryOfConstAdd(PeepholeOptimizationExprBase):
    """
    `__CFADD__(x, C)` ==> `x >= 2**n - C`, an unsigned comparison at the width n of the operands.
    `__CFADD__(x, 0)` ==> 0.
    """

    __slots__ = ()

    NAME = "carry of adding a constant"
    expr_classes = (Call,)

    def optimize(self, expr: Call, **kwargs):
        if expr.target != "__CFADD__" or not expr.args or len(expr.args) != 2:
            return None
        x, c = expr.args
        if isinstance(x, Const):
            x, c = c, x
        if not (isinstance(c, Const) and isinstance(c.value, int)) or isinstance(x, Const):
            return None
        bits = x.bits
        if bits != c.bits or bits not in {8, 16, 32, 64}:
            return None
        value = c.value_int & ((1 << bits) - 1)
        if value == 0:
            return Const(expr.idx, 0, expr.bits, **expr.tags) if is_side_effect_free(x) else None
        bound = Const(self.manager.next_atom(), (1 << bits) - value, bits, **c.tags)
        cmp = BinaryOp(self.manager.next_atom(), BinaryOpKind.CmpGE, [x, bound], False, bits=1, **expr.tags)
        if expr.bits == 1:
            return cmp
        return Convert(expr.idx, 1, expr.bits, False, cmp, **expr.tags)
