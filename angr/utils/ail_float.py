from __future__ import annotations

from angr.ailment.expression import FLOAT_OPS, BinaryOpKind, UnaryOpKind

# The operators of the operations that carried the `floating_point` flag before floating-point operations became
# separate operators. `CmpF` and `Round` carried the flag, and they are not in `FLOAT_OPS`.
FLOAT_FLAGGED_OPS: frozenset[UnaryOpKind | BinaryOpKind] = FLOAT_OPS | {BinaryOpKind.CmpF, BinaryOpKind.Round}
