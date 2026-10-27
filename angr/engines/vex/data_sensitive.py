from __future__ import annotations

import pyvex


class DataSensitiveRdTmp(pyvex.expr.RdTmp):
    """
    An RdTmp that records the block where it is read, so that data-sensitive analyses can tell apart temporaries
    with the same index in different blocks.
    DataSensitiveRdTmp has its own tag, so engines dispatch it separately from RdTmp.
    """

    __slots__ = ("block_id",)

    tag = "Iex_DataSensitiveRdTmp"
    tag_int = pyvex.expr.tag_count

    def __init__(self, tmp, block_id):
        super().__init__(tmp)
        self.block_id = block_id


# We register the class so that `IRExpr._to_c` can find it. libVEX has no such tag.
pyvex.expr.tag_to_expr_mapping[DataSensitiveRdTmp.tag] = DataSensitiveRdTmp


class DataSensitiveU64(pyvex.const.U64):
    def __init__(self, value, block_id):
        super().__init__(value)
        self.block_id = block_id


class DataSensitiveU32(pyvex.const.U32):
    def __init__(self, value, block_id):
        super().__init__(value)
        self.block_id = block_id
