from archinfo import Arch

class X87BlockTracker:
    """
    Tracks `ftop` through blocks that it lifts from the loader memory.
    """

    def __init__(
        self,
        arch: Arch,
        *,
        ftop_offset: int,
        ftop_size: int,
        array_bases: list[int],
        opt_level: int,
        strict_block_end: bool,
    ) -> None: ...
    def track(
        self, addr: int, size: int, data: bytes | bytearray, data_addr: int, ftop: int | None
    ) -> tuple[str, int | None, int] | None:
        """
        Lift the block at `addr` and track `ftop` through its statements.

        :param data:        The memory backer that holds the block.
        :param data_addr:   The address of the first byte of `data`.
        :param ftop:        `ftop` at the beginning of the block. None if it is unknown.
        :return:            The jumpkind of the block, `ftop` at the end of the block, and the number of x87 slots of
                            the caller that the block reads. None if the lifted block may differ from the block that
                            pyvex lifts.
        """
