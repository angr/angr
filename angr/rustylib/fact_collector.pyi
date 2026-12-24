from collections.abc import Callable
from typing import Any

from archinfo import Arch

from .function_graph import FunctionGraph

type Fact = tuple[int, int, int] | None

class FactCollectorConfig:
    """
    The properties of an architecture and its default calling convention that `FactCollectorCore` reads.
    """

    def __init__(
        self,
        arch: Arch,
        *,
        vex_engine: bool,
        opt_level: int,
        strict_block_end: bool,
        fp_arg_reg_offsets: list[int],
        default_cc_clobbers: list[tuple[int, int]] | None,
        caller_saved_offsets: list[int],
        retreg_offset: int | None,
        fp_retreg_offset: int | None,
        overflow_retreg_offset: int | None,
        first_arg_offset: int | None,
        canary_tls: tuple[int, int] | None,
    ) -> None:
        """
        :arg arch: The architecture of the project.
        :arg vex_engine: True if the default engine of the project lifts blocks with libVEX.
        :arg default_cc_clobbers: Spans of the registers that a call with the default calling convention clobbers.
            None if the default calling convention is unknown.
        :arg retreg_offset: Offset of the return register. None to skip the return value analysis.
        :arg canary_tls: The TLS register offset and the offset of the stack canary in TLS.
        """

class FactCollectorCore:
    """
    Collect facts of one function. `FactCollector` is the Python wrapper of this class. We can move more logic from
    `FactCollector` to the Rust side in the future.
    """

    def __init__(
        self,
        graph: FunctionGraph,
        config: FactCollectorConfig,
        callee_query: Callable[[int, int], Any],
        get_backer: Callable[[int], tuple[int, bytes | bytearray] | None],
        py_lift: Callable[[int, int, bool], Any],
        *,
        max_depth: int,
        track_arg_uses: bool,
        track_arg_passthru: bool,
        bp_as_gpr: bool,
        direct_lift: bool,
        vm_deobfuscation: bool = False,
        is_hooked: Callable[[int], bool] | None = None,
        vex_provider: Callable[[int], Any] | None = None,
        foreign_nodes: dict[int, tuple[bool, int]] | None = None,
    ) -> None:
        """
        :arg graph: The graph of the function.
        :arg callee_query: A callable that takes a function address and a query ID.
        :arg get_backer: A callable that returns the start address and the buffer of the memory backer at an address.
        :arg py_lift: A callable that lifts a block with pyvex.
        :arg direct_lift: True if we can lift blocks directly from the loader memory.
        :arg vm_deobfuscation: True if the function is a devirtualized VM body. We skip its hooked nodes and its nodes
            without a body.
        :arg is_hooked: A callable that tells if an address is hooked.
        :arg vex_provider: A callable that returns the IRSB that the project supplies for an address, or None. We lift
            such a block with `py_lift`.
        :arg foreign_nodes: A dict of node IDs -> (is a CFGNode, size) of the nodes whose Python objects are not
            CodeNodes.
        """

    def run(self) -> None:
        """
        Traverse the function and analyze its endpoints.
        """

    def restored_regs(self) -> list[int]:
        """
        The callee-saved registers that the function restores before its endpoints.
        """

    def callee_saved_regs(self) -> tuple[list[int], list[int], list[int]]:
        """
        :returns: The callee-saved registers, the stack offsets where the function saves them, and the registers that
            the function only pushes.
        """

    def reg_defined_at_all_rets(self, reg_offset: int) -> bool:
        """
        :returns: True if every path from the entry to every return site fully writes the register. False otherwise.
        """

    def ret_pops(self, graph: FunctionGraph, skip: list[int] = ...) -> tuple[list[int], list[tuple[int, int]]]:
        """
        :arg skip: The endpoints to ignore.
        :returns: The numbers of bytes that the ret instructions of a function pop after the return address, and the
            (address, size) of the ret instructions that we cannot analyze.
        """

    @property
    def retval_sizes(self) -> tuple[int | None, int | None, int]:
        """
        The maximum size of the writes to the return register at endpoints, the maximum size of the return values of
        callees, and the maximum size of the writes to the overflow return register.
        """

    @property
    def retval_incidental(self) -> bool: ...
    @property
    def retval_after_void_call(self) -> bool:
        """
        Whether a path to a return ends in a call to a known void callee and does not write the return register after
        it, and no path to a return ends in a call to another callee.
        """
    @property
    def callsites(self) -> list[tuple[int, int, list[Fact]]]:
        """
        A list of (call site, callee address, argument values).
        """

    @property
    def pushed_arg_callsites(self) -> list[tuple[int, int, list[Fact]]]:
        """
        A list of (call site, callee address, values on the outgoing stack).
        """

    @property
    def tail_calls(self) -> list[tuple[int, int]]:
        """
        A list of (stack pointer offset at the jump, target address) of tail calls.
        """

    @property
    def ret_values(self) -> list[Fact]:
        """
        The value of the return register at each return site.
        """

    @property
    def pointer_arg_derefs(self) -> tuple[dict[Fact, int], dict[Fact, int]]:
        """
        A dict of pointer arguments -> dereference kinds, and a dict of pointer arguments -> the widest access in bytes.
        """

    @property
    def reg_reads(self) -> list[tuple[int, int]]:
        """
        The distinct (register offset, size) of register reads in all end states.
        """

    @property
    def reg_lane_reads(self) -> dict[int, int]:
        """
        A dict of register offsets -> the widest scalar lane read in bytes.
        """

    @property
    def stack_reads(self) -> list[tuple[int, int, bool]]:
        """
        The first (stack offset, size, is floating-point) of each stack read offset in all end states.
        """
