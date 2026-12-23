from collections.abc import Callable

from .cfg_graph import CfgGraph

def normalize_cfg_graph(
    graph: CfgGraph,
    detach: Callable[[int], None],
    is_arm: bool,
    ends_with_delay_slot: Callable[[int, int], bool] | None,
) -> tuple[list[int], list[tuple[int, list[int]]], list[tuple[int, int, int]]]:
    """
    CFGBase.normalize() on a CfgGraph. detach(id) is called before a record is removed or overwritten.
    ends_with_delay_slot(addr, size) is None when the architecture does not have delay slots. The block
    IDs are updated in the graph. Returns the updates of the side tables, in order: addresses to drop from
    _block_addrs_with_return, (smallest node address, other node addresses) of every split group, and warnings
    (kind, addr_a, addr_b).
    """
