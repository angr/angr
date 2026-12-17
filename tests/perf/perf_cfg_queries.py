"""Look up instructions and edited regions in a recovered libc CFG.

Run with `python -m tests.perf.perf_cfg_queries`. CFG recovery, selection of
addresses and reference calculations are outside the timers.
"""

from __future__ import annotations

import gc
import random
from pathlib import Path
from time import perf_counter

import angr
from angr.knowledge_plugins.cfg.cfg_model import CFGModel
from tests.common import bin_location


def benchmark(model: CFGModel) -> dict[str, float]:
    keys = model.graph._graph.node_keys()
    starts = {a for a, _ in keys}
    # Use genuine interior addresses, skipping any exact starts of other blocks.
    candidates = [a + 1 for a, n in keys if n > 1 and a + 1 not in starts]
    addresses = random.Random(532219).sample(candidates, 2048)
    gc.collect()
    start = perf_counter()
    exact = [model.get_any_node(a - 1) for a in addresses]
    direct = perf_counter()
    interior = [model.get_any_node(a, anyaddr=True) for a in addresses]
    single = perf_counter()
    overlapping = [model.get_all_nodes(a, anyaddr=True) for a in addresses[:8]]
    multiple = perf_counter()
    regions = [model.get_all_nodes_intersecting_region(a, 16) for a in addresses[:64]]
    end = perf_counter()

    for a, node, other in zip(addresses, exact, interior, strict=True):
        assert node is not None and node.addr == a - 1
        assert other is not None and other.addr <= a < other.addr + other.size
    for a, nodes in zip(addresses[:8], overlapping, strict=True):
        assert [(n.addr, n.size) for n in nodes] == [(b, n) for b, n in keys if b <= a < b + n]
    for a, matches in zip(addresses[:64], regions, strict=True):
        assert {(n.addr, n.size) for n in matches} == {(b, n) for b, n in keys if b < a + 16 and a < b + n}
    return {
        "exact_2048": direct - start,
        "interior_2048": single - direct,
        "overlaps_8": multiple - single,
        "regions_64": end - multiple,
    }


if __name__ == "__main__":
    binary = Path(bin_location) / "tests" / "x86_64" / "libc.so.6"
    project = angr.Project(str(binary), auto_load_libs=False)
    cfg = project.analyses.CFGFast()
    for name, elapsed in benchmark(cfg.model).items():
        print(f"{name:20} {elapsed:.6f} s")
