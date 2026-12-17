"""Explore two integer functions and determine the exact inputs to every return path.

Run with `python -m tests.perf.perf_scalar_bounds`. The functions are compiled
for AMD64 with GCC 14.2 -Os. They only use registers and a concrete search table.
"""

from __future__ import annotations

import gc
from time import perf_counter

import angr
from angr import claripy

# unsigned rank(unsigned x, unsigned n) {
#     unsigned i = 0, cutoff = 1;
#     while (i < n && x >= cutoff) { i++; cutoff += i + 1; }
#     return i;
# }
RANK = bytes.fromhex("ba0100000031c039f0730c39d77208ffc08d540201ebf0c3")

# unsigned lower_bound(const unsigned *keys, unsigned n, unsigned x) {
#     unsigned lo = 0, hi = n;
#     while (lo < hi) {
#         unsigned mid = lo + (hi - lo) / 2;
#         if (keys[mid] < x) lo = mid + 1; else hi = mid;
#     }
#     return lo;
# }
LOWER_BOUND = bytes.fromhex("31c939f1731b89f029c8d1e8448d0408423914877306418d4801ebe64489c6ebe189c8c3")


def benchmark(n: int, *, binary_search: bool = False, transform: bool = False) -> tuple[float, float, float]:
    """Time setup, exploration, and querying all the bounds separately."""
    # The cuts partition every unsigned 32-bit value into n + 1 intervals.
    if binary_search:
        cuts = [(i << 32) // (n + 1) for i in range(1, n + 1)]
    else:
        cuts = [i * (i + 1) // 2 for i in range(1, n + 1)]
    assert n > 0 and cuts[-1] < 2**32
    gc.collect()
    start = perf_counter()
    project = angr.load_shellcode(LOWER_BOUND if binary_search else RANK, arch="AMD64")
    state = project.factory.blank_state()
    key = claripy.BVS("key", 32)
    if transform:
        # XOR permutes the input domain and exercises the general solver.
        key = key ^ 0x12345678
    state.regs.rsi = n
    if binary_search:
        table = 0x100000
        state.memory.store(table, b"".join((k - 1).to_bytes(4, "little") for k in cuts))
        state.regs.rdi = table
        state.regs.rdx = claripy.ZeroExt(32, key)
    else:
        state.regs.rdi = claripy.ZeroExt(32, key)
    end = 0x200000
    state.stack_push(end)
    simgr = project.factory.simgr(state)
    ready = perf_counter()
    while simgr.active:
        simgr.step()
        simgr.move("active", "returned", lambda s: s.addr == end)
    explored = perf_counter()
    results = {s.solver.eval(s.regs.eax): (s.solver.min(key), s.solver.max(key)) for s in simgr.stashes["returned"]}
    finish = perf_counter()

    assert not simgr.errored and not simgr.unconstrained and len(simgr.stashes["returned"]) == n + 1
    limits = [0, *cuts, 2**32]
    assert results == {i: (limits[i], limits[i + 1] - 1) for i in range(n + 1)}
    return ready - start, explored - ready, finish - explored


if __name__ == "__main__":
    for name, size, search, xor in (
        ("rank", 128, False, False),
        ("lower_bound", 127, True, False),
        ("xor", 16, False, True),
    ):
        setup, execute, query = benchmark(size, binary_search=search, transform=xor)
        print(f"{name:12} {size + 1:3d} paths   setup {setup:.6f} s   execute {execute:.6f} s   bounds {query:.6f} s")
