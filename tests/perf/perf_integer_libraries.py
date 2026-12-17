"""Explore integer functions in the x86-64 libraries from angr/binaries.

Run with `python -m tests.perf.perf_integer_libraries`. The timer covers loading
the library, executing its machine code, and querying the returned states.
"""

from __future__ import annotations

import gc
from pathlib import Path
from time import perf_counter

import angr
from angr import claripy

FIXTURES = Path(angr.__file__).resolve().parents[2] / "binaries" / "tests" / "x86_64"

# GCC 14.2 -Os, AMD64
# int compare(const void *a, const void *b) {
#     unsigned x = *(const unsigned *)a, y = *(const unsigned *)b;
#     if (x < y) return -1;
#     if (x > y) return 1;
#     return 0;
# }
COMPARE = bytes.fromhex("8b178b0e83c8ff39ca720731c039d10f92c0c3")


def benchmark(name: str, n: int) -> tuple[float, float, float]:
    """Search n distinct keys or test return values with n symbolic input bits."""
    assert name in ("bsearch", "ffsll", "__popcountdi2") and 0 < n < 64
    library = "libgcc_s.so.1" if name == "__popcountdi2" else "libc.so.6"
    end, compare, table, key = 0x2000000, 0x2100000, 0x2200000, 0x2300000
    keys = [(i << 32) // (n + 1) for i in range(1, n + 1)]

    gc.collect()
    start = perf_counter()
    project = angr.Project(str(FIXTURES / library), auto_load_libs=False, use_sim_procedures=False)
    symbol = project.loader.main_object.get_symbol(name)
    assert symbol is not None and not project.is_hooked(symbol.rebased_addr)
    state = project.factory.blank_state(addr=symbol.rebased_addr)
    state.stack_push(end)
    x = claripy.BVS("x", 32 if name == "bsearch" else 64)
    if name == "bsearch":
        project.loader.memory.add_backer(compare, COMPARE)
        state.memory.store(table, b"".join(k.to_bytes(4, "little") for k in keys))
        state.memory.store(key, x, endness=project.arch.memory_endness)
        state.regs.rdi = key
        state.regs.rsi = table
        state.regs.rdx = n
        state.regs.rcx = 4
        state.regs.r8 = compare
        # The implementation saves and restores these callee-saved registers.
        for register in ("rbx", "rbp", "r12", "r13", "r14", "r15"):
            setattr(state.regs, register, 0)
    else:
        state.regs.rdi = x
        state.add_constraints(x < 1 << n)

    simgr = project.factory.simgr(state)
    ready = perf_counter()
    while simgr.active:
        simgr.step()
        simgr.move("active", "returned", lambda s: s.addr == end)
    explored = perf_counter()
    returned = simgr.stashes["returned"]
    if name == "bsearch":
        results = [(s.solver.min(x), s.solver.max(x), s.solver.eval(s.regs.rax)) for s in returned]
        finish = perf_counter()

        # One exact-match path per key and one miss path per gap, including
        # the gaps below the smallest key and above the largest key.
        expected = []
        low = 0
        for i, value in enumerate(keys):
            expected.extend([(low, value - 1, 0), (value, value, table + 4 * i)])
            low = value + 1
        expected.append((low, 2**32 - 1, 0))
        assert sorted(results) == expected
    else:
        (out,) = returned
        expr = out.regs.eax
        possible = {i for i in range(66) if out.solver.solution(expr, i)}
        finish = perf_counter()
        # Both functions range from zero to n, inclusive.
        assert possible == set(range(n + 1))
    assert not simgr.errored and not simgr.unconstrained and not simgr.deadended
    return ready - start, explored - ready, finish - explored


if __name__ == "__main__":
    for function, size in (("bsearch", 31), ("ffsll", 48), ("__popcountdi2", 16)):
        setup, execute, query = benchmark(function, size)
        print(f"{function:14} {size:3d}   setup {setup:.6f} s   execute {execute:.6f} s   queries {query:.6f} s")
