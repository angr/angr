"""Test candidate return values of an integer computation.

Run with `python -m tests.perf.perf_solver_solution`. The solver answers
successive possibility checks against the same path constraints.
"""

from __future__ import annotations

import gc
from time import perf_counter

import angr
from angr import claripy

# AMD64, GCC 14.2 -Os
# unsigned bucket(unsigned x) { return (x * 37U ^ (x >> 2)) & 255U; }
BUCKET = bytes.fromhex("6bc725c1ef0231f80fb6c0c3")


def benchmark(count: int = 256) -> tuple[float, float]:
    """Return the time through execution and the time querying candidate values."""
    gc.collect()
    start = perf_counter()
    project = angr.load_shellcode(BUCKET, arch="AMD64")
    state = project.factory.blank_state()
    x = claripy.BVS("x", 32)
    state.regs.rdi = claripy.ZeroExt(32, x)
    state.stack_push(0x100000)
    state.add_constraints(x < 96)
    simgr = project.factory.simgr(state)
    simgr.step()
    out = simgr.one_active
    result = out.regs.eax
    ready = perf_counter()
    possible = {i for i in range(count) if out.solver.solution(result, i)}
    finish = perf_counter()

    assert not simgr.errored and len(simgr.active) == 1 and out.addr == 0x100000
    expected = {(v * 37 ^ (v >> 2)) & 255 for v in range(96)}
    assert possible == expected.intersection(range(count))
    assert len(out.solver.constraints) == 1 and out.solver.satisfiable()
    return ready - start, finish - ready


if __name__ == "__main__":
    for n in (1, 16, 256):
        execute, query = benchmark(n)
        print(f"{n:3d} candidates   setup and execute {execute:.6f} s   solution checks {query:.6f} s")
