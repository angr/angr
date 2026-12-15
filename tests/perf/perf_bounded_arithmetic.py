"""Test all 16 branch choices after a bounded integer recurrence.

Run with `python -m tests.perf.perf_bounded_arithmetic`. The AMD64 loop is
compiled by GCC 14.2 -Os. Each call uses a fresh project and state.
"""

from __future__ import annotations

import gc
from time import perf_counter

import angr
from angr import claripy

# unsigned long recurrence(unsigned long x, unsigned n) {
#     unsigned long v = x;
#     for (unsigned i = 0; i < n; ++i)
#         v = v * x + 3;
#     return v;
# }
RECURRENCE = bytes.fromhex("4889f831d239f2740c480fafc7ffc24883c003ebf0c3")


def _reference(seed: int, rounds: int) -> int:
    value = seed
    for _ in range(rounds):
        value = (value * seed + 3) & 0xFFFFFFFFFFFFFFFF
    return value


def benchmark(kind: str, rounds: int) -> tuple[float, float, float]:
    """Time setup, execution and 16 temporary branch predicates."""
    assert kind in ("low", "digit", "wide", "short") and rounds > 0
    limit = {"wide": 258, "short": 17}.get(kind, 256)
    shift = 0 if kind == "low" else 4
    end = 0x2000000
    gc.collect()
    start = perf_counter()
    project = angr.load_shellcode(RECURRENCE, arch="AMD64")
    state = project.factory.blank_state()
    x = claripy.BVS("input", 64)
    state.regs.rdi = x
    state.regs.rsi = rounds
    state.add_constraints(x > 0, x < limit)
    state.stack_push(end)
    simgr = project.factory.simgr(state)
    ready = perf_counter()
    while simgr.active:
        simgr.step()
        simgr.move("active", "returned", lambda s: s.addr == end)
    (out,) = simgr.stashes["returned"]
    value = out.regs.rax
    assert isinstance(value, claripy.ast.BV)
    digit = value[shift + 3 : shift]
    executed = perf_counter()
    reachable = {i for i in range(16) if out.solver.satisfiable(extra_constraints=[digit == i])}
    finish = perf_counter()

    assert not (simgr.errored or simgr.unconstrained or simgr.deadended)
    assert reachable == {(_reference(seed, rounds) >> shift) & 15 for seed in range(1, limit)}
    assert len(out.solver.constraints) == 2
    return ready - start, executed - ready, finish - executed


if __name__ == "__main__":
    for case, count in (("digit", 5), ("low", 5), ("short", 5), ("wide", 2)):
        setup, execute, query = benchmark(case, count)
        print(f"{case:8} {count:3d}   setup {setup:.6f} s   execute {execute:.6f} s   query {query:.6f} s")
