"""Measure branch feasibility checks after a temporary query times out.

Run with `python -m tests.perf.perf_interrupted_query`. A time limit is
inherently machine dependent. Report whether the first check actually
timed out, and include that check in the total. Only the probe and follow-ups
use the timeout. AMD64 code from GCC 14.2 -Os.
"""

from __future__ import annotations

import gc
from time import perf_counter

import angr
from angr import claripy

# unsigned long polynomial(unsigned long x, unsigned n) {
#     unsigned long v = 1;
#     for (unsigned i = 0; i < n; ++i)
#         v = v * x + i * 7 + 3;
#     return v;
# }
POLYNOMIAL = bytes.fromhex("31d2b80100000039f274106bca07ffc2480fafc7488d440803ebecc3")


def benchmark(
    rounds: int = 16, checks: int = 128, timeout_ms: int = 250, *, control: bool = False
) -> tuple[float, float, float, bool, int]:
    """Return times for setup and execution, the first check and all follow-ups."""
    assert 1 <= rounds < (1 << 24) and 3 < checks < (1 << 40) and timeout_ms > 0
    target = 1
    for i in range(rounds):
        target = (target * 11111035 + i * 7 + 3) & 0xFFFFFFFFFFFFFFFF
    end = 0x2000000
    gc.collect()
    start = perf_counter()
    project = angr.load_shellcode(POLYNOMIAL, arch="AMD64")
    state = project.factory.blank_state()
    x = claripy.BVS("x", 64)
    state.regs.rdi = x
    state.regs.rsi = rounds
    state.stack_push(end)
    state.add_constraints(x >= 3, x < 1 << 40)
    simgr = project.factory.simgr(state)
    while simgr.active:
        simgr.step()
        simgr.move("active", "returned", lambda s: s.addr == end)
    assert not (simgr.errored or simgr.unconstrained or simgr.deadended)
    (out,) = simgr.stashes["returned"]
    value = out.regs.rax

    # Do not let a short probe timeout interrupt execution before the function
    # returns. Give the timed solver the entire path leading to the return.
    solver = claripy.Solver(timeout=timeout_ms)
    solver.add(out.solver.constraints)
    out.register_plugin("solver", angr.state_plugins.SimSolver(solver=solver))
    ready = perf_counter()

    interrupted = False
    try:
        predicate = x == 11111035 if control else value == target
        possible = out.solver.satisfiable(extra_constraints=[predicate])
        assert possible
    except claripy.ClaripySolverInterruptError:
        interrupted = True
    first = perf_counter()

    # A temporary assumption must never constrain a later check. Include
    # both feasible and infeasible branches. Count follow-up interruptions
    # separately so a fast timeout is never mistaken for a correct answer.
    unknown = 0
    for i in range(checks):
        try:
            result = out.solver.satisfiable(extra_constraints=[x == i])
            assert result == (i >= 3)
        except claripy.ClaripySolverInterruptError:
            unknown += 1
    finish = perf_counter()

    known = claripy.simplify(claripy.replace(value, x, claripy.BVV(11111035, 64)))
    assert isinstance(known, claripy.ast.BV)
    assert known.concrete and known.concrete_value == target
    return ready - start, first - ready, finish - first, interrupted, unknown


if __name__ == "__main__":
    for simple in (False, True):
        execution, probe, followup, interrupted, unknown = benchmark(control=simple)
        print(f"control={simple}   first interrupted={interrupted}   later interruptions={unknown}")
        print(
            f"execution {execution:.6f} s   first {probe:.6f} s   "
            f"later {followup:.6f} s   total {execution + probe + followup:.6f} s"
        )
