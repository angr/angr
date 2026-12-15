"""Exercise incremental constraint insertion and repeated queries on a default angr state.

Run with `python -m tests.perf.perf_solver_incremental` after building the native extension.
Each byte depends on its predecessor so the composite solver keeps them together.
The first evaluation obtains a model. Subsequent queries can all reuse that model.
"""

from __future__ import annotations

from time import perf_counter

import angr
from angr import claripy


def benchmark(size: int) -> tuple[float, float, float, float]:
    state = angr.load_shellcode(b"\x90", arch="AMD64").factory.blank_state()
    symbols = [claripy.BVS("byte", 8) for _ in range(size)]
    constraints = [symbols[0] == 0]
    constraints.extend(symbols[i] == symbols[i - 1] + 1 for i in range(1, size))
    expected = [i % 256 for i in range(size)]
    extra = [symbol != (i + 1) % 256 for i, symbol in enumerate(symbols)]

    start = perf_counter()
    for constraint in constraints:
        state.add_constraints(constraint)
    added = perf_counter()
    last = state.solver.eval(symbols[-1])
    solved = perf_counter()
    values = [state.solver.eval(symbol) for symbol in symbols]
    evaluated = perf_counter()
    feasible = [state.solver.satisfiable(extra_constraints=(c,)) for c in extra]
    checked = perf_counter()

    assert len(state.solver.constraints) == size
    assert last == expected[-1] and values == expected and all(feasible)
    assert not state.solver.satisfiable(extra_constraints=(symbols[-1] != last,))
    return added - start, solved - added, evaluated - solved, checked - evaluated


if __name__ == "__main__":
    for n in (128, 1024, 4096):
        add, first, evaluate, check = benchmark(n)
        print(
            f"{n:4d} constraints   add {add:.6f} s   first solve {first:.6f} s   eval {evaluate:.6f} s   sat {check:.6f} s"
        )
