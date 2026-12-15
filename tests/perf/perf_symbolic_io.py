"""Read symbolic stdin through GNU cat and angr's libc fgets model.

Run with `python -m tests.perf.perf_symbolic_io` after building the native extension.
The first timer includes project loading, symbolic input construction, execution of
safe_read, loading the buffer and splitting it into bytes. The second measures
independent single-byte memory reads from the same state. The fgets timer includes
setting up one symbolic packet and running the procedure. Byte and constraint checks follow the timers.
"""

from __future__ import annotations

from pathlib import Path
from time import perf_counter

from cle.backends.externs.simdata.io_file import io_file_data_for_arch

import angr
from angr import claripy
from tests.common import bin_location

BUFFER = 0x10000000


def benchmark(size: int) -> tuple[float, float]:
    start = perf_counter()
    binary = Path(bin_location) / "tests" / "x86_64" / "cat_gcc17.0.0_O2"
    project = angr.Project(str(binary), auto_load_libs=False)
    symbols = [claripy.BVS("input", 8) for _ in range(size)]
    stdin = angr.SimFileStream(name="stdin", content=claripy.Concat(*symbols), has_end=True)
    symbol = project.loader.find_symbol("safe_read")
    assert symbol is not None and not project.is_hooked(symbol.rebased_addr)
    initial = project.factory.call_state(
        symbol.rebased_addr,
        0,
        BUFFER,
        size,
        prototype="long safe_read(int, void *, unsigned long)",
        stdin=stdin,
        add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS},
    )
    simgr = project.factory.simgr(initial)
    simgr.explore(find=project.simos.return_deadend, n=100)
    assert not simgr.errored and len(simgr.found) == 1
    state = simgr.one_found
    assert state.solver.eval_one(state.regs.rax) == size
    pieces = state.memory.load(BUFFER, size).chop(8)
    elapsed = perf_counter() - start
    assert all(a is b for a, b in zip(pieces, symbols, strict=True))

    start = perf_counter()
    individual = [state.memory.load(BUFFER + i, 1) for i in range(size)]
    reads = perf_counter() - start
    assert all(a is b for a, b in zip(individual, symbols, strict=True))
    return elapsed, reads


def benchmark_fgets(size: int) -> float:
    start = perf_counter()
    project = angr.load_shellcode(b"\x90", arch="AMD64")
    symbols = [claripy.BVS("input", 8) for _ in range(size)]
    data = claripy.Concat(*symbols)
    stdin = angr.SimPacketsStream(name="stdin", content=[data])
    state = project.factory.blank_state(stdin=stdin)
    file_ptr = 0x2000
    state.mem[file_ptr + io_file_data_for_arch(state.arch)["fd"]].int = 0
    result = angr.SIM_PROCEDURES["libc"]["fgets"]().execute(
        state, arguments=[BUFFER, claripy.BVV(size + 1, state.arch.sizeof["int"]), file_ptr]
    )
    elapsed = perf_counter() - start

    assert state.solver.eval(result.ret_expr) == size
    assert state.memory.load(BUFFER, size).identical(data)
    assert state.solver.eval(state.memory.load(BUFFER + size, 1)) == 0
    # With a full packet only the last byte is allowed to be a newline.
    constraints = state.solver.constraints
    assert len(constraints) == size - 1
    assert {c.hash() for c in constraints} == {(b != b"\n").hash() for b in symbols[:-1]}
    return elapsed


if __name__ == "__main__":
    for n in (4096, 8192, 16384):
        total, loads = benchmark(n)
        line = benchmark_fgets(n)
        print(f"{n:5d} bytes   safe_read and chop {total:.6f} s   individual loads {loads:.6f} s   fgets {line:.6f} s")
