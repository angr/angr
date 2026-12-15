"""Run symbolic input through a normal engine step and benchmark state copies.

Run with `python -m tests.perf.perf_state_branch`. The input test times
project setup, a full packet read using fgets and the first basic block, with
default feasibility checks. The input model test also retrieves a complete
concrete input for each possible successor. The copy tests start with a
prepared parent and optionally add one constraint per child.
"""

from __future__ import annotations

import gc
from time import perf_counter

from cle.backends.externs.simdata.io_file import io_file_data_for_arch

import angr
from angr import claripy


def benchmark_input(size: int, *, independent: bool = True) -> tuple[float, float]:
    total, step, _ = _run_input(size, independent=independent, branch=False, evaluate=False)
    return total, step


def benchmark_input_models(size: int, *, independent: bool, branch: bool) -> tuple[float, float, float]:
    """Return the total time, time stepping and time retrieving the input models."""
    return _run_input(size, independent=independent, branch=branch, evaluate=True)


def _run_input(size: int, *, independent: bool, branch: bool, evaluate: bool) -> tuple[float, float, float]:
    gc.collect()
    start = perf_counter()
    # Either compare the first byte to 'A' and jump if different, or load it into AL and jump.
    code = b"\x80\x3f\x41\x75\x01\x90\x90" if branch else b"\x8a\x07\xeb\x00\x90"
    project = angr.load_shellcode(code, arch="AMD64")
    symbols = [claripy.BVS("input", 8) for _ in range(size)] if independent else None
    data = claripy.Concat(*symbols) if symbols is not None else claripy.BVS("input", size * 8)
    stdin = angr.SimPacketsStream(name="stdin", content=[data])
    state = project.factory.blank_state(stdin=stdin)
    buffer, file_ptr = 0x100000, 0x2000
    state.regs.rdi = buffer
    state.regs.rax = 0
    state.mem[file_ptr + io_file_data_for_arch(state.arch)["fd"]].int = 0
    result = angr.SIM_PROCEDURES["libc"]["fgets"]().execute(
        state, arguments=[buffer, claripy.BVV(size + 1, 32), file_ptr]
    )
    ready = perf_counter()
    simgr = project.factory.simgr(state)
    simgr.step()
    stepped = perf_counter()
    models = [(out.addr, out.solver.eval(data, cast_to=bytes)) for out in simgr.active] if evaluate else []
    stop = perf_counter() if evaluate else stepped

    assert not simgr.errored and len(simgr.active) == (2 if branch else 1)
    assert {out.addr for out in simgr.active} == ({5, 6} if branch else {4})
    if symbols is None:
        symbols = data.chop(8)
    expected = {(b != 10).hash() for b in symbols[:-1]}
    for out in simgr.active:
        assert out.solver.eval(result.ret_expr) == size
        assert out.memory.load(buffer, size).identical(data)
        assert out.solver.eval(out.memory.load(buffer + size, 1)) == 0
        if branch:
            condition = symbols[0] == 65 if out.addr == 5 else symbols[0] != 65
            assert {c.hash() for c in out.solver.constraints} == expected | {condition.hash()}
        else:
            assert out.regs.al.identical(symbols[0])
            assert {c.hash() for c in out.solver.constraints} == expected
    for addr, model in models:
        assert len(model) == size and b"\n" not in model[:-1]
        if branch:
            assert (model[0] == 65) == (addr == 5)
    if not evaluate:
        assert not simgr.one_active.solver.satisfiable(extra_constraints=[symbols[0] == 10])
        assert simgr.one_active.solver.satisfiable(extra_constraints=[symbols[0] == 1])
    return stop - start, stepped - ready, stop - stepped


def benchmark(size: int, count: int = 256) -> tuple[float, float]:
    project = angr.load_shellcode(b"\x90", arch="AMD64")
    symbols = [claripy.BVS("input", 8) for _ in range(size)]
    data = claripy.Concat(*symbols)
    state = project.factory.blank_state(stdin=angr.SimFileStream(name="stdin", content=data, has_end=True))
    state.add_constraints(*(b != 0 for b in symbols))
    checks = [symbols[i % size] == i % 255 + 1 for i in range(count)]

    copy = branch = state
    gc.collect()
    start = perf_counter()
    for _ in checks:
        copy = state.copy()
    copied = perf_counter()
    for check in checks:
        branch = state.copy()
        branch.add_constraints(check)
    constrained = perf_counter()

    assert len(state.solver.constraints) == len(copy.solver.constraints) == size
    assert len(branch.solver.constraints) == size + 1
    assert branch.solver.eval(symbols[(count - 1) % size]) == (count - 1) % 255 + 1
    return copied - start, constrained - copied


if __name__ == "__main__":
    for n in (16, 1024):
        total, step = benchmark_input(n)
        print(f"{n:5} bytes   fgets and step {total:.6f} s   step alone {step:.6f} s")
    total, step = benchmark_input(1024, independent=False)
    print(f" 1024 bytes   one wide symbol {total:.6f} s   step alone {step:.6f} s")
    for separate in (False, True):
        total, step, models = benchmark_input_models(1024, independent=separate, branch=True)
        kind = "separate symbols" if separate else "one wide symbol"
        print(f" 1024 bytes   {kind}   branch and two inputs {total:.6f} s   step {step:.6f} s   eval {models:.6f} s")
    for n in (16, 1024, 4096):
        elapsed, with_constraint = benchmark(n)
        print(f"{n:5} bytes   256 copies {elapsed:.6f} s   256 copies with a constraint {with_constraint:.6f} s")
