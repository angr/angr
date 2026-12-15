"""Run with python -m tests.perf.perf_string_buffers. Timings exclude project creation."""

from __future__ import annotations

from statistics import median
from time import perf_counter

from angr import claripy
from angr.calling_conventions import PointerWrapper
from angr.sim_type import parse_signature
from tests.common import minimal_project


def measure(name, operation, check):
    check(operation())
    samples = []
    for _ in range(7):
        start = perf_counter()
        result = operation()
        samples.append(perf_counter() - start)
        check(result)
    print(f"{name:32} {median(samples) * 1e3:10.4f} ms", flush=True)


def main():
    project = minimal_project()
    prototype = parse_signature("void f(char *)", arch=project.arch)
    state = project.factory.blank_state()
    for length in (32, 4096):
        benchmark(project, prototype, state, length)


def benchmark(project, prototype, state, length):
    data = b"X" * length
    wide = data.decode().encode("utf-16-le")
    state.memory.store(0x1FF1, data + b"\0")
    state.memory.store(0x4FFF, wide + b"\0\0")

    def check_string(value):
        assert value == data

    def check_wide(value):
        assert value == data.decode()

    def check_call(result):
        assert bytes(result.memory.concrete_load(result.solver.eval(result.regs.rdi), length + 1)) == data + b"\0"

    def check_buffer(result):
        assert bytes(result.memory.concrete_load(result.solver.eval(result.regs.rdi), length)) == data

    symbolic = claripy.BVS("data", length * 8)
    symbolic_buffer = PointerWrapper(symbolic, buffer=True)

    def check_symbolic(result):
        assert result.memory.load(result.regs.rdi, length).identical(symbolic)

    measure(f"string {length}", lambda: state.mem[0x1FF1].string.concrete, check_string)
    measure(f"wstring {length}", lambda: state.mem[0x4FFF].wstring.concrete, check_wide)
    measure(f"call_state string {length}", lambda: project.factory.call_state(0, data, prototype=prototype), check_call)
    buffer = PointerWrapper(data, buffer=True)
    measure(
        f"call_state buffer {length}", lambda: project.factory.call_state(0, buffer, prototype=prototype), check_buffer
    )
    measure(
        f"call_state symbolic {length}",
        lambda: project.factory.call_state(0, symbolic_buffer, prototype=prototype),
        check_symbolic,
    )


if __name__ == "__main__":
    main()
