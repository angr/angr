"""Run small integer loops and check one joint model of the input and output.

Run with `python -m tests.perf.perf_symbolic_arithmetic`. The libstdc++ case
uses the x86-64 fixture in the sibling binaries repository. AMD64 snippets
were compiled with GCC 14.2 -Os.
"""

from __future__ import annotations

import gc
from pathlib import Path
from time import perf_counter

import angr
from angr import claripy

LIBSTDCXX = Path(angr.__file__).resolve().parents[2] / "binaries" / "tests" / "x86_64" / "libstdc++.so.6"

# unsigned mix_word(unsigned x, unsigned n) {
#     for (unsigned i = 0; i < n; ++i) {
#         x = x * 1664525u + 1013904223u;
#         x ^= x >> 16;
#     }
#     return x;
# }
MIX = bytes.fromhex("89f831d239f2741769c00d661900ffc28d885ff36e3c89c8c1e81031c8ebe5c3")

# unsigned xorshift(unsigned x, unsigned n) {
#     for (unsigned i = 0; i < n; ++i) {
#         x ^= x << 13;
#         x ^= x >> 17;
#         x ^= x << 5;
#     }
#     return x;
# }
XORSHIFT = bytes.fromhex("89f831c939f1741989c2ffc1c1e20d31d089c2c1ea1131c289d0c1e00531d0ebe3c3")

# unsigned combine(unsigned seed, const unsigned *values, unsigned count) {
#     for (unsigned i = 0; i < count; ++i)
#         seed ^= values[i] + 0x9e3779b9u + (seed << 6) + (seed >> 2);
#     return seed;
# }
COMBINE = bytes.fromhex("89f831c939d1731e89c74189c0c1e70641c1e802033c8e48ffc1428dbc07b979379e31f8ebdec3")

# typedef unsigned long (*Hash)(const void *, unsigned long, unsigned long);
# unsigned long combine_words(Hash hash, const unsigned long *words, unsigned count, unsigned long seed) {
#     for (unsigned i = 0; i < count; ++i)
#         seed = hash(words + i, sizeof(*words), seed);
#     return seed;
# }
HASH = bytes.fromhex("89d241544889c8554c8d24d64889fd534889f34c39e374134889df4889c2be080000004883c308ffd5ebe85b5d415cc3")


def _reference(kind: str, seed: int, values: list[int]) -> int:
    # The libstdc++ fixture implements the 64-bit MurmurHash2 variant.
    mask = (1 << (64 if kind == "libstdcxx" else 32)) - 1
    m = 0xC6A4A7935BD1E995
    for v in values:
        if kind == "libstdcxx":
            word = (v * m) & mask
            word = ((word ^ (word >> 47)) * m) & mask
            seed = ((seed ^ (8 * m) ^ word) * m) & mask
            seed = ((seed ^ (seed >> 47)) * m) & mask
            seed ^= seed >> 47
        elif kind == "combine":
            seed ^= (v + 0x9E3779B9 + (seed << 6) + (seed >> 2)) & mask
        elif kind == "mix":
            seed = (seed * 1664525 + 1013904223) & mask
            seed ^= seed >> 16
        else:
            seed ^= (seed << 13) & mask
            seed ^= seed >> 17
            seed ^= (seed << 5) & mask
    return seed


def benchmark(kind: str, n: int) -> tuple[float, float, float]:
    """Time setup, all instructions, and one solver query for a consistent pair."""
    assert kind in ("libstdcxx", "combine", "mix", "xorshift") and n > 0
    wrapper, data, end = 0x2000000, 0x2100000, 0x2200000
    width = 64 if kind == "libstdcxx" else 32
    values = [i * i + (7 if kind == "libstdcxx" else 3) for i in range(n)]
    gc.collect()
    start = perf_counter()
    seed = claripy.BVS("seed", width)
    if kind == "libstdcxx":
        project = angr.Project(str(LIBSTDCXX), auto_load_libs=False, use_sim_procedures=False)
        symbol = project.loader.main_object.get_symbol("_ZSt11_Hash_bytesPKvmm")
        assert symbol is not None and not project.is_hooked(symbol.rebased_addr)
        project.loader.memory.add_backer(wrapper, HASH)
        state = project.factory.blank_state(addr=wrapper)
        state.regs.rdi = symbol.rebased_addr
        state.regs.rcx = seed
        state.regs.rbp = state.regs.rbx = state.regs.r12 = 0
    else:
        code = {"combine": COMBINE, "mix": MIX, "xorshift": XORSHIFT}[kind]
        project = angr.load_shellcode(code, arch="AMD64")
        state = project.factory.blank_state()
        state.regs.rdi = claripy.ZeroExt(32, seed)
    if kind in ("combine", "libstdcxx"):
        state.memory.store(data, b"".join(v.to_bytes(width // 8, "little") for v in values))
        state.regs.rsi = data
        state.regs.rdx = n
    else:
        state.regs.rsi = n
    state.add_constraints(seed >= 1, seed < 1 << 24)
    state.stack_push(end)
    simgr = project.factory.simgr(state)
    ready = perf_counter()
    while simgr.active:
        simgr.step()
        simgr.move("active", "returned", lambda s: s.addr == end)
    (out,) = simgr.stashes["returned"]
    expr = out.regs.rax if width == 64 else out.regs.eax
    assert isinstance(expr, claripy.ast.BV)
    executed = perf_counter()
    pair = out.solver.eval(claripy.Concat(seed, expr))
    finish = perf_counter()

    assert not simgr.errored and not simgr.unconstrained and not simgr.deadended
    concrete_seed, result = divmod(pair, 1 << width)
    assert 1 <= concrete_seed < 1 << 24
    assert result == _reference(kind, concrete_seed, values)
    return ready - start, executed - ready, finish - executed


if __name__ == "__main__":
    for function, count in (("mix", 16), ("combine", 14), ("libstdcxx", 4), ("xorshift", 8)):
        setup, execute, query = benchmark(function, count)
        print(f"{function:12} {count:3d}   setup {setup:.6f} s   execute {execute:.6f} s   query {query:.6f} s")
