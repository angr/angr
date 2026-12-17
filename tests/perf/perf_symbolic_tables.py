"""Exercise symbolic table lookups without files or syscalls in the simulated code.

Run with `python -m tests.perf.perf_symbolic_tables`. Library examples use the
x86-64 fixtures in the sibling binaries repository. AMD64 snippets were compiled
with GCC 14.2 -Os.
"""

from __future__ import annotations

import gc
import zlib
from pathlib import Path
from time import perf_counter

import angr
from angr import claripy

FIXTURES = Path(angr.__file__).resolve().parents[2] / "binaries" / "tests" / "x86_64"

# unsigned lookup(const unsigned *table, unsigned char key) { return table[key]; }
LOOKUP = bytes.fromhex("400fb6f68b04b7c3")

# unsigned sum(const unsigned *table, const unsigned char *xs, unsigned count) {
#     unsigned v = 0;
#     for (unsigned i = 0; i < count; ++i) v += table[xs[i]];
#     return v;
# }
SUM = bytes.fromhex("31c031c939d0730e440fb6040648ffc042030c87ebee89c8c3")


def _library(filename: str) -> angr.Project:
    return angr.Project(str(FIXTURES / filename), auto_load_libs=False, use_sim_procedures=False)


def _prepare(kind: str, n: int):
    data, table, end = 0x2000000, 0x2100000, 0x2200000
    if kind == "toupper":
        assert n == 256
        project = _library("libc.so.6")
        obj = project.loader.main_object
        entry = obj.get_symbol("toupper_l")
        ctype = obj.get_symbol("__ctype_toupper")
        assert entry is not None and ctype is not None
        state = project.factory.blank_state(addr=entry.rebased_addr)
        # Supply the C locale's existing case mapping in the field read
        # by this glibc's toupper_l. No locale initialization is executed.
        state.memory.store(data + 0x78, state.memory.load(ctype.rebased_addr, 8))
        x = claripy.BVS("letter", 8)
        state.regs.rdi = claripy.ZeroExt(56, x)
        state.regs.rsi = data
    elif kind == "crc":
        assert 1 <= n <= 8
        project = _library("liblzma.so.5.6.1")
        obj = project.loader.main_object
        # This fixture's lzma_crc32 is an IFUNC. Enter its portable table
        # implementation directly, independent of the host CPU's features.
        resolver = obj.get_symbol("lzma_crc32")
        assert resolver is not None and resolver.relative_addr == 0x6BF0
        state = project.factory.blank_state(addr=obj.mapped_base + 0x6AD0)
        x = claripy.BVS("word", 8 * n)
        state.memory.store(data, x)
        state.regs.rdi = data
        state.regs.rsi = n
        state.regs.rdx = 0
        state.regs.rbx = state.regs.rbp = 0
    elif kind in ("sum", "concrete"):
        assert n > 0
        project = angr.load_shellcode(SUM, arch="AMD64")
        state = project.factory.blank_state()
        # Count set bits by summing the table value for each byte.
        state.memory.store(table, b"".join(i.bit_count().to_bytes(4, "little") for i in range(256)))
        x = claripy.BVS("word", n * 8) if kind == "sum" else claripy.BVV(b"\xa6" * n)
        state.memory.store(data, x)
        state.regs.rdi = table
        state.regs.rsi = data
        state.regs.rdx = n
    else:
        assert kind in ("lookup", "restricted") and 1 < n <= 256 and n.bit_count() == 1
        project = angr.load_shellcode(LOOKUP, arch="AMD64")
        state = project.factory.blank_state()
        state.memory.store(table, b"".join(((i * 73 + 31) % 256).to_bytes(4, "little") for i in range(256)))
        x = claripy.BVS("index", 8 if kind == "restricted" else n.bit_length() - 1)
        if kind == "restricted":
            assert n < 256
            state.add_constraints(x < n)
        state.regs.rdi = table
        state.regs.rsi = claripy.ZeroExt(64 - x.size(), x)
    assert not project.is_hooked(state.addr)
    state.stack_push(end)
    return project.factory.simgr(state), end, x


def benchmark(kind: str, n: int) -> tuple[float, float, float]:
    """Measure setup, execution, and a solver query. Check the result after timing."""
    gc.collect()
    start = perf_counter()
    simgr, end, x = _prepare(kind, n)
    ready = perf_counter()
    while simgr.active:
        simgr.step()
        simgr.move("active", "returned", lambda s: s.addr == end)
    (out,) = simgr.stashes["returned"]
    expr = out.regs.eax
    assert isinstance(expr, claripy.ast.BV)
    executed = perf_counter()
    if kind in ("sum", "concrete") or (kind == "crc" and n > 1):
        # Query a single consistent input and output for multi-byte cases.
        pair = out.solver.eval(claripy.Concat(x, expr))
        finish = perf_counter()
        word, result = divmod(pair, 1 << 32)
        expected = zlib.crc32(word.to_bytes(n, "big")) if kind == "crc" else word.bit_count()
        assert result == expected
    else:
        values = out.solver.eval_upto(expr, 257)
        finish = perf_counter()
        if kind == "toupper":
            outputs = set(bytes(range(256)).upper())
        elif kind == "crc":
            outputs = {zlib.crc32(bytes([i])) for i in range(256)}
        else:
            outputs = {(i * 73 + 31) % 256 for i in range(n)}
        assert len(values) == len(outputs) and set(values) == outputs
    assert not simgr.errored and not simgr.unconstrained and not simgr.deadended
    return ready - start, executed - ready, finish - executed


if __name__ == "__main__":
    for case, count in (
        ("lookup", 256),
        ("sum", 8),
        ("toupper", 256),
        ("crc", 1),
        ("crc", 4),
        ("restricted", 64),
        ("concrete", 8),
    ):
        setup, execute, query = benchmark(case, count)
        print(f"{case:12} {count:3d}   setup {setup:.6f} s   execute {execute:.6f} s   query {query:.6f} s")
