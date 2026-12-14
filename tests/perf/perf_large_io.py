"""Copy a real file through GNU cat's safe_read and full_write in angr.

Run with `python -m tests.perf.perf_large_io` after building the native extension.
The timer includes project loading, stdin setup, both compiled functions with
angr's default read/write models, and retrieving and checking stdout.
"""

from __future__ import annotations

from pathlib import Path
from time import perf_counter

import angr
from tests.common import bin_location

BUFFER = 0x10000000


def call_io(project: angr.Project, name: str, fd: int, size: int, **kwargs) -> angr.SimState:
    symbol = project.loader.find_symbol(name)
    assert symbol is not None and not project.is_hooked(symbol.rebased_addr)
    state = project.factory.call_state(
        symbol.rebased_addr, fd, BUFFER, size, prototype="long f(int, void *, unsigned long)", **kwargs
    )
    simgr = project.factory.simgr(state)
    simgr.explore(find=project.simos.return_deadend, n=100)
    assert not simgr.errored and len(simgr.found) == 1
    result = simgr.one_found
    assert result.solver.eval_one(result.regs.rax) == size
    return result


def copy_through_cat(data: bytes) -> bytes:
    fixtures = Path(bin_location) / "tests" / "x86_64"
    project = angr.Project(str(fixtures / "cat_gcc17.0.0_O2"), auto_load_libs=False)
    stdin = angr.SimFileStream(name="stdin", content=data, has_end=True)
    state = call_io(
        project, "safe_read", 0, len(data), stdin=stdin, add_options={angr.options.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
    )
    state = call_io(project, "full_write", 1, len(data), base_state=state)
    output = state.posix.dumps(1)
    assert isinstance(output, bytes)
    return output


def main():
    start = perf_counter()
    data = (Path(bin_location) / "tests" / "x86_64" / "libc.so.6").read_bytes()
    output = copy_through_cat(data)
    assert output == data
    elapsed = perf_counter() - start
    print(f"Copied and verified {len(data)} bytes in {elapsed:.6f} s")


if __name__ == "__main__":
    main()
