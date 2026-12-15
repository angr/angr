"""Time default CFGFast recovery on large x86-64 libraries from angr/binaries.

    python -m tests.perf.perf_cfgfast
    python -m tests.perf.perf_cfgfast --repeat 3 libc.so.6 libm.so.6
    python -m tests.perf.perf_cfgfast /path/to/library.so

Each sample uses a fresh project. Loading the binary and checking the graph
are outside the timer.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
from pathlib import Path
from statistics import median
from time import perf_counter

import angr

FIXTURES = Path(__file__).resolve().parents[3] / "binaries" / "tests" / "x86_64"
LIBRARIES = {
    "libc.so.6": FIXTURES / "libc.so.6",
    "libm.so.6": FIXTURES / "libm.so.6",
    "libstdc++.so.6": FIXTURES / "libstdc++.so.6",
    "msvcr120.dll": FIXTURES / "windows" / "msvcr120.dll",
}


def fingerprint(cfg) -> str:
    """Compare block ownership, control flow and function starts independently of iteration order."""
    digest = hashlib.sha256()
    nodes = ((n.addr, n.size, n.function_address) for n in cfg.graph.nodes)
    edges = ((s.addr, s.size, d.addr, d.size, data.get("jumpkind")) for s, d, data in cfg.graph.edges(data=True))
    for records in (nodes, edges, cfg.kb.functions):
        for record in sorted(map(repr, records)):
            digest.update(record.encode())
            digest.update(b"\n")
    return digest.hexdigest()


def measure(library: Path):
    project = angr.Project(str(library), auto_load_libs=False)
    gc.collect()
    start = perf_counter()
    cfg = project.analyses.CFGFast()
    elapsed = perf_counter() - start

    nodes, edges, functions = len(cfg.graph), cfg.graph.number_of_edges(), len(cfg.kb.functions)
    assert not cfg.should_abort and nodes and edges and functions, f"Incomplete CFG for {library}"
    return elapsed, (nodes, edges, functions, fingerprint(cfg))


def benchmark(library: Path, repeats: int):
    samples = []
    expected = None
    for _ in range(repeats):
        elapsed, result = measure(library)
        if expected is not None:
            assert result == expected, f"Inconsistent CFGs for {library}: {expected} vs {result}"
        expected = result
        samples.append(elapsed)
        nodes, edges, functions, digest = result
        print(
            f"{library.name} {elapsed:.6f} s  {nodes} nodes  {edges} edges  {functions} functions  sha256={digest}",
            flush=True,
        )
    if repeats > 1:
        print(f"{library.name} median {median(samples):.6f} s", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "libraries", nargs="*", help=f"Library paths or fixture names (default: {', '.join(LIBRARIES)})"
    )
    parser.add_argument("--repeat", type=int, default=1, help="Fresh projects per library (default: 1)")
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")

    libraries = [LIBRARIES.get(name, Path(name)) for name in args.libraries or LIBRARIES]
    for library in libraries:
        if not library.is_file():
            parser.error(f"Library not found: {library}")
    for library in libraries:
        benchmark(library, args.repeat)


if __name__ == "__main__":
    main()
