"""Decompile GNU cat functions with and without multi-entry loops.

Run with `python -m tests.perf.perf_decompiler_loops`. Each timer covers the
whole Decompiler analysis. CFG recovery and hashing the C output are excluded.
"""

from __future__ import annotations

import gc
import hashlib
from pathlib import Path
from time import perf_counter

import angr
from tests.common import bin_location


def benchmark() -> dict[str, tuple[float, str]]:
    binary = Path(bin_location) / "tests" / "x86_64" / "cat_gcc17.0.0_O2"
    project = angr.Project(str(binary), auto_load_libs=False)
    cfg = project.analyses.CFGFast(normalize=True, data_references=True)
    results = {}
    for name in ("quotearg_buffer_restyled", "main", "usage"):
        func = project.kb.functions[name]
        gc.collect()
        start = perf_counter()
        decompiler = project.analyses.Decompiler(func, cfg=cfg.model)
        elapsed = perf_counter() - start
        assert decompiler.codegen is not None and decompiler.codegen.text
        digest = hashlib.sha256(decompiler.codegen.text.encode()).hexdigest()
        results[name] = elapsed, digest
    return results


if __name__ == "__main__":
    for function, (seconds, fingerprint) in benchmark().items():
        print(f"{function:28} {seconds:.6f} s  sha256={fingerprint}")
