"""Reopen a saved GNU tar analysis and invalidate main for reanalysis after a one-byte edit.

Run with `python -m tests.perf.perf_cfg_reflow` and the angrdb extra installed.
Initial CFG recovery and saving the database are outside the timed workflow.
"""

from __future__ import annotations

import gc
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter

import angr
from angr.angrdb import AngrDB
from tests.common import bin_location


def measure(db_path: str) -> tuple[float, float]:
    gc.collect()
    start = perf_counter()
    project = AngrDB(nullpool=True).load(db_path)
    model = project.kb.cfgs["CFGFast"]
    func = project.kb.functions["main"]
    before = len(model.graph)
    clear_start = perf_counter()
    model.clear_region_for_reflow(func.addr)
    end = perf_counter()

    assert func.addr not in project.kb.functions
    assert before - len(model.graph) == len(func.block_addrs)
    return end - start, end - clear_start


def run(binary: Path, repeats: int) -> list[tuple[float, float]]:
    """Reopen the same saved graph for each independent edit and check the affected blocks."""
    project = angr.Project(str(binary), auto_load_libs=False)
    project.analyses.CFGFast(normalize=True)
    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "tar.adb")
        AngrDB(project, nullpool=True).dump(db_path)
        return [measure(db_path) for _ in range(repeats)]


def main():
    binary = Path(bin_location) / "tests" / "x86_64" / "tar_gcc17_O2"
    samples = run(binary, repeats=5)
    print(f"Median load and clear {median(total for total, _ in samples):.6f} s")
    print(f"Median clear alone    {median(clear for _, clear in samples):.6f} s")


if __name__ == "__main__":
    main()
