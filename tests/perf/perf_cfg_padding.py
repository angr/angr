"""Time full CFG recovery on a compiled program and on a synthetic padded image."""

from __future__ import annotations

import gc
from pathlib import Path
from statistics import median
from time import perf_counter

import angr
from tests.common import bin_location


def main():
    fixture = Path(bin_location) / "tests" / "x86_64" / "cat_gcc17.0.0_O2"
    for name, data in (("cat", None), ("padding", b"\xc3" + bytes(512 * 1024) + b"\x31\xc0\xc3")):
        samples = []
        shapes = set()
        for _ in range(5):
            project = (
                angr.Project(str(fixture), auto_load_libs=False) if data is None else angr.load_shellcode(data, "AMD64")
            )
            gc.collect()
            start = perf_counter()
            cfg = project.analyses.CFGFast(normalize=True, data_references=True)
            samples.append(perf_counter() - start)
            if data is not None:
                assert cfg.model.get_any_node(len(data) - 3) is not None
            shapes.add((len(cfg.graph), cfg.graph.number_of_edges(), len(project.kb.functions)))
        assert len(shapes) == 1
        print(name, shapes.pop(), median(samples), samples, flush=True)


if __name__ == "__main__":
    main()
