from __future__ import annotations

import json
import os
import sys

import angr
from angr import unicornlib
from angr.ailment import Manager, VEXIRSBConverter


def main() -> None:
    binary = os.environ.get("ANGR_WASM_TEST_BINARY")
    if binary is None:
        raise SystemExit("Set ANGR_WASM_TEST_BINARY to the x86-64 fauxware test binary")

    assert sys.platform == "emscripten"
    assert not unicornlib.available

    project = angr.Project(binary, auto_load_libs=False)
    block = project.factory.block(project.entry)
    assert block.vex.statements
    assert block.capstone.insns

    # angr falls back to pyvex when the Rust extension cannot call libVEX, so we call libVEX from Rust here
    start, backer = next(project.loader.memory.backers(project.entry))
    ail_block = VEXIRSBConverter.convert_from_lift(
        project.arch, project.entry, backer, Manager(), bytes_offset=project.entry - start
    )
    assert ail_block.statements

    pcode_project = angr.Project(binary, auto_load_libs=False, engine=angr.engines.UberEnginePcode)
    assert pcode_project.factory.block(pcode_project.entry).pcode.insns

    simgr = project.factory.simulation_manager()
    simgr.explore(find=lambda state: b"Welcome to the admin console" in state.posix.dumps(1))
    assert simgr.found
    assert b"SOSNEAKY" in simgr.found[0].posix.dumps(0)

    # These limits page the graph to LMDB on platforms with LMDB
    paged_project = angr.Project(binary, auto_load_libs=False, cache_limits={"cfg_nodes": 5, "cfg_segment_bytes": 4096})
    paged_cfg = paged_project.analyses.CFGFast(normalize=True)

    cfg = project.analyses.CFGFast(normalize=True)
    assert paged_cfg.graph.number_of_nodes() == cfg.graph.number_of_nodes()

    project.analyses.CompleteCallingConventions()
    decompilation = project.analyses.Decompiler(cfg.functions["authenticate"], fail_fast=True)
    assert decompilation.codegen is not None and decompilation.codegen.text is not None
    assert "sneaky" in decompilation.codegen.text

    result = {
        "angr": angr.__version__,
        "arch": project.arch.name,
        "cfg_nodes": cfg.graph.number_of_nodes(),
        "functions": len(cfg.functions),
    }
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
