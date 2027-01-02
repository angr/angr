#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.sim_type import SimTypeBottom
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestCFGFastGoDeferreturn(unittest.TestCase):
    def _check(self, *path):
        proj = angr.Project(os.path.join(test_location, *path), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        tab = proj.loader.main_object.gopclntab
        assert tab is not None
        sites = {f.name: (f.addr, f.addr + f.deferreturn) for f in tab.functions if f.deferreturn}
        assert sites

        split = sorted(name for name, (_, site) in sites.items() if site in cfg.kb.functions)
        assert not split, f"deferreturn call sites made into functions: {split}"

        recovery_only = 0
        for name, (entry, site) in sites.items():
            func = cfg.kb.functions.get_by_addr(entry)
            covering = [b for b in func.blocks if b.addr <= site < b.addr + b.size]
            assert covering, f"{name}: no block of {func.name} covers {site:#x}"
            node = func.get_node(site)
            if node is None:
                # reached by ordinary flow inside a block that starts before it
                continue
            preds = list(func.graph.in_edges(node, data=True))
            assert preds, name
            if all(data.get("type") == "exception" for _, _, data in preds):
                recovery_only += 1
                for src, _, _ in preds:
                    assert src.addr != site and src.addr in func.get_call_sites(), f"{name}: source {src.addr:#x}"
                assert site not in {n.addr for n in func.graph_ex(exception_edges=False)}, name
        assert recovery_only, "no deferreturn call site is reached only through panic recovery"

    def test_windows_386(self):
        self._check("i386", "windows", "langdetect_go.exe")

    def test_linux_amd64(self):
        self._check("x86_64", "go", "go1.27.1", "basics")

    def test_recovery_exit_leaves_results_alone(self):
        # Go declares runtime.deferreturn without parameters or results. Neither function below returns anything, and
        # each returns right after calling runtime.deferreturn only on the exit a recovered panic resumes at
        proj = angr.Project(os.path.join(test_location, "x86_64", "go", "go1.27.1", "basics"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
        deferreturn = cfg.kb.functions["runtime.deferreturn"]
        assert deferreturn.prototype is not None and not deferreturn.is_prototype_guessed
        assert not deferreturn.prototype.args, deferreturn.prototype
        assert isinstance(deferreturn.prototype.returnty, SimTypeBottom), deferreturn.prototype
        for name in ("runtime.gcAssistAlloc", "internal/runtime/exithook.Run"):
            func = cfg.kb.functions[name]
            returnty = func.prototype.returnty if func.prototype is not None else None
            size = returnty.with_arch(proj.arch).size if returnty is not None else None
            assert size is None or size <= proj.arch.bits, f"{name}: {func.prototype}"

    def test_go116_deferreturn_keeps_its_guessed_prototype(self):
        # go1.16 and older declare func deferreturn(arg0 uintptr)
        proj = angr.Project(os.path.join(test_location, "x86_64", "go", "go1.16.15", "basics"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
        assert cfg.kb.functions["runtime.deferreturn"].is_prototype_guessed


if __name__ == "__main__":
    unittest.main()
