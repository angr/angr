# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import unittest
from unittest import mock

import angr
from angr.analyses.decompiler import Decompiler
from angr.analyses.decompiler.structuring.phoenix import PhoenixStructurer
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class TestPhoenixAcyclicMemo(unittest.TestCase):
    """
    PhoenixStructurer skips the nodes at which every acyclic schema failed. When `is_debug` is set,
    PhoenixStructurer attempts every node and asserts that no skipped node matches, so we use the `is_debug` run as
    the reference.
    """

    @staticmethod
    def _decompile(proj: angr.Project, cfg, func, debug: bool) -> tuple[str, int]:
        attempts = 0
        orig_analyze = PhoenixStructurer._analyze
        orig_match = PhoenixStructurer._match_acyclic_switch_cases

        def analyze(self):
            self.is_debug = debug
            return orig_analyze(self)

        def counting(self, *args, **kwargs):
            nonlocal attempts
            attempts += 1
            return orig_match(self, *args, **kwargs)

        with (
            mock.patch.object(PhoenixStructurer, "_analyze", analyze),
            mock.patch.object(PhoenixStructurer, "_match_acyclic_switch_cases", counting),
        ):
            dec = proj.analyses[Decompiler].prep(kb=angr.KnowledgeBase(proj), fail_fast=True)(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text, attempts

    def test_memo_skips_attempts_and_keeps_output(self):
        bin_path = os.path.join(test_location, "x86_64", "cfg_switches")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        func = cfg.functions["func_1"]

        text_memo, attempts_memo = self._decompile(proj, cfg, func, debug=False)
        text_full, attempts_full = self._decompile(proj, cfg, func, debug=True)

        assert text_memo == text_full
        assert attempts_memo < 0.8 * attempts_full, (attempts_memo, attempts_full)

    def test_memo_sound_on_switch_functions(self):
        bin_path = os.path.join(test_location, "x86_64", "cfg_switches")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        for func in cfg.functions.values():
            if func.is_plt or func.is_simprocedure or func.is_alignment:
                continue
            text_memo, _ = self._decompile(proj, cfg, func, debug=False)
            text_full, _ = self._decompile(proj, cfg, func, debug=True)
            assert text_memo == text_full, func.name


if __name__ == "__main__":
    unittest.main()
