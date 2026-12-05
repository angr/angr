# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import unittest

import angr
from angr.analyses.decompiler import Decompiler
from angr.analyses.decompiler.decompilation_options import PARAM_TO_OPTION
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


class TestPhoenixAcyclicMemo(unittest.TestCase):
    """
    PhoenixStructurer skips the nodes at which every acyclic schema failed. When `is_debug` is set,
    PhoenixStructurer attempts every node and asserts that no skipped node matches, so we use the `is_debug` run as
    the reference.
    """

    @staticmethod
    def _decompile(proj: angr.Project, cfg, func, is_debug: bool) -> tuple[str, int, int]:
        """
        :return: The decompiled text, the number of switch candidate checks, and the number of nodes at which the
                 switch-case schemas ran.
        """
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(
            func, cfg=cfg.model, options=[(PARAM_TO_OPTION["is_debug"], is_debug)], use_cache=False
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        return (
            dec.codegen.text,
            dec.perf_counters["phoenix_is_switch_candidate_attempts"],
            dec.perf_counters["phoenix_match_acyclic_switch_cases_attempts"],
        )

    def test_memo_skips_attempts_and_keeps_output(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "union")
        build_date_addr = 0x401CC0
        proj, cfg = load_project_with_scoped_cfg(bin_path, build_date_addr)
        func = cfg.functions[build_date_addr]

        text_memo, attempts_memo, switch_runs = self._decompile(proj, cfg, func, is_debug=False)
        text_full, attempts_full, _ = self._decompile(proj, cfg, func, is_debug=True)

        assert text_memo == text_full
        assert attempts_memo < 0.8 * attempts_full, (attempts_memo, attempts_full)
        # the switch-case schemas only run at the nodes that pass the candidate check
        assert switch_runs < 0.5 * attempts_memo, (switch_runs, attempts_memo)

    def test_memo_sound_on_switch_functions(self):
        bin_path = os.path.join(test_location, "x86_64", "cfg_switches")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        for func in cfg.functions.values():
            if func.is_plt or func.is_simprocedure or func.is_alignment:
                continue
            # The first decompilation updates the knowledge base, so we compare the next two decompilations
            self._decompile(proj, cfg, func, is_debug=False)
            text_memo, _, _ = self._decompile(proj, cfg, func, is_debug=False)
            text_full, _, _ = self._decompile(proj, cfg, func, is_debug=True)
            assert text_memo == text_full, func.name


if __name__ == "__main__":
    unittest.main()
