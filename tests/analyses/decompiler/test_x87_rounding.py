from __future__ import annotations

import os
import re
import unittest

import angr
from angr.analyses import CFGFast, Decompiler
from angr.analyses.complete_calling_conventions import CompleteCallingConventionsAnalysis
from tests.common import bin_location


class TestX87Rounding(unittest.TestCase):
    def _decompile(self, binary: str, function: str, flavor: str = "pseudocode") -> str:
        path = os.path.join(bin_location, "tests", "decompiler_fp", binary)
        project = angr.Project(path, auto_load_libs=False)
        cfg = project.analyses[CFGFast].prep()(normalize=True, data_references=True)
        project.analyses[CompleteCallingConventionsAnalysis].prep()(cfg=cfg.model, recover_variables=True)
        dec = project.analyses[Decompiler].prep(fail_fast=True)(cfg.functions[function], cfg=cfg.model, flavor=flavor)
        if dec.codegen is None or dec.codegen.text is None:
            self.fail(f"No {flavor} output for {function} in {binary}")
        return dec.codegen.text

    def test_fst_rounds_only_the_stack_copy(self):
        for function in ("rounding_error", "spilled_rounding_error"):
            with self.subTest(function=function):
                text = self._decompile("x87_rounding_i386_O1.o", function)
                self.assertIn("return a0 - (double)a0;", text)

    def test_fst_keeps_register_live_across_copy_reuse(self):
        text = self._decompile("x87_rounding_i386_O1.o", "split_rounding")
        copy = re.search(r"(v\d+) = \(double\)a0;", text)
        if copy is None:
            self.fail(text)
        self.assertIn(f"*(long double *)a1 = a0 - {copy[1]};", text)
        self.assertIn(f"*a2 = {copy[1]};", text)

    def test_mixed_precision_sum_returns_double(self):
        for variant in ("i386_O0", "i386_O1", "amd64_O0", "amd64_O1", "amd64_default_O0", "amd64_default_O1"):
            with self.subTest(variant=variant):
                text = self._decompile(f"fp_basic_{variant}", "mixed_f64_f64_f80")
                self.assertRegex(text, r"(?m)^double mixed_f64_f64_f80\(double \w+, long double \w+\)$")
                if variant.endswith("_O1"):
                    self.assertRegex(text, r"\(double\)\(\w+ \+ \w+\)")

    def test_go_mixed_precision_sum(self):
        text = self._decompile("fp_basic_i386_O1", "mixed_f64_f64_f80", flavor="go")
        self.assertIn("return float64(a1 + float80(a0))", text)
        self.assertNotIn("uint128", text)


if __name__ == "__main__":
    unittest.main()
