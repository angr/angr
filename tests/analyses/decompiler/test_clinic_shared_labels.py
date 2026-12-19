from __future__ import annotations

# pylint: disable=missing-class-docstring,no-self-use
import os.path
import unittest
from unittest import TestCase, mock

import angr
from angr.knowledge_plugins.labels import Labels
from tests.common import bin_location

FAUXWARE = os.path.join(bin_location, "tests", "x86_64", "fauxware")
SNEAKY_ADDR = 0x601048


class TestClinicSharedLabels(TestCase):
    def test_variable_recovery_uses_kb_labels(self):
        proj = angr.Project(FAUXWARE, auto_load_libs=False)
        obj = proj.loader.main_object
        # the global variable at SNEAKY_ADDR must not have a symbol, so that its name comes from labels
        obj.symbols.remove(next(symbol for symbol in obj.symbols if symbol.name == "sneaky"))
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.kb.labels[SNEAKY_ADDR] = "backdoor_password"

        created = []
        original_init = Labels.__init__

        def counting_init(labels, kb):
            created.append(labels)
            original_init(labels, kb)

        with mock.patch.object(Labels, "__init__", counting_init):
            dec = proj.analyses.Decompiler(proj.kb.functions["authenticate"], cfg=cfg.model)
            proj.analyses.Decompiler(proj.kb.functions["main"], cfg=cfg.model)

        assert not created
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "strcmp(a1, backdoor_password)" in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
