#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import tempfile
import unittest
from unittest import mock

import angr
from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation

from tests.common import bin_location


class _Stop(Exception):
    pass


class TestVMDeobfuscationProjectState(unittest.TestCase):
    def _run(self, proj, data_sensitive_graph, **kwargs):
        state = proj.factory.blank_state(addr=proj.entry)
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "data_sensitive_graph", data_sensitive_graph),
        ):
            proj.analyses.VMDeobfuscation(None, start_addr=proj.entry, start_state=state, artifacts_dir=d, **kwargs)

    def _project(self):
        path = os.path.join(bin_location, "tests", "x86_64", "windows", "fauxware.exe")
        return angr.Project(path, auto_load_libs=False)

    def test_failed_analysis_restores_flags_and_user_cfgs(self):
        proj = self._project()
        user_model = proj.kb.cfgs.new_model("CFGFast")
        seen = {}

        def stop(analysis, *args, **kwargs):
            seen["flags"] = (proj.vm_deobfuscation, proj.manage_callstack)
            # the analysis clears the CFG manager while it runs
            proj.kb.cfgs.cfgs = {}
            proj.kb.cfgs.new_model("CFGFast")
            raise _Stop

        with self.assertRaises(_Stop):
            self._run(proj, stop)

        assert seen["flags"] == (True, False)
        assert proj.vm_deobfuscation is False
        assert proj.manage_callstack is True
        assert proj.kb.cfgs.cfgs["CFGFast"] is user_model

    def test_early_return_restores_previous_values(self):
        proj = self._project()
        proj.vm_deobfuscation = True
        proj.manage_callstack = False
        user_model = proj.kb.cfgs.new_model("CFGFast")

        with (
            mock.patch.object(VMDeobfuscation, "pickle_dump_load_cfg", return_value=None),
            mock.patch.object(VMDeobfuscation, "perform_semantic_verification"),
        ):
            self._run(proj, None, only_verification_test=True, verification_state=proj.factory.blank_state())

        assert proj.vm_deobfuscation is True
        assert proj.manage_callstack is False
        assert proj.kb.cfgs.cfgs == {"CFGFast": user_model}


if __name__ == "__main__":
    unittest.main()
