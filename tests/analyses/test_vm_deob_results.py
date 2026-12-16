#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import contextlib
import os
import tempfile
import unittest
from unittest import mock

import pyvex

import angr
from angr.analyses.cfg.vm_cfg_model import VMCFGModel
from angr.analyses.cfg.vm_cfg_node import VMCFGENode
from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation
from angr.knowledge_plugins.cfg.block_id import BlockID
from angr.utils.pushan_artifacts import ArtifactStore
from tests.common import bin_location

RESULT_ATTRS = ("function", "decompilation", "codegen", "decompiled_text")
# mov eax, 1; jmp +0 / ret
CODE = bytes.fromhex("b801000000eb00c3")


class _Stop(Exception):
    pass


def _deobfuscated_cfg(proj):
    model = VMCFGModel("test", cfg_manager=proj.kb.cfgs, addr_type="block_id")
    nodes = []
    for addr, size in ((0x1000, 7), (0x1007, 1)):
        irsb = pyvex.lift(CODE[addr - 0x1000 : addr - 0x1000 + size], addr, proj.arch)
        block_id = BlockID.new(addr, (), "normal", None)
        node = VMCFGENode(addr, size, model, irsb=irsb, block_id=block_id, function_address=0x1000)
        model.add_node(block_id, node)
        nodes.append(node)
    model.graph.add_edge(nodes[0], nodes[1], jumpkind="Ijk_Boring")
    return model


class TestVMDeobfuscationResults(unittest.TestCase):
    def _decompile(self, tmpdir, write_result_files):
        proj = angr.load_shellcode(CODE, "AMD64", load_address=0x1000, selfmodifying_code=True)
        analysis = VMDeobfuscation.__new__(VMDeobfuscation)
        analysis.project = proj
        analysis.kb = proj.kb
        analysis.vm_start_addr = analysis.start_addr = 0x1000
        analysis._synthetic_addrs = {}
        analysis._decompiler_fail_fast = True
        analysis._write_result_files = write_result_files
        analysis.artifacts = ArtifactStore(tmpdir)
        with contextlib.chdir(tmpdir):
            analysis.try_decompilation(_deobfuscated_cfg(proj))
        return analysis

    def test_results_without_files(self):
        with tempfile.TemporaryDirectory() as d:
            analysis = self._decompile(d, write_result_files=False)
            assert os.listdir(d) == []
        assert analysis.function.name == "VM_1"
        assert analysis.decompilation.func is analysis.function
        assert analysis.codegen is analysis.decompilation.codegen
        assert "return 1;" in analysis.decompiled_text

    def test_result_files_match_results(self):
        with tempfile.TemporaryDirectory() as d:
            analysis = self._decompile(d, write_result_files=True)
            assert sorted(os.listdir(d)) == ["ail_cfg.pickle", "last_decomp_result.c", "raw_ail_pickle.pickle"]
            with open(os.path.join(d, "last_decomp_result.c")) as f:
                assert f.read() == analysis.decompiled_text

    def _fauxware(self):
        path = os.path.join(bin_location, "tests", "x86_64", "windows", "fauxware.exe")
        return angr.Project(path, auto_load_libs=False, selfmodifying_code=True)

    def test_results_are_none_after_failed_analysis(self):
        proj = self._fauxware()
        seen = {}

        def stop(analysis, *args, **kwargs):
            seen["analysis"] = analysis
            raise _Stop

        state = proj.factory.blank_state(addr=proj.entry)
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "data_sensitive_graph", stop),
            self.assertRaises(_Stop),
        ):
            proj.analyses.VMDeobfuscation(None, start_addr=proj.entry, start_state=state, artifacts_dir=d)
        assert all(getattr(seen["analysis"], attr) is None for attr in RESULT_ATTRS)

    def test_results_are_none_after_verification_only(self):
        proj = self._fauxware()
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "pickle_dump_load_cfg", return_value=None),
            mock.patch.object(VMDeobfuscation, "perform_semantic_verification"),
        ):
            analysis = proj.analyses.VMDeobfuscation(
                None,
                start_addr=proj.entry,
                artifacts_dir=d,
                only_verification_test=True,
                verification_state=proj.factory.blank_state(),
            )
        assert all(getattr(analysis, attr) is None for attr in RESULT_ATTRS)


if __name__ == "__main__":
    unittest.main()
