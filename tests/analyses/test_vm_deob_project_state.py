#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import tempfile
import unittest
from unittest import mock

import networkx

import angr
from angr import claripy
from angr import sim_options as o
from angr.analyses.cfg import cfg_vm_deobfuscation
from angr.analyses.vm_deobfuscation import vm_deobfuscation
from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation
from angr.engines.vm_deobfuscation import vip_finder
from angr.engines.vm_deobfuscation.context import vm_context
from angr.engines.vm_deobfuscation.state_options import VM_DEOBFUSCATION_STATE_OPTIONS, VM_RUN_STATE_OPTIONS
from tests.common import bin_location


class _Stop(Exception):
    pass


class _FauxwareTestCase(unittest.TestCase):
    def _run(self, proj, data_sensitive_graph, **kwargs):
        state = proj.factory.blank_state(addr=proj.entry)
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "data_sensitive_graph", data_sensitive_graph),
        ):
            proj.analyses.VMDeobfuscation(None, start_addr=proj.entry, start_state=state, artifacts_dir=d, **kwargs)

    def _project(self):
        path = os.path.join(bin_location, "tests", "x86_64", "windows", "fauxware.exe")
        return angr.Project(path, auto_load_libs=False, selfmodifying_code=True)


class TestVMDeobfuscationProjectState(_FauxwareTestCase):
    def test_failed_analysis_restores_flag_and_user_cfgs(self):
        proj = self._project()
        user_model = proj.kb.cfgs.new_model("CFGFast")
        seen = {}

        def stop(analysis, *args, **kwargs):
            seen["flag"] = vm_context(proj).active
            # the analysis clears the CFG manager while it runs
            proj.kb.cfgs.cfgs = {}
            proj.kb.cfgs.new_model("CFGFast")
            raise _Stop

        with self.assertRaises(_Stop):
            self._run(proj, stop)

        assert seen["flag"] is True
        assert vm_context(proj).active is False
        assert proj.kb.cfgs.cfgs["CFGFast"] is user_model

    def test_fresh_solver_for_single_eval_during_the_analysis(self):
        proj = self._project()
        seen = {}
        foreign = claripy.Solver()
        assert claripy.get_fresh_solver_for_single_eval() is False
        assert claripy.get_packed_batch_eval() is False

        def stop(analysis, *args, **kwargs):
            seen["enabled"] = claripy.get_fresh_solver_for_single_eval()
            seen["packed"] = claripy.get_packed_batch_eval()
            seen["created"] = claripy.Solver()
            seen["state"] = proj.factory.blank_state()
            seen["state"].solver.add(claripy.BVS("x", 8) > 1)
            raise _Stop

        state = proj.factory.blank_state(addr=proj.entry)
        state.solver.add(claripy.BVS("y", 8) > 1)
        assert not state.solver._solver.fresh_solver_for_single_eval
        with (
            self.assertRaises(_Stop),
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "data_sensitive_graph", stop),
        ):
            proj.analyses.VMDeobfuscation(None, start_addr=proj.entry, start_state=state, artifacts_dir=d)

        assert seen["enabled"] is True
        assert claripy.get_fresh_solver_for_single_eval() is False
        # the solvers of the analysis keep the flag, and the solvers of other code do not get the flag
        assert state.solver._solver.fresh_solver_for_single_eval
        assert o.FRESH_SOLVER_FOR_SINGLE_EVAL in state.options
        assert seen["created"].fresh_solver_for_single_eval
        assert seen["state"].solver._solver.fresh_solver_for_single_eval
        assert not foreign.fresh_solver_for_single_eval
        assert not claripy.Solver().fresh_solver_for_single_eval

        # the analysis turns the packed enumeration on together with the fresh solver
        assert seen["packed"] is True
        assert claripy.get_packed_batch_eval() is False
        assert state.solver._solver.packed_batch_eval
        assert o.PACKED_BATCH_EVAL in state.options
        assert seen["created"].packed_batch_eval
        assert seen["state"].solver._solver.packed_batch_eval
        assert not foreign.packed_batch_eval
        assert not claripy.Solver().packed_batch_eval

    def test_linear_simplification_is_only_on_during_the_analysis(self):
        proj = self._project()
        seen = {}
        x = claripy.BVS("x", 64)
        assert claripy.get_linear_simplification() is False
        before = x + x

        def stop(analysis, *args, **kwargs):
            seen["enabled"] = claripy.get_linear_simplification()
            seen["sum"] = x + x
            raise _Stop

        with self.assertRaises(_Stop):
            self._run(proj, stop)

        assert seen["enabled"] is True
        assert seen["sum"] is x * 2
        assert claripy.get_linear_simplification() is False
        assert x + x is before and before.op == "__add__"

        # an analysis that starts with linear simplification leaves it on
        with claripy.linear_simplification(True):
            with self.assertRaises(_Stop):
                self._run(proj, stop)
            assert claripy.get_linear_simplification() is True
        assert claripy.get_linear_simplification() is False

    def test_cfg_runs_with_linear_simplification(self):
        proj = angr.load_shellcode(b"\xc3", "AMD64", selfmodifying_code=True)
        seen = {}

        def stop(cfg, *args, **kwargs):
            seen["enabled"] = claripy.get_linear_simplification()
            seen["fresh_solver"] = claripy.get_fresh_solver_for_single_eval()
            seen["packed"] = claripy.get_packed_batch_eval()
            raise _Stop

        with mock.patch.object(cfg_vm_deobfuscation.CFGBase, "__init__", stop), self.assertRaises(_Stop):
            proj.analyses.CFGVMDeobfuscation(no_construct=True, initial_state=proj.factory.blank_state())

        assert seen["enabled"] is True
        assert claripy.get_linear_simplification() is False
        assert seen["fresh_solver"] is True
        assert claripy.get_fresh_solver_for_single_eval() is False
        assert seen["packed"] is True
        assert claripy.get_packed_batch_eval() is False

    def test_caller_states_only_keep_the_run_options_during_the_analysis(self):
        proj = self._project()
        state = proj.factory.blank_state(addr=proj.entry)
        kept = proj.factory.blank_state(addr=proj.entry, add_options={o.NO_CALLSTACK_MANAGEMENT})
        seen = {}

        def stop(analysis, *args, **kwargs):
            seen["options"] = [
                all(option in s.options for option in VM_DEOBFUSCATION_STATE_OPTIONS) for s in (state, kept)
            ]
            raise _Stop

        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "data_sensitive_graph", stop),
            self.assertRaises(_Stop),
        ):
            proj.analyses.VMDeobfuscation(
                None, start_addr=proj.entry, start_state=state, verification_state=kept, artifacts_dir=d
            )

        assert seen["options"] == [True, True]
        assert not any(option in state.options for option in VM_RUN_STATE_OPTIONS)
        # the analysis only removes the options that it added
        assert o.NO_CALLSTACK_MANAGEMENT in kept.options and o.DROP_FALSE_CONSTRAINTS not in kept.options

    def test_early_return_restores_previous_values(self):
        proj = self._project()
        vm_context(proj).active = True
        user_model = proj.kb.cfgs.new_model("CFGFast")

        with (
            mock.patch.object(VMDeobfuscation, "pickle_dump_load_cfg", return_value=None),
            mock.patch.object(VMDeobfuscation, "perform_semantic_verification"),
        ):
            self._run(proj, None, only_verification_test=True, verification_state=proj.factory.blank_state())

        assert vm_context(proj).active is True
        assert proj.kb.cfgs.cfgs == {"CFGFast": user_model}


class TestVMDeobfuscationSampleWorkarounds(_FauxwareTestCase):
    def _options_seen(self, **kwargs):
        proj = self._project()
        seen = {}

        def stop(analysis, *args, **kwargs):
            cfg = mock.Mock(graph=networkx.DiGraph())
            analysis.remove_vmp_semantic_same_branches(cfg)
            seen["branch_points"] = set(vm_context(proj).semantically_same_branch_points)
            seen["vip_exclusions"] = [vip_finder.vip_candidate_exclusions(proj, regions) for regions in (True, False)]
            raise _Stop

        with self.assertRaises(_Stop):
            self._run(proj, stop, **kwargs)
        return seen

    def test_defaults(self):
        defaults = (
            vm_deobfuscation._DEFAULT_SEMANTICALLY_SAME_BRANCH_POINTS,
            vip_finder._VIP_EXCLUSIONS_WITH_REGIONS,
            vip_finder._VIP_EXCLUSIONS_WITHOUT_REGIONS,
            cfg_vm_deobfuscation._DEFAULT_FRESH_VPC_BLOCK_ADDRS,
        )
        assert defaults == ({0x7FF74DB5F1EB}, {54231039}, {4995114}, {0x16B9BAB51A1})

        seen = self._options_seen()
        assert seen["branch_points"] == {0x7FF74DB5F1EB}
        assert seen["vip_exclusions"] == [{54231039}, {4995114}]

    def test_empty_overrides(self):
        seen = self._options_seen(semantically_same_branch_points=(), vip_candidate_exclusions=())
        assert seen["branch_points"] == set()
        assert seen["vip_exclusions"] == [set(), set()]

    def test_overrides(self):
        seen = self._options_seen(semantically_same_branch_points=[0x1000], vip_candidate_exclusions=[0x2000])
        assert seen["branch_points"] == {0x1000}
        assert seen["vip_exclusions"] == [{0x2000}, {0x2000}]

    def test_fresh_vpc_block_addrs(self):
        proj = angr.load_shellcode(b"\xc3", "AMD64", selfmodifying_code=True)
        state = proj.factory.blank_state()
        cfg = proj.analyses.CFGVMDeobfuscation(no_construct=True, initial_state=state)
        assert cfg._fresh_vpc_block_addrs == {0x16B9BAB51A1}
        cfg = proj.analyses.CFGVMDeobfuscation(no_construct=True, initial_state=state, fresh_vpc_block_addrs=())
        assert cfg._fresh_vpc_block_addrs == set()


class TestVMDeobfuscationVirtualizer(_FauxwareTestCase):
    def _virtualizer_seen(self, **kwargs):
        seen = {}

        def stop(analysis, *args, **kwargs):
            seen["virtualizer"] = analysis.virtualizer
            raise _Stop

        with self.assertRaises(_Stop):
            self._run(self._project(), stop, **kwargs)
        return seen["virtualizer"]

    def test_default(self):
        assert vm_deobfuscation._DEFAULT_VIRTUALIZER == "other"
        assert self._virtualizer_seen() == "other"

    def test_stored(self):
        assert vm_deobfuscation.VIRTUALIZERS == ("themida", "vmprotect", "tigress", "other")
        assert self._virtualizer_seen(virtualizer="vmprotect") == "vmprotect"

    def test_invalid_value(self):
        proj = self._project()
        with self.assertRaises(ValueError):
            self._run(proj, None, virtualizer="Themida")
        # the analysis rejects the value before it changes the project
        assert vm_context(proj).active is False


if __name__ == "__main__":
    unittest.main()
