#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import types
import unittest
from collections import defaultdict

import angr
from angr.analyses.cfg.cfg_vm_deobfuscation import CFGVMDeobfuscation
from angr.engines.vm_deobfuscation.context import vm_context
from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.cfg.block_id import BlockID


def _fake_project(**attrs):
    project = types.SimpleNamespace(**attrs)
    project.kb = KnowledgeBase(project)
    return project


JOIN = 0x25383


def _cfg(project):
    cfg = types.SimpleNamespace(
        project=project,
        vm_function_extent=(0x25180, 0x2550F),
        _join_states={},
        _join_widened={},
        _join_prevm_states={},
        _join_version=0,
        _join_stats=defaultdict(int),
        _traced_addrs=defaultdict(lambda: defaultdict(int)),
        _max_iterations=1,
    )
    cfg._differing_locations = CFGVMDeobfuscation._differing_locations
    cfg._entry_sp = lambda: None
    return cfg


def _job(project, dil):
    state = project.factory.blank_state(addr=JOIN)
    state.regs.rdi = dil
    state.globals["vm_exited"] = True
    state.globals["start_deobfuscation"] = False
    return types.SimpleNamespace(
        state=state, vm_vpc=None, block_id=BlockID.new(JOIN, (), "normal", None), call_stack_suffix=()
    )


class TestNativeJoinMerge(unittest.TestCase):
    """In CNICdriver halt_cleanup_helper, two native paths with different dil join at 0x25383 before VM4."""

    def test_widening_reaches_a_fixpoint(self):
        project = angr.load_shellcode(b"\x90" * 16, arch="amd64", load_address=JOIN, selfmodifying_code=True)
        cfg = _cfg(project)
        first = _job(project, 1)
        CFGVMDeobfuscation._merge_at_native_join(cfg, first, JOIN)
        assert first.state.globals.get("join_gen", 0) == 0  # we only record the first arrival
        cfg._traced_addrs[(None,)][JOIN] = 1

        second = _job(project, 0)
        CFGVMDeobfuscation._merge_at_native_join(cfg, second, JOIN)
        assert second.state.globals["join_gen"] == 1
        # the VM after the join sees dil as unknown, and the name of dil comes from the join and the register
        assert second.state.regs.rdi.symbolic
        assert "join_25383_reg_" in next(iter(second.state.regs.rdi.variables))

        # arrivals that differ only where the join is already widened change nothing
        for dil in (2, 0):
            again = _job(project, dil)
            CFGVMDeobfuscation._merge_at_native_join(cfg, again, JOIN)
            assert again.state.globals.get("join_gen", 0) == 0
        assert cfg._join_version == 1

    def test_a_page_only_one_state_touched_differs(self):
        # In CNICdriver sub_239a0, one arrival wrote the global g_69bab in page 0x69000. The other arrival never
        # touched the page.
        project = angr.load_shellcode(b"\x00" * 0x2000, arch="amd64", load_address=0x68000, selfmodifying_code=True)
        untouched = project.factory.blank_state(addr=0x68000)
        written = untouched.copy()
        written.memory.store(0x69BAB, 0x56BB0, size=8, endness="Iend_LE")
        expected = [("mem", 0x69BAB + i, 1) for i in range(3)]  # the nonzero bytes are b0 6b 05
        for a, b in ((untouched, written), (written, untouched)):
            locs = CFGVMDeobfuscation._differing_locations(a, b)
            assert [loc for loc in locs if loc[0] == "mem"] == expected

    def test_a_global_assigned_after_the_vm_less_pass_is_widened(self):
        # In CNICdriver sub_239a0, the first pass through the join read `g_69bab == 0` before any VM ran. Every
        # arrival after a VM exit has the lazily initialized pointer of the VM there. We only widen that image word,
        # and we do not widen the registers.
        project = angr.load_shellcode(b"\x00" * 0x2000, arch="amd64", load_address=0x68000, selfmodifying_code=True)
        cfg = _cfg(project)
        cfg._traced_addrs[(None,)][JOIN] = 1
        pre = _job(project, 1)
        pre.state.globals["vm_exited"] = False
        CFGVMDeobfuscation._merge_at_native_join(cfg, pre, JOIN)
        assert JOIN in [k.addr for k in cfg._join_prevm_states] and not cfg._join_states

        post = _job(project, 0)  # dil differs too, but we do not widen the VM context against the VM-less pass
        post.state.memory.store(0x69BAB, 0x56BB0, size=8, endness="Iend_LE")
        CFGVMDeobfuscation._merge_at_native_join(cfg, post, JOIN)
        assert post.state.globals["join_gen"] == 1
        g = post.state.memory.load(0x69BAB, 3, inspect=False)
        assert g.symbolic and all(v.startswith("join_25383_mem_69ba") for v in g.variables)
        assert not post.state.regs.rdi.symbolic

    def test_arrival_with_other_successors_is_another_instance(self):
        # two paths that take different arms of a junk branch reach one handler block at one VIP
        project = _fake_project()
        cfg = types.SimpleNamespace(
            project=project, _join_traced_gen={}, _join_traced_targets={}, _VM_REGION_TAG_BASE=1 << 62
        )
        inst = types.MethodType(CFGVMDeobfuscation._join_instance_vpc, cfg)
        vpc, addr = 0x63567, 0x27A5B
        arm_a, arm_b = frozenset((0x27A64,)), frozenset((0x2806A,))
        job = types.SimpleNamespace(addr=addr, call_stack_suffix=())
        bid = BlockID.new(addr, (), "normal", vpc)
        key = ((vpc,), addr)
        assert inst(job, bid, 17, arm_a) is None  # no trace in a widened generation exists yet
        cfg._join_traced_gen[key] = 17
        cfg._join_traced_targets[key] = arm_a
        assert inst(job, bid, 17, arm_a) is None  # the trace covers this arrival
        label = inst(job, bid, 17, arm_b)
        assert label is not None and label != vpc and label in vm_context(project).composite_vpc_values
        assert inst(job, bid, 12, arm_b) == label  # the trace does not cover an arrival of an older generation either
        assert inst(job, bid, 18, arm_b) is None  # a newer generation replaces the trace
        assert inst(job, bid, 17, None) is None  # the successor is symbolic
        assert inst(job, BlockID.new(addr, (), "normal", None), 17, arm_b) is None  # outside the VM
        assert inst(job, bid, 17, frozenset((0x27A64, 0x2806A))) not in (None, label)

    def test_job_of_a_superseded_trace(self):
        src = BlockID.new(0x25469, (), "normal", 0x63567)
        cfg = types.SimpleNamespace(_block_traced_gen={src: 2})
        superseded = types.MethodType(CFGVMDeobfuscation._job_superseded, cfg)
        job = types.SimpleNamespace(src_block_id=src, src_traced_gen=0)
        assert superseded(job)  # the generation-0 trace queued the job, and the source was retraced in generation 2
        job.src_traced_gen = 2
        assert not superseded(job)
        job.src_traced_gen = None  # no source trace, as for an entry or a pending return
        assert not superseded(job)

    def test_successor_addrs(self):
        project = angr.load_shellcode(b"\x90" * 16, arch="amd64", load_address=JOIN, selfmodifying_code=True)
        a, b = project.factory.blank_state(addr=0x1000), project.factory.blank_state(addr=0x2000)
        succ = types.SimpleNamespace(successors=[a], all_successors=[a, b])
        assert CFGVMDeobfuscation._successor_addrs(succ) == {0x1000}  # the unsatisfiable arm does not count
        b.regs.rip = b.solver.BVS("t", 64)
        succ.successors = [a, b]
        assert CFGVMDeobfuscation._successor_addrs(succ) is None
        assert CFGVMDeobfuscation._successor_addrs(None) is None

    def test_no_merge_inside_the_vm_or_outside_the_function(self):
        project = angr.load_shellcode(b"\x90" * 16, arch="amd64", load_address=JOIN, selfmodifying_code=True)
        cfg = _cfg(project)
        for job in (_job(project, 1), _job(project, 0)):
            job.vm_vpc = 0x1234
            CFGVMDeobfuscation._merge_at_native_join(cfg, job, JOIN)
        assert not cfg._join_states
        cfg.vm_function_extent = (0x30000, 0x30100)
        CFGVMDeobfuscation._merge_at_native_join(cfg, _job(project, 1), JOIN)
        assert not cfg._join_states


if __name__ == "__main__":
    unittest.main()
