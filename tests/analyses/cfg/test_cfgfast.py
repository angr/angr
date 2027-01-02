#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import io
import logging
import os
import random
import unittest
from unittest import mock

import archinfo

import angr
from angr.analyses.cfg.cfg_base import CFGBase
from angr.analyses.cfg.cfg_fast import CFGFast, CFGJob
from angr.analyses.cfg.cfg_fast_soot import PendingJobs
from angr.analyses.cfg.indirect_jump_resolvers import ArmElfFastResolver, ConstantResolver, mips_elf_fast
from angr.codenode import FuncNode
from angr.knowledge_plugins.cfg import CFGModel, CFGNode, IndirectJump
from angr.knowledge_plugins.propagations.propagation_model import PropagationModel
from tests.common import bin_location, broken, python_indirect_jump_resolvers

l = logging.getLogger("angr.tests.test_cfgfast")

test_location = os.path.join(bin_location, "tests")


class TestCfgfast(unittest.TestCase):
    def cfg_fast_functions_check(self, arch: str, binary_path: str, func_addrs: set[int], func_features: dict):
        """
        Generate a fast CFG on the given binary, and test if all specified functions are found

        :param arch: the architecture, will be prepended to `binary_path`
        :param binary_path: path to the binary under the architecture directory
        :param func_addrs: A collection of function addresses that should be recovered
        :param func_features: A collection of features for some of the functions
        :return: None
        """

        path = os.path.join(test_location, arch, binary_path)
        proj = angr.Project(path, load_options={"auto_load_libs": False})

        cfg = proj.analyses.CFGFast(retedges=True)
        assert set(cfg.kb.functions.keys()).issuperset(func_addrs)

        for func_addr, feature_dict in func_features.items():
            returning = feature_dict.get("returning", "undefined")
            if returning != "undefined":
                assert cfg.kb.functions.function(addr=func_addr).returning is returning

        # Segment only
        cfg = proj.analyses.CFGFast(force_segment=True)
        assert set(cfg.kb.functions.keys()).issuperset(func_addrs)

        for func_addr, feature_dict in func_features.items():
            returning = feature_dict.get("returning", "undefined")
            if returning != "undefined":
                assert cfg.kb.functions.function(addr=func_addr).returning is returning

        # with normalization enabled
        cfg = proj.analyses.CFGFast(force_segment=True, normalize=True)
        assert set(cfg.kb.functions.keys()).issuperset(func_addrs)

        for func_addr, feature_dict in func_features.items():
            returning = feature_dict.get("returning", "undefined")
            if returning != "undefined":
                assert cfg.kb.functions.function(addr=func_addr).returning is returning

    def cfg_fast_edges_check(self, arch: str, binary_path: str, edges: set[tuple[int, int]]):
        """
        Generate a fast CFG on the given binary, and test if all edges are found.

        :param arch: the architecture, will be prepended to `binary_path`
        :param binary_path: path to the binary under the architecture directory
        :param edges: a list of edges
        :return: None
        """

        path = os.path.join(test_location, arch, binary_path)
        proj = angr.Project(path, load_options={"auto_load_libs": False})

        cfg = proj.analyses.CFGFast(retedges=True)

        for src, dst in edges:
            src_node = cfg.model.get_any_node(src)
            dst_node = cfg.model.get_any_node(dst)
            assert src_node is not None, f"CFG node 0x{src:x} is not found."
            assert dst_node is not None, f"CFG node 0x{dst:x} is not found."
            assert dst_node in src_node.successors, f"CFG edge {src_node}-{dst_node} is not found."

    def test_cfg_0(self):
        functions = {
            0x400410,
            0x400420,
            0x400430,
            0x400440,
            0x400470,
            0x40052C,
            0x40053C,
        }

        function_features = {}

        self.cfg_fast_functions_check("x86_64", "cfg_0", functions, function_features)

    def test_cfg_0_pe(self):
        functions = {
            # 0x40150a,  # currently angr identifies 0x40150e due to the way _func_addrs_from_prologues() is
            # implemented. this issue can be resolved with a properly implemented approach like Byte-Weight
            0x4014F0,
        }

        function_features = {}

        self.cfg_fast_functions_check("x86_64", "cfg_0_pe", functions, function_features)

    def test_arm_function_merge(self):
        # function 0x7bb88 is created due to a data hint in another block. this function should be merged with the
        # previous function 0x7ba84

        path = os.path.join(test_location, "armel", "tenda-httpd")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast()

        node_7bb88 = cfg.model.get_any_node(0x7BB88)
        assert node_7bb88 is not None
        assert node_7bb88.function_address == 0x7BA84

    @broken
    def test_busybox(self):
        edges = {
            (0x4091EC, 0x408DE0),
            # call to putenv. address of putenv may change in the future
            (
                0x449ACC,
                0x5003B8,
            ),
            # call to free. address of free may change in the future
            (
                0x467CFC,
                0x500014,
            ),
        }

        self.cfg_fast_edges_check("mipsel", "busybox", edges)

    @unittest.skipUnless(
        os.path.isfile("C:\\Windows\\System32\\ntoskrnl.exe"),
        "ntoskrnl.exe does not exist on this system.",
    )
    def test_ntoskrnl(self):
        # we cannot distribute ntoskrnl.exe. as a result, this test case is manual
        path = "C:\\Windows\\System32\\ntoskrnl.exe"
        proj = angr.Project(path, auto_load_libs=False)
        _ = proj.analyses.CFG(data_references=True, normalize=True, show_progressbar=True)

        # nothing should prevent us from finish creating the CFG

    def test_fauxware_function_features_x86_64(self):
        functions = {
            0x4004E0,
            0x400510,
            0x400520,
            0x400530,
            0x400540,
            0x400550,
            0x400560,
            0x400570,  # .plt._exit
            0x400580,  # _start
            0x4005AC,
            0x4005D0,
            0x400640,
            0x400664,
            0x4006ED,
            0x4006FD,
            0x40071D,  # main
            0x4007E0,
            0x400870,
            0x400880,
            0x4008B8,
        }

        function_features = {
            0x400570: {"returning": False},  # plt.exit
            0x4006FD: {"returning": False},  # rejected
        }

        return_edges = {
            (0x4006FB, 0x4007C7),
        }  # return from accepted to main

        self.cfg_fast_functions_check("x86_64", "fauxware", functions, function_features)
        self.cfg_fast_edges_check("x86_64", "fauxware", return_edges)

    def test_fauxware_function_features_mips(self):
        functions = {
            0x400534,  # _init
            0x400574,
            0x400598,
            0x4005D0,  # _ftext
            0x4005DC,
            0x400630,  # __do_global_dtors_aux
            0x4006D4,  # frame_dummy
            0x400708,
            0x400710,  # authenticate
            0x400814,  # accepted
            0x400868,  # rejected
            0x4008C0,  # main
            0x400A34,
            0x400A48,  # __libc_csu_init
            0x400AF8,
            0x400B00,  # __do_global_ctors_aux
            0x400B58,
            ### plt entries
            0x400B60,  # strcmp
            0x400B70,  # read
            0x400B80,  # printf
            0x400B90,  # puts
            0x400BA0,  # exit
            0x400BB0,  # open
            0x400BC0,  # __libc_start_main
        }

        function_features = {
            0x400868: {  # rejected
                "returning": False,
            }
        }

        return_edges = {
            (0x40084C, 0x400A04),
        }  # returning edge from accepted to main

        self.cfg_fast_functions_check("mips", "fauxware", functions, function_features)
        self.cfg_fast_edges_check("mips", "fauxware", return_edges)

    def test_mips_elf_fast_indirect_jump_resolver(self):
        bin_path = os.path.join(test_location, "mips", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        # enable profiling for MipsElfFast
        # FIXME: The result might be different if other test cases that run in parallel mess with the profiling setting
        mips_elf_fast.enable_profiling()
        _ = proj.analyses.CFG()
        mips_elf_fast.disable_profiling()
        assert mips_elf_fast.HITS_CASE_1 >= 10

    @staticmethod
    def _call_targets(cfg, block_addr: int) -> set[int]:
        node = cfg.model.get_any_node(block_addr)
        assert node is not None
        return {dst.addr for _, dst, data in cfg.graph.out_edges(node, data=True) if data["jumpkind"] == "Ijk_Call"}

    @staticmethod
    def _successor_nodes(cfg: CFGFast, block_addr: int) -> list[CFGNode]:
        node = cfg.model.get_any_node(block_addr)
        assert node is not None
        return node.successors

    def test_mips_elf_fast_t9_loaded_in_predecessor_block(self):
        # 0x43ba08: lw $t9, -0x7fcc($gp)     the delay slot of the branch that ends the previous block
        # 0x43ba0c: addiu $t9, $t9, -0x4d9c
        # 0x43ba10: jalr $t9
        proj = angr.Project(os.path.join(test_location, "mipsel", "busybox"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x43B1A0, 0x43BAA0), (0x436380, 0x436560)],
            function_starts=[0x43B2E8],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
        )

        assert self._call_targets(cfg, 0x43BA0C) == {0x43B264}
        # The address of the calling function plus the two addiu operands are not functions
        assert 0x43654C not in cfg.kb.functions
        assert 0x436488 not in cfg.kb.functions

    def test_mips_elf_fast_t9_does_not_survive_a_call(self):
        # 0x4fbb50: jalr $t9    a call to __assert_fail at 0x44b490
        # 0x4fbb58: jalr $t9    other blocks branch to this call and load t9 in their delay slots
        proj = angr.Project(os.path.join(test_location, "mips64", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x4FAF98, 0x4FBB60), (0x44B490, 0x44B4A0)],
            function_starts=[0x4FAF98],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
        )

        assert 0x44B490 not in self._call_targets(cfg, 0x4FBB58)

    def test_mips_elf_fast_gp_setup_after_first_block(self):
        # 0x50a328: beqz $a0, 0x50a368
        # 0x50a338: lui $gp, 0xb; daddu $gp, $gp, $t9; daddiu $gp, $gp, -0x2b18
        # 0x50a344: ld $t9, -0x7da0($gp)
        # 0x50a34c: jalr $t9
        proj = angr.Project(os.path.join(test_location, "mips64", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x50A328, 0x50A370)],
            function_starts=[0x50A328],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
        )

        assert self._call_targets(cfg, 0x50A330) == {0x48BB90}

    def test_mips_delay_slot_as_a_jump_target(self):
        # The PLT stub at 0x400970 ends with a `jr $t9`, and its delay slot is the first instruction of the next stub
        proj = angr.Project(os.path.join(test_location, "mips", "longinit"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        extern = proj.loader.extern_object
        for stub, name in [(0x400970, "__libc_start_main"), (0x400980, "__isoc99_scanf")]:
            node = cfg.model.get_any_node(stub)
            assert node is not None
            assert [n.addr for n in node.successors] == [extern.get_pseudo_addr(name)]

        # `break` does not have a delay slot, so the block at 0x4b27d4 ends before the jump target at 0x4b27d8
        proj = angr.Project(os.path.join(test_location, "mips", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(0x4B2790, 0x4B27E4)], function_starts=[0x4B2790], start_at_entry=False
        )
        node = cfg.model.get_any_node(0x4B27D4)
        assert node is not None
        assert [n.addr for n in node.successors] == [0x4B27D8]

    def test_mips_jump_into_delay_slot(self):
        proj = angr.Project(os.path.join(test_location, "mips", "jump_into_delay_slot"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)

        # The `beqz` at 0x20170 is in one block with its delay slot at 0x20174, which is the target of the jump at 0x20188
        graph = cfg.kb.functions["conditional_branch"].graph
        assert {(src.addr, dst.addr) for src, dst in graph.edges()} == {
            (0x2016C, 0x20178),
            (0x2016C, 0x20184),
            (0x20174, 0x20178),
            (0x20184, 0x20174),
        }

        # The `jr` at 0x201a4 and its delay slot at 0x201a8 are both jump targets
        func = cfg.kb.functions["shared_return"]
        expected = {0x20190: 8, 0x20198: 8, 0x201A0: 4, 0x201A4: 8, 0x201A8: 4}
        assert {block.addr: block.size for block in func.graph} == expected
        for block_addr, size in expected.items():
            node = cfg.model.get_any_node(block_addr)
            assert node is not None and node.size == size

    def test_mips_branch_address_of_edges(self):
        # The exit statement of `bnez` at 0x43aef4 is in its delay slot, and the exit statement of `beql` at 0x43af00 is
        # before its delay slot
        proj = angr.Project(os.path.join(test_location, "mips64", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(0x43AED0, 0x43AF10)], function_starts=[0x43AED0], start_at_entry=False
        )
        for block_addr, branch_ins_addr in [(0x43AEE8, 0x43AEF4), (0x43AEFC, 0x43AF00)]:
            node = cfg.model.get_any_node(block_addr)
            assert node is not None
            assert {d["ins_addr"] for _, _, d in cfg.graph.out_edges(node, data=True)} == {branch_ins_addr}

    def test_mips_elf_fast_annulled_delay_slot(self):
        # 0x5446dc: ld $t9, 0x38($v0)
        # 0x5446e0: beql $t9, $zero, 0x5446f4
        # 0x5446e4: ld $t9, -0x5b30($gp)    the delay slot only runs when the branch is taken
        # 0x5446e8: jalr $t9
        proj = angr.Project(os.path.join(test_location, "mips64", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x5446A8, 0x544730), (0x4A5E08, 0x4A5E18)],
            function_starts=[0x5446A8],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
        )

        assert 0x4A5E08 not in self._call_targets(cfg, 0x5446E8)
        # The call after the taken branch uses the value from the delay slot
        assert self._call_targets(cfg, 0x5446F4) == {0x4A5E08}

    def _mips_cfg(self, name: str, regions: list[tuple[int, int]], python_resolver: bool) -> CFGFast:
        proj = angr.Project(os.path.join(test_location, name), auto_load_libs=False)
        kwargs = {}
        if python_resolver:
            kwargs["indirect_jump_resolvers"] = python_indirect_jump_resolvers(proj, mips_elf_fast.MipsElfFastResolver)
        return proj.analyses.CFGFast(
            normalize=True, regions=regions, function_starts=[regions[0][0]], start_at_entry=False, **kwargs
        )

    def test_mips_tail_call_after_gp_is_reloaded(self):
        # sub_50b038 reloads gp from the stack at 0x50b074 after a call, and then loads t9 through gp:
        # 0x50b07c: lw $t9, -0x79c4($gp)
        # 0x50b08c: jr $t9
        for python_resolver in (False, True):
            cfg = self._mips_cfg("mips/busybox", [(0x50B038, 0x50B094), (0x42600C, 0x426010)], python_resolver)
            assert [n.addr for n in self._successor_nodes(cfg, 0x50B07C)] == [0x42600C]

            # hash_free calls free in the same way at 0x40fae0
            cfg = self._mips_cfg("mips/dir", [(0x40F9AC, 0x40FAE8)], python_resolver)
            assert [n.name for n in self._successor_nodes(cfg, 0x40FAC4)] == ["free"]

    def test_mips_tail_call_starts_a_function(self):
        # malloc jumps to 0x484e00 through t9. The code there computes gp from t9 and calls 0x47e84c through gp.
        for python_resolver in (False, True):
            cfg = self._mips_cfg("mips/libc.so.6", [(0x48483C, 0x484E48)], python_resolver)
            assert [n.addr for n in self._successor_nodes(cfg, 0x484B5C)] == [0x484E00]
            assert cfg.kb.functions[0x484E00].info["gp"] == 0x583960
            assert 0x47E84C in {n.addr for n in self._successor_nodes(cfg, 0x484E00)}

            # The function at 0x54549c ends with a jump through t9 to the next function
            cfg = self._mips_cfg("mips/libc.so.6", [(0x54549C, 0x545800)], python_resolver)
            assert [n.addr for n in self._successor_nodes(cfg, 0x545630)] == [0x545668]
            assert cfg.kb.functions[0x54549C].returning is True
            assert 0x545668 not in cfg.kb.functions[0x54549C].block_addrs_set
            assert cfg.kb.functions.contains_addr(0x545668)

    def test_jump_over_a_loop_body_does_not_start_a_function(self):
        # skip_whitespace starts with a jump over the loop body at 0x43a604 to the loop condition at 0x43a608
        proj = angr.Project(os.path.join(test_location, "mips", "busybox"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(0x43A5FC, 0x43A630)], function_starts=[0x43A5FC], start_at_entry=False
        )
        assert set(cfg.kb.functions) == {0x43A5FC}
        assert {0x43A5FC, 0x43A604, 0x43A608} <= cfg.kb.functions[0x43A5FC].block_addrs_set

        # reflect.call only jumps to runtime.reflectcall at 0x61c98, which does not use the code in between
        proj = angr.Project(os.path.join(test_location, "armel", "langdetect_go_go1.10.8"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x61C88, 0x61F00)],
            function_starts=[0x61C88],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
        )
        assert cfg.kb.functions[0x61C88].block_addrs_set == {0x61C88}
        assert cfg.kb.functions.contains_addr(0x61C98)

    def test_normalize_compares_nodes_that_are_made_late(self):
        # The nodes at 0x4ede5c, 0x4ede60 and 0x4ede64 overlap. We scan the node at 0x4ede60 before the function at 0x4ede68,
        # so the node at 0x4ede60 only ends at 0x4ede68 after normalize() splits it.
        proj = angr.Project(os.path.join(test_location, "mips64", "libc.so.6"), auto_load_libs=False)
        model = None
        for regions, function_starts in [
            ([(0x4EDA78, 0x4EDA84), (0x4EDE60, 0x4EDE78)], [0x4EDA78]),
            ([(0x4EDE68, 0x4EDE78)], [0x4EDE68]),
            ([(0x4ED9D0, 0x4EE298)], [0x4ED9D0, 0x4EDE68]),
        ]:
            cfg = proj.analyses.CFGFast(
                normalize=False, regions=regions, function_starts=function_starts, start_at_entry=False, model=model
            )
            model = cfg.model

        def sizes():
            return {n.addr: n.size for n in cfg.model.nodes() if 0x4EDE5C <= n.addr < 0x4EDE78}

        assert sizes() == {0x4EDE5C: 12, 0x4EDE60: 24, 0x4EDE64: 4, 0x4EDE68: 16}
        cfg.normalize()
        assert sizes() == {0x4EDE5C: 4, 0x4EDE60: 4, 0x4EDE64: 4, 0x4EDE68: 16}

    def test_mips_indirect_call_with_several_predecessors(self):
        # 0x4d8274 and 0x4d841c are `jalr $t9`, and each of their predecessor blocks loads another callee into t9
        proj = angr.Project(os.path.join(test_location, "mips", "busybox"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, regions=[(0x4D6C50, 0x4D8500)])

        assert self._call_targets(cfg, 0x4D8274) == {0x4D3088, 0x4D2D5C, 0x4D5EAC, 0x4D6C50}
        assert self._call_targets(cfg, 0x4D841C) == {0x4D5DD8, 0x4D4C58, 0x4D5EAC, 0x4D6C50, 0x4D6E04}

    def test_call_site_with_returning_and_non_returning_callees(self):
        # The `jalr $t9` at 0x4d8274 has four callees. 0x4d6c50 does not return because it ends with a call to
        # 0x4287e0, which ends with a call to 0x405d50. The other three callees return to 0x4d827c.
        proj = angr.Project(os.path.join(test_location, "mips", "busybox"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x405D50, 0x405DB0), (0x4287E0, 0x4288DC), (0x4D6C50, 0x4D6E04), (0x4D6FD4, 0x4D8500)],
        )

        assert cfg.kb.functions[0x4D6C50].returning is False
        assert cfg.kb.functions[0x4D3088].returning is not False
        call_site = cfg.model.get_any_node(0x4D8274)
        assert call_site is not None
        fakeret_targets = [
            dst.addr for _, dst, data in cfg.graph.out_edges(call_site, data=True) if data["jumpkind"] == "Ijk_FakeRet"
        ]
        assert fakeret_targets == [0x4D827C]
        func = cfg.kb.functions[0x4D6FD4]
        return_site = func.get_node(0x4D827C)
        assert return_site is not None
        assert 0x4D8274 in {pred.addr for pred in func.transition_graph.predecessors(return_site)}

    def test_mips_indirect_call_resolved_by_a_later_predecessor(self):
        # 0x40acf8: lw $t9, -0x7d64($gp)
        # 0x40ad04: bltz $s1, 0x40ad20
        # 0x40ad14: bnez $v0, 0x40ad20      this block does not set t9
        # 0x40ad20: jalr $t9
        proj = angr.Project(os.path.join(test_location, "mipsel", "busybox"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x40AC88, 0x40AE0C), (0x40B064, 0x40B074)],
            function_starts=[0x40AC88],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
        )

        assert 0x40B064 in self._call_targets(cfg, 0x40AD20)

    @staticmethod
    def _successors(cfg, addr: int) -> set[tuple[int, str]]:
        node = cfg.model.get_any_node(addr)
        assert node is not None
        return {(dst.addr, data["jumpkind"]) for _, dst, data in cfg.graph.out_edges(node, data=True)}

    def test_calls_and_jumps_to_arm_kernel_user_helpers(self):
        # 0x415b10: mvn r0, #0xf000; sub pc, r0, #0x1f                  __aeabi_read_tp jumps to 0xffff0fe0
        # 0x415b20: push {lr}; ...; bl 0x415b10                         __errno_location
        # 0x474adc: mov r0, r4; mvn r3, #0xf000; mov lr, pc; sub pc, r3, #0x3f
        proj = angr.Project(os.path.join(test_location, "armel", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x415B10, 0x415B40), (0x474ADC, 0x474AF0)],
            function_starts=[0x415B20, 0x474ADC],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
        )

        assert self._successors(cfg, 0x415B10) == {(0xFFFF0FE0, "Ijk_Boring")}
        assert self._successors(cfg, 0x415B20) == {(0x415B10, "Ijk_Call"), (0x415B2C, "Ijk_FakeRet")}
        assert self._successors(cfg, 0x474ADC) == {(0xFFFF0FC0, "Ijk_Call"), (0x474AEC, "Ijk_FakeRet")}
        functions = cfg.kb.functions
        assert functions[0x415B10].returning is True
        assert functions[0x415B20].returning is True
        assert functions[0xFFFF0FC0].name == "_kuser_cmpxchg"
        assert functions.callgraph.has_edge(0x474ADC, 0xFFFF0FC0)

    def test_go_jumps_to_arm_kernel_user_helpers(self):
        # 0x12270: ldr pc, [pc]
        # 0x72594: ldr r0, [pc, #4]; add pc, r0, #0
        path = os.path.join(test_location, "armel", "langdetect_go_go1.15.15")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x12270, 0x1227C), (0x72594, 0x725A4)],
            function_starts=[0x12270, 0x72594],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
        )

        assert self._successors(cfg, 0x12270) == {(0xFFFF0FC0, "Ijk_Boring")}
        assert self._successors(cfg, 0x72594) == {(0xFFFF0FE0, "Ijk_Boring")}
        assert cfg.kb.functions[0x12270].returning is True
        assert cfg.kb.functions[0x72594].returning is True

    def test_function_calling_nonreturning_function_is_nonreturning(self):
        # 0x44b59c: bal 0x44b490    __assert calls __assert_fail
        # 0x44b5a4: nop; nop; nop   the padding falls into isalnum, which returns
        proj = angr.Project(os.path.join(test_location, "mips64", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, regions=[(0x44B2C0, 0x44B620)])

        functions = cfg.kb.functions
        assert functions["__assert_fail"].returning is False
        assert functions["__assert"].returning is False
        assert functions["__assert"].block_addrs_set == {0x44B580}
        assert functions["isalnum"].returning is True

    def test_function_disabling_interrupts_is_returning(self):
        # 0x4599f8: cpsid i     set_extent_buffer_dirty disables interrupts in the middle of the function
        # 0x42bf98: bl 0x4599e8 btrfs_mark_buffer_dirty checks the result of the call and returns
        proj = angr.Project(os.path.join(test_location, "armel", "btrfs.ko"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, regions=[(0x4599E8, 0x459AB8), (0x42BF04, 0x42BFA8)])

        assert cfg.kb.functions["set_extent_buffer_dirty"].returning is True
        assert cfg.kb.functions["btrfs_mark_buffer_dirty"].returning is True

    def test_unscanned_return_sites_are_not_lifted_in_python(self):
        # authenticate calls strcmp, which returns to 0x40068e. CFGFast finds that strcmp returns before it scans the
        # return site.
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        with mock.patch.object(proj.factory, "snippet", side_effect=AssertionError) as snippet:
            cfg = proj.analyses.CFGFast(normalize=True)

        snippet.assert_not_called()
        authenticate = cfg.kb.functions["authenticate"]
        assert authenticate.get_call_return(0x400664) == 0x40068E
        return_site = authenticate.get_node(0x40068E)
        assert return_site is not None
        assert return_site.size == 4

    def test_unresolvable_call_does_not_make_function_nonreturning(self):
        # 0x49cb3e: blx r3    pthread_exit ends with a call to a function pointer
        proj = angr.Project(os.path.join(test_location, "armhf", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True, regions=[(0x49CB1C, 0x49CB40)], function_starts=[0x49CB1D], start_at_entry=False
        )

        assert [n.name for n in self._successor_nodes(cfg, 0x49CB31)] == ["UnresolvableCallTarget"]
        assert cfg.kb.functions["pthread_exit"].returning is True

    def test_unresolvable_jump_does_not_make_function_nonreturning(self):
        # 0x41c734: jr $t9    the target is known on one of the two paths
        proj = angr.Project(os.path.join(test_location, "mips", "busybox"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x41C6F0, 0x41C740), (0x406830, 0x406840)],
            function_starts=[0x41C6F0],
            start_at_entry=False,
        )

        successors = self._successor_nodes(cfg, 0x41C734)
        assert {n.name for n in successors if n.is_simprocedure} == {"UnresolvableJumpTarget"}
        assert {n.addr for n in successors if not n.is_simprocedure} == {0x406830}
        assert cfg.kb.functions[0x41C6F0].returning is True

    def test_jump_to_own_start_does_not_make_function_returning(self):
        # log.Fatalf ends with a call to os.Exit. Its other path grows the stack and jumps back to the function start.
        proj = angr.Project(
            os.path.join(test_location, "x86_64", "go", "corpus", "age-keygen-v1.3.1-linux-amd64"),
            auto_load_libs=False,
        )
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x4AABA0, 0x4AAC20), (0x4BECA0, 0x4BED2A)],
            function_starts=[0x4BECA0],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
        )

        assert cfg.kb.functions["os.Exit"].returning is False
        assert (0x4BED25, 0x4BECA0) in {(src.addr, dst.addr) for src, dst in cfg.graph.edges()}
        assert cfg.kb.functions["log.Fatalf"].returning is False

    def test_pending_jobs_of_returning_functions_are_popped_first(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        pending_jobs = PendingJobs(proj.kb, lambda func_addr, job: None)
        for addr, callee in ((0x1, 0x100), (0x2, 0x200), (0x3, 0x300), (0x4, 0x200)):
            pending_jobs.add_job(CFGJob(addr, 0x1000, "Ijk_FakeRet", returning_source=callee))
        pending_jobs.add_returning_function(0x200)
        pending_jobs.add_returning_function(0x100)

        def pop(returning: bool) -> int | None:
            job = pending_jobs.pop_job(returning=returning)
            return None if job is None else job.addr

        assert [pop(True) for _ in range(4)] == [0x4, 0x2, 0x1, None]
        # A returning function may get new pending jobs after all of its pending jobs were popped
        pending_jobs.add_job(CFGJob(0x5, 0x1000, "Ijk_FakeRet", returning_source=0x200))
        assert pop(True) == 0x5
        assert pop(False) == 0x3
        assert not pending_jobs

    def test_cfg_loop_unrolling(self):
        edges = {
            (0x400658, 0x400636),
            (0x400658, 0x400661),
            (0x400651, 0x400636),
            (0x400651, 0x400661),
        }

        self.cfg_fast_edges_check("x86_64", "cfg_loop_unrolling", edges)

    def test_cfg_switches_x86_64(self):
        edges = {
            # jump table 0 in func_0
            (0x40053A, 0x400547),
            (0x40053A, 0x400552),
            (0x40053A, 0x40055D),
            (0x40053A, 0x400568),
            (0x40053A, 0x400573),
            (0x40053A, 0x400580),
            (0x40053A, 0x40058D),
            # jump table 0 in func_1
            (0x4005BC, 0x4005C9),
            (0x4005BC, 0x4005D8),
            (0x4005BC, 0x4005E7),
            (0x4005BC, 0x4005F6),
            (0x4005BC, 0x400605),
            (0x4005BC, 0x400614),
            (0x4005BC, 0x400623),
            (0x4005BC, 0x400632),
            (0x4005BC, 0x40063E),
            (0x4005BC, 0x40064A),
            (0x4005BC, 0x4006B0),
            # jump table 1 in func_1
            (0x40065A, 0x400667),
            (0x40065A, 0x400673),
            (0x40065A, 0x40067F),
            (0x40065A, 0x40068B),
            (0x40065A, 0x400697),
            (0x40065A, 0x4006A3),
            # jump table 0 in main
            (0x4006E1, 0x4006EE),
            (0x4006E1, 0x4006FA),
            (0x4006E1, 0x40070B),
            (0x4006E1, 0x40071C),
            (0x4006E1, 0x40072D),
            (0x4006E1, 0x40073E),
            (0x4006E1, 0x40074F),
            (0x4006E1, 0x40075B),
        }

        self.cfg_fast_edges_check("x86_64", "cfg_switches", edges)

    def test_cfg_switches_armel(self):
        edges = {
            # jump table 0 in func_0
            (0x10434, 0x10488),
            (0x10434, 0x104E8),
            (0x10434, 0x10498),
            (0x10434, 0x104A8),
            (0x10434, 0x104B8),
            (0x10434, 0x104C8),
            (0x10434, 0x104D8),
            (0x10454, 0x104E8),  # default case
            # jump table 0 in func_1
            (0x10524, 0x105CC),
            (0x10524, 0x106B4),
            (0x10524, 0x105D8),
            (0x10524, 0x105E4),
            (0x10524, 0x105F0),
            (0x10524, 0x105FC),
            (0x10524, 0x10608),
            (0x10524, 0x10614),
            (0x10524, 0x10620),
            (0x10524, 0x1062C),
            (0x10524, 0x10638),
            (0x10534, 0x106B4),  # default case
            # jump table 1 in func_1
            (0x10650, 0x106A4),  # default case
            (0x10640, 0x10668),
            (0x10640, 0x10674),
            (0x10640, 0x10680),
            (0x10640, 0x1068C),
            (0x10640, 0x10698),
            # jump table 0 in main
            (0x10734, 0x107FC),
            (0x10734, 0x10808),
            (0x10734, 0x10818),
            (0x10734, 0x10828),
            (0x10734, 0x10838),
            (0x10734, 0x10848),
            (0x10734, 0x10858),
            (0x10734, 0x10864),
            (0x10744, 0x10864),  # default case
        }

        self.cfg_fast_edges_check("armel", "cfg_switches", edges)

    def test_cfg_switches_s390x(self):
        edges = {
            # jump table 0 in func_0
            (0x4007D4, 0x4007EA),  # case 1
            (0x4007D4, 0x4007F4),  # case 3
            (0x4007D4, 0x4007FE),  # case 5
            (0x4007D4, 0x400808),  # case 7
            (0x4007D4, 0x400812),  # case 9
            (0x4007D4, 0x40081C),  # case 12
            (0x4007C0, 0x4007CA),  # default case
            # jump table 0 in func_1
            (0x400872, 0x4008AE),  # case 2
            (0x400872, 0x4008BE),  # case 10
            (0x400872, 0x4008CE),  # case 12
            (0x400872, 0x4008DE),  # case 14
            (0x400872, 0x4008EE),  # case 15
            (0x400872, 0x4008FE),  # case 16
            (0x400872, 0x40090E),  # case 22
            (0x400872, 0x40091E),  # case 24
            (0x400872, 0x40092E),  # case 28
            (0x400872, 0x400888),  # case 38
            (0x400848, 0x400854),  # default case (1)
            (0x400872, 0x400854),  # default case (2)
            # jump table 1 in func_1
            (0x40093E, 0x400984),  # case 1
            (0x40093E, 0x400974),  # case 2
            (0x40093E, 0x400964),  # case 3
            (0x40093E, 0x400954),  # case 4
            (0x40093E, 0x400994),  # case 5
            (0x400898, 0x40089E),  # default case (1)
            # jump table 0 in main
            # case 1, 3, 5, 7, 9: optimized out
            (0x400638, 0x40064E),  # case 2
            (0x400638, 0x400692),  # case 4
            (0x400638, 0x4006A4),  # case 6
            (0x400638, 0x40066E),  # case 8
            (0x400638, 0x400680),  # case 10
            # case 45: optimized out
            (0x40062C, 0x40065C),  # default case
        }

        self.cfg_fast_edges_check("s390x", "cfg_switches", edges)

    def test_cfg_about_time(self):
        # This is to test the correctness of the PLT stub removal in CFGBase
        proj = angr.Project(os.path.join(test_location, "x86_64", "about_time"), auto_load_libs=False)
        cfg = proj.analyses.CFG()

        # a PLT stub that should be removed
        assert 0x401026 not in cfg.kb.functions
        # a PLT stub that should be removed
        assert 0x4010A6 not in cfg.kb.functions
        # a PLT stub that should be removed
        assert 0x40115E not in cfg.kb.functions
        # the start function that should not be removed
        assert proj.entry in cfg.kb.functions

    def test_cfg_function_stubs_with_single_jumpouts(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "printenv-rust-stripped"), auto_load_libs=False)
        # Scan only the 64KB around the two functions: the whole-binary CFG takes over a minute, and the stub/function
        # split is decided by their immediate neighbourhood (a 4KB window is too narrow to recover 0x486500).
        cfg = proj.analyses.CFG(regions=[(0x480000, 0x490000)], start_at_entry=False)

        # the function at 0x4864f0 is a function stub that jumps directly to function at 0x486500. ensure that CFGFast
        # discovers both functions correctly instead of merging them together
        assert cfg.kb.functions.contains_addr(0x4864F0)
        assert cfg.kb.functions.contains_addr(0x486500)
        func_jump_stub = cfg.kb.functions.get_by_addr(0x4864F0)
        assert len(func_jump_stub.block_addrs_set) == 1
        assert len(func_jump_stub.jumpout_sites) == 1

    #
    # Serialization
    #

    def test_serialization_cfgnode(self):
        path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast()
        # the first node
        node = cfg.model.get_any_node(proj.entry)
        assert node is not None

        b = node.serialize()
        assert len(b) > 0
        new_node = CFGNode.parse(b)
        assert new_node.addr == node.addr
        assert new_node.size == node.size
        assert new_node.block_id == node.block_id

    def test_serialization_cfgfast(self):
        path = os.path.join(test_location, "x86_64", "fauxware")
        proj1 = angr.Project(path, auto_load_libs=False)
        proj2 = angr.Project(path, auto_load_libs=False)

        cfg = proj1.analyses.CFGFast()
        # parse the entire graph
        b = cfg.model.serialize()
        assert len(b) > 0

        # simulate importing a cfg from another tool
        cfg_model = CFGModel.parse(b, cfg_manager=proj2.kb.cfgs)

        assert len(cfg_model.graph.nodes) == len(cfg.graph.nodes)
        assert len(cfg_model.graph.edges) == len(cfg.graph.edges)

        n1 = cfg.model.get_any_node(proj1.entry)
        n2 = cfg_model.get_any_node(proj1.entry)
        assert n1 == n2

    #
    # CFG instance copy
    #

    def test_cfg_copy(self):
        path = os.path.join(test_location, "cgc", "CADET_00002")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast()
        cfg_copy = cfg.copy()
        for attribute in cfg_copy.__dict__:
            if attribute in ["_graph", "_seg_list", "_model"]:
                continue
            assert getattr(cfg, attribute) == getattr(cfg_copy, attribute)

        assert id(cfg.model) != id(cfg_copy.model)
        assert id(cfg.model.graph) != id(cfg_copy.model.graph)
        assert id(cfg._seg_list) != id(cfg_copy._seg_list)

    #
    # Alignment bytes
    #

    def test_cfg_0_pe_msvc_debug_nocc(self):
        filename = os.path.join("windows", "msvc_cfg_0_debug.exe")
        proj = angr.Project(os.path.join(test_location, "x86_64", filename), auto_load_libs=False)
        cfg = proj.analyses.CFGFast()

        # make sure 0x140015683 is marked as alignments
        sort = cfg._seg_list.occupied_by_sort(0x140016583)
        assert sort == "alignment"

        assert 0x140015683 not in cfg.kb.functions

    def _region_cfg(self, binary: str, start: int, end: int):
        proj = angr.Project(os.path.join(test_location, binary), auto_load_libs=False)
        return proj.analyses.CFGFast(
            normalize=True,
            regions=[(start, end)],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
        )

    def test_zero_prefixed_instruction_is_not_padding_mips_be(self):
        # 0x412e58: b 0x412ca8; addiu $a0, $zero, 4
        # 0x412e60: move $t6, $zero    00 00 70 25
        # 0x412e64: b 0x412ae4
        cfg = self._region_cfg(os.path.join("mips", "dir"), 0x412E50, 0x412E6C)

        assert cfg.model.get_any_node(0x412E60) is not None
        assert cfg._seg_list.occupied_by_sort(0x412E60) == "code"
        assert 0x412E64 not in cfg.kb.functions

    def test_zero_prefixed_instruction_is_not_padding_mips_le(self):
        # 0x42734c: jr $ra; addiu $sp, $sp, 0x230
        # 0x427354: lw $a1, ($a1)      00 00 a5 8c
        # 0x427358: lw $a0, ($a0)
        cfg = self._region_cfg(os.path.join("mipsel", "busybox"), 0x427344, 0x427364)

        assert cfg.model.get_any_node(0x427354) is not None
        assert cfg._seg_list.occupied_by_sort(0x427354) == "code"
        assert 0x427358 not in cfg.kb.functions

    def test_zero_words_before_zero_prefixed_instruction_mips(self):
        # 0x40de18: nop; nop
        # 0x40de20: move $v0, $a0      00 80 10 25
        cfg = self._region_cfg(os.path.join("mips", "dir"), 0x40DE08, 0x40DE40)

        assert cfg._seg_list.occupied_by_sort(0x40DE18) == "alignment"
        assert cfg._seg_list.occupied_by_sort(0x40DE1C) == "alignment"
        assert cfg.model.get_any_node(0x40DE20) is not None

    #
    # Indirect jump resolvers
    #

    # For test cases for jump table resolver, please refer to test_jumptables.py

    def test_resolve_x86_elf_pic_plt(self):
        path = os.path.join(test_location, "i386", "fauxware_pie")
        proj = angr.Project(path, load_options={"auto_load_libs": False})

        cfg = proj.analyses.CFGFast(retedges=True)

        # puts
        puts_node = cfg.model.get_any_node(0x4005B0)
        assert puts_node is not None

        # there should be only one successor, which jumps to SimProcedure puts
        assert len(puts_node.successors) == 1
        puts_successor = puts_node.successors[0]
        assert puts_successor.addr == proj.loader.find_symbol("puts").rebased_addr

        # the SimProcedure puts should have more than one successors, which are all return targets
        assert len(puts_successor.successors) == 3
        simputs_successor = puts_successor.successors
        return_targets = {a.addr for a in simputs_successor}
        assert return_targets == {0x400800, 0x40087E, 0x4008B6}

    #
    # Function names
    #

    def test_function_names_for_unloaded_libraries(self):
        path = os.path.join(test_location, "i386", "fauxware_pie")
        proj = angr.Project(path, load_options={"auto_load_libs": False})

        cfg = proj.analyses.CFGFast()

        function_names = [f.name if not f.is_plt else "plt_" + f.name for f in cfg.functions.values()]

        assert "plt_puts" in function_names
        assert "plt_read" in function_names
        assert "plt___stack_chk_fail" in function_names
        assert "plt_exit" in function_names
        assert "puts" in function_names
        assert "read" in function_names
        assert "__stack_chk_fail" in function_names
        assert "exit" in function_names

    #
    # Basic blocks
    #

    def test_block_instruction_addresses_armhf(self):
        path = os.path.join(test_location, "armhf", "fauxware")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast()

        main_func = cfg.kb.functions["main"]

        # all instruction addresses of the block must be odd
        block = next(b for b in main_func.blocks if b.addr == main_func.addr)

        assert len(block.instruction_addrs) == 12
        for instr_addr in block.instruction_addrs:
            assert instr_addr % 2 == 1

        main_node = cfg.model.get_any_node(main_func.addr)
        assert main_node is not None
        assert len(main_node.instruction_addrs) == 12
        for instr_addr in main_node.instruction_addrs:
            assert instr_addr % 2 == 1

    #
    # Tail-call optimization detection
    #

    def test_tail_call_optimization_detection_armel(self):
        # GitHub issue #1286

        path = os.path.join(test_location, "armel", "Nucleo_read_hyperterminal-stripped.elf")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(
            resolve_indirect_jumps=True,
            force_complete_scan=False,
            normalize=True,
            symbols=False,
            detect_tail_calls=True,
            data_references=True,
            retedges=True,
        )

        all_func_addrs = set(cfg.functions.keys())
        assert 0x80010B5 not in all_func_addrs
        assert 0x8003EF9 not in all_func_addrs
        assert 0x8008419 not in all_func_addrs

        # Functions that are jumped to from tail-calls
        tail_call_funcs = [
            0x8002BC1,
            0x80046C1,
            0x8000281,
            0x8001BDB,
            0x8002839,
            0x80037AD,
            0x8002C09,
            0x8004165,
            0x8004BE1,
            0x8002EB1,
        ]
        for member in tail_call_funcs:
            assert member in all_func_addrs

        # also test for tailcall return addresses

        # mapping of return blocks to return addrs that are the actual callers of certain tail-calls endpoints
        tail_call_return_addrs = {
            0x8002BD9: [0x800275F],  # 0x8002bc1
            0x80046D7: [0x800275F],  # 0x80046c1
            0x80046ED: [0x800275F],  # 0x80046c1
            0x8001BE7: [0x800068D, 0x8000695],  # 0x8001bdb ??
            0x800284D: [0x800028B, 0x80006E1, 0x80006E7],  # 0x8002839
            0x80037F5: [0x800270B, 0x8002733, 0x8002759, 0x800098F, 0x8000997],  # 0x80037ad
            0x80037EF: [0x800270B, 0x8002733, 0x8002759, 0x800098F, 0x8000997],  # 0x80037ad
            0x8002CC9: [
                0x8002D3B,
                0x8002B99,
                0x8002E9F,
                0x80041AD,
                0x8004C87,
                0x8004D35,
                0x8002EFB,
                0x8002BE9,
                0x80046EB,
                0x800464F,
                0x8002A09,
                0x800325F,
                0x80047C1,
            ],  # 0x8002c09
            0x8004183: [0x8002713],  # 0x8004165
            0x8004C31: [0x8002713],  # 0x8004be1
            0x8004C69: [0x8002713],  # 0x8004be1
            0x8002EF1: [0x800273B],
        }  # 0x8002eb1

        # check all expected return addrs are present
        for returning_block_addr, expected_return_addrs in tail_call_return_addrs.items():
            returning_block = cfg.model.get_any_node(returning_block_addr)
            return_block_addrs = [rb.addr for rb in cfg.model.get_successors(returning_block)]
            msg = (
                f"{returning_block_addr:x}: unequal sizes of expected_addrs "
                f"[{len(expected_return_addrs)}] and return_block_addrs "
                f"[{len(return_block_addrs)}]"
            )
            assert len(return_block_addrs) == len(expected_return_addrs), msg
            for expected_addr in expected_return_addrs:
                msg = f"expected retaddr {expected_addr:x} not found for returning_block {returning_block_addr:x}"
                assert expected_addr in return_block_addrs, msg

    #
    # Incorrect function-leading blocks merging
    #

    def test_function_leading_blocks_merging(self):
        # GitHub issue #1312

        path = os.path.join(test_location, "armel", "Nucleo_read_hyperterminal-stripped.elf")
        proj = angr.Project(path, arch=archinfo.ArchARMCortexM(), auto_load_libs=False)

        cfg = proj.analyses.CFGFast(
            resolve_indirect_jumps=True,
            force_complete_scan=True,
            normalize=True,
            symbols=False,
            detect_tail_calls=True,
        )

        assert 0x8000799 in cfg.kb.functions
        assert 0x800079B not in cfg.kb.functions
        assert 0x800079B not in cfg.kb.functions[0x8000799].block_addrs_set
        assert 0x8000799 in cfg.kb.functions[0x8000799].block_addrs_set
        assert next(iter(b for b in cfg.kb.functions[0x8000799].blocks if b.addr == 0x8000799)).size == 6

    #
    # Blanket
    #

    def test_blanket_fauxware(self):
        path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast()

        cfb = proj.analyses.CFBlanket(kb=cfg.kb)

        # it should raise a key error when calling floor_addr on address 0 because nothing is mapped there
        # an instruction (or a block) starts at 0x400580
        assert cfb.floor_addr(0x400581) == 0x400580
        # a block ends at 0x4005a9 (exclusive)
        assert cfb.ceiling_addr(0x400581) == 0x4005A9

    #
    # CFG with patches
    #

    def test_constant_resolver_cache_is_discarded(self):
        path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(path, auto_load_libs=False)
        propagations = proj.kb.propagations

        cached_func_addrs: set[int] = set()
        discarded_func_addrs: set[int] = set()
        update = propagations.update
        discard = propagations.discard

        def record_update(prop_key, model):
            if prop_key[0] == "FCP":
                cached_func_addrs.add(prop_key[1])
            update(prop_key, model)

        def record_discard(prop_key):
            if prop_key[0] == "FCP" and propagations.exists(prop_key):
                discarded_func_addrs.add(prop_key[1])
            discard(prop_key)

        propagations.update = record_update
        propagations.discard = record_discard
        # the Python ConstantResolver caches its results in kb.propagations
        proj.analyses.CFGFast(indirect_jump_resolvers=python_indirect_jump_resolvers(proj, ConstantResolver))

        assert cached_func_addrs
        # the cached result of each function is discarded when the function is completed
        assert discarded_func_addrs == cached_func_addrs
        for func_addr in cached_func_addrs:
            assert not propagations.exists(("FCP", func_addr))

    def test_rust_constant_resolver_cache_is_discarded(self):
        # the Rust ConstantResolver caches its results in the resolver chain
        path = os.path.join(test_location, "x86_64", "fauxware")
        release = CFGFast._release_ijr_chain
        discarded_func_addrs: set[int] = set()
        left: list[int] = []

        class RecordingCFGFast(CFGFast):
            """
            A CFGFast that records the functions whose cached results are discarded.
            """

            def _discard_constant_propagations(self, func_addrs):
                assert self._ijr_chain is not None
                cached = set(self._ijr_chain.cached_functions())
                discarded_func_addrs.update(cached.intersection(func_addrs))
                super()._discard_constant_propagations(func_addrs)
                assert not cached.intersection(func_addrs).intersection(self._ijr_chain.cached_functions())

        def record_release(cfg):
            left.extend(cfg._ijr_chain.cached_functions())
            release(cfg)

        # the block scanner calls an overridden _discard_constant_propagations
        proj = angr.Project(path, auto_load_libs=False)
        with mock.patch.object(CFGFast, "_release_ijr_chain", record_release):
            cfg = proj.analyses[RecordingCFGFast].prep()()
        assert cfg._ijr_stats.get("ConstantResolver:rust", 0) > 0
        assert discarded_func_addrs and not left
        assert not proj.kb.propagations._propagations

        # the block scanner updates the resolver chain by itself when there is no propagation result
        proj = angr.Project(path, auto_load_libs=False)
        with mock.patch.object(CFGFast, "_release_ijr_chain", record_release):
            cfg = proj.analyses.CFGFast()
        assert cfg._ijr_stats.get("ConstantResolver:rust", 0) > 0
        assert not left
        assert not proj.kb.propagations._propagations

    def test_constant_propagations_added_during_scan_are_discarded(self):
        path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(path, auto_load_libs=False)
        propagations = proj.kb.propagations
        main_addr = proj.loader.find_symbol("main").rebased_addr
        discarded_func_addrs: set[int] = set()
        discard = propagations.discard

        def record_discard(prop_key):
            if propagations.exists(prop_key):
                discarded_func_addrs.add(prop_key[1])
            discard(prop_key)

        def add_propagation(*args, **kwargs):  # pylint:disable=unused-argument
            if main_addr not in discarded_func_addrs:
                propagations.update(("FCP", main_addr), PropagationModel(("FCP", main_addr)))

        propagations.discard = record_discard
        assert propagations.is_empty()
        cfg = proj.analyses.CFGFast(progress_callback=add_propagation)
        assert cfg._block_scan_stats["qe:B.newly_completed"] > 0
        # the result is discarded when main is completed, not at the end of the analysis
        assert discarded_func_addrs == {main_addr}
        assert propagations.is_empty()

    def test_unresolvable_targets(self):
        path = os.path.join(test_location, "cgc", "CADET_00002")
        proj = angr.Project(path, auto_load_libs=False)

        proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions[0x080489E0]

        true_endpoint_addrs = {0x8048BBC, 0x8048AF5, 0x8048B5C, 0x8048A41, 0x8048AA8}
        endpoint_addrs = {node.addr for node in func.endpoints}
        assert len(endpoint_addrs.symmetric_difference(true_endpoint_addrs)) == 0

    def test_indirect_jump_to_outside(self):
        # an indirect jump might be jumping to outside as well
        path = os.path.join(test_location, "mipsel", "libndpi.so.4.0.0")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast()

        assert len(list(cfg.functions[0x404EE4].blocks)) == 3
        assert {ep.addr for ep in cfg.functions[0x404EE4].endpoints} == {
            0x404F00,
            0x404F08,
        }

    def test_plt_stub_has_one_jumpout_site(self):
        # each PLT stub must have exactly one jumpout site
        path = os.path.join(test_location, "x86_64", "1after909")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()

        for func in cfg.kb.functions.values():
            if func.is_plt:
                assert len(func.jumpout_sites) == 1

    def test_generate_special_info(self):
        path = os.path.join(test_location, "mipsel", "fauxware")
        proj = angr.Project(path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast()

        assert any(func.info for func in cfg.functions.values())
        assert cfg.functions["main"].info["gp"] == 0x418CA0

    def test_load_from_shellcode(self):
        proj = angr.load_shellcode("loop: dec ecx; jnz loop; ret", "x86")
        cfg = proj.analyses.CFGFast()

        assert len(cfg.model.graph) == 2

    def test_entry_jump_within_function_symbol_is_not_tail_jump(self):
        """Loop rotation may put an unconditional jump at a function's entry."""
        binary_path = os.path.join(test_location, "x86_64", "cfg_entry_jump_within_function")
        proj = angr.Project(binary_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        function_symbol = proj.loader.find_symbol("rotated_loop")
        assert function_symbol is not None
        function_addr = function_symbol.rebased_addr
        entry = cfg.model.get_any_node(function_addr)

        assert entry is not None
        assert len(entry.successors) == 1
        assert entry.successors[0].function_address == function_addr
        assert entry.successors[0].addr in {node.addr for node in cfg.functions[function_addr].graph}

    def test_entry_tail_jump_to_lower_unnamed_function_armel(self):
        """asctime_r is `mov r2, #26; b <callee>` where the static callee lies below it, has no symbol, and is only
        reached by tail jumps."""
        binary_path = os.path.join(test_location, "armel", "libc.so.6")
        proj = angr.Project(binary_path, auto_load_libs=False)
        base = proj.loader.main_object.mapped_base
        thunk_addr, callee_addr = base + 0x8A888, base + 0x8A73C
        cfg = proj.analyses.CFGFast(
            symbols=False,
            function_starts=[thunk_addr],
            regions=[(callee_addr, base + 0x8A890)],
            start_at_entry=False,
            force_smart_scan=False,
            force_complete_scan=False,
            normalize=True,
        )

        assert callee_addr in cfg.functions
        thunk = cfg.functions[thunk_addr]
        assert thunk.block_addrs_set == {thunk_addr}
        assert {node.addr for node in thunk.jumpout_sites} == {thunk_addr}
        entry = cfg.model.get_any_node(thunk_addr)
        assert entry is not None
        assert [(succ.addr, succ.function_address) for succ in entry.successors] == [(callee_addr, callee_addr)]
        assert len(cfg.functions[callee_addr].block_addrs_set) > 1

    def test_starting_point_ordering(self):
        # project entry should always be first
        # so edge/path to unlabeled main function from _start
        # is correctly generated

        path = os.path.join(test_location, "armel", "start_ordering")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(retedges=True)

        # if ordering is incorrect, edge to function 0x103D4 will not exist
        n = cfg.model.get_any_node(proj.entry)
        assert n is not None
        assert len(n.successors) > 0
        assert len(n.successors[0].successors) > 0
        assert len(n.successors[0].successors[0].successors) == 3

        # now checking if path to the "real main" exists
        assert len(n.successors[0].successors[0].successors[1].successors) > 0
        n = n.successors[0].successors[0].successors[1].successors[0]

        assert len(n.successors) > 0
        assert len(n.successors[0].successors) > 0
        assert len(n.successors[0].successors[0].successors) > 0
        assert n.successors[0].successors[0].successors[0].addr == 0x103D4

    def test_error_returning(self):
        # error() is a great function: its returning depends on the value of the first argument...
        path = os.path.join(test_location, "x86_64", "mv_-O2")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()

        error_not_returning = [
            0x4030D4,
            0x403100,
            0x40313C,
            0x4031F5,
            0x40348A,
        ]

        error_returning = [0x403179, 0x4031A2, 0x403981, 0x403E30, 0x40403B]

        for error_site in error_not_returning:
            node = cfg.model.get_any_node(error_site)
            assert len(list(cfg.model.get_successors(node, excluding_fakeret=False))) == 1  # only the call successor

        for error_site in error_returning:
            node = cfg.model.get_any_node(error_site)
            assert len(list(cfg.model.get_successors(node, excluding_fakeret=False))) == 2  # both a call and a fakeret

    def test_arm_iplt_stub_reached_by_tail_jump(self):
        # wmemcpy is `lsls r2, r2, #2; b.w 0x41a5e8`, and 0x41a5e8 is `bx pc` in front of the .iplt stub at 0x41a5ec.
        # The content of the GOT slot of the stub is not an address in the loaded binary.
        path = os.path.join(test_location, "armel", "libc-2.31.so")
        proj = angr.Project(path, auto_load_libs=False)
        regions = [(0x41A5E8, 0x41A5F8), (0x4649F4, 0x4649FA)]

        for resolvers in (None, python_indirect_jump_resolvers(proj, ArmElfFastResolver)):
            cfg = proj.analyses.CFGFast(regions=regions, normalize=True, indirect_jump_resolvers=resolvers)

            assert 0x41A5EC in cfg.indirect_jumps
            assert not cfg.indirect_jumps[0x41A5EC].resolved_targets
            assert cfg.kb.functions[0x41A5EC].returning is True
            assert cfg.kb.functions["wmemcpy"].returning is True

    def test_lea_padding_is_not_merged_with_next_function(self):
        # Two `lea` instructions at 0x41e773 pad the function at 0x41e780
        path = os.path.join(test_location, "i386", "libc.so.6")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(regions=[(0x41E773, 0x41E7A0)], normalize=True)

        assert cfg.model.get_any_node(0x41E773).size == 13
        assert cfg.model.get_any_node(0x41E780) is not None
        assert cfg.kb.functions[0x41E773].block_addrs_set == {0x41E773}
        assert 0x41E780 in cfg.kb.functions
        assert 0x41E780 in cfg.kb.functions[0x41E780].block_addrs_set

    def test_nop_padding_is_not_merged_with_next_function(self):
        # Three `nop` instructions at 0x486c04 pad the function at 0x486c10
        path = os.path.join(test_location, "ppc", "libc.so.6")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(regions=[(0x486C04, 0x486C18)], normalize=True)

        assert cfg.model.get_any_node(0x486C04).size == 12
        assert cfg.kb.functions[0x486C04].block_addrs_set == {0x486C04}
        assert 0x486C10 in cfg.kb.functions
        assert 0x486C10 in cfg.kb.functions[0x486C10].block_addrs_set

    def test_arm_iplt_stub_with_unmapped_target(self):
        # The GOT slot of the .iplt stub at 0x415c74 has an IRELATIVE relocation, and its content is not an address
        # in the loaded binary. __memcpy_chk jumps to the stub.
        path = os.path.join(test_location, "armhf", "libc.so.6")
        proj = angr.Project(path, auto_load_libs=False)
        regions = [(0x415C70, 0x415C80), (0x49D36C, 0x49D380), (0x49DC5C, 0x49DC80)]

        for resolvers in (None, python_indirect_jump_resolvers(proj, ArmElfFastResolver)):
            cfg = proj.analyses.CFGFast(regions=regions, normalize=True, indirect_jump_resolvers=resolvers)

            assert 0x415C74 in cfg.indirect_jumps
            assert not cfg.indirect_jumps[0x415C74].resolved_targets
            stub_node = cfg.model.get_any_node(0x415C74)
            assert stub_node is not None
            assert [succ.name for succ in cfg.model.get_successors(stub_node)] == ["UnresolvableJumpTarget"]
            assert cfg.kb.functions[0x415C71].returning is True
            assert cfg.kb.functions.callgraph.has_edge(0x49D36D, 0x415C71)
            assert cfg.kb.functions["__memcpy_chk"].returning is True
            assert cfg.kb.functions["__chk_fail"].returning is False

    def _resolve_arm_plt_stub(self, *insns: int) -> list[list[int]]:
        """
        Get the targets that the Rust and the Python ArmElfFastResolver find for the jump in a block at 0. The word at
        address x (after the block, below 0x40) holds x + 0x40, and there is a `bx lr` at x + 0x40.
        """
        size = len(insns) * 4
        words = [*insns, *(addr + 0x40 for addr in range(size, 0x40, 4)), *([0xE12FFF1E] * 16)]
        code = b"".join(word.to_bytes(4, "little") for word in words)
        proj = angr.load_shellcode(code, "ARMEL")

        targets = []
        for use_rust in (True, False):
            resolver = ArmElfFastResolver(proj)
            resolver.use_rust = use_rust
            cfg = proj.analyses.CFGFast(
                regions=[(0, size), (0x40, 0x80)],
                function_starts=[0],
                indirect_jump_resolvers=[resolver],
                normalize=True,
            )
            node = cfg.model.get_any_node(0)
            assert node is not None
            targets.append([succ.addr for succ in cfg.model.get_successors(node) if not succ.is_simprocedure])
        return targets

    def test_arm_plt_stub(self):
        # add ip, pc, #0; add ip, ip, #4; ldr pc, [ip, #0x10]!
        assert self._resolve_arm_plt_stub(0xE28FC000, 0xE28CC004, 0xE5BCF010) == [[0x5C], [0x5C]]

    def test_arm_plt_stub_with_register_add(self):
        # add ip, pc, #0; add ip, ip, #4; add r0, r1, r2; ldr pc, [ip, #0x10]!
        assert self._resolve_arm_plt_stub(0xE28FC000, 0xE28CC004, 0xE0810002, 0xE5BCF010) == [[], []]

    def test_arm_plt_stub_with_pc_relative_register_add(self):
        # add ip, pc, #0; add r0, pc, r1; ldr pc, [ip, #0x10]!
        # The second add is Add32(0xc, r1) in VEX. The constant is the value of pc, and not an offset.
        assert self._resolve_arm_plt_stub(0xE28FC000, 0xE08F0001, 0xE5BCF010) == [[], []]

    def test_arm_plt_stub_with_vector_add(self):
        # add ip, pc, #0; add ip, ip, #4; vadd.i32 d0, d1, d2; ldr pc, [ip, #0x10]!
        assert self._resolve_arm_plt_stub(0xE28FC000, 0xE28CC004, 0xF2210802, 0xE5BCF010) == [[0x5C], [0x5C]]

    def test_kepler_server_armhf(self):
        binary_path = os.path.join(test_location, "armhf", "kepler_server")
        proj = angr.Project(binary_path, auto_load_libs=False)
        cfg = proj.analyses.CFG(
            normalize=True,
            indirect_calls_always_return=False,
        )

        func_main = cfg.kb.functions[0x10329]
        assert func_main.returning is False

        func_0 = cfg.kb.functions[0x15EE9]
        assert func_0.returning is False
        assert len(func_0.block_addrs_set) == 1

        func_1 = cfg.kb.functions[0x15D2D]
        assert func_1.returning is False

        func_2 = cfg.kb.functions[0x228C5]
        assert func_2.returning is False

        func_3 = cfg.kb.functions[0x12631]
        assert func_3.returning is True

    def test_func_in_added_segment_by_patcherex_arm(self):
        path = os.path.join(test_location, "armel", "patcherex", "replace_function_patch_with_function_reference")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            function_starts={0xA00081},
            regions=[
                (4195232, 4195244),
                (4195244, 4195324),
                (4195324, 4196016),
                (4196016, 4196024),
                (10485888, 10485950),
            ],
        )

        # Check whether the target function is in the functions list
        assert 0xA00081 in cfg.kb.functions
        # Check the number of basic blocks
        assert len(list(cfg.functions[0xA00081].blocks)) == 8

    def test_func_in_added_segment_by_patcherex_x64(self):
        path = os.path.join(test_location, "x86_64", "patchrex", "replace_function_patch_with_function_reference")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(
            normalize=True,
            function_starts={0xA0013D},
            regions=[
                (4195568, 4195591),
                (4195600, 4195632),
                (4195632, 4195640),
                (4195648, 4196418),
                (4196420, 4196429),
                (10486064, 10486213),
            ],
        )

        # Check whether the target function is in the functions list
        assert 0xA0013D in cfg.kb.functions
        # Check the number of basic blocks
        assert len(list(cfg.functions[0xA0013D].blocks)) == 7

    def test_indirect_calls_always_return_overly_aggressive(self):
        path = os.path.join(test_location, "x86_64", "ls_ubuntu_2004")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        node = cfg.model.get_any_node(0x404DB4)
        assert node is not None
        assert node.function_address == 0x40F770

    def test_removing_lock_edges(self):
        path = os.path.join(
            test_location, "x86_64", "windows", "6f289eb8c8cd826525d79b195b1cf187df509d56120427b10ea3fb1b4db1b7b5.sys"
        )
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        node = cfg.model.get_any_node(0x1400061C2)
        assert {n.addr for n in cfg.model.graph.successors(node)} == {0x1400060DC, 0x1400061D4}

    def test_security_init_cookie_identification(self):
        path = os.path.join(test_location, "x86_64", "windows", "3ware.sys")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()
        assert cfg.kb.functions[0x1C001A018].name == "_security_init_cookie"
        assert cfg.kb.functions[0x1C0010100].name == "_security_check_cookie"

    def test_security_init_cookie_identification_a(self):
        path = os.path.join(
            test_location, "x86_64", "windows", "1817a5bf9c01035bcf8a975c9f1d94b0ce7f6a200339485d8f93859f8f6d730c.exe"
        )
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()
        assert cfg.kb.functions[0x21514B5600].name == "_security_init_cookie"

    def test_security_check_cookie_identification_unknown_cookie_location(self):
        path = os.path.join(
            test_location, "x86_64", "windows", "03fb29dab8ab848f15852a37a1c04aa65289c0160d9200dceff64d890b3290dd"
        )
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast()
        assert cfg.kb.functions[0x14710].name == "_security_check_cookie"
        assert cfg.kb.labels[0x17108] == "_security_cookie"

    def test_pe_unmapped_section_data(self):
        path = os.path.join(
            test_location, "i386", "windows", "0b6e56e2325f8e34fc07669414f6b6fdd45b0de37937947c77c7b81c1fed4329"
        )
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(force_smart_scan=False)
        for block in cfg.kb.functions[0x42CDD0].blocks:
            assert block.addr < 0x42CE00

    def test_windows_x86_driver_entry_hotpatch_points(self):
        # a hot-patch instruction at the beginning of a function of a Windows x86 driver should be considered as part
        # of the function instead of creating more functions.
        path = os.path.join(test_location, "x86", "windows", "CorsairLLAccess32.sys")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        # make sure it is merged properly
        func = cfg.kb.functions["_start"]
        assert len(func.block_addrs_set) == 2
        assert len(func.endpoints) == 1
        assert func.endpoints[0].addr == 0x40400A

    def test_incorrect_dummy_plt_function_stub_removal(self):
        path = os.path.join(
            test_location, "i386", "windows", "8530a86eca5be79c02f9701508ffceb06828aeff8e9413f09e74de58b7c266d9"
        )
        proj = angr.Project(path)
        # the dummy-PLT-stub check only looks at functions that share a 16-byte slot with a PLT function, so scanning
        # the thunk region that holds 0x1001b5e0 (a PLT stub) and 0x1001b5ec is enough to exercise it
        _ = proj.analyses.CFGFast(regions=[(0x1001B000, 0x1001C000)])

        # 0x1001b5ec is *not* a dummy PLT function stub
        assert 0x1001B5EC in proj.kb.functions
        assert proj.kb.functions[0x1001B5EC].name == "_security_check_cookie"

    def test_dummy_plt_stub_body_pushes_a_relocation_ordinal(self):
        # The two-instruction test in _remove_dummy_plt_stubs is written for the second half of a
        # lazy-binding PLT entry, `push <ordinal>; jmp _resolve`. Counting the instructions alone also
        # matches a real two-instruction function, so the ordinal push is checked separately.
        pushes_an_ordinal = CFGBase._pushes_a_relocation_ordinal  # pylint:disable=protected-access
        path = os.path.join(test_location, "i386", "all")
        proj = angr.Project(path, auto_load_libs=False)
        block = proj.factory.block

        # True means the block is a dummy stub body, so the function is removed. In this binary
        # _remove_dummy_plt_stubs asks about nine addresses, the resolver stubs of nine of its ten
        # PLT entries, and all nine answer True: `push 0; jmp 0x80483c0`, `push 8; ...`, `push 0x10`
        for addr in (0x80483D6, 0x80483E6, 0x80483F6):
            assert pushes_an_ordinal(block(addr)), hex(addr)

        # Three shapes the predicate must answer False for. The loop happens to ask about none of
        # them in this binary, so these pin the predicate's contract rather than a removal.
        # PLT0: two instructions ending in a jump, but it pushes memory, not an ordinal.
        assert not pushes_an_ordinal(block(0x80483C0))
        # A register push, not an immediate.
        assert not pushes_an_ordinal(block(0x804856B, num_inst=2))
        # __x86.get_pc_thunk.bx, `mov ebx, dword ptr [esp]; ret`: no push at all.
        assert not pushes_an_ordinal(block(0x80484A0))

    def test_universal_binary_amd64(self):
        path = os.path.join(test_location, "multi_arch", "fauxware_macho_multiarch")
        proj = angr.Project(path, arch=archinfo.arch_from_id("amd64"))

        assert hasattr(proj.loader.main_object, "child_objects")
        assert len(proj.loader.main_object.child_objects) == 1
        assert proj.loader.main_object.child_objects[0].arch.name == "AMD64"

        cfg = proj.analyses.CFGFast()
        func_names = {func.name for func in cfg.kb.functions.values()}
        assert "_main" in func_names
        assert "_accepted" in func_names
        assert "_authenticate" in func_names

    def test_universal_binary_aarch64(self):
        path = os.path.join(test_location, "multi_arch", "fauxware_macho_multiarch")
        proj = angr.Project(path, arch=archinfo.arch_from_id("aarch64"))

        assert hasattr(proj.loader.main_object, "child_objects")
        assert len(proj.loader.main_object.child_objects) == 1
        assert proj.loader.main_object.child_objects[0].arch.name == "AARCH64"

        cfg = proj.analyses.CFGFast()
        func_names = {func.name for func in cfg.kb.functions.values()}
        assert "_main" in func_names
        assert "_accepted" in func_names
        assert "_authenticate" in func_names

    def test_syscalls_resolved_with_constant_propagation(self):
        for arch in ["x86", "x86_64"]:
            with self.subTest(arch=arch):
                path = os.path.join(test_location, arch, "hello_syscalls")
                proj = angr.Project(path, auto_load_libs=False)
                proj.analyses.CFGFast()
                main = proj.kb.functions["main"]
                write = proj.kb.functions["write"]
                read = proj.kb.functions["read"]
                assert len(set(main.transition_graph.predecessors(FuncNode(write.addr)))) == 3
                assert len(set(main.transition_graph.predecessors(FuncNode(read.addr)))) == 1

    def test_libc_error_return(self):
        path = os.path.join(test_location, "x86_64", "copy.o")
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)

        # They should not be separate functions
        not_separate_functions = [
            # copy_reg
            0x4033F4,
            0x403355,
            0x402F5F,
            # copy_internal
            0x406285,
            0x4048B9,
            0x40497C,
            0x404A57,
            0x404C9A,
            0x404DC4,
        ]
        for addr in not_separate_functions:
            assert addr not in cfg.kb.functions, f"{hex(addr)} should not be a separate function"

    @staticmethod
    def _blob_project(data: bytes, arch: str | archinfo.Arch = "AMD64") -> angr.Project:
        return angr.Project(
            io.BytesIO(data),
            main_opts={"backend": "blob", "arch": arch, "base_addr": 0, "entry_point": 0},
            auto_load_libs=False,
            use_sim_procedures=False,
        )

    def test_smart_scan_marks_decode_error_blocks_as_nodecode(self):
        # 0x0: xor eax, eax; ret       - a real function
        # 0x3: inc rax; <bad opcode>   - garbage that the linear sweep lands on and that dies on a decode error
        proj = self._blob_project(b"\x31\xc0\xc3" + b"\x48\xff\xc0\x0f\x39" + b"\x00" * 16)
        cfg = proj.analyses.CFGFast(force_smart_scan=True, data_references=True)

        assert 0 in cfg.kb.functions
        assert 3 not in cfg.kb.functions
        # the whole block is data, not a run of code followed by a single nodecode byte
        assert cfg._seg_list.occupied_by_sort(3) == "nodecode"

    def test_smart_scan_does_not_explode_on_random_data(self):
        # a blob of random bytes has no functions at all, but every address decodes into something, so the smart
        # scan used to cover it with thousands of one-block functions that drop_bad_functions() threw away again
        rng = random.Random(0xDEADBEEF)
        proj = self._blob_project(bytes(rng.getrandbits(8) for _ in range(32768)))
        cfg = proj.analyses.CFGFast(normalize=True, nodecode_threshold=0.3)

        assert len(cfg.kb.functions) < 150, f"32 KB of random data produced {len(cfg.kb.functions)} functions"

    def test_smart_scan_does_not_miss_functions_armel_blob(self):
        binary_path = os.path.join(test_location, "armel", "chall.bin")
        proj = angr.Project(binary_path, main_opts={"backend": "blob", "arch": "ARMEL", "base_addr": 0x0})
        cfg = proj.analyses.CFGFast(normalize=True)
        func_addrs = [
            0x81D,
            0x901,
            0x9E5,
            0xAB5,
            0xB85,
            0xC55,
            0xD61,
        ]
        for func_addr in func_addrs:
            assert cfg.kb.functions.contains_addr(func_addr), f"function at {func_addr:#x} was not found"

    def test_function_the_symbol_table_names_is_kept(self):
        # glibc's EVEX string routines and the AVX-512 PLT resolvers are ordinary code that VEX cannot lift, so
        # a block in each ends in Ijk_NoDecode and drop_bad_functions() deleted the whole function. The file's
        # own symbol table gives each of them a name and a size, so the premise of that pass -- that the linear
        # scan decoded data as code -- does not hold here.
        proj = angr.Project(os.path.join(test_location, "x86_64", "langdetect_gcc"), auto_load_libs=False)
        # Scan only the regions around the four functions: a whole-binary CFG of this static glibc build takes about
        # a minute, and whether drop_bad_functions() keeps a function is decided by that function's own symbol.
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x424000, 0x432000), (0x45B000, 0x45C000), (0x468000, 0x469000)],
            start_at_entry=False,
        )

        for addr, name in (
            (0x424CC0, "__stpcpy_evex"),
            (0x430CE0, "__strlen_evex"),
            (0x45B480, "__memcmp_evex_movbe"),
            (0x4686A0, "_dl_runtime_resolve_xsavec"),
        ):
            assert addr in cfg.kb.functions, f"{name} at {addr:#x} was dropped"

    def _check_single_instruction_indirect_jump(self, data: bytes, arch: str | archinfo.Arch) -> None:
        # a lifter turns an instruction it cannot translate into a trap that leaves through a non-constant
        # target, so the block is a single instruction long. CFGFast looks for the branch of a delay-slot
        # block in the instruction before the last one, and used to abort the whole analysis when a block
        # was too short to have one. See https://github.com/angr/angr/issues/6763.
        proj = self._blob_project(data, arch=arch)
        assert proj.arch.branch_delay_slot

        trap_block = proj.factory.block(proj.entry)
        assert len(trap_block.instruction_addrs) == 1
        assert not trap_block.vex.constant_jump_targets  # so the scan takes the indirect jump path

        cfg = proj.analyses.CFGFast()

        node = cfg.model.get_any_node(0)
        assert node is not None
        # a block this short cannot hold both a branch and its delay slot, so the indirect goto is an artifact of
        # the trap rather than a jump to anywhere: the node gets no successors and is not queued for resolution
        assert not list(cfg.graph.successors(node))
        assert 0 not in cfg.indirect_jumps
        assert 4 in cfg.kb.functions

    def test_x86_ud2_is_part_of_the_block(self):
        # VEX decodes ud2 on x86, as it has always done on AMD64, and counts it towards the block
        # size. The scan has to resume right after the ud2; it used to treat the instruction as
        # undecodable on x86 and pick back up one byte into it.
        for arch in ("x86", "amd64"):
            with self.subTest(arch=arch):
                # xor eax, eax; ud2; then padding the scan picks up as a second function
                proj = self._blob_project(b"\x31\xc0\x0f\x0b" + b"\x90" * 12, arch=arch)
                cfg = proj.analyses.CFGFast()

                assert proj.factory.block(0).size == 4
                assert cfg.kb.functions.contains_addr(4), "the scan did not resume right after the ud2"
                assert not cfg.kb.functions.contains_addr(5)

    def test_single_instruction_indirect_jump_on_sparc(self):
        # 0x0: illtrap 0   - a run of zero bytes, which p-code lifts to a trap and an indirect goto
        # 0x4: retl; nop   - a real function that the scan must still pick up afterwards
        self._check_single_instruction_indirect_jump(
            b"\x00\x00\x00\x00" + b"\x81\xc3\xe0\x08" + b"\x01\x00\x00\x00",
            archinfo.ArchPcode("sparc:BE:32:default"),
        )

    def test_indirect_jump_with_delay_slot_on_mips(self):
        # 0x0: jr $t9; nop   - a block with only a branch and its delay slot is a real indirect jump
        # 0x8: jr $ra; nop
        proj = self._blob_project(
            b"\x03\x20\x00\x08" + b"\x00\x00\x00\x00" + b"\x03\xe0\x00\x08" + b"\x00\x00\x00\x00",
            arch=archinfo.ArchMIPS32(endness=archinfo.Endness.BE),
        )
        block = proj.factory.block(proj.entry)
        assert list(block.instruction_addrs) == [0, 4] and block.size == 8

        cfg = proj.analyses.CFGFast()

        assert 0 in cfg.indirect_jumps
        assert cfg.indirect_jumps[0].ins_addr == 0
        node = cfg.model.get_any_node(0)
        assert node is not None
        assert list(cfg.graph.successors(node))

    def test_single_instruction_indirect_jump_on_mips(self):
        # 0x0: trunc.l.s $f0, $f0   - an instruction VEX does not implement, so it lifts to Ijk_SigILL
        # 0x4: jr $ra; nop          - a real function that the scan must still pick up afterwards
        self._check_single_instruction_indirect_jump(
            b"\x46\x00\x00\x09" + b"\x03\xe0\x00\x08" + b"\x00\x00\x00\x00",
            "MIPS64",
        )

    def test_long_repeating_byte_run_is_not_decoded_as_code(self):
        # Issue #6968: 0x91 is `xchg ecx, eax`, so a run of it decodes cleanly and forever. The linear sweep landed
        # on the non-repeating bytes just before the run -- where every data heuristic correctly passes -- and then
        # emitted a fall-through block every VEX_IRSB_MAX_INST instructions until the run ended, half a megabyte
        # later, burying the real function on the far side of it.
        real_func = b"\x31\xc0\xc3"  # xor eax, eax; ret
        junk = b"\x48\x31\xc9\x48\x83\xc1\x01"  # xor rcx, rcx; add rcx, 1 -- decodes and falls through
        filler = b"\x91" * 8192
        filler_start = len(real_func) + len(junk)
        second_func = filler_start + len(filler)

        proj = self._blob_project(real_func + junk + filler + real_func)
        cfg = proj.analyses.CFGFast(normalize=True)

        assert not [n for n in cfg.model.graph.nodes if filler_start <= n.addr < second_func]
        assert 0 in cfg.kb.functions
        assert second_func in cfg.kb.functions

    def test_repeating_byte_run_threshold(self):
        # pin the threshold: a run one byte shorter than it is still decoded, a run of exactly it is not
        def block_size(run_length: int, filler: bytes = b"\x91", **kwargs) -> int | None:
            proj = self._blob_project(filler * run_length + b"\xc3")
            cfg = proj.analyses.CFGFast(
                force_smart_scan=False, force_complete_scan=False, function_prologues=False, **kwargs
            )
            node = cfg.model.get_any_node(0)
            return None if node is None else node.size

        # 64 is four times the longest run any node in a corpus of real binaries starts with, and one more than the
        # longest padding run that aligning to a 64-byte boundary can produce
        assert self._blob_project(b"\xc3").analyses.CFGFast()._repeating_byte_run_threshold == 64
        assert block_size(63) == 64
        assert block_size(64) is None
        assert block_size(20, repeating_byte_run_threshold=16) is None
        assert block_size(15, repeating_byte_run_threshold=16) == 16
        # 0 disables the check entirely
        assert block_size(4096, repeating_byte_run_threshold=0) == 99
        # nops are exempt at any length: a nop run is transparent, execution really does flow through it
        assert block_size(4096, filler=b"\x90") is not None

    def test_normalize_should_skip_legitimate_node_pairs(self):
        path = os.path.join(
            test_location, "x86_64", "windows", "1817a5bf9c01035bcf8a975c9f1d94b0ce7f6a200339485d8f93859f8f6d730c.exe"
        )
        proj = angr.Project(path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(force_smart_scan=False, normalize=True)
        node_0 = cfg.model.get_any_node(0x21514B6908)
        assert node_0 is not None
        assert node_0.instruction_addrs == [0x21514B6908]
        node_1 = cfg.model.get_any_node(0x21514B690C)
        assert node_1 is None  # this overlapping node is currently removed, but maybe we want to keep it?
        # assert node_1.instruction_addrs == [0x21514B690C, 0x21514B690E, 0x21514B690F]

    def test_elfcore_without_main_object(self):
        # issue #7411: the core has no identifiable main object; CFGFast must complete with an empty graph
        path = os.path.join(test_location, "aarch64", "elfcore_freebsd_aarch64.core")
        proj = angr.Project(path, auto_load_libs=False, load_options={"main_opts": {"backend": "elfcore"}})
        assert proj.entry == 0
        cfg = proj.analyses.CFGFast(normalize=True, data_references=False, show_progressbar=False)
        assert len(cfg.kb.functions) == 0
        assert cfg.graph.number_of_nodes() == 0

    def test_spin_wait_hint_falls_through(self):
        # Go's runtime.procyield spins on x86 `pause` and ARM `yield`, each of which ends a VEX block with Ijk_Yield.
        # The loop after the hint must stay in procyield instead of becoming a function of its own.
        for arch, binary in (("x86_64", "langdetect_go"), ("aarch64", os.path.join("go", "go1.22.5", "basics"))):
            with self.subTest(arch=arch):
                proj = angr.Project(os.path.join(test_location, arch, binary), auto_load_libs=False)
                symbol = proj.loader.find_symbol("runtime.procyield.abi0")
                assert symbol is not None
                start = symbol.rebased_addr
                hint_block = proj.factory.block(start)
                assert hint_block.vex.jumpkind == "Ijk_Yield"
                after_hint = hint_block.addr + hint_block.size

                cfg = proj.analyses.CFGFast(regions=[(start, start + symbol.size)], normalize=True)

                assert not cfg.kb.functions.contains_addr(after_hint)
                func = cfg.kb.functions[start]
                assert after_hint in func.block_addrs_set
                assert func.ret_sites

    def test_division_fault_exits(self):
        # push {r4, lr}; sdiv r0, r0, r1; pop {r4, lr}; b 0x14; bx lr; bx lr
        # The division-by-zero exit must not hide the tail call to 0x14.
        proj = self._blob_project(bytes.fromhex("10402de910f110e71040bde8000000ea1eff2fe11eff2fe1"), arch="ARMEL")
        cfg = proj.analyses.CFGFast(
            function_starts=[0], symbols=False, function_prologues=False, force_complete_scan=False, normalize=True
        )
        assert cfg.kb.functions.contains_addr(0x14)

    def test_normalization_keeps_successors_of_block_before_empty_node(self):
        # bl 0x1008; udf #0; bx lr
        code = bytes.fromhex("000000ebf000f0e71eff2fe1")
        proj = angr.Project(
            io.BytesIO(code),
            main_opts={"backend": "blob", "arch": "ARMEL", "base_addr": 0x1000, "entry_point": 0x1000},
        )
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x1000])
        # The return site of the call is an empty node
        node = cfg.model.get_any_node(0x1004)
        assert node is not None and node.size == 0
        edges = {(src.addr, dst.addr, data["jumpkind"]) for src, dst, data in cfg.graph.edges(data=True)}
        assert edges == {(0x1000, 0x1008, "Ijk_Call"), (0x1000, 0x1004, "Ijk_FakeRet")}
        assert proj.kb.functions[0x1000].get_call_target(0x1000) == 0x1008
        assert list(proj.kb.functions.callgraph.predecessors(0x1008)) == [0x1000]

    def test_call_followed_by_undecodable_instruction_has_return_target(self):
        # bl 0x1008; udf #0; bx lr
        code = bytes.fromhex("000000ebf000f0e71eff2fe1")
        proj = angr.Project(
            io.BytesIO(code),
            main_opts={"backend": "blob", "arch": "ARMEL", "base_addr": 0x1000, "entry_point": 0x1000},
        )
        proj.analyses.CFGFast(normalize=False, function_starts=[0x1000])
        func = proj.kb.functions[0x1000]
        # The return site is an empty node
        assert func.get_call_target(0x1000) == 0x1008
        assert func.get_call_return(0x1000) == 0x1004

    def test_overlapping_arm_and_thumb_blocks_are_kept(self):
        # andeq r0, r0, r0; bx lr
        proj = self._blob_project(bytes.fromhex("000000001eff2fe1"), arch="ARMEL")
        cfg = proj.analyses.CFGFast(function_starts=[0], symbols=False, function_prologues=False)
        assert sorted(cfg.graph.node_keys) == [(0, 8)]

        # A THUMB block inside the ARM block
        cfg.graph.add_node(CFGNode(3, 2, cfg.model, function_address=3, instruction_addrs=[3], thumb=True, block_id=3))
        cfg._remove_redundant_overlapping_blocks(function_alignment=4, is_arm=True)

        assert sorted(cfg.graph.node_keys) == [(0, 8), (3, 2)]

    def test_force_scan_does_not_guess_thumb_in_arm_only_code(self):
        # No block reachable from the function symbols of this binary is a THUMB block
        proj = angr.Project(os.path.join(test_location, "armel", "dbus-cleanup-sockets_stripped"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        assert not any(addr & 1 for addr, _ in cfg.graph.node_keys)

    def test_force_scan_does_not_guess_thumb_when_the_entry_point_reaches_imports(self):
        # The entry point of this stripped ARM binary calls imported functions
        proj = angr.Project(os.path.join(test_location, "armel", "sha224sum"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        assert not any(addr & 1 for addr, _ in cfg.graph.node_keys)

    def test_force_scan_guesses_thumb_without_function_symbols(self):
        # THUMB code without symbols at an even entry point
        proj = angr.Project(
            os.path.join(test_location, "armel", "arm_thumb_filter_jump_successors"), auto_load_libs=False
        )
        cfg = proj.analyses.CFGFast(normalize=True)
        assert sum(addr & 1 for addr, _ in cfg.graph.node_keys) == 9

    def test_conflicting_arm_and_thumb_blocks_are_removed_by_reachability(self):
        # The ARM block at 0x107f4 is decoded from the bytes of the THUMB block at 0x107fb, which a function symbol
        # reaches.
        proj = angr.Project(os.path.join(test_location, "armhf", "test_division"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)

        assert cfg.model.get_any_node(0x107F4) is None
        assert cfg.model.get_any_node(0x107FB) is not None
        arm = [(addr, addr + size) for addr, size in cfg.graph.node_keys if not addr & 1]
        thumb = [(addr - 1, addr - 1 + size) for addr, size in cfg.graph.node_keys if addr & 1]
        assert not any(a_start < t_end and t_start < a_end for a_start, a_end in arm for t_start, t_end in thumb)

    def _check_jump_table_of_block_with_padding_in_front(self, normalize: bool):
        # 0x49cdeb is a nop after a jmp, and the nop falls into the block at 0x49cdf0. Nothing jumps to the nop, and
        # only the block that starts at the nop was resolved.
        proj = angr.Project(os.path.join(test_location, "x86_64", "libc.so.6"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=normalize, regions=[(0x49CB00, 0x49E850)])
        node = cfg.model.get_any_node(0x49CDF0)
        assert node is not None
        successors = {
            succ.addr for succ, jumpkind in cfg.model.get_successors_and_jumpkind(node) if jumpkind == "Ijk_Boring"
        }
        jump = cfg.indirect_jumps[0x49CDF0]
        # The node takes the targets that it jumps to, and the jump is resolved
        assert successors and successors == set(jump.resolved_targets)
        assert 0x49CDF0 not in proj.kb.unresolved_indirect_jumps
        assert cfg.model.jump_tables[0x49CDF0] is jump
        assert 0x49CDEB not in cfg.indirect_jumps
        assert 0x49CDEB not in cfg.model.jump_tables

    def test_jump_table_of_block_with_padding_in_front(self):
        self._check_jump_table_of_block_with_padding_in_front(True)

    def test_jump_table_of_block_with_padding_in_front_without_normalization(self):
        self._check_jump_table_of_block_with_padding_in_front(False)

    def test_jump_tables_of_overlapping_blocks_are_merged(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        # Three blocks end at the same jump. Two blocks have different jump tables, and the third block is not resolved.
        short = IndirectJump(
            0x1010, 0x1020, 0x1000, "Ijk_Boring", 0, [0x2000, 0x2010], True, 0x3000, 16, 8, [0x2000, 0x2010]
        )
        long = IndirectJump(
            0x1000, 0x1020, 0x1000, "Ijk_Boring", 0, [0x2010, 0x2020], True, 0x3100, 16, 8, [0x2010, 0x2020]
        )
        unresolved = IndirectJump(0x1008, 0x1020, 0x1000, "Ijk_Boring", 0)
        for jump in (short, long, unresolved):
            cfg.indirect_jumps[jump.addr] = jump
        cfg.model.jump_tables[0x1010] = short
        cfg.model.jump_tables[0x1000] = long
        cfg._normalize_jump_tables(0x1010, [0x1000, 0x1008])
        assert cfg.indirect_jumps[0x1010] is short and cfg.model.jump_tables[0x1010] is short
        assert set(short.resolved_targets) == {0x2000, 0x2010, 0x2020}
        assert [table.addr for table in short.jumptables] == [0x3000, 0x3100]
        assert not {0x1000, 0x1008} & (set(cfg.indirect_jumps) | set(cfg.model.jump_tables))
        # One block was not resolved, so the jump stays unresolved
        assert 0x1010 in proj.kb.unresolved_indirect_jumps

    def test_indirect_calls_of_overlapping_blocks_are_not_merged(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        short = IndirectJump(0x1010, 0x1020, 0x1000, "Ijk_Call", 0)
        long = IndirectJump(0x1000, 0x1020, 0x1000, "Ijk_Call", 0, [0x2000])
        for jump in (short, long):
            cfg.indirect_jumps[jump.addr] = jump
        cfg._normalize_jump_tables(0x1010, [0x1000])
        assert cfg.indirect_jumps[0x1010] is short and not short.resolved_targets
        assert 0x1000 not in cfg.indirect_jumps

    def test_resolve_overlapping_blocks_skips_removed_blocks(self):
        # Rescanning for one overlapping pair can remove blocks of later pairs
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast()
        node = cfg.model.get_any_node(proj.entry)
        assert node is not None and isinstance(node.addr, int)
        present = (node.addr, node.size)
        removed = (node.addr + 1, node.size)
        n_nodes = len(cfg.graph)

        assert cfg._resolve_overlapping_blocks(present, removed) is True
        assert cfg._resolve_overlapping_blocks(removed, present) is False
        assert len(cfg.graph) == n_nodes

    def test_jump_to_extern_function_of_relocatable_object(self):
        # .note.gnu.build-id is at the address of .text in this object, and cle must keep it out of the section
        # lookup. The block at 0x4338c0 jumps to the extern function generic_permission at 0x5004e8.
        proj = angr.Project(os.path.join(test_location, "armel", "btrfs.ko"), auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True, regions=[(0x43389C, 0x4338C4)])
        assert proj.kb.functions.contains_addr(0x5004E8)
        assert proj.kb.functions[0x4338C0].block_addrs_set == {0x4338C0}

    def test_undecodable_block_is_an_alignment(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "packed_elf64"), auto_load_libs=False)
        # 0x401236 is a truncated instruction. 0x405774 starts with aam, which libVEX lifts in 64-bit mode and
        # capstone does not decode.
        for region, func_addr in (((0x401000, 0x401400), 0x401236), ((0x405700, 0x405800), 0x405774)):
            kb = angr.KnowledgeBase(proj)
            proj.analyses.CFGFast(normalize=True, regions=[region], force_complete_scan=True, kb=kb)
            func = kb.functions[func_addr]
            assert not next(iter(func.blocks)).capstone.insns
            assert func.is_alignment


if __name__ == "__main__":
    unittest.main()
