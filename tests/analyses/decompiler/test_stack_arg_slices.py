#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import networkx

import angr
from angr.ailment import Block, Manager
from angr.ailment.expression import VirtualVariable, VirtualVariableCategory
from angr.analyses.decompiler.ssailification.rewriting import RewritingAnalysis
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestStackArgSlices(unittest.TestCase):
    def test_stack_extern_def_overruns_argument_from_its_start(self):
        bin_path = os.path.join(test_location, "i386", "decompiler", "straddling_stack_arg_read")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True, data_references=True)

        func = cfg.functions["straddle"]
        manager = Manager()
        block = Block(func.addr, 0, statements=[])
        graph = networkx.DiGraph()
        graph.add_node(block)
        arg = VirtualVariable(
            manager.next_atom(),
            1,
            32,
            VirtualVariableCategory.PARAMETER,
            (VirtualVariableCategory.STACK, 12),
        )
        rewriter = RewritingAnalysis(
            proj,
            func,
            graph,
            {},
            {block: []},
            False,
            manager,
            {arg},
            {},
            {("stack", 12, 8)},
            set(),
            stackvars=True,
            fail_fast=True,
        )

        assert not rewriter.resized_func_args
        state = rewriter.out_states[(block.addr, block.idx)]
        assert state.stackvars[12] is arg
        assert state.stackvars[16].bits == 64

    def test_stack_extern_def_inside_the_slot_of_a_narrow_argument(self):
        bin_path = os.path.join(test_location, "i386", "decompiler", "straddling_stack_arg_read")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True, data_references=True)

        func = cfg.functions["straddle"]
        manager = Manager()
        block = Block(func.addr, 0, statements=[])
        graph = networkx.DiGraph()
        graph.add_node(block)
        arg = VirtualVariable(
            manager.next_atom(),
            1,
            8,
            VirtualVariableCategory.PARAMETER,
            (VirtualVariableCategory.STACK, 12),
        )
        rewriter = RewritingAnalysis(
            proj,
            func,
            graph,
            {},
            {block: []},
            False,
            manager,
            {arg},
            {},
            {("stack", 12, 4)},
            set(),
            stackvars=True,
            fail_fast=True,
        )

        # the 4-byte read stays inside the stack slot of the argument, so the argument is widened
        state = rewriter.out_states[(block.addr, block.idx)]
        assert len(rewriter.resized_func_args) == 1
        assert state.stackvars[12].bits == 32
        assert state.stackvars[12].was_parameter

    def test_2ac79168_stack_arg_accessed_as_two_slices(self):
        # the function reads the 8-byte stack argument slot at sp+40 as two 4-byte slices (sp+40 and
        # sp+44). ssailification used to seed the initial rewriting state with the resized argument vvar
        # for both extern defs, leaving bytes 44-47 undefined and crashing with KeyError(44) when
        # rewriting the load at sp+44. the argument must stay full-width (both slices extract from it),
        # and expression narrowing must not shrink it back to 4 bytes (Extract offsets are in bytes, not
        # bits), which would collapse the high-half read into the low half.
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "2ac79168ca17bfdbf70b591dc681114afc29f09aba0df978c3a7db6ed69a3b59"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x1800722C4)
        func = cfg.functions[0x1800722C4]
        assert func is not None
        dec = proj.analyses.Decompiler(func, fail_fast=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # the high half of the stack argument must be read at offset +4 from the argument, not as the
        # argument itself
        assert re.search(r"\(void\s*\*\)\s*&a\d+ \+ 4", dec.codegen.text) is not None


if __name__ == "__main__":
    unittest.main()
