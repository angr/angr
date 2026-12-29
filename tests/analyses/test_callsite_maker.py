#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import re
import unittest

import archinfo

import angr
from angr import ailment
from angr.analyses import Decompiler
from angr.analyses.decompiler.block_simplifier import BlockSimplifier
from angr.analyses.decompiler.callsite_maker import CallSiteMaker
from angr.calling_conventions import SimArrayArg, SimCCCdecl, SimStructArg
from angr.sim_type import SimStruct, SimTypeChar, SimTypeFixedSizeArray, SimTypeFunction, SimTypeInt
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


# pylint: disable=missing-class-docstring
# pylint: disable=no-self-use
# pylint: disable=protected-access
class TestCallsiteMaker(unittest.TestCase):
    def test_callsite_maker(self):
        project = angr.Project(
            os.path.join(test_location, "x86_64", "all"),
            auto_load_libs=False,
        )

        manager = ailment.Manager()

        # Generate a CFG
        cfg = project.analyses.CFG()

        new_cc_found = True
        while new_cc_found:
            new_cc_found = False
            for func in cfg.kb.functions.values():
                if func.calling_convention is None:
                    # determine the calling convention of each function
                    project.analyses.VariableRecoveryFast(func)
                    cc_analysis = project.analyses.CallingConvention(func)
                    if cc_analysis.cc is not None:
                        func.calling_convention = cc_analysis.cc
                        func.prototype = cc_analysis.prototype
                        new_cc_found = True

        main_func = cfg.kb.functions["main"]

        for block in sorted(main_func.blocks, key=lambda x: x.addr):
            print(block.vex.pp())
            ail_block = ailment.IRSBConverter.convert(block.vex, manager)
            simp = BlockSimplifier(project, ail_block, manager, main_func.addr)

            csm = CallSiteMaker(project, simp.result_block, ail_manager=manager)
            if csm.result_block:
                ail_block = csm.result_block
                simp = BlockSimplifier(project, ail_block, manager, main_func.addr)

            print(simp.result_block)

    def test_expand_arglocs_unfolds_a_fixed_size_array_struct_member(self):
        # A struct passed by value whose members include a fixed-size array -- BYTE Data4[8] of
        # struct Guid is the common one -- is laid out by refine_locs_with_struct_type with a
        # SimArrayArg for the array member. _expand_arglocs had no branch for that shape and
        # raised NotImplementedError, which costs the whole enclosing function: Clinic swallows
        # the exception and the function decompiles to nothing.
        arch = archinfo.ArchX86()
        struct_ty = SimStruct(
            {"tag": SimTypeInt(), "bytes": SimTypeFixedSizeArray(SimTypeChar(), 4)},
            name="WithArrayMember",
        ).with_arch(arch)
        prototype = SimTypeFunction([struct_ty], SimTypeInt()).with_arch(arch)

        arg_locs = SimCCCdecl(arch).arg_locs(prototype)

        # the calling convention really does produce the shape under test
        assert len(arg_locs) == 1
        struct_loc = arg_locs[0]
        assert isinstance(struct_loc, SimStructArg)
        array_loc = struct_loc.locs["bytes"]
        assert isinstance(array_loc, SimArrayArg)
        assert len(array_loc.locs) == 4

        # _expand_arglocs reads nothing from self, so a bare instance is enough
        maker = object.__new__(CallSiteMaker)
        expanded = maker._expand_arglocs(list(arg_locs))

        # one location per scalar member: the int, then one per array element
        assert expanded == [struct_loc.locs["tag"], *array_loc.locs]
        assert [loc.size for loc in expanded] == [4, 1, 1, 1, 1]

    def test_call_leaves_the_stack_pointer_where_it_was(self):
        # alloca_slot calls use() and get() after `sub rsp, r12`, where the stack pointer tracker loses rsp. A call
        # lifts to `rsp = rsp - 8` plus a store of the return address, and the callee's `ret` pops that address
        # again, so the call does not move rsp. CallSiteMaker removed the store and kept the decrement, and with rsp
        # untracked the decrement survived: every call moved rsp down another eight bytes in the output.
        proj = angr.Project(os.path.join(test_location, "decompiler_fp", "alloca_slot_amd64.o"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions["alloca_slot"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text

        # the alloca itself, `sub rsp, r12` in the loop, still moves rsp
        assert re.search(r"\brsp = rsp - \(", text), text
        # no instruction after it moves rsp by a constant, so no call may either
        assert not re.search(r"\brsp = rsp - \d+;", text), text


if __name__ == "__main__":
    unittest.main()
