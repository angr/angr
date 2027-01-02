#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import unittest

import archinfo

import angr
from angr import ailment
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
    @staticmethod
    def _call_block(project, addr, size, assignments):
        call = ailment.Expr.Call(
            None, ailment.Expr.Const(None, 0x2000, project.arch.bits), args=[], bits=project.arch.bits
        )
        stmt = ailment.Stmt.SideEffectStatement(len(assignments), call, ins_addr=addr + 2)
        return ailment.Block(addr, original_size=size, statements=[*assignments, stmt])

    def test_link_register_assignment_removal(self):
        for arch_dir, binary, addr, size in (
            ("armel", "checkbyte", 0x1001, 4),
            ("aarch64", "test_loops", 0x1000, 4),
            ("ppc", "checkbyte", 0x1000, 4),
            ("mips", "checkbyte", 0x1000, 8),
            ("riscv64", "test_return_type_riscv64.elf", 0x1000, 4),
            ("s390x", "checkbyte", 0x1000, 6),
        ):
            project = angr.Project(os.path.join(test_location, arch_dir, binary), auto_load_libs=False)
            for virtual in (False, True):
                with self.subTest(arch=project.arch.name, virtual=virtual):
                    self._check_link_register_assignment(project, addr, size, virtual)

    def _check_link_register_assignment(self, project, addr, size, virtual):
        bits = project.arch.bits
        offset = project.arch.registers["ra" if project.arch.name == "MIPS32" else "lr"][0]

        def register(idx, reg):
            if virtual:
                return ailment.Expr.VirtualVariable(
                    idx, idx, bits, ailment.Expr.VirtualVariableCategory.REGISTER, oident=reg
                )
            return ailment.Expr.Register(idx, reg, bits)

        # The same constant was used as data before the call wrote the link. Only the latter is disposable.
        ret_addr = ailment.Expr.Const(None, addr + size, bits)
        data = ailment.Stmt.Assignment(0, register(1, offset), ret_addr, ins_addr=addr)
        use = ailment.Stmt.Assignment(1, register(3, project.arch.ret_offset), register(1, offset), ins_addr=addr)
        link = ailment.Stmt.Assignment(2, register(2, offset), ret_addr, ins_addr=addr + 2)
        block = self._call_block(project, addr, size, [data, use, link])
        manager = ailment.Manager()
        for expected in ({2} if virtual else set(), set()):
            maker = CallSiteMaker(project, block, ail_manager=manager)
            self.assertEqual(maker.removed_vvar_ids, expected)
            block = maker.result_block
            assert block is not None
            self.assertEqual(block.statements[:-1], [data, use])
            self.assertIsInstance(block.statements[-1], ailment.Stmt.SideEffectStatement)

        # A later scratch write rules out the earlier constant as the call link.
        scratch = ailment.Stmt.Assignment(2, register(2, offset), ailment.Expr.Const(None, 1, bits), ins_addr=addr)
        writes = [data, use, scratch]
        if project.arch.name == "S390X":
            writes.append(ailment.Stmt.Assignment(3, register(4, project.arch.registers["r0"][0]), ret_addr))
        block = self._call_block(project, addr, size, writes)
        maker = CallSiteMaker(project, block, ail_manager=manager)
        assert maker.result_block is not None
        self.assertEqual(maker.result_block.statements[:-1], writes)
        self.assertFalse(maker.removed_vvar_ids)

    def test_real_lifted_arm_link_register_assignment(self):
        project = angr.Project(os.path.join(test_location, "armel", "checkbyte"), auto_load_libs=False)
        manager = ailment.Manager()
        block = project.factory.block(0x8370, size=8)
        self.assertEqual(block.vex.jumpkind, "Ijk_Call")
        ail_block = ailment.IRSBConverter.convert(block.vex, manager)
        link = ail_block.statements[-2]
        assert isinstance(link, ailment.Stmt.Assignment) and isinstance(link.dst, ailment.Expr.Register)
        self.assertEqual(link.dst.reg_offset, project.arch.lr_offset)
        result = CallSiteMaker(project, ail_block, ail_manager=manager).result_block
        assert result is not None
        self.assertEqual(result.statements[:-1], ail_block.statements[:-2])

    def test_stack_return_address_assignment_removal_is_idempotent(self):
        project = angr.Project(os.path.join(test_location, "x86_64", "all"), auto_load_libs=False)
        stores = [
            ailment.Stmt.Store(
                idx,
                ailment.Expr.StackBaseOffset(None, 64, offset),
                ailment.Expr.Const(None, 0x1005, 64),
                8,
                project.arch.memory_endness,
            )
            for idx, offset in enumerate((-16, -8))
        ]
        block = self._call_block(project, 0x1000, 5, stores)
        manager = ailment.Manager()
        for _ in range(2):
            block = CallSiteMaker(project, block, ail_manager=manager).result_block
            assert block is not None
            self.assertEqual(block.statements[:-1], stores[:1])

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


if __name__ == "__main__":
    unittest.main()
