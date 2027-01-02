#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest.mock import patch

import angr
from angr.analyses.decompiler.optimization_passes.register_save_area_simplifier import RegisterSaveAreaSimplifier
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestRegisterSaveAreaSimplifierAdv(unittest.TestCase):
    def test_reg_save_area_simplifier_removing_final_func_args(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "131252a8059fdbb12d77cd4711e597c45bb48e6d4bc3ddc808697a5e0488ff2c"
        )
        # The scoped CFG covers the function under test, sub_46aae0, the two functions that reach it, and one round of
        # call-tree expansion: only the prototypes of the direct callees influence the output here.
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x46A6C0,
            extra_func_addrs=[0x46AAE0, 0x469F80, 0x46AA98],
            call_tree_depth=1,
            cfg_kwargs={"fail_fast": True},
            ccc_kwargs={"fail_fast": True},
        )

        callee = cfg.functions[0x46AAE0]
        func = cfg.functions[0x46A6C0]
        assert func is not None
        dec = proj.analyses.Decompiler(func, cfg=cfg)
        # should not crash
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert f"{callee.name}(" in dec.codegen.text

    @staticmethod
    def _decompile_recording_save_areas(
        bin_path: str,
        func_addr: int,
        function_starts: list[int] | None = None,
        scoped: bool = False,
        call_tree_depth: int = 1,
    ):
        """Decompile one function, returning the result and every save-area cache handed to the pass."""
        if scoped:
            proj, cfg = load_project_with_scoped_cfg(bin_path, func_addr, call_tree_depth=call_tree_depth)
        else:
            proj = angr.Project(bin_path, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(normalize=True, data_references=True, function_starts=function_starts)
        func = proj.kb.functions[func_addr]

        caches = []
        original_analyze = RegisterSaveAreaSimplifier._analyze

        def record_cache(self, cache=None):
            if cache is not None:
                caches.append(cache["info"])
            return original_analyze(self, cache=cache)

        with patch.object(RegisterSaveAreaSimplifier, "_analyze", record_cache):
            dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        return dec, caches

    @staticmethod
    def _assert_save_areas_have_both_halves(caches) -> None:
        # An entry that reaches _analyze describes a register saved into a save area and reloaded from it, so both
        # halves must be present. Defaulting a missing half to an empty list would stop the crash while deleting
        # the statements of the half that is there, and a register with no save behind it is an ordinary
        # definition that the pass has no liveness argument for removing.
        for info in caches:
            for data in info.values():
                assert set(data) == {"stored", "restored"}

    def test_link_register_restored_without_being_saved(self):
        # 0x404070 loads $ra back from the stack near its return site, but nothing saves $ra in the entry block, so
        # the link register reaches the pass with a "restored" half and no "stored" half. The pass used to keep that
        # entry and then die with KeyError: 'stored', which the decompiler swallowed into an error log entry and
        # turned into empty output.
        # 0x404070 is in the middle of a function, so we ask CFGFast to start a function there.
        bin_path = os.path.join(test_location, "mipsel", "darpa_ping")
        dec, caches = self._decompile_recording_save_areas(bin_path, 0x404070, function_starts=[0x404070])

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert "setsockopt(" in dec.codegen.text
        self._assert_save_areas_have_both_halves(caches)

    def test_link_register_popped_without_being_pushed(self):
        # 0x40f144 is a resolver trampoline that pushes {r0, r1, r2, r3, r4} and pops {r0, r1, r2, r3, r4, lr}: lr
        # comes back off the stack having never been saved there. Dropping that half-matched entry must not stop
        # the pass from simplifying r2 and r3, which are saved and restored in the ordinary way.
        bin_path = os.path.join(test_location, "armhf", "ld-linux.so.3")
        dec, caches = self._decompile_recording_save_areas(bin_path, 0x40F144)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        self._assert_save_areas_have_both_halves(caches)
        assert caches, "dropping the link register must not disable the pass entirely"

    def test_argument_load_at_jumpout_is_not_a_restore(self):
        # pthread_rwlock_tryrdlock pushes edi into bp-0x4 and esi into bp-0x8, then reads its only stack argument
        # with `mov 0xc(%esp), %esi` -- bp+0x4, because esp is bp-0x8 there. Its one return site pops both. The CFG
        # makes _L_lock_25 a function of its own, so the entry block ends in a jumpout, and
        # _find_registers_restored_from_stack, which scans jumpout sites too, sees that argument load. The function
        # goes on to use the value it loads, so it is not a restore of esi. Taken for one, it made esi look restored
        # from bp-0x8 and bp+0x4, and the pass used to give up on esi and leave the push in the body as `v0 = v1;`
        # with v1 the live-in esi. Pairing saves with restores by offset removes that push either way, so the output
        # alone cannot tell whether the load was taken for a restore; the restores the pass records can.
        bin_path = os.path.join(test_location, "i386", "libpthread.so.0")
        restores = []
        original_find = RegisterSaveAreaSimplifier._find_registers_restored_from_stack

        def record_restores(self):
            found = original_find(self)
            restores.extend(item for site in found for item in site)
            return found

        with patch.object(RegisterSaveAreaSimplifier, "_find_registers_restored_from_stack", record_restores):
            dec, caches = self._decompile_recording_save_areas(bin_path, 0x40A840)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        self._assert_save_areas_have_both_halves(caches)
        esi = dec.project.arch.registers["esi"][0]
        assert {stack_offset for reg, stack_offset, _ in restores if reg == esi} == {-8}
        # Two save areas: edi at bp-0x4 and esi at bp-0x8.
        assert len(caches) == 1
        assert len(caches[0]) == 2
        assert "// esi" not in dec.codegen.text

    def test_frame_slot_holding_the_stack_cookie(self):
        # sub_412c0a makes room for two locals with `push ecx; push ecx`, stores the /GS cookie into the first slot
        # (`mov [ebp-4], eax`), and reloads that slot into ecx for _security_check_cookie. So ecx looks stored at
        # bp-0x8 and restored from bp-0x8. But the check reads the reloaded value, so the load is not a restore. If
        # the pass pairs them, it deletes the cookie reload, WinStackCanarySimplifier no longer recognizes the check,
        # and the output computes `_security_cookie ^ &v5` and passes the live-in ecx to `_security_check_cookie`.
        # Once the check is removed, the push's store into the cookie slot goes with it: the cookie overwrote it.
        bin_path = os.path.join(
            test_location, "i386", "windows", "9888704382abfb694984c1c7a7707a45b4ebc406fc98d35622461077553aa797"
        )
        dec, caches = self._decompile_recording_save_areas(bin_path, 0x412C0A)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        self._assert_save_areas_have_both_halves(caches)
        ecx = dec.project.arch.registers["ecx"][0]
        assert all(ecx not in info for info in caches)
        assert "_security_cookie" not in dec.codegen.text
        assert "_security_check_cookie" not in dec.codegen.text
        assert "[bp-0x8]" not in dec.codegen.text

    def test_frame_slot_holding_the_stack_cookie_single_push(self):
        # The same frame with one `push ecx`: sub_5792b0 stores the /GS cookie into the only pushed slot and reloads
        # it into ecx for _security_check_cookie, so ecx looks stored and restored at bp-0x8 alone. That pair used to
        # pass the pass's single-offset rule, so the cookie check stayed in the output even before stores and restores
        # were matched by offset. With the check removed, the push of ecx is a store nothing reads, and printing it
        # would declare a local assigned from the live-in ecx.
        bin_path = os.path.join(
            test_location, "i386", "windows", "a71a3c3b922705cb5e2d8aa9c74f5c73c47fb27f10b1327eb2bb054d99a14397"
        )
        dec, caches = self._decompile_recording_save_areas(bin_path, 0x5792B0, scoped=True)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        self._assert_save_areas_have_both_halves(caches)
        ecx = dec.project.arch.registers["ecx"][0]
        assert all(ecx not in info for info in caches)
        assert "_security_cookie" not in dec.codegen.text
        assert "_security_check_cookie" not in dec.codegen.text
        assert "// ecx" not in dec.codegen.text

    def test_frame_slot_reused_after_push_is_removed(self):
        # sub_419c80 makes room for one stack argument with `push ecx`, writes the argument over the pushed slot with
        # `mov [esp], 0`, calls sub_401730, and frees the slot with `pop ecx`. Nothing reads the popped ecx, so the
        # push and the pop are still a save and a restore for the pass to remove, even though the slot is written in
        # between. If the pass keeps them, the body starts with `v0 = v2;`, a store of the live-in ecx.
        bin_path = os.path.join(
            test_location, "i386", "windows", "736cb27201273f6c4f83da362c9595b50d12333362e02bc7a77dd327cc6b045a"
        )
        dec, caches = self._decompile_recording_save_areas(bin_path, 0x419C80, scoped=True)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        self._assert_save_areas_have_both_halves(caches)
        ecx = dec.project.arch.registers["ecx"][0]
        assert any(ecx in info for info in caches)
        assert "// ecx" not in dec.codegen.text

    def test_register_save_read_as_a_stack_argument_is_kept(self):
        # sub_40735b pushes ebx twice, into bp-0x20 and bp-0x24, pops the second copy after its cpuid sequence and the
        # first at its return site. It calls sub_40730b with esp at bp-0x20, and angr gives sub_40730b one stack
        # argument, so in the decompiled code that argument reads the slot the first push wrote. The push and the pop
        # at bp-0x20 look like a save and a restore, but removing the push would leave the argument reading a stack
        # variable nothing writes, `sub_40730b(v3)` with v3 at [bp-0x20]. The pass must keep the save.
        # sub_40730b gets that argument from the prototype of the SEH prolog helper it calls, so the scoped CFG has to
        # reach two calls deep.
        bin_path = os.path.join(
            test_location, "i386", "windows", "56f41bc38419e26de02bfb9438d7ddefd8561c668018fd29dc56521c060ab3e3"
        )
        dec, caches = self._decompile_recording_save_areas(bin_path, 0x40735B, scoped=True, call_tree_depth=2)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        self._assert_save_areas_have_both_halves(caches)
        ebx = dec.project.arch.registers["ebx"][0]
        assert all(ebx not in info for info in caches)
        assert "sub_40730b(" in dec.codegen.text
        assert "[bp-0x20]" not in dec.codegen.text

    def test_register_pushed_twice_is_paired_by_offset(self):
        # sub_43c078 is the CRT's _NLG_Notify1: `push ebx; push ecx` at entry, then `push ebp; push ecx; push eax` in a
        # later block, then five pops in reverse order and `ret 4`. ecx is pushed twice, so the ret site restores it
        # from bp-0x10 and from bp-0x8, while the only ecx save the pass records is the entry push at bp-0x8. Asking for
        # a single offset across saves and restores gives up on ecx and leaves the entry push in the body as
        # `v0 = v2;`, a store of the live-in ecx into bp-0x8. Pairing each save with the restore at its own offset
        # keeps bp-0x8, nothing else reads that slot, and the save goes.
        bin_path = os.path.join(
            test_location, "i386", "windows", "736cb27201273f6c4f83da362c9595b50d12333362e02bc7a77dd327cc6b045a"
        )
        dec, caches = self._decompile_recording_save_areas(bin_path, 0x43C078, scoped=True)

        assert not dec.errors
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        self._assert_save_areas_have_both_halves(caches)
        ecx = dec.project.arch.registers["ecx"][0]
        assert any(ecx in info for info in caches)
        assert "[bp-0x8]" not in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
