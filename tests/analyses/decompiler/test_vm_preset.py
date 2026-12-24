#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import unittest
from dataclasses import fields

import angr
from angr.analyses.decompiler.decompilation_options import PARAM_TO_OPTION
from angr.analyses.decompiler.presets import DECOMPILATION_PRESETS
from angr.analyses.decompiler.presets.vm import vm_simplification_options
from angr.analyses.decompiler.simplification_options import SimplificationOptions
from angr.engines.vm_deobfuscation.context import vm_context

# Clinic options that the vm preset sets: param -> (Clinic attribute, stock value, value of the vm preset on AMD64)
CLINIC_OPTIONS = {
    "vm_deobfuscation": ("vm_deobfuscation", False, True),
    "remove_dead_memdefs": ("_remove_dead_memdefs", False, True),
    "stack_dead_store_elimination": ("_stack_dead_store_elimination", False, True),
    "frame_store_reach": ("_frame_store_reach", None, "side"),
    "dephi_sized_copies": ("_dephi_sized_copies", False, True),
    "retarget_stale_jumps": ("_retarget_stale_jumps", False, True),
    "seed_initial_values": ("_seed_initial_values", False, True),
    "widen_narrow_stack_types": ("_widen_narrow_stack_types_enabled", False, True),
    "one_array_type_per_stack_variable": ("_one_array_type_per_stack_variable", False, True),
    "entry_sp_alignment": ("_entry_sp_alignment", None, (0x10000, 0)),
    "sp_tracker_extra_regs": (
        "_sp_tracker_extra_regs",
        (),
        ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
    ),
}


class TestVMPreset(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        cls.cfg = cls.project.analyses.CFGFast(normalize=True)

    def _decompiler(self, **kwargs):
        return self.project.analyses.Decompiler(self.cfg.functions[0], cfg=self.cfg.model, use_cache=False, **kwargs)

    @staticmethod
    def _configuration(dec) -> dict:
        return {
            "passes": dec._optimization_passes,
            "peepholes": dec._peephole_optimizations,
            "pass_peepholes": dec.clinic._pass_peephole_optimizations,
            "options": {cls: opts for cls, opts in dec.options_by_class.items() if opts},
            "vm_deobfuscation": dec.vm_deobfuscation,
            "simplification": (dec._simplification_options, dec.clinic._simplification_options),
            "structurer": {k: v for k, v in dec._recursive_structurer_params.items() if k != "structurer_cls"},
            "clinic": {attr: getattr(dec.clinic, attr) for attr, _, _ in CLINIC_OPTIONS.values()},
        }

    def test_vm_deobfuscation_selects_the_vm_preset(self):
        by_flag = self._configuration(self._decompiler(vm_deobfuscation=True))
        by_preset = self._configuration(self._decompiler(preset="vm"))
        assert by_flag == by_preset
        assert by_flag["vm_deobfuscation"] is True

    def test_stock_presets_have_no_default_options(self):
        for name, preset in DECOMPILATION_PRESETS.items():
            if name != "vm":
                assert preset.get_default_options(self.project) == [], name
        dec = self._decompiler()
        assert not any(dec.options_by_class.values())
        assert dec.vm_deobfuscation is False

    def test_clinic_options(self):
        stock, vm = self._decompiler().clinic, self._decompiler(preset="vm").clinic
        for param, (attr, stock_value, vm_value) in CLINIC_OPTIONS.items():
            option = PARAM_TO_OPTION[param]
            assert option.cls == "clinic" and option.default_value == stock_value, param
            assert getattr(stock, attr) == stock_value, param
            assert getattr(vm, attr) == vm_value, param

    def test_entry_sp_alignment_follows_the_vm_context(self):
        project = angr.load_shellcode(b"\x31\xc0\xc3", "AMD64")
        vm_context(project).vm_sp_start_value = 0x7FFF1238
        assert dict(DECOMPILATION_PRESETS["vm"].get_default_options(project))["entry_sp_alignment"] == (0x10000, 0x1238)

    def test_simplification_options(self):
        stock, vm = self._decompiler(), self._decompiler(preset="vm")
        assert stock._simplification_options == SimplificationOptions()
        assert stock.clinic._simplification_options == SimplificationOptions()
        assert vm._simplification_options == vm_simplification_options()
        assert vm.clinic._simplification_options == vm_simplification_options()
        for field in fields(SimplificationOptions):
            assert field.default is False, field.name
            assert getattr(vm_simplification_options(), field.name) is True, field.name
            assert f":ivar {field.name}:" in SimplificationOptions.__doc__
            if field.name != "flatten_guard_chains":
                option = PARAM_TO_OPTION[field.name]
                assert option.cls == "simplification" and option.default_value is False, field.name

    def test_structurer_options(self):
        option = PARAM_TO_OPTION["flatten_guard_chains"]
        assert option.cls == "recursive_structurer" and option.default_value is False
        assert "flatten_guard_chains" not in self._decompiler()._recursive_structurer_params
        assert self._decompiler(preset="vm")._recursive_structurer_params["flatten_guard_chains"] is True

    def test_options_of_the_caller_take_precedence(self):
        dec = self._decompiler(preset="vm", options=[("retarget_stale_jumps", False)])
        assert dec.clinic._retarget_stale_jumps is False
        assert dec.clinic._dephi_sized_copies is True

    def test_stack_dead_store_elimination_keyword(self):
        assert self._decompiler(stack_dead_store_elimination=True).clinic._stack_dead_store_elimination is True


if __name__ == "__main__":
    unittest.main()
