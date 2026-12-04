#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.engines.vm_deobfuscation"  # pylint:disable=redefined-builtin

import unittest

from angr.analyses.cfg.cfg_vm_deobfuscation import DataSensitiveEngine
from angr.analyses.cfg.emulated_stack_pointer_tracker import SpTrackerEngine
from angr.analyses.propagator_emulated.propagator_emulated import PropagatorEmulatedEngine as PropagatorEngine
from angr.analyses.symbolizer.symbolizer import PropagatorEmulatedEngine as SymbolizerEngine
from angr.analyses.vm_deobfuscation.vm_deobfuscation import InputConcretizeEngine
from angr.engines import UberEngine
from angr.engines.vex.heavy.heavy import HeavyVEXMixin, SimStateStorageMixin
from angr.engines.vex.light import VEXMixin
from angr.engines.vm_deobfuscation import (
    PushanUberEngine,
    VMHeavyMixin,
    VMPointerTrackingMixin,
    VMStateStorageMixin,
)

ENGINES = {
    "UberEngine": UberEngine,
    "PushanUberEngine": PushanUberEngine,
    "InputConcretizeEngine": InputConcretizeEngine,
    "DataSensitiveEngine": DataSensitiveEngine,
    "SpTrackerEngine": SpTrackerEngine,
    "SymbolizerEngine": SymbolizerEngine,
    "PropagatorEngine": PropagatorEngine,
}

# the base classes of every engine follow this order
CLASS_ORDER = [
    "UberEngine",
    "SimEngineFailure",
    "SimEngineSyscall",
    "HooksMixin",
    "SimEngineUnicorn",
    "SuperFastpathMixin",
    "VEXSlicingMixin",
    "TrackActionsMixin",
    "SimInspectMixin",
    "HeavyResilienceMixin",
    "VEXResilienceMixin",
    "SootMixin",
    "AILMixin",
    "DataSensitiveHeavyVEXMixin",
    "VMHeavyMixin",
    "HeavyVEXMixin",
    "SuccessorsEngine",
    "ClaripyDataMixin",
    "VMStateStorageMixin",
    "SimStateStorageMixin",
    "VMPointerTrackingMixin",
    "VEXMixin",
    "VEXLifter",
    "SimEngine",
    "Generic",
    "ProcedureMixin",
    "object",
]

VM_MIXINS = {"VMHeavyMixin", "VMStateStorageMixin", "VMPointerTrackingMixin"}

MISSING_CLASSES = {
    "UberEngine": {"UberEngine", "DataSensitiveHeavyVEXMixin"} | VM_MIXINS,
    "PushanUberEngine": {"DataSensitiveHeavyVEXMixin"},
    "InputConcretizeEngine": {"UberEngine", "TrackActionsMixin", "AILMixin", "DataSensitiveHeavyVEXMixin"},
    "DataSensitiveEngine": {"UberEngine", "AILMixin"},
    "SpTrackerEngine": {"UberEngine", "AILMixin"},
    "SymbolizerEngine": {"UberEngine", "TrackActionsMixin", "AILMixin", "DataSensitiveHeavyVEXMixin"},
    "PropagatorEngine": {"UberEngine", "AILMixin", "DataSensitiveHeavyVEXMixin"},
}

# the engines that record actions take these methods from TrackActionsMixin
TRACKS_ACTIONS = ("UberEngine", "PushanUberEngine", "DataSensitiveEngine", "SpTrackerEngine", "PropagatorEngine")


def _providers(default, track_actions=None, **overrides):
    providers = dict.fromkeys(ENGINES, default)
    if track_actions is not None:
        providers.update(dict.fromkeys(TRACKS_ACTIONS, track_actions))
    providers.update(overrides)
    return providers


# method -> engine -> the class whose definition of the method the engine runs, or None without a definition
PROVIDERS = {
    "__init__": _providers(
        "SimEngineUnicorn",
        InputConcretizeEngine="InputConcretizeEngine",
        SymbolizerEngine="PropagatorEmulatedEngine",
        PropagatorEngine="PropagatorEmulatedEngine",
    ),
    "process": _providers("VEXSlicingMixin"),
    "process_successors": _providers("SimEngineFailure"),
    "lift_vex": _providers("VEXLifter"),
    "_load_bytes": _providers("VEXLifter"),
    "_post_lift": _providers("VMHeavyMixin", UberEngine="HeavyVEXMixin"),
    "_relift_around_nodecode": _providers("VMHeavyMixin", UberEngine=None),
    "_block_for_disassembly": _providers("VMHeavyMixin", UberEngine=None),
    "handle_vex_block": _providers("SuperFastpathMixin", SpTrackerEngine="SpTrackerEngine"),
    "_handle_vex_stmt_Put": _providers("VMPointerTrackingMixin", UberEngine="VEXMixin"),
    "_handle_vex_stmt_Store": _providers("VMPointerTrackingMixin", UberEngine="VEXMixin"),
    "_handle_vex_stmt": _providers("VEXSlicingMixin"),
    "_handle_vex_stmt_IMark": _providers("SimInspectMixin"),
    "_handle_vex_stmt_Exit": _providers(
        "VEXMixin",
        DataSensitiveEngine="DataSensitiveHeavyVEXMixin",
        SpTrackerEngine="DataSensitiveHeavyVEXMixin",
        SymbolizerEngine="PropagatorEmulatedEngine",
        PropagatorEngine="PropagatorEmulatedEngine",
    ),
    "_handle_vex_stmt_Dirty": _providers("VEXMixin"),
    "_perform_vex_stmt_Put": _providers("ClaripyDataMixin", "TrackActionsMixin"),
    "_perform_vex_stmt_Store": _providers("ClaripyDataMixin", "TrackActionsMixin"),
    "_perform_vex_stmt_WrTmp": _providers("SimStateStorageMixin", "TrackActionsMixin"),
    "_perform_vex_stmt_Exit": _providers("HeavyVEXMixin", "TrackActionsMixin"),
    "_perform_vex_stmt_Dirty_call": _providers("SimInspectMixin", "TrackActionsMixin"),
    "_concretize_store_addr": _providers("VMStateStorageMixin", UberEngine=None),
    "_handle_vex_expr": _providers(
        "SimInspectMixin", SymbolizerEngine="PropagatorEmulatedEngine", PropagatorEngine="PropagatorEmulatedEngine"
    ),
    "_handle_vex_expr_RdTmp": _providers("VEXMixin"),
    "_handle_vex_expr_DataSensitiveRdTmp": _providers(
        None,
        InputConcretizeEngine="InputConcretizeEngine",
        DataSensitiveEngine="DataSensitiveHeavyVEXMixin",
        SpTrackerEngine="DataSensitiveHeavyVEXMixin",
        SymbolizerEngine="PropagatorEmulatedEngine",
    ),
    "_handle_vex_expr_Get": _providers("VEXMixin"),
    "_handle_vex_expr_Load": _providers("VEXMixin", InputConcretizeEngine="InputConcretizeEngine"),
    "_handle_vex_expr_Binop": _providers("VEXMixin", PropagatorEngine="PropagatorEmulatedEngine"),
    "_handle_vex_expr_CCall": _providers("VEXMixin"),
    "_handle_vex_const": _providers("ClaripyDataMixin", "TrackActionsMixin"),
    "_perform_vex_expr_RdTmp": _providers("SuperFastpathMixin"),
    "_perform_vex_expr_Get": _providers("ClaripyDataMixin", "TrackActionsMixin"),
    "_perform_vex_expr_Load": _providers(
        "TrackActionsMixin",
        InputConcretizeEngine="InputConcretizeEngine",
        SymbolizerEngine="PropagatorEmulatedEngine",
        PropagatorEngine="PropagatorEmulatedEngine",
    ),
    "_perform_vex_expr_Op": _providers("VEXResilienceMixin", "TrackActionsMixin"),
    "_perform_vex_expr_CCall": _providers("VEXResilienceMixin", "TrackActionsMixin"),
    "_instrument_vex_expr": _providers("SimInspectMixin", "TrackActionsMixin"),
    "_handle_vex_defaultexit": _providers(
        "VEXSlicingMixin", SymbolizerEngine="PropagatorEmulatedEngine", PropagatorEngine="PropagatorEmulatedEngine"
    ),
    "_perform_vex_defaultexit": _providers("HeavyVEXMixin", "TrackActionsMixin"),
    "find_vip": _providers("VMPointerTrackingMixin", UberEngine=None),
    "find_ctf_vpc": _providers("VMPointerTrackingMixin", UberEngine=None),
    "_ctf_finder_enabled": _providers("VMPointerTrackingMixin", UberEngine=None),
    "_ctf_observe_put": _providers("VMPointerTrackingMixin", UberEngine=None),
    "_ctf_observe_store": _providers("VMPointerTrackingMixin", UberEngine=None),
}


# the `super()` chain of `handle_vex_block` ends at the first of these classes in the MRO of an engine
BLOCK_HANDLER_BASES = ("VMPointerTrackingMixin", "VEXMixin")

# method -> the VM mixin that overrides the method and the class that the override calls with `super()`
VM_OVERRIDES = {
    "_perform_vex_expr_Get": ("VMStateStorageMixin", "SimStateStorageMixin"),
    "_perform_vex_stmt_Put": ("VMStateStorageMixin", "SimStateStorageMixin"),
    "_perform_vex_expr_Load": ("VMStateStorageMixin", "SimStateStorageMixin"),
    "_perform_vex_stmt_Store": ("VMStateStorageMixin", "SimStateStorageMixin"),
    "_perform_vex_stmt_Dirty_call": ("VMHeavyMixin", "HeavyVEXMixin"),
    "_post_lift": ("VMHeavyMixin", "HeavyVEXMixin"),
}


def provider(engine, method):
    return next((cls.__name__ for cls in engine.__mro__ if method in vars(cls)), None)


class TestMethodResolution(unittest.TestCase):
    def test_class_order(self):
        for name, engine in ENGINES.items():
            expected = [cls for cls in CLASS_ORDER if cls not in MISSING_CLASSES[name]]
            assert [cls.__name__ for cls in engine.__mro__[1:]] == expected, name

    def test_vm_mixins_precede_their_parents(self):
        pairs = [
            (VMHeavyMixin, HeavyVEXMixin),
            (VMStateStorageMixin, SimStateStorageMixin),
            (VMPointerTrackingMixin, VEXMixin),
        ]
        for name, engine in ENGINES.items():
            if name == "UberEngine":
                continue
            mro = engine.__mro__
            for mixin, parent in pairs:
                assert mro.index(mixin) == mro.index(parent) - 1, (name, mixin)

    def test_providers(self):
        for method, by_engine in PROVIDERS.items():
            actual = {name: provider(engine, method) for name, engine in ENGINES.items()}
            assert actual == by_engine, method

    def test_block_handler_base(self):
        for name, engine in ENGINES.items():
            chain = [cls.__name__ for cls in engine.__mro__ if "handle_vex_block" in vars(cls)]
            expected = ["VEXMixin"] if name == "UberEngine" else list(BLOCK_HANDLER_BASES)
            assert [cls for cls in chain if cls in BLOCK_HANDLER_BASES] == expected, name

    def test_vm_overrides(self):
        for method, (mixin, parent) in VM_OVERRIDES.items():
            for name, engine in ENGINES.items():
                chain = [cls.__name__ for cls in engine.__mro__ if method in vars(cls)]
                if name == "UberEngine":
                    assert mixin not in chain, (method, name)
                else:
                    assert chain[chain.index(mixin) + 1] == parent, (method, name)


if __name__ == "__main__":
    unittest.main()
