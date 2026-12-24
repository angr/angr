#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import logging
import os
import pickle
import tempfile
import unittest
from unittest import mock

import angr
from angr.analyses.cfg.cfg_vm_deobfuscation import CFGVMDeobfuscation
from angr.analyses.vm_deobfuscation import deobf_writer
from angr.analyses.vm_deobfuscation.engine_selection import user_default_engine, vm_default_engine, vm_engine_class
from angr.analyses.vm_deobfuscation.vm_deobfuscation import InputConcretizeEngine, VMDeobfuscation
from angr.engines import HeavyVEXMixin, UberEngine
from angr.engines.vm_deobfuscation import PushanUberEngine, VMHeavyMixin
from angr.engines.vm_deobfuscation.context import vm_context
from tests.common import bin_location


class _Stop(Exception):
    pass


class ForeignEngine(UberEngine):  # pylint:disable=abstract-method
    pass


class PartialEngine(UberEngine, VMHeavyMixin):  # pylint:disable=abstract-method
    pass


class TestEngineClass(unittest.TestCase):
    def test_uber_engine_is_replaced(self):
        assert vm_engine_class(UberEngine) is PushanUberEngine

    def test_engines_with_the_mixins_are_kept(self):
        assert vm_engine_class(PushanUberEngine) is PushanUberEngine
        assert vm_engine_class(InputConcretizeEngine) is InputConcretizeEngine

    def test_other_engines_are_rejected(self):
        for engine in (ForeignEngine, PartialEngine, HeavyVEXMixin):
            with self.assertRaises(TypeError) as cm:
                vm_engine_class(engine)
            message = str(cm.exception)
            for name in ("PushanUberEngine", "VMHeavyMixin", "VMStateStorageMixin", "VMPointerTrackingMixin"):
                assert name in message
            assert engine.__qualname__ in message


class TestSelfModifyingCodeWarning(unittest.TestCase):
    def _warnings(self, proj) -> list[str]:
        with self.assertLogs("angr.analyses.vm_deobfuscation.engine_selection", "WARNING") as cm:
            with vm_default_engine(proj), vm_default_engine(proj):
                pass
            with vm_default_engine(proj):
                pass
            logging.getLogger("angr.analyses.vm_deobfuscation.engine_selection").warning("end")
        return cm.output[:-1]

    def test_warns_once_without_selfmodifying_code(self):
        (message,) = self._warnings(angr.load_shellcode(b"\xc3", "amd64"))
        assert "stale IRSBs" in message and "selfmodifying_code=True" in message

    def test_silent_with_selfmodifying_code(self):
        assert not self._warnings(angr.load_shellcode(b"\xc3", "amd64", selfmodifying_code=True))


class TestDefaultEngineSwap(unittest.TestCase):
    def test_swap_and_restore(self):
        proj = angr.load_shellcode(b"\xc3", "amd64", selfmodifying_code=True)
        user_engine = proj.factory.default_engine
        with vm_default_engine(proj):
            assert proj.factory.default_engine_factory is PushanUberEngine
            assert type(proj.factory.default_engine) is PushanUberEngine
            assert user_default_engine(proj) is UberEngine
            assert deobf_writer._engine_name(proj) == "angr.engines:UberEngine"
        assert proj.factory.default_engine_factory is UberEngine
        assert proj.factory.default_engine is user_engine
        assert user_default_engine(proj) is UberEngine

    def test_restore_after_exception(self):
        proj = angr.load_shellcode(b"\xc3", "amd64", selfmodifying_code=True)
        with self.assertRaises(_Stop), vm_default_engine(proj):
            assert type(proj.factory.default_engine) is PushanUberEngine
            raise _Stop
        assert type(proj.factory.default_engine) is UberEngine
        assert user_default_engine(proj) is UberEngine

    def test_engine_with_the_mixins_is_kept(self):
        proj = angr.load_shellcode(b"\xc3", "amd64", engine=InputConcretizeEngine, selfmodifying_code=True)
        user_engine = proj.factory.default_engine
        with vm_default_engine(proj):
            assert proj.factory.default_engine is user_engine
            name = "angr.analyses.vm_deobfuscation.vm_deobfuscation:InputConcretizeEngine"
            assert deobf_writer._engine_name(proj) == name
        assert proj.factory.default_engine is user_engine

    def test_project_pickled_during_the_swap(self):
        # nop; jmp 0
        proj = angr.load_shellcode(b"\x90\xeb\xfd", "amd64", selfmodifying_code=True)
        with vm_default_engine(proj):
            data = pickle.dumps(proj)
        loaded = pickle.loads(data)
        assert type(loaded.factory.default_engine) is PushanUberEngine
        successors = loaded.factory.successors(loaded.factory.blank_state(addr=0))
        assert [s.addr for s in successors.flat_successors] == [0]
        # the loaded project already has an engine with the mixins
        with vm_default_engine(loaded):
            assert loaded.factory.default_engine_factory is PushanUberEngine
        assert loaded.factory.default_engine_factory is PushanUberEngine


class TestCFGVMDeobfuscationEngine(unittest.TestCase):
    def _engine_seen(self, proj):
        seen = []

        def record(globals_):
            seen.append(type(proj.factory.default_engine))

        with mock.patch.object(CFGVMDeobfuscation, "_reset_vip_finder", staticmethod(record)):
            proj.analyses.CFGVMDeobfuscation(no_construct=True, initial_state=proj.factory.blank_state())
        return seen

    def test_standalone_run(self):
        proj = angr.load_shellcode(b"\xc3", "amd64", selfmodifying_code=True)
        assert self._engine_seen(proj) == [PushanUberEngine]
        assert type(proj.factory.default_engine) is UberEngine

    def test_run_inside_the_swap(self):
        proj = angr.load_shellcode(b"\xc3", "amd64", selfmodifying_code=True)
        with vm_default_engine(proj):
            vm_engine = proj.factory.default_engine
            assert self._engine_seen(proj) == [PushanUberEngine]
            assert proj.factory.default_engine is vm_engine
            assert user_default_engine(proj) is UberEngine


class TestVMDeobfuscationEngine(unittest.TestCase):
    def _project(self, **kwargs):
        path = os.path.join(bin_location, "tests", "x86_64", "windows", "fauxware.exe")
        return angr.Project(path, auto_load_libs=False, **kwargs, selfmodifying_code=True)

    def _engine_seen(self, proj):
        seen = {}

        def stop(analysis, *args, **kwargs):
            seen["engine"] = type(proj.factory.default_engine)
            seen["recorded"] = deobf_writer._engine_name(proj)
            raise _Stop

        state = proj.factory.blank_state(addr=proj.entry)
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "data_sensitive_graph", stop),
            self.assertRaises(_Stop),
        ):
            proj.analyses.VMDeobfuscation(None, start_addr=proj.entry, start_state=state, artifacts_dir=d)
        return seen

    def test_uber_engine_project(self):
        proj = self._project()
        seen = self._engine_seen(proj)
        assert seen == {"engine": PushanUberEngine, "recorded": "angr.engines:UberEngine"}
        assert type(proj.factory.default_engine) is UberEngine

    def test_input_concretize_engine_project(self):
        proj = self._project(engine=InputConcretizeEngine)
        seen = self._engine_seen(proj)
        assert seen["engine"] is InputConcretizeEngine
        assert seen["recorded"] == "angr.analyses.vm_deobfuscation.vm_deobfuscation:InputConcretizeEngine"
        assert type(proj.factory.default_engine) is InputConcretizeEngine

    def test_foreign_engine_project(self):
        proj = self._project(engine=ForeignEngine)
        user_model = proj.kb.cfgs.new_model("CFGFast")
        state = proj.factory.blank_state(addr=proj.entry)
        with self.assertRaises(TypeError):
            proj.analyses.VMDeobfuscation(None, start_addr=proj.entry, start_state=state)
        # the analysis rejects the engine before it changes the project
        assert vm_context(proj).active is False
        assert proj.kb.cfgs.cfgs == {"CFGFast": user_model}
        assert proj.factory.default_engine_factory is ForeignEngine


if __name__ == "__main__":
    unittest.main()
