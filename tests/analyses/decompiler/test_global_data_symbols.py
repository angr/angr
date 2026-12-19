from __future__ import annotations

# pylint: disable=missing-class-docstring,no-self-use
import os.path
import unittest
from unittest import TestCase, mock

import sortedcontainers
from cle.backends.symbol import Symbol, SymbolType

import angr
from angr.analyses.decompiler.cross_function_type_inference import CrossFunctionTypeInference
from angr.analyses.decompiler.decompiler import Decompiler
from tests.common import bin_location

FAUXWARE = os.path.join(bin_location, "tests", "x86_64", "fauxware")
SNEAKY_ADDR = 0x601048


class SymbolWalkCounter(sortedcontainers.SortedKeyList):
    """
    A symbol list that counts the walks that happen while we create global variables for data-object symbols.
    """

    walks = 0
    counting = False

    def __iter__(self):
        if SymbolWalkCounter.counting:
            SymbolWalkCounter.walks += 1
        return super().__iter__()


def _counted(method):
    def wrapper(*args, **kwargs):
        SymbolWalkCounter.counting = True
        try:
            return method(*args, **kwargs)
        finally:
            SymbolWalkCounter.counting = False

    return wrapper


class TestGlobalDataSymbols(TestCase):
    def test_data_symbols_are_walked_once(self):
        proj = angr.Project(FAUXWARE, auto_load_libs=False)
        obj = proj.loader.main_object
        obj.symbols = SymbolWalkCounter(obj.symbols, key=obj.symbols.key)
        cfg = proj.analyses.CFGFast(normalize=True)
        SymbolWalkCounter.walks = 0

        def decompile(name: str) -> str:
            dec = proj.analyses.Decompiler(proj.kb.functions[name], cfg=cfg.model)
            assert dec.codegen is not None and dec.codegen.text is not None
            return dec.codegen.text

        with (
            mock.patch.object(Decompiler, "_set_global_variables", _counted(Decompiler._set_global_variables)),
            mock.patch.object(
                CrossFunctionTypeInference,
                "populate_global_variables",
                _counted(CrossFunctionTypeInference.populate_global_variables),
            ),
        ):
            assert "strcmp(a1, sneaky)" in decompile("authenticate")
            assert SymbolWalkCounter.walks == 1
            decompile("main")
            decompile("accepted")
            assert SymbolWalkCounter.walks == 1

            # a symbol that is added later must still get its global variable
            addr = SNEAKY_ADDR + 0x100
            obj.symbols.add(Symbol(obj, "late_symbol", addr - obj.mapped_base, 4, SymbolType.TYPE_OBJECT))
            decompile("rejected")
            assert SymbolWalkCounter.walks == 2
            for manager in (proj.kb.variables["global"], proj.kb.dec_variables.get_global_manager(None)):
                assert [v.name for v in manager.get_global_variables(addr)] == ["late_symbol"]
                assert [v.name for v in manager.get_global_variables(SNEAKY_ADDR)] == ["sneaky"]


if __name__ == "__main__":
    unittest.main()
