from __future__ import annotations

import unittest

from angr.knowledge_plugins.functions.function import Function, PrototypeSource
from angr.sim_type import SimTypeFunction, SimTypeInt


def function(addr: int) -> Function:
    return Function(None, addr, "f", False, False, "bin", False, True)


class TestSharedPrototypeSources(unittest.TestCase):
    def test_shared_prototype_sources(self):
        a, b = function(0x10), function(0x20)
        proto = SimTypeFunction((SimTypeInt(),), SimTypeInt(), arg_names=("x",))
        for f in (a, b):
            f.set_prototype(None, proto, source=PrototypeSource.GUESSED)
        assert a._prototype_sources is b._prototype_sources
        a.set_prototype_source(None, PrototypeSource.USER)
        b.set_prototype("rust", None, source=PrototypeSource.USER)
        assert a.get_prototype_source(None) == PrototypeSource.USER
        assert b.get_prototype_source(None) == PrototypeSource.GUESSED
        assert b.get_prototype_source("rust") == PrototypeSource.USER
        b.clear_prototype("rust")
        b.clear_prototype(None)
        assert b.get_prototype_source(None) == PrototypeSource.NONE


if __name__ == "__main__":
    unittest.main()
