from __future__ import annotations

import gc
import unittest
import weakref

from angr import load_shellcode


class TestEngineGC(unittest.TestCase):
    def test_engine_is_not_in_a_cycle(self):
        proj = load_shellcode(b"\x90\xc3", "AMD64")
        engine = proj.factory.default_engine_factory(proj)
        ref = weakref.ref(engine)
        gc.disable()
        self.addCleanup(gc.enable)
        del engine
        assert ref() is None


if __name__ == "__main__":
    unittest.main()
