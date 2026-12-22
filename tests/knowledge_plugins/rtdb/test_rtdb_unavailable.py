from __future__ import annotations

import os
import subprocess
import sys
import unittest

from tests.common import bin_location

# This script imports angr on the platform of the host, except that angr.utils.lmdb is loaded as if it is on Emscripten.
CHILD = """
import importlib.util
import os
import sys

package_dir = os.path.dirname(importlib.util.find_spec("angr").origin)
spec = importlib.util.spec_from_file_location("angr.utils.lmdb", os.path.join(package_dir, "utils", "lmdb.py"))
module = importlib.util.module_from_spec(spec)
host_platform, sys.platform = sys.platform, "emscripten"
spec.loader.exec_module(module)
sys.platform = host_platform
sys.modules["angr.utils.lmdb"] = module

import angr
from angr.errors import AngrRuntimeDbError

assert "lmdb" not in sys.modules
project = angr.Project(sys.argv[1], auto_load_libs=False, cache_limits={"cfg_nodes": 5, "cfg_segment_bytes": 4096})
cfg = project.analyses.CFGFast(normalize=True)
assert not cfg.model.graph.paged
print(cfg.graph.number_of_nodes(), len(cfg.functions))

try:
    project.kb.rtdb.open_db("test")
except AngrRuntimeDbError:
    pass
else:
    raise AssertionError("RuntimeDb must report that LMDB is not available")
"""


class TestRuntimeDbUnavailable(unittest.TestCase):
    """
    Emscripten does not have LMDB, so CFG recovery must keep every node and every graph segment in memory there.
    """

    def test_cfg_recovery_without_lmdb(self):
        binary = os.path.join(bin_location, "tests", "x86_64", "fauxware")
        child = subprocess.run(
            [sys.executable, "-c", CHILD, binary], capture_output=True, text=True, timeout=120, check=False
        )
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertEqual(child.stdout.split(), ["93", "40"])


if __name__ == "__main__":
    unittest.main()
