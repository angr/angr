#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import subprocess
import sys
import unittest

_SCRIPT = """
import sys
sys.modules["ipdb"] = None
sys.modules["objgraph"] = None
import angr
from angr.analyses import VMDeobfuscation, CFGVMDeobfuscation
"""


class TestImportWithoutDebugTools(unittest.TestCase):
    def test_import_angr_without_ipdb_and_objgraph(self):
        proc = subprocess.run([sys.executable, "-c", _SCRIPT], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stderr


if __name__ == "__main__":
    unittest.main()
