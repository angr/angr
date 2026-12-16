#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import os
import re
import unittest

from angr.pcode import X86_LDEFS, x86_language


class TestX86Language(unittest.TestCase):
    def test_languages(self):
        for bits, slaspec in ((32, "x86.slaspec"), (64, "x86-64.slaspec")):
            language = x86_language(bits)
            assert language.id == f"x86:LE:{bits}:angr"
            assert int(language.size) == bits
            assert language.endian == "little"
            assert language.archdir == os.path.dirname(X86_LDEFS)
            assert os.path.isfile(language.pspec_path)
            # Icicle compiles the .slaspec file that has the name of the .sla file
            assert language.slafile == slaspec.replace(".slaspec", ".sla")
            assert os.path.isfile(os.path.join(language.archdir, slaspec))
            assert ("windows", "Visual Studio") in language.cspecs

    def test_unknown_size(self):
        with self.assertRaises(ValueError):
            x86_language(16)

    def test_included_files_exist(self):
        languages_dir = os.path.dirname(X86_LDEFS)
        pending = ["x86.slaspec", "x86-64.slaspec"]
        seen = set()
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            path = os.path.join(languages_dir, name)
            assert os.path.isfile(path), name
            with open(path, encoding="utf-8") as f:
                pending.extend(re.findall(r'^\s*@include\s+"([^"]+)"', f.read(), re.MULTILINE))
        assert "ia.sinc" in seen


if __name__ == "__main__":
    unittest.main()
