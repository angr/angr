#!/usr/bin/env python3
# pylint:disable=no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins"  # pylint:disable=redefined-builtin

import os
import tempfile
import unittest
from pathlib import Path

import angr
from angr.knowledge_plugins.patches import Patch
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


class PatchTests(unittest.TestCase):
    """
    Basic PatchManager tests
    """

    def test_export_multiple_segments(self):
        # Increasing mapped addresses need not correspond to increasing file offsets.
        base = 0x400000
        data = b"header..abcdefghABCDEFGH"
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "image.bin"
            path.write_bytes(data)
            project = angr.Project(
                str(path),
                main_opts={
                    "backend": "blob",
                    "arch": "AMD64",
                    "base_addr": base,
                    "entry_point": base,
                    "segments": [(16, base, 8), (8, base + 0x1000, 8)],
                },
                auto_load_libs=False,
            )
            patches = project.kb.patches
            patches.add_patch(base + 0x1002, b"123")
            patches.add_patch(base, b"\x00\xff")
            patches.add_patch(base + 2, b"X")
            result = patches.apply_patches_to_binary()
            assert isinstance(result, bytes)
            assert result == b"header..ab123fgh\x00\xffXDEFGH"
            assert path.read_bytes() == data

    def test_export_explicit_patch_order(self):
        data = b"abcdefghij"
        patches = angr.load_shellcode(data, arch="AMD64").kb.patches
        patches.add_patch(0, b"Q")
        assert patches.apply_patches_to_binary(data, []) == data
        # Explicit patches replace the stored list. Later writes win at shared offsets.
        edits = [Patch(3, b"XYZ"), Patch(1, b"123")]
        assert patches.apply_patches_to_binary(data, edits) == b"a123YZghij"
        assert patches.apply_patches_to_binary(data, edits[::-1]) == b"a12XYZghij"
        assert patches.apply_patches_to_binary(data) == b"Qbcdefghij"
        assert data == b"abcdefghij"

    def test_export_stored_patch_order(self):
        data = b"abcdefghij"
        patches = angr.load_shellcode(data, arch="AMD64").kb.patches
        patches.add_patch(3, b"XYZ")
        patches.add_patch(1, b"123")
        assert patches.apply_patches_to_binary(data) == b"a12XYZghij"

    def test_export_truncated_image(self):
        patches = angr.load_shellcode(bytes(32), arch="AMD64").kb.patches
        patches.add_patch(1, b"XY")
        patches.add_patch(6, b"too long")
        patches.add_patch(20, b"outside")
        assert patches.apply_patches_to_binary(b"abcdefgh") == b"aXYdefgh"

    def test_patch_vulnerable_fauxware_amd64(self):
        binpath = os.path.join(test_location, "x86_64", "vulns", "vulnerable_fauxware")
        proj = angr.Project(binpath, auto_load_libs=False)

        proj.kb.patches.add_patch(0x40094C, b"\x0a")
        patched = proj.kb.patches.apply_patches_to_binary()

        # manual patch
        with open(binpath, "rb") as f:
            binary_data = f.read()
        binary_data = binary_data[:0x94C] + b"\x0a" + binary_data[0x94D:]

        assert patched == binary_data

    def test_block_factory_returns_patched_bytes(self):
        binpath = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(binpath, auto_load_libs=False)

        addr = 0x4007D3
        patch_bytes = proj.arch.keystone.asm("inc rax; leave; ret", addr, as_bytes=True)[0]
        proj.kb.patches.add_patch(addr, patch_bytes)

        b = proj.factory.block(addr)
        assert b.bytes == patch_bytes


if __name__ == "__main__":
    unittest.main()
