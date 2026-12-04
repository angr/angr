#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.unpacker"  # pylint:disable=redefined-builtin

import os
import tempfile
import unittest
from io import BytesIO
from unittest import mock

import cart
import pefile

import angr
from angr.analyses.unpacker.binary_data import get_binary_data
from angr.analyses.unpacker.packer_identifier import identify_packer

from .samples import IMAGE_BASE, sample


def cart_bytes(data: bytes) -> bytes:
    output = BytesIO()
    cart.pack_stream(BytesIO(data), output)
    return output.getvalue()


class TestBinaryInputs(unittest.TestCase):
    def test_unpack_streams(self):
        data = sample("xor_packed.exe")
        expected_code = bytes(byte ^ 0x5A for byte in pefile.PE(data=data).sections[0].get_data()[:0x1000])
        outputs = []
        for label, content in (("PE", data), ("CART", cart_bytes(data))):
            with self.subTest(input=label):
                project = angr.Project(BytesIO(content), auto_load_libs=False)
                assert project.loader.main_object.binary is None
                assert project.analyses.PackerIdentifier().info == identify_packer(data)
                unpacker = project.analyses.Unpacker(engine="icicle", timeout=5)
                assert unpacker.oep == IMAGE_BASE + 0x1800
                assert unpacker.unpacked is not None
                pe = pefile.PE(data=unpacker.unpacked)
                assert pe.sections[0].get_data()[: len(expected_code)] == expected_code
                outputs.append(unpacker.unpacked)
        assert outputs[0] == outputs[1]

    def test_unpack_cart_file(self):
        data = sample("xor_packed.exe")
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "xor_packed.exe.cart")
            with open(path, "wb") as f:
                f.write(cart_bytes(data))
            project = angr.Project(path, auto_load_libs=False)
            assert project.loader.main_object.binary is None
            unpacker = project.analyses.Unpacker(engine="icicle", timeout=5)
            assert unpacker.oep == IMAGE_BASE + 0x1800
            assert unpacker.unpacked is not None

    def test_static_fallback_streams(self):
        data = sample("vmprotect_like_plain_table.exe")
        outputs = []
        for label, content in (("PE", data), ("CART", cart_bytes(data))):
            with self.subTest(input=label):
                project = angr.Project(BytesIO(content), auto_load_libs=False)
                static = project.analyses.VMProtectStaticUnpacker()
                unpacker = project.analyses.Unpacker(engine="icicle", timeout=0)
                assert unpacker.static_unpacker is not None
                assert unpacker.oep is None
                assert unpacker.unpacked == static.unpacked
                outputs.append(unpacker.unpacked)
        assert outputs[0] == outputs[1]

    def test_not_packed_cart(self):
        project = angr.Project(BytesIO(cart_bytes(sample("not_packed.exe"))), auto_load_libs=False)
        unpacker = project.analyses.Unpacker(engine="icicle", timeout=5)
        assert unpacker.info.packed is False
        assert unpacker.unpacker is None
        assert unpacker.unpacked is None

    def test_file_fallback_without_cached_bytes(self):
        data = sample("not_packed.exe")
        binary = angr.Project(BytesIO(data), auto_load_libs=False).loader.main_object
        binary.cached_content = None
        binary.binary = "not_packed.exe"
        with mock.patch("builtins.open", mock.mock_open(read_data=data)) as opened:
            assert get_binary_data(binary) == data
        opened.assert_called_once_with("not_packed.exe", "rb")

    def test_missing_original_bytes(self):
        binary = angr.Project(BytesIO(sample("not_packed.exe")), auto_load_libs=False).loader.main_object
        binary.cached_content = None
        with self.assertRaisesRegex(ValueError, "cached file bytes or a file-backed main object"):
            get_binary_data(binary)


if __name__ == "__main__":
    unittest.main()
