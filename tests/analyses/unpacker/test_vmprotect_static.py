#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.unpacker"  # pylint:disable=redefined-builtin

import functools
import os
import struct
import unittest

import pefile

import angr
from angr.analyses.unpacker.packer_identifier import identify_packer
from angr.analyses.unpacker.pe_rebuilder import RecoveredImport, rebuild_pe
from angr.analyses.unpacker.vmprotect_static import VMProtectStaticError, VMProtectStaticUnpacker
from tests.common import bin_location

from .samples import IMAGE_BASE, sample

TEXT_RVA, RDATA_RVA = 0x1000, 0x3000
# The VMProtect-like samples hold .text, .rdata and .vmp0 compressed. The .text comes from not_packed.exe.
RDATA = b"imported strings and constants " * 64
VMP0 = bytes(range(256)) * 4


@functools.cache
def not_packed_code() -> bytes:
    return pefile.PE(data=sample("not_packed.exe")).sections[0].get_data()[:0x1800]


class TestVMProtectStatic(unittest.TestCase):
    def _check(self, kind: str):
        # The sample has the layout of a VMProtect-packed file. The original sections are empty, and .vmp1 holds the
        # compressed blocks and PACKER_INFO.
        code = not_packed_code()
        packed = sample(f"vmprotect_like_{kind}_table.exe")
        info = identify_packer(packed)
        assert info.protector == "VMProtect"
        assert info.packed is True

        result = VMProtectStaticUnpacker.unpack(packed)
        assert result.table_kind == kind
        assert result.blocks == {".text": len(code), ".rdata": len(RDATA), ".vmp0": len(VMP0)}
        assert result.image[TEXT_RVA : TEXT_RVA + len(code)] == code
        assert result.image[RDATA_RVA : RDATA_RVA + len(RDATA)] == RDATA

        rebuilt = rebuild_pe(result.image)
        pe = pefile.PE(data=rebuilt)
        assert pe.sections[0].get_data()[: len(code)] == code
        assert identify_packer(rebuilt).packed is False

    def test_plain_table(self):
        self._check("plain")

    def test_encrypted_table(self):
        self._check("encrypted")

    def test_not_packed(self):
        plain = sample("not_packed.exe")
        assert identify_packer(plain).protector is None
        with self.assertRaises(VMProtectStaticError):
            VMProtectStaticUnpacker.unpack(plain)

    def test_packed_driver(self):
        path = os.path.join(
            bin_location,
            "tests",
            "x86_64",
            "windows",
            "444a401b900eb825f216e95111dcb6ef94b01a81fc7b88a48599867db8c50365.sys",
        )
        proj = angr.Project(path, auto_load_libs=False)
        identifier = proj.analyses.PackerIdentifier()
        assert identifier.protector == "VMProtect"
        assert identifier.packed is True

        unpacker = proj.analyses.VMProtectStaticUnpacker()
        assert unpacker.result.table_kind == "plain"
        assert unpacker.result.blocks[".text"] == 0x1FC00
        assert identify_packer(unpacker.unpacked).packed is False


class TestPERebuilder(unittest.TestCase):
    def test_import_section(self):
        image = bytearray(0x3000)
        code = not_packed_code()
        plain = sample("not_packed_0x2000.exe")
        image[:0x400] = plain[:0x400]
        image[TEXT_RVA : TEXT_RVA + len(code)] = code
        imports = [
            RecoveredImport(0x2800, "kernel32.dll", "VirtualAlloc"),
            RecoveredImport(0x2804, "kernel32.dll", "ExitProcess"),
            RecoveredImport(0x280C, "user32.dll", None, 42),
        ]
        pe = pefile.PE(data=rebuild_pe(bytes(image), entry_rva=0x1234, imports=imports))
        assert pe.OPTIONAL_HEADER.AddressOfEntryPoint == 0x1234
        recovered = {
            (entry.dll, imp.name, imp.ordinal if imp.name is None else None, imp.address - IMAGE_BASE)
            for entry in pe.DIRECTORY_ENTRY_IMPORT
            for imp in entry.imports
        }
        assert recovered == {
            (b"kernel32.dll", b"VirtualAlloc", None, 0x2800),
            (b"kernel32.dll", b"ExitProcess", None, 0x2804),
            (b"user32.dll", None, 42, 0x280C),
        }

    def test_new_import_slots(self):
        # the image is 0x3000 bytes, and the two slots that the image did not have follow it
        image = bytearray(0x3000)
        image[:0x400] = sample("not_packed_0x2000.exe")[:0x400]
        new_slots = struct.pack("<III", 0x75A30011, 0, 0x75A40021)
        imports = [
            RecoveredImport(0x2800, "kernel32.dll", "VirtualAlloc"),
            RecoveredImport(0x3000, "kernel32.dll", "ExitProcess"),
            RecoveredImport(0x3008, "user32.dll", "MessageBeep"),
        ]
        rebuilt = rebuild_pe(bytes(image) + new_slots, imports=imports)
        pe = pefile.PE(data=rebuilt)
        section = pe.sections[-1]
        assert (section.Name, section.VirtualAddress) == (b".angr_i\0", 0x3000)
        assert rebuilt[0x3000:0x300C] == new_slots
        recovered = {
            (entry.dll, imp.name, imp.address - IMAGE_BASE)
            for entry in pe.DIRECTORY_ENTRY_IMPORT
            for imp in entry.imports
        }
        assert recovered == {
            (b"kernel32.dll", b"VirtualAlloc", 0x2800),
            (b"kernel32.dll", b"ExitProcess", 0x3000),
            (b"user32.dll", b"MessageBeep", 0x3008),
        }
        # without imports, the file ends where the last section ends
        assert len(rebuild_pe(bytes(image) + new_slots)) == 0x3000


if __name__ == "__main__":
    unittest.main()
