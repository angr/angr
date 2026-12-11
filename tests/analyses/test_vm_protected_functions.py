#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import importlib.util
import os
import struct
import tempfile
import unittest

import angr

BASE = 0x140000000
TEXT, VMP, THEMIDA = 0x1000, 0x2000, 0x3000
API = 0x7FFF0000  # an unmapped address of an imported function

PUSH_ALL = bytes([0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55]) + b"".join(bytes([0x41, 0x50 + i]) for i in range(8))
POP_ALL = b"".join(bytes([0x41, 0x5F - i]) for i in range(8)) + bytes([0x5D, 0x5F, 0x5E, 0x5A, 0x59, 0x5B, 0x58])


def rel32(src: int, size: int, dst: int) -> bytes:
    return struct.pack("<i", dst - (src + size))


def pe_header(sections, pdata=None) -> bytes:
    hdr = bytearray(0x400)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x40)
    hdr[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x44, 0x8664, len(sections), 0, 0, 0, 0xF0, 0x22)
    opt = 0x58
    struct.pack_into("<HBB", hdr, opt, 0x20B, 14, 0)
    struct.pack_into("<I", hdr, opt + 16, TEXT)  # AddressOfEntryPoint
    struct.pack_into("<Q", hdr, opt + 24, BASE)
    struct.pack_into("<II", hdr, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", hdr, opt + 56, 0x4000, 0x400)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<I", hdr, opt + 108, 16)
    if pdata is not None:
        struct.pack_into("<II", hdr, opt + 112 + 3 * 8, *pdata)  # exception directory
    off = opt + 0xF0
    for name, rva, flags in sections:
        struct.pack_into("<8sIIII", hdr, off, name, 0x1000, rva, 0x1000, rva)
        struct.pack_into("<I", hdr, off + 36, flags)
        off += 40
    return bytes(hdr)


def build_image(pdata: bool = True) -> bytes:
    """
    With `pdata`, the image has an exception directory and a VM whose handler is in .text.
    """
    img = bytearray(0x4000)
    functions = []

    def put(rva, code):
        img[rva : rva + len(code)] = code

    # f has a native prologue, then the virtualized region. VMProtect 3.x jumps to `push <ref>; call <entry>`.
    f, f_exit = TEXT, TEXT + 0x40
    put(f, b"\x48\x83\xec\x28" + b"\xe9" + rel32(BASE + f + 4, 5, BASE + VMP))
    put(f + 9, b"\xcc" * (f_exit - f - 9))
    put(f_exit, b"\x48\x83\xc4\x28\xc3")  # the native continuation `add rsp, 0x28; ret`
    functions.append((f, f_exit + 5))
    # a VM handler fragment in the virtualized body that looks like a prologue, and the function after f
    put(f + 0x22, b"\x55\xc3")
    put(VMP + 0x480, b"\xe9" + rel32(BASE + VMP + 0x480, 5, BASE + f + 0x22))
    put(f_exit + 5, b"\x55\x48\x89\xe5\x5d\xc3")
    # The VMProtect entry stub and handler. The handler checks the pushed reference, saves everything, calls an
    # API and exits.
    put(VMP, b"\x68\x34\x12\x00\x00" + b"\xe8" + rel32(BASE + VMP + 5, 5, BASE + VMP + 0x100))
    h = VMP + 0x100
    code = b"\x9c\x50\x48\x8b\x44\x24\x18\x3d\x34\x12\x00\x00\x0f\x85" + rel32(BASE + h + 12, 6, BASE + VMP + 0x400)
    code += b"\x58" + PUSH_ALL + POP_ALL + b"\x9d\x48\x83\xc4\x10"  # pop rax; save; restore; popfq; add rsp, 16
    code += b"\x48\x8d\x05" + rel32(BASE + h + len(code), 7, BASE + VMP + 0x300)  # lea rax, [reentry]
    code += b"\x50\x48\xb8" + struct.pack("<Q", API) + b"\xff\xe0"  # push rax; mov rax, API; jmp rax
    put(h, code)
    # a re-entry stub in the space that the virtualized body freed, which only the VM reaches
    put(f + 0x10, b"\x68\x34\x12\x00\x00\xe8" + rel32(BASE + f + 0x15, 5, BASE + h))
    put(VMP + 0x300, b"\xe9" + rel32(BASE + VMP + 0x300, 5, BASE + f_exit))  # the re-entry jumps to the exit
    put(VMP + 0x400, b"\x0f\x0b")  # ud2 for a wrong reference
    # g is a normal function that calls a helper in another section, so g is not a VM entry
    g = TEXT + 0x100
    put(g, b"\x53\xe8" + rel32(BASE + g + 1, 5, BASE + VMP + 0x500) + b"\x5b\xc3")
    put(VMP + 0x500, b"\xb8\x02\x00\x00\x00\xc3")
    # g2 has a native context save after such a call, so g2 is not a VM entry either
    g2 = TEXT + 0x140
    code = b"\xe8" + rel32(BASE + g2, 5, BASE + VMP + 0x500) + b"\x9c" + PUSH_ALL + POP_ALL + b"\x9d\xc3"
    put(g2, code)
    functions += [(g, g + 8), (g2, g2 + len(code))]
    # In the VMProtect 3.6+ style, the push/call stub is built in place. The stub borrows rcx and rbx, restores
    # both through rbx-relative loads, leaves the reference on the stack and calls the entry.
    t = TEXT + 0x200
    stub = bytes.fromhex("51539c48c7c350000000488b4c1cc048c744241034120000488b5c1cb89d488d642408")
    put(t, b"\x48\x83\xec\x28" + stub + b"\xe8" + rel32(BASE + t + 4 + len(stub), 5, BASE + h))
    functions.append((t, t + 4 + len(stub) + 5))
    # k is a Themida-style entry that jumps into the writable protector section, which starts with pushfq
    k = TEXT + 0x300
    put(k, b"\xe9" + rel32(BASE + k, 5, BASE + THEMIDA))
    put(THEMIDA, b"\x9c" + PUSH_ALL + b"\xeb\xfe")
    # m has an entry that saves the flags with `rep pushfq`, a junk-prefixed pushfq
    m = TEXT + 0x400
    put(m, b"\xe9" + rel32(BASE + m, 5, BASE + VMP + 0x600))
    put(VMP + 0x600, PUSH_ALL[:7] + b"\xf3\x9c" + PUSH_ALL[7:] + b"\xeb\xfe")
    functions += [(k, k + 5), (m, m + 5)]
    callees = [k, t, m]
    if pdata:
        # n has its VM stubs in .vmp0 and its VM handler in the body that the virtualization of n freed. The entry
        # goes through .vmp0 and saves the registers in .text. The VM returns to a second stub.
        n, handler = TEXT + 0x500, TEXT + 0x600
        put(n, b"\x48\x83\xec\x28" + b"\xe9" + rel32(BASE + n + 4, 5, BASE + VMP + 0x700))
        for stub in (VMP + 0x700, VMP + 0x740):
            put(stub, b"\x68\x78\x56\x00\x00" + b"\xe9" + rel32(BASE + stub + 5, 5, BASE + handler))
        code = b"\x9c" + PUSH_ALL
        put(handler, code + b"\xe9" + rel32(BASE + handler + len(code), 5, BASE + VMP + 0x780))
        put(VMP + 0x780, b"\xeb\xfe")
        functions.append((n, n + 0x180))
        callees.append(n)
    else:
        # u is virtualized as a whole and has no direct caller. u follows the end and the padding of another function.
        u = TEXT + 0x700
        put(u - 8, b"\xc3" + b"\x90" * 7)
        put(u, b"\xe9" + rel32(BASE + u, 5, BASE + THEMIDA))
        # this jump into the VM is inside a virtualized body and does not follow the end of a function
        put(u + 0x20, b"\x8b\x00\xe9" + rel32(BASE + u + 0x22, 5, BASE + THEMIDA))
    caller = TEXT + 0x380
    code = b"".join(b"\xe8" + rel32(BASE + caller + 5 * i, 5, BASE + c) for i, c in enumerate(callees)) + b"\xc3"
    put(caller, code)
    functions.append((caller, caller + len(code)))

    table = b"".join(struct.pack("<III", b, e, 0) for b, e in sorted(functions))
    if pdata:
        put(0x800, table)
    img[:0x400] = pe_header(
        [(b".text", TEXT, 0x60000020), (b".vmp0", VMP, 0x60000020), (b".themida", THEMIDA, 0xE0000020)],
        pdata=(0x800, len(table)) if pdata else None,
    )
    return bytes(img)


class TestVMProtectedFunctions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.paths = []
        for pdata in (True, False):
            fd, path = tempfile.mkstemp(suffix=".bin")
            with os.fdopen(fd, "wb") as fh:
                fh.write(build_image(pdata))
            cls.paths.append(path)

    @classmethod
    def tearDownClass(cls):
        for path in cls.paths:
            os.unlink(path)

    def _project(self, pdata: bool = True):
        return angr.Project(
            self.paths[0 if pdata else 1],
            main_opts={"backend": "blob", "arch": "AMD64", "base_addr": BASE, "entry_point": BASE + TEXT},
            auto_load_libs=False,
        )

    def test_entries(self):
        proj = self._project()
        a = proj.analyses.VMProtectedFunctions()
        by_stub = {f.stub_start - BASE: f for f in a.functions}
        stubs = [TEXT + 4, TEXT + 0x204, TEXT + 0x300, TEXT + 0x400, TEXT + 0x504]
        assert sorted(by_stub) == stubs, [hex(x) for x in by_stub]
        assert [s.name for s in a.protector_sections] == [".vmp0", ".themida"]
        assert a.unreachable_stubs == [BASE + TEXT + 0x10]

        f = by_stub[TEXT + 4]
        assert (f.protector, f.entry_kind, f.vm_entry) == ("vmprotect", "jmp", BASE + VMP)
        assert f.function_addr == BASE + TEXT and not f.whole_function
        kw = f.vmdeobfuscation_kwargs()
        assert kw["start_addr"] == BASE + TEXT and kw["deobfuscation_start_addr"] == BASE + VMP

        # the in-place stub starts after the native prologue, and not at the call that ends the stub
        s = by_stub[TEXT + 0x204]
        assert (s.protector, s.entry_kind) == ("vmprotect", "call")
        assert s.entry_site == BASE + TEXT + 0x204 + 35

        t = by_stub[TEXT + 0x300]
        assert t.protector == "themida" and t.whole_function
        assert t.vmdeobfuscation_kwargs()["start_deobfuscation_immediately"]
        assert proj.kb.obfuscations.vm_protected_functions[t.stub_start] is t

    def test_junk_prefixed_pushf(self):
        proj = self._project()
        a = proj.analyses.VMProtectedFunctions()
        r = a.register_save(BASE + TEXT + 0x400)
        # VEX decodes `rep pushfq`, so the trace holds the address of the prefix
        assert r["ok"] and BASE + VMP + 0x607 in r["trace"]
        m = next(f for f in a.functions if f.stub_start == BASE + TEXT + 0x400)
        assert (m.protector, m.vm_entry, m.whole_function) == ("vmprotect", BASE + VMP + 0x600, True)
        # prefixes that change the instruction are not skipped
        assert a._junk_prefix_size(BASE + VMP + 0x607) == 1
        for code in (b"\xf3\xa4", b"\xf3\x90", b"\xf3\x0f\x10\xc1", b"\x9c"):
            proj.loader.memory.store(BASE + VMP + 0x800, code)
            assert a._junk_prefix_size(BASE + VMP + 0x800) == 0, code

    def test_vm_code_in_native_section(self):
        proj = self._project()
        a = proj.analyses.VMProtectedFunctions()
        n = next(f for f in a.functions if f.stub_start == BASE + TEXT + 0x504)
        assert (n.function_addr, n.vm_entry, n.whole_function) == (BASE + TEXT + 0x500, BASE + VMP + 0x700, False)
        assert n.function_extent == (BASE + TEXT + 0x500, BASE + TEXT + 0x680)
        # The registers are saved in .text. The stubs in .vmp0 that jump there are confirmed too, but are not entries.
        r = a.register_save(n.stub_start)
        assert {a._section_of(x).name for x in r["saved_at"]} == {".text"}
        assert a.register_save(BASE + VMP + 0x745)["ok"]
        assert [s.name for s in a.protector_sections] == [".vmp0", ".themida"]

    def test_function_extent_without_exception_directory(self):
        proj = self._project(pdata=False)
        # CFG recovery puts these functions in a virtualized body, which are a re-entry stub, a handler fragment and
        # the native continuation. The last function is the function that follows.
        for off in (0x10, 0x22, 0x40, 0x45):
            proj.kb.functions.function(BASE + TEXT + off, create=True)
        a = proj.analyses.VMProtectedFunctions()
        stubs = [TEXT + 4, TEXT + 0x204, TEXT + 0x300, TEXT + 0x400, TEXT + 0x700]
        assert [f.stub_start - BASE for f in a.functions] == stubs, a.functions
        assert a.unreachable_stubs == [BASE + TEXT + 0x10, BASE + TEXT + 0x722]
        f = a.functions[0]
        assert f.function_extent == (BASE + TEXT, BASE + TEXT + 0x45)
        f.exits = a.find_exits(f)
        assert f.native_exits == [BASE + TEXT + 0x40]
        kw = f.vmdeobfuscation_kwargs()
        assert kw["vm_entry_sites"] == [BASE + TEXT + 4, BASE + TEXT + 0x10, BASE + TEXT + 0x15]

    def test_whole_function_entry_without_callers(self):
        proj = self._project(pdata=False)
        a = proj.analyses.VMProtectedFunctions()
        u = next(f for f in a.functions if f.stub_start == BASE + TEXT + 0x700)
        assert u.function_addr == BASE + TEXT + 0x700 and u.whole_function
        assert u.later_entry_sites == [BASE + TEXT + 0x722]
        assert a._follows_function_end(BASE + TEXT + 0x700)
        assert not a._follows_function_end(BASE + TEXT + 0x722)
        # a function end without padding counts at an aligned address only
        cases = ((0x7FC, b"\x90\x90\x90\xc3", True), (0x7F4, b"\xc3", False), (0x7F0, b"\x8d\x76\x00", False))
        for off, code, expected in cases:
            proj.loader.memory.store(BASE + TEXT + off, code)
            assert a._follows_function_end(BASE + TEXT + off + len(code)) is expected, hex(off)

    def test_exits(self):
        if importlib.util.find_spec("unicorn") is None:
            self.skipTest("unicorn is not installed")
        proj = self._project()
        a = proj.analyses.VMProtectedFunctions()
        f = next(f for f in a.functions if f.stub_start == BASE + TEXT + 4)
        f.exits = a.find_exits(f)
        kinds = {(e.kind, e.addr, e.reentry) for e in f.exits}
        assert kinds == {("call", API, BASE + VMP + 0x300), ("native", BASE + TEXT + 0x40, None)}, kinds
        assert f.vmdeobfuscation_kwargs()["deobfuscation_end_addr"] == [BASE + TEXT + 0x40]


if __name__ == "__main__":
    unittest.main()
