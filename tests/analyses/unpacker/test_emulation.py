#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.unpacker"  # pylint:disable=redefined-builtin

import json
import ntpath
import os
import struct
import tempfile
import unittest
from unittest import mock

import pefile

from angr.analyses.unpacker.emulation import StopReason
from angr.analyses.unpacker.emulation.apis import API_HANDLERS, GdiObject
from angr.analyses.unpacker.emulation.modules import FakeModule
from angr.analyses.unpacker.emulation.syscalls import WIN7_X64_SYSCALLS, WIN7_X86_SYSCALLS
from angr.analyses.unpacker.generic_unpacker import Engine, GenericUnpackerCore
from angr.errors import SimSegfaultException

from .samples import IMAGE_BASE, IMAGE_BASE_64, bin_location, sample_path

CODE_RVA = 0x1000
HANDLE = 0x1234
IMPORTED_API_SET = "api-ms-win-core-synch-l1-2-0.dll"


# test_icicle_engine reruns some of the tests in this module with Icicle as the engine
ENGINE: Engine = "unicorn"


def emulator(name: str = "host.exe", is_64bit: bool = False, exports_dir: str | None = None):
    """
    This function returns the emulator for a sample.
    `host.exe` has one writable and executable page of code at `CODE_RVA`, and the code only returns.
    """
    return GenericUnpackerCore(
        sample_path(name, is_64bit), watch_sections=set(), engine=ENGINE, exports_dir=exports_dir
    ).emu


class TestProcessSetup(unittest.TestCase):
    def test_security_cookie_is_left_alone(self):
        path = os.path.join(bin_location, "tests", "i386", "windows", "known_patterns_stl_msvc_17_x86.exe")
        emu = GenericUnpackerCore(path, watch_sections=set(), engine=ENGINE).emu
        # the address of `__security_cookie`, and the value that the linker stores there
        assert emu.read_u32(0x404000) == 0xBB40E64E


class TestApiHandlers(unittest.TestCase):
    def test_wvsprintf(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        emu.write(buf, b"%s=%d %05u 0x%08X %c%% %-4sx %ls\0")
        emu.write(buf + 0x100, b"key\0ab\0" + "wide".encode("utf-16-le") + b"\0\0")
        values = (buf + 0x100, 0xFFFFFFFE, 42, 0xBEEF, ord("z"), buf + 0x104, buf + 0x107)
        emu.write(buf + 0x200, struct.pack("<7I", *values))
        length = API_HANDLERS["wvsprintfA"].func(emu, [buf + 0x400, buf, buf + 0x200])
        expected = "key=-2 00042 0x0000BEEF z% ab  x wide"
        assert length == len(expected)
        assert emu.read_cstr(buf + 0x400) == expected

    def test_locale_info(self):
        emu = emulator()
        buf = emu.alloc(0x100)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        # LOCALE_SABBREVLANGNAME, and the count that the API returns includes the terminator
        assert call("GetLocaleInfoA", 0x409, 3, buf, 0x10) == 4
        assert emu.read_cstr(buf) == "ENU"
        assert call("GetLocaleInfoW", 0x409, 3, 0, 0) == 4
        assert call("GetLocaleInfoW", 0x409, 3, buf, 3) == 0
        assert call("GetLocaleInfoW", 0x409, 0x5A, buf, 0x10) == 3
        assert emu.read_wstr(buf) == "US"

    def test_current_directory(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        desktop = "C:\\Users\\admin\\Desktop"
        assert call("GetCurrentDirectoryA", 0x100, buf) == len(desktop)
        assert emu.read_cstr(buf) == desktop
        # when the buffer is too small, the API returns the size needed with the terminator
        assert call("GetCurrentDirectoryW", 4, buf) == len(desktop) + 1
        assert call("SetCurrentDirectoryA", emu.alloc_cstr("C:\\Windows\\Temp\\")) == 1
        assert call("SetCurrentDirectoryW", emu.alloc_cstr("..\\System32", wide=True)) == 1
        assert call("GetCurrentDirectoryW", 0x100, buf) == len("C:\\Windows\\System32")
        assert emu.read_wstr(buf) == "C:\\Windows\\System32"
        # the process parameters in the PEB hold the same directory
        for emu64 in (emu, emulator(is_64bit=True)):
            assert API_HANDLERS["SetCurrentDirectoryA"].func(emu64, [emu64.alloc_cstr("C:\\Windows\\System32")]) == 1
            params = emu64.read_ptr(emu64.peb + (0x20 if emu64.is_64bit else 0x10))
            dos_path = params + (0x38 if emu64.is_64bit else 0x24)
            length, capacity = struct.unpack("<HH", emu64.read(dos_path, 4))
            text = emu64.read(emu64.read_ptr(dos_path + emu64.ptr_size), length).decode("utf-16-le")
            assert (text, capacity) == ("C:\\Windows\\System32\\", 0x208)
        assert call("SetCurrentDirectoryA", emu.alloc_cstr("")) == 0
        assert call("GetLastError") == 123  # ERROR_INVALID_NAME
        length = call("GetTempPathA", 0x100, buf)
        assert length == len(emu.read_cstr(buf)) and emu.read_cstr(buf).endswith("\\Temp\\")

    def test_created_files_read_back(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        invalid = -1
        create_new, create_always, open_existing = 1, 2, 3
        path = emu.alloc_cstr("C:\\Users\\admin\\AppData\\Local\\Temp\\drop\\Payload.bin")
        assert call("GetFileAttributesA", path) == invalid
        assert call("CreateFileA", path, 0x80000000, 0, 0, open_existing, 0, 0) == invalid
        assert call("GetLastError") == 2  # ERROR_FILE_NOT_FOUND
        assert call("CreateDirectoryA", emu.alloc_cstr("C:\\Users\\admin\\AppData\\Local\\Temp\\drop"), 0) == 1
        assert call("CreateDirectoryA", emu.alloc_cstr("C:\\Users\\admin\\AppData\\Local\\Temp\\drop"), 0) == 0
        assert call("GetLastError") == 183  # ERROR_ALREADY_EXISTS
        handle = call("CreateFileA", path, 0x40000000, 0, 0, create_always, 0, 0)
        assert handle != invalid
        emu.write(buf, b"hello, world")
        assert call("WriteFile", handle, buf, 12, buf + 0x100, 0) == 1
        assert emu.read_u32(buf + 0x100) == 12
        assert call("CloseHandle", handle) == 1
        assert call("CreateFileA", path, 0x40000000, 0, 0, create_new, 0, 0) == invalid
        assert call("GetLastError") == 80  # ERROR_FILE_EXISTS
        # we reopen the file through a relative name in a different case
        assert call("SetCurrentDirectoryA", emu.alloc_cstr("C:\\Users\\admin\\AppData\\Local\\Temp")) == 1
        handle = call(
            "CreateFileW", emu.alloc_cstr("drop\\payload.BIN", wide=True), 0x80000000, 0, 0, open_existing, 0, 0
        )
        assert handle != invalid
        assert call("GetFileSize", handle, 0) == 12
        assert call("SetFilePointer", handle, 7, 0, 0) == 7
        assert call("ReadFile", handle, buf + 0x200, 0x100, buf + 0x100, 0) == 1
        assert emu.read(buf + 0x200, emu.read_u32(buf + 0x100)) == b"world"
        assert call("GetFileAttributesA", path) == 0x20
        assert call("GetFileAttributesA", emu.alloc_cstr("drop")) == 0x10
        assert call("GetFileAttributesExA", path, 0, buf) == 1
        assert emu.read_u32(buf + 32) == 12
        # the image of the sample stays read-only, and opening a device does not create the device
        image = call("CreateFileA", emu.alloc_cstr(emu.image_path), 0xC0000000, 0, 0, open_existing, 0, 0)
        assert call("WriteFile", image, buf, 4, buf + 0x100, 0) == 0
        assert call("CreateFileA", emu.alloc_cstr("\\\\.\\SICE"), 0xC0000000, 0, 0, create_always, 0, 0) == invalid
        # writing to the console succeeds
        assert call("WriteFile", call("GetStdHandle", 0xFFFFFFF5), buf, 5, buf + 0x100, 0) == 1
        assert call("DeleteFileA", path) == 1
        assert call("DeleteFileA", path) == 0
        assert call("GetFileAttributesA", path) == invalid

    def test_native_created_files(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        name = "\\??\\C:\\Windows\\Temp\\a.tmp".encode("utf-16-le")
        emu.write(buf + 0x100, name)
        emu.write(buf + 0x40, struct.pack("<HHI", len(name), len(name), buf + 0x100))  # UNICODE_STRING
        emu.write(buf, struct.pack("<IIII", 24, 0, buf + 0x40, 0x40))  # OBJECT_ATTRIBUTES
        handle_ptr, io_status, data = buf + 0x80, buf + 0x88, buf + 0x200
        open_args = (handle_ptr, 0x120116, buf, io_status, 0, 0x80, 0, 1, 0x20, 0, 0)  # FILE_OPEN
        assert call("NtCreateFile", *open_args) == 0xC0000034  # STATUS_OBJECT_NAME_NOT_FOUND
        assert call("NtCreateFile", *open_args[:7], 2, *open_args[8:]) == 0  # FILE_CREATE
        assert emu.read_u32(io_status + 4) == 2  # FILE_CREATED
        emu.write(data, b"abcd")
        assert call("NtWriteFile", emu.read_u32(handle_ptr), 0, 0, 0, io_status, data, 4, 0, 0) == 0
        assert call("NtCreateFile", *open_args[:7], 2, *open_args[8:]) == 0xC0000035  # STATUS_OBJECT_NAME_COLLISION
        assert call("NtCreateFile", *open_args) == 0
        assert emu.read_u32(io_status + 4) == 1  # FILE_OPENED
        assert call("NtReadFile", emu.read_u32(handle_ptr), 0, 0, 0, io_status, data + 0x10, 4, 0, 0) == 0
        assert emu.read(data + 0x10, 4) == b"abcd"

    def test_find_files(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        # FindFirstFileA returns INVALID_HANDLE_VALUE instead of NULL when no file matches
        assert call("FindFirstFileA", emu.alloc_cstr("C:\\Windows\\System32\\drivers\\vm*.sys"), buf) == -1
        assert call("GetLastError") == 2
        for name in ("a.dat", "B.DAT", "c.txt"):
            handle = call("CreateFileA", emu.alloc_cstr("C:\\Temp\\" + name), 0x40000000, 0, 0, 2, 0, 0)
            assert call("WriteFile", handle, buf, len(name), 0, 0) == 1
        find = call("FindFirstFileW", emu.alloc_cstr("c:\\temp\\*.dat", wide=True), buf)
        assert find != -1
        attributes, size = emu.read_u32(buf), emu.read_u32(buf + 32)
        assert (attributes, size, emu.read_wstr(buf + 44)) == (0x20, 5, "a.dat")
        assert call("FindNextFileW", find, buf) == 1
        assert emu.read_wstr(buf + 44) == "B.DAT"
        assert call("FindNextFileW", find, buf) == 0
        assert call("GetLastError") == 0x12  # ERROR_NO_MORE_FILES
        assert call("FindClose", find) == 1
        # the sample can find its own file
        assert call("FindFirstFileA", emu.alloc_cstr(emu.image_path), buf) != -1
        assert emu.read_cstr(buf + 44) == "host.exe"
        # we also list the system files that can be opened and the system directories
        for pattern, expected in (
            (
                "C:\\Windows\\*.exe",
                ["explorer.exe", "hh.exe", "notepad.exe", "regedit.exe", "winhlp32.exe", "write.exe"],
            ),
            ("C:\\Windows\\System32\\c*.exe", ["calc.exe", "cmd.exe", "conhost.exe", "csrss.exe"]),
            ("C:\\Windows\\Sys*", ["System32"]),
        ):
            find = call("FindFirstFileA", emu.alloc_cstr(pattern), buf)
            assert find != -1
            names = [emu.read_cstr(buf + 44)]
            while call("FindNextFileA", find, buf):
                names.append(emu.read_cstr(buf + 44))
            assert names == expected, names
            for name in names:
                path = emu.alloc_cstr(ntpath.join(ntpath.dirname(pattern), name))
                assert call("GetFileAttributesA", path) == (0x10 if name == "System32" else 0x20)
        with tempfile.TemporaryDirectory() as lists:
            for name in ("kernel32.json", "kernel32.ordinals.json", "version.json"):
                with open(os.path.join(lists, name), "w", encoding="utf-8") as f:
                    f.write('{"1": "A"}' if "ordinals" in name else '{"A": 0}')
            emu = emulator(exports_dir=lists)
            buf = emu.alloc(0x1000)
            find = call("FindFirstFileW", emu.alloc_cstr("C:\\Windows\\system32\\*.DLL", wide=True), buf)
            assert find != -1 and emu.read_wstr(buf + 44) == "kernel32.dll" and emu.read_u32(buf) == 0x20
            assert call("FindNextFileW", find, buf) == 1 and emu.read_wstr(buf + 44) == "version.dll"
            assert call("FindNextFileW", find, buf) == 0

    def test_values_that_are_not_zero(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        assert call("GetUserDefaultUILanguage") == 0x409
        assert call("RtlGetCurrentPeb") == emu.peb
        assert call("GetAdaptersInfo", buf, buf + 0x800) == 232  # ERROR_NO_DATA
        assert call("SHGetSpecialFolderPathA", 0, buf, 0x1A, 0) == 1
        assert emu.read_cstr(buf) == "C:\\Users\\admin\\AppData\\Roaming"
        assert call("SHGetFolderPathW", 0, 0x8024, 0, 0, buf) == 0  # CSIDL_WINDOWS | CSIDL_FLAG_CREATE
        assert emu.read_wstr(buf) == "C:\\Windows"
        assert call("SHGetFolderPathW", 0, 0xEE, 0, 0, buf) == 0x80070057
        # the string functions return the destination buffer
        text = emu.alloc_cstr("abcdefgh")
        assert call("lstrcpynA", buf, text, 4) == buf
        assert emu.read(buf, 4) == b"abc\0"
        assert call("lstrcatA", buf, text) == buf
        assert emu.read_cstr(buf) == "abcabcdefgh"
        wide = emu.alloc_cstr("xyz", wide=True)
        assert call("lstrcpyW", buf, wide) == buf and call("lstrcatW", buf, wide) == buf
        assert emu.read_wstr(buf) == "xyzxyz"
        assert call("lstrcpynW", buf, wide, 3) == buf
        assert emu.read_wstr(buf) == "xy"

    def test_environment_variables(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        name, value = emu.alloc_cstr("WLNumDLLsProt"), emu.alloc_cstr("3")
        assert call("GetEnvironmentVariableA", name, buf, 0x100) == 0
        assert call("GetLastError") == 203  # ERROR_ENVVAR_NOT_FOUND
        assert call("SetEnvironmentVariableA", name, value) == 1
        assert call("GetEnvironmentVariableW", emu.alloc_cstr("wlnumdllsprot", wide=True), buf, 0x100) == 1
        assert emu.read_wstr(buf) == "3"
        # when the buffer is too small, the API returns the size needed with the terminator
        assert call("GetEnvironmentVariableA", emu.alloc_cstr("SystemRoot"), buf, 4) == len("C:\\Windows") + 1
        text = "%systemroot%\\x %WLNumDLLsProt% %nothing% 100%"
        expanded = "C:\\Windows\\x 3 %nothing% 100%"
        assert call("ExpandEnvironmentStringsA", emu.alloc_cstr(text), buf, 0x100) == len(expanded) + 1
        assert emu.read_cstr(buf) == expanded
        block = emu.read(call("GetEnvironmentStringsW"), 0x1000).decode("utf-16-le").split("\0\0")[0].split("\0")
        assert "WLNumDLLsProt=3" in block and "SystemRoot=C:\\Windows" in block
        assert call("SetEnvironmentVariableA", name, 0) == 1
        assert call("GetEnvironmentVariableA", name, buf, 0x100) == 0
        assert b"WLNumDLLsProt" not in emu.read(call("GetEnvironmentStrings"), 0x800)

    def test_legacy_file_calls_and_sockets(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        hfile_error = -1
        missing, own = emu.alloc_cstr("C:\\Temp\\old.dat"), emu.alloc_cstr(emu.image_path)
        assert call("_lopen", missing, 0) == hfile_error
        assert call("OpenFile", missing, buf, 0x4000) == hfile_error  # OF_EXIST
        assert struct.unpack("<H", emu.read(buf + 2, 2))[0] == 2  # nErrCode: ERROR_FILE_NOT_FOUND
        handle = call("_lcreat", missing, 0)
        assert handle != hfile_error
        emu.write(buf, b"0123456789")
        assert call("_lwrite", handle, buf, 10) == 10
        assert call("_llseek", handle, 0xFFFFFFFC, 2) == 6
        assert call("_lread", handle, buf + 0x100, 0x20) == 4
        assert emu.read(buf + 0x100, 4) == b"6789"
        assert call("_lclose", handle) == 0 and call("_lclose", handle) == hfile_error
        assert call("OpenFile", missing, buf, 0x4000) != hfile_error
        assert emu.read_cstr(buf + 8) == "C:\\Temp\\old.dat"
        # the sample can open its own file with OpenFile
        handle = call("OpenFile", own, buf, 0)
        assert call("_lread", handle, buf + 0x100, 2) == 2 and emu.read(buf + 0x100, 2) == b"MZ"
        assert call("socket", 2, 1, 6) == -1  # INVALID_SOCKET
        assert call("WSAGetLastError") == 10050

    def test_global_memory_handles(self):
        # GlobalAlloc and LocalAlloc return the address of the block as its handle, and GlobalLock returns this address
        emu = emulator()
        handle = API_HANDLERS["GlobalAlloc"].func(emu, [0x2002, 0x100])
        assert handle
        assert API_HANDLERS["GlobalLock"].func(emu, [handle]) == handle
        assert API_HANDLERS["GlobalHandle"].func(emu, [handle]) == handle
        assert API_HANDLERS["GlobalSize"].func(emu, [handle]) >= 0x100
        emu.write(handle, b"data")
        bigger = API_HANDLERS["GlobalReAlloc"].func(emu, [handle, 0x3000, 2])
        assert emu.read(bigger, 4) == b"data"

    def test_raise_hard_error_message(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        for idx, text in enumerate(("Entry point missing", "sample.exe")):
            data = text.encode("utf-16-le")
            emu.write(buf + 0x100 * (idx + 1), data)
            emu.write(buf + 0x10 * idx, struct.pack("<HHI", len(data), len(data), buf + 0x100 * (idx + 1)))
            emu.write_u32(buf + 0x40 + 4 * idx, buf + 0x10 * idx)
        emu.write_u32(buf + 0x48, 0x10)
        args = [0x50000018, 3, 3, buf + 0x40, 1, buf + 0x80]
        assert API_HANDLERS["NtRaiseHardError"].func(emu, args) == 0
        assert emu.messages == ["sample.exe: Entry point missing"]
        assert emu.read_u32(buf + 0x80) == 6

    def test_memory_queries(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        ntdll = emu.load_module("ntdll.dll")
        query = API_HANDLERS["VirtualQuery"].func
        assert query(emu, [ntdll.base + 0x1234, buf, 28]) == 28
        base, allocation_base, _, _, state, _, kind = struct.unpack("<7I", emu.read(buf, 28))
        assert (base, allocation_base, state, kind) == (ntdll.base + 0x1000, ntdll.base, 0x1000, 0x1000000)
        # VirtualQuery reports free memory up to the next region
        free = buf + 0x1000
        assert query(emu, [free, buf, 28]) == 28
        base, _, _, size, state, _, _ = struct.unpack("<7I", emu.read(buf, 28))
        assert (base, state) == (free, 0x10000)
        assert base + size == emu.space.next_start(free)
        # VirtualAlloc cannot allocate inside a loaded DLL
        assert API_HANDLERS["VirtualAlloc"].func(emu, [ntdll.base + 0x2000, 0x1000, 0x3000, 0x40]) == 0
        # we patch code in a DLL like hook installers do
        target = ntdll.exports["NtClose"]
        emu.write(buf, b"\xe9\x11\x22")
        assert API_HANDLERS["WriteProcessMemory"].func(emu, [0xFFFFFFFF, target, buf, 3, buf + 0x10]) == 1
        assert emu.read(target, 3) == b"\xe9\x11\x22"
        assert emu.read_u32(buf + 0x10) == 3

    def test_native_file_mapping(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        path = ("\\??\\" + emu.image_path).encode("utf-16-le")
        emu.write(buf + 0x100, path)
        # UNICODE_STRING, then OBJECT_ATTRIBUTES pointing at it
        emu.write(buf + 0x40, struct.pack("<HHI", len(path), len(path), buf + 0x100))
        emu.write(buf + 0x60, struct.pack("<III", 24, 0, buf + 0x40))
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        assert call("NtOpenFile", buf, 0x80100080, buf + 0x60, buf + 0x10, 3, 0x60) == 0
        file_handle = emu.read_u32(buf)
        assert call("NtCreateSection", buf + 4, 4, 0, 0, 2, 0x8000000, file_handle) == 0
        assert call("NtMapViewOfSection", emu.read_u32(buf + 4), 0xFFFFFFFF, buf + 8, 0, 0, 0, 0, 1, 0, 2) == 0
        view = emu.read_u32(buf + 8)
        assert emu.read(view, len(emu.image_file)) == emu.image_file
        assert API_HANDLERS["VirtualQuery"].func(emu, [view, buf + 0x200, 28]) == 28
        assert emu.read_u32(buf + 0x200 + 24) == 0x40000  # MEM_MAPPED
        emu.write(buf + 0x60, struct.pack("<III", 24, 0, 0))
        assert call("NtOpenFile", buf, 0x80100080, buf + 0x60, buf + 0x10, 3, 0x60) == 0xC0000034

    def test_entry_point_stack(self):
        # The entry point returns into kernel32 and finds the frame and arguments of BaseThreadInitThunk where Windows 7
        # puts them. The entry point is in edx and [ebp + 0x60], and the PEB is in [ebp + 8].
        emu = emulator()
        emu.start()
        entry = IMAGE_BASE + CODE_RVA
        kernel32 = emu.load_module("kernel32.dll")
        assert kernel32.base < emu.read_u32(emu.sp) < kernel32.base + kernel32.size
        ebp = emu.reg("ebp")
        assert ebp == emu.sp + 8
        assert (emu.reg("edx"), emu.read_u32(ebp + 0x60), emu.read_u32(ebp + 8)) == (entry, entry, emu.peb)
        assert emu.run(max_blocks=1000).reason is StopReason.RETURNED

    def test_stdcall_handlers_pop_their_arguments(self):
        # a handler that pops the wrong number of bytes shifts the saved registers of the caller
        emu = emulator()
        for dll, name, nargs in (
            ("kernel32.dll", "SetHandleCount", 1),
            ("kernel32.dll", "HeapDestroy", 1),
            ("kernel32.dll", "VirtualLock", 2),
            ("kernel32.dll", "VirtualUnlock", 2),
            ("user32.dll", "GetLastActivePopup", 1),
        ):
            addr = emu.resolve_export(emu.load_module(dll), name)
            assert addr is not None
            sp = emu.sp
            frame = sp - 4 * (nargs + 1)
            emu.write(frame, struct.pack(f"<{nargs + 1}I", 0x401000, *([0x20] * nargs)))
            emu._set_sp(frame)
            emu._dispatch_api(addr)
            assert emu.sp == sp, name
        assert emu.reg("eax") == 0  # GetLastActivePopup

    def test_stack_pointer_before_start(self):
        # the main thread is on its own stack as soon as the process exists
        for is_64bit in (False, True):
            emu = emulator(is_64bit=is_64bit)
            sp = emu.sp
            assert sp == emu.thread.stack_base - 0x2000
            assert emu.space.find(sp) == (emu.thread.stack_base - emu.STACK_SIZE, emu.thread.stack_base)
            emu.write_ptr(sp - emu.ptr_size, 0x1234)
            assert emu.read_ptr(sp - emu.ptr_size) == 0x1234
            emu.start()
            assert sp - 0x80 <= emu.sp < sp

    def test_static_dll_dependencies(self):
        emu = emulator()
        emu.load_module("shell32.dll")
        assert {"user32.dll", "gdi32.dll", "shlwapi.dll"} <= set(emu.modules)

    def test_toolhelp_threads_and_affinity(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        snapshot = call("CreateToolhelp32Snapshot", 4, 0)  # TH32CS_SNAPTHREAD
        assert snapshot not in (0, 0xFFFFFFFF)
        emu.write_u32(buf, 0x1C)
        assert call("Thread32First", snapshot, buf) == 1
        _, _, tid, pid = struct.unpack("<4I", emu.read(buf, 16))
        assert (tid, pid) == (emu.thread.tid, emu.PID)
        assert call("Thread32Next", snapshot, buf) == 0
        assert call("GetLastError") == 0x12  # ERROR_NO_MORE_FILES
        assert call("CloseHandle", snapshot) == 1
        assert call("Thread32First", snapshot, buf) == 0
        assert call("GetProcessAffinityMask", 0xFFFFFFFF, buf, buf + 4) == 1
        assert struct.unpack("<II", emu.read(buf, 8)) == (0xF, 0xF)

    def test_loader_name_buffers(self):
        # the character after a short BaseDllName is the header of the next heap block and never a terminator
        emu = emulator()
        ntdll = emu._ldr_entries["ntdll.dll"]  # pylint:disable=protected-access
        buf = emu.read_ptr(ntdll + emu._layout.entry_base_name + emu.ptr_size)  # pylint:disable=protected-access
        assert emu.read(buf, 20) == "ntdll.dll\0".encode("utf-16-le")
        assert emu.read(buf + 24, 2) != b"\0\0"

    def test_heap(self):
        emu = emulator()
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        # Small blocks share a segment. We zero a freed block and reuse it. HeapSize reports the requested size.
        blocks = [call("HeapAlloc", emu.process_heap, 0, 0x20) for _ in range(1000)]
        assert max(blocks) - min(blocks) < 0x10000
        emu.write(blocks[5], b"\xff" * 0x20)
        assert call("HeapFree", emu.process_heap, 0, blocks[5]) == 1
        assert call("HeapAlloc", emu.process_heap, 0, 0x18) == blocks[5]
        assert emu.read(blocks[5], 0x20) == bytes(0x20)
        assert call("HeapSize", emu.process_heap, 0, blocks[5]) == 0x18
        grown = call("HeapReAlloc", emu.process_heap, 0, blocks[6], 0x1000)
        assert grown != blocks[6]
        # an allocation larger than the address space fails instead of stopping the emulation
        emu.start()
        emu.write(emu.sp + 4, struct.pack("<III", emu.process_heap, 0, 0x7FFF0000))
        emu._dispatch_api(emu.resolve_export(emu.load_module("kernel32.dll"), "HeapAlloc"))  # pylint:disable=protected-access
        assert emu.reg("eax") == 0

    def test_pagefile_mapping(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        emu.write(buf, b"Local\\demo\0")
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        first = call("CreateFileMappingA", 0xFFFFFFFF, 0, 4, 0, 0x2000, buf)
        assert first
        view = call("MapViewOfFile", first, 6, 0, 0, 0)
        emu.write(view, b"shared")
        # opening the mapping again by name returns the same memory and sets ERROR_ALREADY_EXISTS
        second = call("CreateFileMappingA", 0xFFFFFFFF, 0, 4, 0, 0x2000, buf)
        assert call("GetLastError") == 183
        assert emu.read(call("MapViewOfFile", second, 6, 0, 0, 0), 6) == b"shared"

    def test_system_files(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        assert call("GetWindowsDirectoryA", buf, 0x100) == 10
        assert emu.read_cstr(buf) == "C:\\Windows"
        # Protectors read the first bytes of explorer.exe, so the file exists. Files of virtual machines stay missing.
        emu.write(buf, b"C:\\Windows\\explorer.exe\0")
        handle = call("CreateFileA", buf, 0x80000000, 1, 0, 3, 0x80, 0)
        assert handle != -1
        assert call("ReadFile", handle, buf + 0x100, 2, buf + 0x110, 0) == 1
        assert emu.read(buf + 0x100, 2) == b"MZ"
        emu.write(buf, b"C:\\Windows\\System32\\drivers\\vmmouse.sys\0")
        assert call("CreateFileA", buf, 0x80000000, 1, 0, 3, 0x80, 0) == -1

    def test_virtual_protect_into_unmapped_memory(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        perms = emu.perms(buf)
        # the range runs past the allocation, so the call fails and changes nothing
        with self.assertRaises(SimSegfaultException):
            API_HANDLERS["VirtualProtect"].func(emu, [buf, 0x100000, 0x40, buf + 0x10])
        assert emu.perms(buf) == perms

    def _process_list(self, is_64bit: bool, name_offset: int, size: int) -> None:
        emu = emulator(is_64bit=is_64bit)
        entry = emu.alloc(0x1000)
        first, following = API_HANDLERS["Process32FirstW"].func, API_HANDLERS["Process32NextW"].func
        snapshot = API_HANDLERS["CreateToolhelp32Snapshot"].func(emu, [2, 0])
        emu.write_u32(entry, size - 1)
        assert first(emu, [snapshot, entry]) == 0
        emu.write_u32(entry, size)
        processes = []
        ok = first(emu, [snapshot, entry])
        while ok:
            # th32ProcessID, th32ParentProcessID, szExeFile
            pid, parent = emu.read_u32(entry + 8), emu.read_u32(entry + name_offset - 12)
            processes.append((emu.read_wstr(entry + name_offset), pid, parent))
            ok = following(emu, [snapshot, entry])
        explorer = next(pid for name, pid, _ in processes if name == "explorer.exe")
        assert processes[-1] == ("host.exe", emu.PID, explorer)
        assert len(processes) > 10

    def test_process_snapshot(self):
        self._process_list(False, 0x24, 0x22C)
        self._process_list(True, 0x2C, 0x238)

    def test_registry_keeps_what_the_sample_writes(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        emu.write(buf, "Software\\Trial".encode("utf-16-le") + b"\0\0")
        emu.write(buf + 0x40, "Stamp".encode("utf-16-le") + b"\0\0")
        hkcu = 0x80000001
        assert call("RegOpenKeyExW", hkcu, buf, 0, 0xF003F, buf + 0x100) == 2
        assert call("RegCreateKeyExW", hkcu, buf, 0, 0, 0, 0xF003F, 0, buf + 0x100, buf + 0x108) == 0
        assert emu.read_u32(buf + 0x108) == 1  # REG_CREATED_NEW_KEY
        key = emu.read_u32(buf + 0x100)
        emu.write(buf + 0x200, b"\x11\x22\x33\x44\x55\x66\x77\x88")
        assert call("RegSetValueExW", key, buf + 0x40, 0, 3, buf + 0x200, 8) == 0
        assert call("RegCloseKey", key) == 0
        # we can now open the key with a path in any case
        emu.write(buf, "SOFTWARE\\trial".encode("utf-16-le") + b"\0\0")
        assert call("RegOpenKeyExW", hkcu, buf, 0, 0x20019, buf + 0x100) == 0
        key = emu.read_u32(buf + 0x100)
        emu.write_u32(buf + 0x300, 4)
        assert call("RegQueryValueExW", key, buf + 0x40, 0, buf + 0x304, buf + 0x400, buf + 0x300) == 234
        emu.write_u32(buf + 0x300, 0x100)
        assert call("RegQueryValueExW", key, buf + 0x40, 0, buf + 0x304, buf + 0x400, buf + 0x300) == 0
        assert emu.read(buf + 0x400, 8) == emu.read(buf + 0x200, 8)
        assert (emu.read_u32(buf + 0x300), emu.read_u32(buf + 0x304)) == (8, 3)
        assert call("RegOpenKeyExW", 0x80000002, buf, 0, 0x20019, buf + 0x100) == 2

    def test_registry_enumeration_and_deletion(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        hkcu = 0x80000001
        # the registry is empty, so there is nothing to enumerate or delete
        emu.write(buf, b"Software\\Demo\0")
        emu.write_u32(buf + 0x300, 0x40)
        assert call("RegEnumKeyExA", hkcu, 0, buf + 0x200, buf + 0x300, 0, 0, 0, 0) == 259
        assert call("RegDeleteKeyA", hkcu, buf) == 2
        assert call("RegCreateKeyA", hkcu, buf, buf + 0x100) == 0
        key = emu.read_u32(buf + 0x100)
        assert call("RegEnumValueA", key, 0, buf + 0x200, buf + 0x300, 0, 0, 0, 0) == 259
        emu.write(buf + 0x40, b"Count\0")
        emu.write(buf + 0x80, struct.pack("<I", 7))
        assert call("RegDeleteValueA", key, buf + 0x40) == 2
        assert call("RegSetValueExA", key, buf + 0x40, 0, 4, buf + 0x80, 4) == 0
        # RegEnumValueA returns the value that the sample wrote with its type and data
        emu.write_u32(buf + 0x304, 0x10)
        assert call("RegEnumValueA", key, 0, buf + 0x200, buf + 0x300, 0, buf + 0x308, buf + 0x400, buf + 0x304) == 0
        # the name keeps its original case, also after we write the value again in another case
        assert emu.read_cstr(buf + 0x200) == "Count"
        emu.write(buf + 0x60, b"COUNT\0")
        assert call("RegSetValueExA", key, buf + 0x60, 0, 4, buf + 0x80, 4) == 0
        emu.write_u32(buf + 0x300, 0x40)
        emu.write_u32(buf + 0x304, 0x10)
        assert call("RegEnumValueA", key, 0, buf + 0x200, buf + 0x300, 0, buf + 0x308, buf + 0x400, buf + 0x304) == 0
        assert emu.read_cstr(buf + 0x200) == "Count"
        assert struct.unpack("<4I", emu.read(buf + 0x300, 12) + emu.read(buf + 0x400, 4)) == (5, 4, 4, 7)
        assert call("RegEnumValueA", key, 1, buf + 0x200, buf + 0x300, 0, 0, 0, 0) == 259
        # RegEnumKeyA lists the Demo key as a subkey of Software
        emu.write(buf, b"Software\0")
        assert call("RegCreateKeyA", hkcu, buf, buf + 0x104) == 0
        assert call("RegEnumKeyA", emu.read_u32(buf + 0x104), 0, buf + 0x200, 0x40) == 0
        assert emu.read_cstr(buf + 0x200) == "Demo"
        assert call("RegEnumKeyA", emu.read_u32(buf + 0x104), 1, buf + 0x200, 0x40) == 259
        # we create a key below a key that was opened in another case and look the new key up in a third case
        emu.write(buf + 0x500, b"SOFTWARE\0Inner\\Leaf\0software\\demo\\INNER\0")
        assert call("RegOpenKeyA", hkcu, buf + 0x500, buf + 0x10C) == 0
        upper = emu.read_u32(buf + 0x10C)
        assert call("RegCreateKeyA", key, buf + 0x509, buf + 0x110) == 0
        assert call("RegOpenKeyA", hkcu, buf + 0x514, buf + 0x114) == 0
        assert call("RegEnumKeyA", emu.read_u32(buf + 0x114), 0, buf + 0x200, 0x40) == 0
        assert emu.read_cstr(buf + 0x200) == "Leaf"
        assert call("RegEnumKeyA", upper, 0, buf + 0x200, 0x40) == 0
        assert emu.read_cstr(buf + 0x200) == "Demo"
        assert call("RegDeleteKeyA", key, buf + 0x509) == 0
        assert call("RegDeleteKeyA", hkcu, buf + 0x514) == 0
        # RegDeleteKeyA does not delete a key with subkeys. We delete the value and then its key.
        assert call("RegDeleteKeyA", hkcu, buf) == 5
        assert call("RegDeleteValueA", key, buf + 0x40) == 0
        assert call("RegQueryValueExA", key, buf + 0x40, 0, 0, 0, 0) == 2
        emu.write(buf, b"Software\\Demo\0")
        assert call("RegDeleteKeyA", hkcu, buf) == 0
        assert call("RegOpenKeyA", hkcu, buf, buf + 0x108) == 2

    def test_splash_picture(self):
        # we load a 600x400 BMP with CreateStreamOnHGlobal and OleLoadPicture and call get_Width through the vtable
        emu = emulator()
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        image = call("GlobalAlloc", 2, 0x40)
        assert call("GlobalLock", image) == image
        emu.write(image, b"BM" + bytes(16) + struct.pack("<ii", 600, -400))
        buf = emu.alloc(0x1000)
        emu.write(buf + 0x20, _guid("7bf80980-bf32-101a-8bbb-00aa00300cab"))  # IID_IPicture
        assert call("CreateStreamOnHGlobal", image, 1, buf) == 0
        assert call("OleLoadPicture", emu.read_u32(buf), 0, 0, buf + 0x20, buf + 4) == 0
        picture = emu.read_u32(buf + 4)
        get_width = emu.com.slots[emu.read_u32(emu.read_u32(picture) + 4 * 6)]
        assert get_width.name == "IPicture::get_Width"
        assert get_width.handler.func(emu, [picture, buf + 8]) == 0
        # the width is in HIMETRIC units, and MulDiv converts it back to pixels at 96 DPI
        dpi = call("GetDeviceCaps", call("GetDC", 0), 0x58)
        assert call("MulDiv", dpi, emu.read_u32(buf + 8), 2540) == 600
        assert "IPicture::get_Width" not in emu.load_module("kernel32.dll").exports

    def test_message_box_ex(self):
        emu = emulator()
        buf = emu.alloc(0x1000)
        emu.write(buf, "text".encode("utf-16-le") + b"\0\0")
        emu.write(buf + 0x100, "title".encode("utf-16-le") + b"\0\0")
        assert API_HANDLERS["MessageBoxExW"].func(emu, [0, buf, buf + 0x100, 0x10, 0]) == 1
        assert emu.messages == ["title: text"]

    def test_splash_window_and_dib_section(self):
        # the splash screen of Themida creates a window, a DC and a DIB section and fills the bits of the DIB section
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        emu.write(buf + 0x100, b"Splash\0")
        # the class has no window procedure, so CreateWindowExA does not call into the guest
        emu.write(buf, struct.pack("<12I", 48, 0, 0, 0, 0, IMAGE_BASE, 0, 0, 0, 0, buf + 0x100, 0))
        assert call("RegisterClassExA", buf) >= 0xC000
        assert "splash" in emu.window_classes
        hwnd = call("CreateWindowExA", 8, buf + 0x100, 0, 0x80000000, 0, 0, 0x1AA, 0xE1, 0, 0, IMAGE_BASE, 0)
        assert hwnd and call("GetDC", hwnd) and call("LoadCursorA", 0, 0x7F89)
        # BITMAPINFOHEADER of a top-down 0x1AA x 0xE1 bitmap with 8 bits per pixel
        emu.write(buf + 0x200, struct.pack("<IiiHH", 40, 0x1AA, -0xE1, 1, 8))
        bitmap = call("CreateDIBSection", 0, buf + 0x200, 0, buf + 0x300, 0, 0)
        bits = emu.read_u32(buf + 0x300)
        assert bitmap and bits
        stride = (0x1AA + 3) & ~3
        emu.write(bits + stride * 0xE0, bytes(stride))  # the last row is writable
        dc = call("CreateCompatibleDC", 0)
        assert call("SelectObject", dc, bitmap) not in (0, bitmap)
        assert call("SetDIBColorTable", dc, 0, 0xFF, buf + 0x400) == 0xFF

    def test_check_sum_mapped_file(self):
        emu = emulator()
        data = bytearray(emu.image_file)
        pe = pefile.PE(data=bytes(data))
        pe.OPTIONAL_HEADER.CheckSum = 0x12345678
        data = pe.write()
        view = emu.alloc(len(data) + 0x1000)
        emu.write(view, data)
        out = emu.alloc(0x1000)
        nt = API_HANDLERS["CheckSumMappedFile"].func(emu, [view, len(data), out, out + 4])
        assert nt == view + pe.DOS_HEADER.e_lfanew
        assert emu.read_u32(out) == 0x12345678
        assert emu.read_u32(out + 4) == pe.generate_checksum()
        # a protector may checksum only a prefix of its file
        API_HANDLERS["CheckSumMappedFile"].func(emu, [view, len(data) - 0x104, out, out + 4])
        prefix = pefile.PE(data=bytes(data[: len(data) - 0x104]), fast_load=True)
        assert emu.read_u32(out + 4) == prefix.generate_checksum()

    def test_query_information_process_argument_checks(self):
        # protectors pass bad arguments to the debug queries and compare the statuses with what the kernel answers
        for is_64bit in (False, True):
            emu = emulator(is_64bit=is_64bit)
            buf = emu.alloc(0x1000)
            ptr = emu.ptr_size
            query = lambda *args, emu=emu: API_HANDLERS["NtQueryInformationProcess"].func(emu, [0xFFFFFFFF, *args])
            emu.write(buf, b"\xff" * 16)
            # ProcessDebugObjectHandle finds no debug object. A failing query also stores the length after the data.
            assert query(0x1E, buf, ptr, buf) == 0xC0000353
            assert emu.read_u32(buf) == ptr
            assert query(0x1E, buf, ptr, 0) == 0xC0000353
            assert emu.read_ptr(buf) == 0
            # the kernel probes the buffer for ULONG alignment first and then the length pointer for a writable address
            assert query(0x1E, buf + 1, ptr, 0) == 0x80000002
            assert query(0x1E, buf, ptr, 1) == 0xC0000005
            assert query(0x1E, buf, ptr, buf + 0x101) == 0xC0000353
            assert emu.read_u32(buf + 0x101) == ptr
            # the kernel does not probe an empty buffer but still probes the length pointer before comparing the length
            assert query(0x1E, buf + 1, 0, 1) == 0xC0000005
            assert query(0x1E, buf + 1, 0, 0) == 0xC0000004
            assert query(7, buf, ptr + 4, 0) == 0xC0000004
            assert query(7, buf, ptr, 0) == 0 and emu.read_ptr(buf) == 0
            assert query(0x1F, buf, 4, 0) == 0 and emu.read_u32(buf) == 1
            assert query(0x55, buf, 4, 0) == 0xC0000003
            # The probe does not touch the buffer. A bad address fails only once the length and the handle are right,
            # and then the kernel stores nothing through the length pointer.
            emu.write_u32(buf + 0x200, 0xDEADBEEF)
            assert query(0x1E, 0, ptr - 1, buf + 0x200) == 0xC0000004
            assert query(0x1E, 0x0BADBEA0, ptr + 1, buf + 0x200) == 0xC0000004
            assert query(0x1E, 0, ptr, buf + 0x200) == 0xC0000005
            assert query(0x1E, 0x0BADBEA0, ptr, buf + 0x200) == 0xC0000005
            assert query(0x1E, buf + 1, 1, 0xDEADBEA0) == 0x80000002
            assert query(0x1E, buf, 0, 0xDEADBEA1) == 0xC0000005
            process = API_HANDLERS["NtQueryInformationProcess"].func
            assert process(emu, [0, 0x1E, 0, 0, buf + 0x200]) == 0xC0000004
            assert process(emu, [0, 0x1E, 0, ptr, buf + 0x200]) == 0xC0000008
            assert process(emu, [0, 0x1E, buf, ptr, 0]) == 0xC0000008
            assert emu.read_u32(buf + 0x200) == 0xDEADBEEF

    def test_thread_information_argument_checks(self):
        for is_64bit in (False, True):
            emu = emulator(is_64bit=is_64bit)
            emu.start()
            buf = emu.alloc(0x1000)
            ptr = emu.ptr_size
            call = lambda name, *args, emu=emu: API_HANDLERS[name].func(emu, list(args))
            current = 0xFFFFFFFE if not is_64bit else 0xFFFFFFFFFFFFFFFE
            other = call("CreateThread", 0, 0, IMAGE_BASE + CODE_RVA, 0, 4, 0)
            event = call("CreateEventA", 0, 0, 0, 0)
            # ThreadHideFromDebugger takes no data and needs a real thread
            assert call("NtSetInformationThread", current, 0x11, buf, 4) == 0xC0000004
            assert call("NtSetInformationThread", current, 0x11, buf, 1) == 0xC0000004
            assert call("NtSetInformationThread", 0xDEADBEEF, 0x11, 0, 0) == 0xC0000008
            assert call("NtSetInformationThread", event, 0x11, 0, 0) == 0xC0000024
            assert call("NtQueryInformationThread", current, 0x11, buf, 1, 0) == 0 and emu.read(buf, 1) == b"\0"
            assert call("NtSetInformationThread", current, 0x11, 0, 0) == 0
            # The query takes one byte. The kernel checks the length before the handle.
            assert call("NtQueryInformationThread", current, 0x11, buf, 4, 0) == 0xC0000004
            assert call("NtQueryInformationThread", 0xDEADBEEF, 0x11, buf, 4, 0) == 0xC0000004
            emu.write_u32(buf + 0x10, 0xDEADBEEF)
            assert call("NtQueryInformationThread", 0xDEADBEEF, 0x11, buf, 1, buf + 0x10) == 0xC0000008
            assert call("NtQueryInformationThread", current, 0x11, buf, 0, buf + 0x10) == 0xC0000004
            assert emu.read_u32(buf + 0x10) == 0xDEADBEEF
            assert call("NtQueryInformationThread", current, 0x11, buf + 1, 1, buf + 0x10) == 0
            assert emu.read(buf + 1, 1) == b"\x01" and emu.read_u32(buf + 0x10) == 1
            # only the current thread is hidden
            assert call("NtQueryInformationThread", other, 0x11, buf, 1, 0) == 0 and emu.read(buf, 1) == b"\0"
            assert call("NtSetInformationThread", other, 0x11, 0, 0) == 0
            assert call("NtQueryInformationThread", other, 0x11, buf, 1, 0) == 0 and emu.read(buf, 1) == b"\x01"
            # the kernel probes the length pointer before it compares the length
            assert call("NtQueryInformationThread", current, 0x11, buf, 1, 1) == 0xC0000005
            assert call("NtQueryInformationThread", current, 0x11, buf, 0, 1) == 0xC0000005
            # ThreadBasicInformation takes a ULONG-aligned buffer of 0x1C or 0x30 bytes. The kernel writes the buffer
            # only when everything else is right.
            size = 0x30 if is_64bit else 0x1C
            assert call("NtQueryInformationThread", 0, 0, 0, 0, 0) == 0xC0000004
            assert call("NtQueryInformationThread", 0, 0, buf, size, 0) == 0xC0000008
            assert call("NtQueryInformationThread", current, 0, buf, size - 4, 0) == 0xC0000004
            assert call("NtQueryInformationThread", current, 0, 0, size, 0) == 0xC0000005
            assert call("NtQueryInformationThread", current, 0, buf + 1, 0, 0) == 0xC0000004
            assert call("NtQueryInformationThread", current, 0, buf + 1, size, 0) == 0x80000002
            assert call("NtQueryInformationThread", current, 0, buf + 2, size, 0) == 0x80000002
            assert call("NtQueryInformationThread", current, 0, buf, size, buf + 0x10) == 0
            assert emu.read_ptr(buf + ptr) == emu.teb and emu.read_ptr(buf + 3 * ptr) == emu.thread.tid
            assert emu.read_u32(buf + 0x10) == size

    def test_query_system_information_argument_checks(self):
        for is_64bit in (False, True):
            emu = emulator(is_64bit=is_64bit)
            buf = emu.alloc(0x1000)
            query = lambda *args, emu=emu: API_HANDLERS["NtQuerySystemInformation"].func(emu, list(args))
            # SystemKernelDebuggerInformation takes two bytes at any address, and a larger buffer is fine
            assert query(0x23, buf, 0, buf + 0x10) == 0xC0000004 and emu.read_u32(buf + 0x10) == 2
            assert query(0x23, buf + 1, 2, buf + 0x10) == 0 and emu.read(buf + 1, 2) == b"\x00\x01"
            assert query(0x23, buf, 4, buf + 0x10) == 0 and emu.read_u32(buf + 0x10) == 2
            assert query(0x23, buf, 1, 0) == 0xC0000004
            # the kernel probes the buffer for writing before it looks at the length and then probes the length pointer
            assert query(0x23, 0, 1, 0) == 0xC0000005
            assert query(0x23, 0, 2, 0) == 0xC0000005
            assert query(0x23, buf, 2, 1) == 0xC0000005
            assert query(0x23, 0, 0, 0) == 0xC0000004
            # the other classes need a ULONG-aligned buffer
            assert query(0, buf + 2, 0x40, 0) == 0x80000002
            assert query(0, buf, 0x40, 0) == 0

    def test_object_types(self):
        # we walk the result of NtQueryObject(ObjectTypesInformation) like programs that look for debug objects do
        for is_64bit in (False, True):
            emu = emulator(is_64bit=is_64bit)
            buf = emu.alloc(0x4000)
            ptr = emu.ptr_size
            call = lambda name, *args, emu=emu: API_HANDLERS[name].func(emu, list(args))

            def types(emu=emu, buf=buf, ptr=ptr, call=call):
                emu.write(buf, b"\xcc" * 0x100)
                assert call("NtQueryObject", 0, 3, buf, 0x100, buf + 0x3FF8) == 0xC0000004
                size = emu.read_u32(buf + 0x3FF8)
                # the kernel stores the number of types even when the buffer is too small
                assert emu.read_u32(buf) == 42 and emu.read(buf + 4, 4) == b"\xcc" * 4
                assert call("NtQueryObject", 0, 3, buf + 1, size, 0) == 0x80000002
                assert call("NtQueryObject", 0, 3, buf, size, buf + 0x3FF8) == 0
                assert emu.read_u32(buf + 0x3FF8) == size
                found = {}
                entry = buf + ptr
                for _ in range(emu.read_u32(buf)):
                    length, maximum = struct.unpack("<HH", emu.read(entry, 4))
                    text = emu.read_ptr(entry + ptr)
                    assert text == entry + (0x68 if ptr == 8 else 0x60) and maximum == length + 2
                    name = emu.read(text, maximum).decode("utf-16-le")
                    assert name[-1] == "\0"
                    objects, handles = struct.unpack("<II", emu.read(entry + 2 * ptr, 8))
                    mapping = struct.unpack("<5I", emu.read(entry + 2 * ptr + 52, 20))
                    found[name[:-1]] = (objects, handles, mapping)
                    entry = (text + maximum + ptr - 1) & ~(ptr - 1)
                assert entry == buf + size
                return found

            found = types()
            assert list(found)[:10] == [
                "Type", "Directory", "SymbolicLink", "Token", "Job", "Process", "Thread", "UserApcReserve",
                "IoCompletionReserve", "DebugObject",
            ]  # fmt: skip
            assert found["DebugObject"] == (0, 0, (0x20001, 0x20002, 0x120000, 0x1F000F, 0x1F000F))
            assert found["File"][2] == (0x120089, 0x120116, 0x1200A0, 0x1F01FF, 0x1F01FF)
            assert found["Process"][0] > 10 and found["Event"][1] > 100
            # the debug objects of the program are the only debug objects
            assert call("NtCreateDebugObject", buf + 0x3F00, 0x1F000F, 0, 0) == 0
            assert call("NtCreateDebugObject", buf + 0x3F10, 0x1F000F, 0, 0) == 0
            assert types()["DebugObject"][:2] == (2, 2)
            assert call("NtQueryObject", emu.read_ptr(buf + 0x3F00), 2, buf, 0x200, 0) == 0
            assert struct.unpack("<II", emu.read(buf + 2 * ptr, 8)) == (2, 2)
            assert call("NtClose", emu.read_ptr(buf + 0x3F00)) == 0
            assert types()["DebugObject"][:2] == (1, 1)

    def test_debug_object_count(self):
        # after NtCreateDebugObject, NtQueryObject(ObjectTypeInformation) counts only the debug object of the program
        for is_64bit in (False, True):
            emu = emulator(is_64bit=is_64bit)
            buf = emu.alloc(0x1000)
            call = lambda name, *args, emu=emu: API_HANDLERS[name].func(emu, list(args))
            assert call("NtCreateDebugObject", buf, 0x1F000F, 0, 0) == 0
            handle = emu.read_ptr(buf)
            assert call("NtQueryObject", handle, 2, 0, 0, buf + 0x10) == 0xC0000004
            size = emu.read_u32(buf + 0x10)
            assert call("NtQueryObject", handle, 2, buf + 0x100, size, 0) == 0
            length, _ = struct.unpack("<HH", emu.read(buf + 0x100, 4))
            name = emu.read(emu.read_ptr(buf + 0x100 + emu.ptr_size), length).decode("utf-16-le")
            assert name == "DebugObject"
            assert struct.unpack("<II", emu.read(buf + 0x100 + 2 * emu.ptr_size, 8)) == (1, 1)
            assert call("NtQueryObject", handle, 2, buf + 0x101, size, 0) == 0x80000002
            assert call("NtClose", handle) == 0
            assert call("NtQueryObject", handle, 2, buf + 0x100, size, 0) == 0xC0000008


class TestThreads(unittest.TestCase):
    def test_sleep_poll_next_to_a_long_sleeper(self):
        # main: CreateThread(worker); 3 x Sleep(50); cell[1] = GetTickCount(); Sleep(60000); ret
        # worker: Sleep(60000); cell[0] = 1; ret 4
        base = IMAGE_BASE + CODE_RVA
        iat, cell = base + 0x200, base + 0x300
        emu = emulator("sleep_poll_long_sleeper.exe")
        kernel32 = emu.load_module("kernel32.dll")
        for idx, name in enumerate(("Sleep", "CreateThread", "GetTickCount")):
            addr = emu.resolve_export(kernel32, name)
            assert addr is not None
            emu.write_u32(iat + 4 * idx, addr)
        start = emu.tick
        emu.start()
        assert emu.run(max_blocks=100000).reason is StopReason.RETURNED
        # each poll takes 50 ms, although the only other thread wakes much later
        assert emu.read_u32(cell + 4) - start == 150 + 16
        # the worker wakes at its own time during the longer sleep of the main thread
        assert emu.read_u32(cell) == 1
        assert emu.tick - start == 150 + 16 + 60000

    def test_long_sleep_poll_loop(self):
        # main: CreateThread(worker); while (!flag) Sleep(50); ret        worker: Sleep(60000); flag = 1; ret 4
        base = IMAGE_BASE + CODE_RVA
        iat, flag = base + 0x200, base + 0x300
        emu = emulator("sleep_poll_loop.exe")
        kernel32 = emu.load_module("kernel32.dll")
        for idx, name in enumerate(("Sleep", "CreateThread")):
            addr = emu.resolve_export(kernel32, name)
            assert addr is not None
            emu.write_u32(iat + 4 * idx, addr)
        start = emu.tick
        emu.start()
        assert emu.run(max_blocks=1_000_000).reason is StopReason.RETURNED
        # with or without fast-forwarding, the loop sees the flag once the minute of the worker has passed
        assert emu.read_u32(flag) == 1
        polls = emu.api_counts["Sleep"] - 1
        if emu.SLEEP_POLL_FAST_FORWARD:
            # after a streak of identical polls, one poll lasts until the worker wakes
            assert polls == emu.SLEEP_POLL_STREAK + 1
            assert 60000 <= emu.tick - start < 60000 + 50 * (emu.SLEEP_POLL_STREAK + 2)
        else:
            assert polls == 1200
            assert emu.tick - start == 60000

    def test_sleep_poll_streak_resets(self):
        emu = emulator()
        worker = emu.spawn_thread(IMAGE_BASE + CODE_RVA, 0)
        worker.wake_tick = emu.tick + 60000
        get_tick_count = emu.resolve_export(emu.load_module("kernel32.dll"), "GetTickCount")
        assert get_tick_count is not None
        streak = emu.SLEEP_POLL_STREAK
        for _ in range(streak - 1):
            assert emu.sleep_wake_tick(50) == emu.tick + 50
        # any other API call starts the count again
        frame = emu.sp - 4
        emu.write_u32(frame, IMAGE_BASE + CODE_RVA)
        emu._set_sp(frame)
        emu._dispatch_api(get_tick_count)
        for _ in range(streak - 1):
            assert emu.sleep_wake_tick(50) == emu.tick + 50
        # a different argument also starts the count again
        assert emu.sleep_wake_tick(51) == emu.tick + 51
        for _ in range(streak - 1):
            assert emu.sleep_wake_tick(50) == emu.tick + 50
        expected = worker.wake_tick if emu.SLEEP_POLL_FAST_FORWARD else emu.tick + 50
        assert emu.sleep_wake_tick(50) == expected

    def test_timed_wait_takes_its_timeout(self):
        # main: CreateThread(worker); cell[0] = WaitForSingleObject(event, 5000); cell[1] = GetTickCount(); ret
        base = IMAGE_BASE + CODE_RVA
        iat, cell, worker = base + 0x200, base + 0x300, base + 0x80
        p32 = lambda value: struct.pack("<I", value)
        call = lambda idx: b"\xff\x15" + p32(iat + 4 * idx)
        # the worker either sleeps past the timeout or signals the event after 100 ms
        for signals, result, low, high in ((False, 0x102, 5000, 5100), (True, 0, 100, 200)):
            emu = emulator("blank_0x400.exe")
            event = API_HANDLERS["CreateEventA"].func(emu, [0, 0, 0, 0])
            assert event is not None
            main = (
                b"\x6a\x00\x6a\x00\x6a\x00\x68" + p32(worker) + b"\x6a\x00\x6a\x00" + call(1)
                + b"\x68" + p32(5000) + b"\x68" + p32(event) + call(3) + b"\xa3" + p32(cell)
                + call(2) + b"\xa3" + p32(cell + 4) + b"\xc3"
            )  # fmt: skip
            if signals:
                body = b"\x6a\x64" + call(0) + b"\x68" + p32(event) + call(4) + b"\xc2\x04\x00"
            else:
                body = b"\x68" + p32(60000) + call(0) + b"\xc2\x04\x00"
            emu.write(base, main)
            emu.write(worker, body)
            kernel32 = emu.load_module("kernel32.dll")
            for idx, name in enumerate(("Sleep", "CreateThread", "GetTickCount", "WaitForSingleObject", "SetEvent")):
                addr = emu.resolve_export(kernel32, name)
                assert addr is not None
                emu.write_u32(iat + 4 * idx, addr)
            start = emu.tick
            emu.start()
            assert emu.run(max_blocks=100000).reason is StopReason.RETURNED
            assert emu.read_u32(cell) == result
            assert low <= emu.read_u32(cell + 4) - start < high
        # with no other thread, the wait returns at once and the clock advances by the timeout
        emu = emulator()
        event = API_HANDLERS["CreateEventA"].func(emu, [0, 0, 0, 0])
        start = emu.tick
        assert API_HANDLERS["WaitForSingleObject"].func(emu, [event, 3000]) == 0x102
        assert 3000 <= emu.tick - start < 3010
        assert API_HANDLERS["WaitForSingleObject"].func(emu, [event, 0]) == 0x102
        assert emu.tick - start < 3010

    def test_shared_data_time_follows_the_clock(self):
        # the sample calls GetTickCount twice and copies the low parts of the time fields of KUSER_SHARED_DATA
        base = IMAGE_BASE + CODE_RVA
        iat, cell = base + 0x200, base + 0x300
        emu = emulator("shared_data_time.exe")
        addr = emu.resolve_export(emu.load_module("kernel32.dll"), "GetTickCount")
        assert addr is not None
        emu.write_u32(iat, addr)
        assert emu.read_u32(0x7FFE0008) == (emu.tick * 10000) & 0xFFFFFFFF
        start = emu.tick
        emu.start()
        assert emu.run(max_blocks=10000).reason is StopReason.RETURNED
        assert emu.tick == start + 32
        tick_count, interrupt_time, system_time, multiplier = struct.unpack("<4I", emu.read(cell, 16))
        # a program computes GetTickCount from TickCount and the multiplier in steps of 15.625 ms
        assert 0 <= emu.tick - (tick_count * multiplier >> 24) < 16
        assert interrupt_time == (emu.tick * 10000) & 0xFFFFFFFF
        assert system_time == (0x01DB3A0000000000 + emu.tick * 10000) & 0xFFFFFFFF


def _guid(text: str) -> bytes:
    first, second, third, fourth, fifth = text.split("-")
    return struct.pack("<IHH", int(first, 16), int(second, 16), int(third, 16)) + bytes.fromhex(fourth + fifth)


def _run_com_program(name: str, apis: tuple[tuple[str, str], ...], calls: int):
    """
    This function runs a sample that calls APIs and COM methods and stores eax and esp after each call.

    :return: The emulator and the values that the calls returned.
    """
    base = IMAGE_BASE + CODE_RVA
    iat, results_at = base + 0x600, base + 0x700
    emu = emulator(name)
    for idx, (dll, api) in enumerate(apis):
        addr = emu.resolve_export(emu.load_module(dll), api)
        assert addr is not None
        emu.write_u32(iat + 4 * idx, addr)
    emu.start()
    esp = emu.sp
    assert emu.run(max_blocks=100000).reason is StopReason.RETURNED
    results = [struct.unpack("<II", emu.read(results_at + 8 * idx, 8)) for idx in range(calls)]
    # every call pops its arguments like a stdcall callee must
    assert [stack for _, stack in results] == [esp] * calls
    return emu, [value for value, _ in results]


class TestComObjects(unittest.TestCase):
    OTHER = "12345678-9abc-def0-1122-334455667788"
    # the samples keep their data at this address
    DATA = IMAGE_BASE + CODE_RVA + 0x900

    def test_shell_link_object(self):
        # CoInitialize; CoCreateInstance(ShellLink, IShellLinkA) into link; link->QueryInterface(IPersistFile) into
        # file; file->Save; link->SetPath; link->Resolve; file->QueryInterface(IUnknown) into unknown;
        # link->QueryInterface(other) into none; link->AddRef; Release of file, unknown, link, link;
        # CoCreateInstance(other class) and CoCreateInstance(ShellLink, other interface) into none
        link, file, unknown, none = (self.DATA + 0x50 + 4 * idx for idx in range(4))
        init, created, queried, save, set_path, resolve, as_unknown, refused, add_ref = range(9)
        releases = [9, 10, 11, 12]
        missing, unsupported = 13, 14
        apis = (("ole32.dll", "CoInitialize"), ("ole32.dll", "CoCreateInstance"))
        emu, results = _run_com_program("com_shell_link.exe", apis, 15)
        assert [results[idx] for idx in (init, created, queried, as_unknown)] == [0, 0, 0, 0]
        assert [results[idx] for idx in (save, set_path, resolve)] == [0x80004001] * 3  # E_NOTIMPL
        assert results[refused] == 0x80004002 and emu.read_u32(none) == 0  # E_NOINTERFACE
        assert results[add_ref] == 4
        assert [results[idx] for idx in releases] == [3, 2, 1, 0]
        assert results[missing] == 0x80040154 and results[unsupported] == 0x80004002  # REGDB_E_CLASSNOTREG
        # IUnknown has the pointer of IShellLinkA, and IPersistFile has a pointer of its own
        assert emu.read_u32(unknown) == emu.read_u32(link) != emu.read_u32(file)
        assert emu.api_counts["IPersistFile::Save"] == 1 and emu.api_counts["IShellLinkA::SetPath"] == 1
        assert [request[3] for request in emu.com.requests] == [0, 0x80040154, 0x80004002]

    def test_task_allocator_uses_the_heap(self):
        emu = emulator()
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        blocks = [call("CoTaskMemAlloc", 0x20) for _ in range(64)]
        # the blocks are neighbours on the heap instead of 64 KB regions
        assert max(blocks) - min(blocks) < 0x10000 and len(set(blocks)) == 64
        emu.write(blocks[0], b"task memory")
        grown = call("CoTaskMemRealloc", blocks[0], 0x4000)
        assert grown != blocks[0] and emu.read(grown, 11) == b"task memory"
        assert blocks[0] not in emu.allocations and emu.allocations[grown] == 0x4000
        call("CoTaskMemFree", blocks[1])
        assert blocks[1] not in emu.allocations
        # CoTaskMemAlloc uses the freed block again
        assert call("CoTaskMemAlloc", 0x20) in blocks[:2]
        assert call("CoTaskMemRealloc", grown, 0) == 0 and grown not in emu.allocations
        assert call("CoTaskMemFree", 0) == 0

    def test_allocator_stream_and_wmi(self):
        # SHGetMalloc; malloc->Alloc(0x20); malloc->GetSize(NULL); CoTaskMemAlloc(0x10); CoTaskMemFree(NULL);
        # CreateStreamOnHGlobal; stream->Write(buf, 5); stream->Seek(1); stream->Read(buf + 8, 8, &count);
        # stream->LockRegion; CoCreateInstance(WbemLocator); locator->ConnectServer(..., &services)
        services, buf, count = self.DATA + 0xC, self.DATA + 0x14, self.DATA + 0x24
        get_malloc, alloc, size, task, _, make, write, seek, read, lock, create, connect = range(12)
        apis = (
            ("shell32.dll", "SHGetMalloc"),
            ("ole32.dll", "CoTaskMemAlloc"),
            ("ole32.dll", "CoTaskMemFree"),
            ("ole32.dll", "CreateStreamOnHGlobal"),
            ("ole32.dll", "CoCreateInstance"),
        )
        emu, results = _run_com_program("com_allocator_stream_wmi.exe", apis, 12)
        assert [results[idx] for idx in (get_malloc, make, write, seek, create)] == [0] * 5
        assert results[alloc] in emu.allocations and results[task] in emu.allocations
        assert results[size] == 0xFFFFFFFF
        assert results[read] == 1 and emu.read_u32(count) == 4 and emu.read(buf + 8, 4) == b"ello"  # S_FALSE
        assert results[lock] == 0x80004001
        # the locator exists, but there is no WMI service to connect to
        assert results[connect] == 0x800706BA and emu.read_u32(services) == 0

    def test_x64_object_of_unknown_interface(self):
        # x64 callees pop nothing, so we give an unknown interface an object whose methods all fail
        emu = emulator(is_64bit=True)
        buf = emu.alloc(0x1000)
        emu.write(buf, _guid(self.OTHER))
        assert API_HANDLERS["CoCreateInstance"].func(emu, [buf, 0, 1, buf, buf + 0x40]) == 0
        obj = emu.read_ptr(buf + 0x40)
        call = lambda index, *args: emu.com.slots[emu.read_ptr(emu.read_ptr(obj) + 8 * index)].handler.func(
            emu, [obj, *args]
        )
        assert call(0, buf, buf + 0x48) == 0 and emu.read_ptr(buf + 0x48) == obj
        assert call(40, 1, 2, 3) == 0x80004001
        assert (call(1), call(2), call(2), call(2)) == (3, 2, 1, 0)
        # a known interface has the same methods on x86 and x64
        assert API_HANDLERS["SHGetDesktopFolder"].func(emu, [buf + 0x50]) == 0
        folder = emu.read_ptr(buf + 0x50)
        assert emu.com.slots[emu.read_ptr(emu.read_ptr(folder) + 8 * 12)].name == "IShellFolder::SetNameOf"

    def test_picture_from_stream(self):
        emu = emulator()
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        buf = emu.alloc(0x1000)
        image = call("GlobalAlloc", 0, 0x100)
        emu.write(image, b"BM" + bytes(16) + struct.pack("<ii", 96, -48))
        emu.write(buf, _guid("7bf80980-bf32-101a-8bbb-00aa00300cab"))
        assert call("CreateStreamOnHGlobal", image, 0, buf + 0x20) == 0
        assert call("OleLoadPicture", emu.read_u32(buf + 0x20), 0, 0, buf, buf + 0x24) == 0
        picture = emu.read_u32(buf + 0x24)
        method = lambda index, *args: emu.com.slots[emu.read_u32(emu.read_u32(picture) + 4 * index)].handler.func(
            emu, [picture, *args]
        )
        assert method(6, buf + 0x30) == 0 and method(7, buf + 0x34) == 0  # get_Width, get_Height
        assert struct.unpack("<II", emu.read(buf + 0x30, 8)) == (2540, 1270)  # 96 and 48 pixels in 0.01 mm
        # the handle of the picture is a GDI bitmap, and get_Handle returns the same bitmap each time
        assert method(3, buf + 0x38) == 0 and method(3, buf + 0x3C) == 0  # get_Handle
        bitmap = emu.read_u32(buf + 0x38)
        assert isinstance(emu.handles[bitmap], GdiObject) and emu.read_u32(buf + 0x3C) == bitmap
        # OleLoadPicture creates no object when the data is not an image
        emu.write(image, bytes(16))
        assert call("OleLoadPicture", emu.read_u32(buf + 0x20), 0, 0, buf, buf + 0x24) == 0x800A01E1
        assert emu.read_u32(buf + 0x24) == 0

    def test_ole_picture_loading_fails_cleanly(self):
        # OleLoadPicture fails and sets the out pointer to NULL when there is no picture, so callers skip the picture
        emu = emulator()
        buf = emu.alloc(0x1000)
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        emu.write(buf, b"\xff" * 16)
        assert call("OleLoadPicture", 0, 0, 0, 0, buf + 4) & 0x80000000
        assert emu.read_u32(buf + 4) == 0
        # a handle that is no global block makes an empty stream, which holds no picture
        assert call("CreateStreamOnHGlobal", 0x1234, 1, buf) == 0
        assert call("OleLoadPicture", emu.read_u32(buf), 0, 0, 0, buf + 8) & 0x80000000
        assert emu.read_u32(buf + 8) == 0


class TestWindowMessages(unittest.TestCase):
    # The samples call RegisterClassExA and CreateWindowExA, and then GetMessageA and DispatchMessageA until WM_QUIT.
    # The samples return the wParam of WM_QUIT.
    APIS = ("RegisterClassExA", "CreateWindowExA", "GetMessageA", "DispatchMessageA", "SetTimer", "DestroyWindow",
            "PostQuitMessage", "ValidateRect")  # fmt: skip

    def _run(self, name: str, more_apis: tuple[tuple[str, str], ...] = ()):
        emu = emulator(name)
        text = IMAGE_BASE + CODE_RVA
        apis = (*(("user32.dll", api) for api in self.APIS), *more_apis)
        for idx, (dll, api) in enumerate(apis):
            emu.write_u32(text + 0x800 + 4 * idx, emu.resolve_export(emu.load_module(dll), api))
        # WNDCLASSEXA: cbSize, style, lpfnWndProc, ..., lpszClassName
        emu.write(text + 0x900, struct.pack("<12I", 48, 0, text + 0x200, 0, 0, IMAGE_BASE, 0, 0, 0, 0, text + 0xA00, 0))
        emu.write(text + 0xA00, b"Splash\0")
        tick = emu.tick
        emu.start()
        stop = emu.run(timeout=20)
        assert stop.reason is StopReason.RETURNED
        return emu, emu.tick - tick

    def test_timer_and_destroy(self):
        # The window is hidden. The window procedure sets a timer on WM_CREATE, destroys the window on the third
        # WM_TIMER and posts WM_QUIT(42) on WM_DESTROY.
        emu, elapsed = self._run("window_timer_and_destroy.exe")
        text = IMAGE_BASE + CODE_RVA
        assert emu.reg("eax") == 42
        assert emu.read_u32(text + 0xC00) == 3
        hwnd = emu.read_u32(text + 0xC04)
        assert hwnd and API_HANDLERS["IsWindow"].func(emu, [hwnd]) == 0
        assert elapsed >= 150 and not emu.timers

    def test_splash_closed_by_a_click(self):
        # the sample has a visible window that validates itself on WM_PAINT and posts WM_QUIT(7) on a click
        emu, elapsed = self._run("window_closed_by_click.exe")
        assert emu.reg("eax") == 7
        assert elapsed >= 3000

    def test_quit_posted_for_another_threads_window(self):
        # The window procedure starts a thread on WM_CREATE. The thread sends WM_USER to the window, and the window
        # procedure answers with PostQuitMessage(5), which must end the message loop of the thread of the window.
        emu, _ = self._run(
            "window_quit_from_thread.exe", (("kernel32.dll", "CreateThread"), ("user32.dll", "SendMessageA"))
        )
        assert emu.reg("eax") == 5
        assert len(emu.threads) == 2

    def test_splash_message_loop(self):
        # The sample creates a splash window at a position that the system picks, and the window gets WM_CREATE.
        # Then GetMessage and DispatchMessage run until the window procedure posts WM_QUIT on WM_LBUTTONDOWN.
        base = IMAGE_BASE + CODE_RVA
        slots, cell, wc = base + 0x300, base + 0x320, base + 0x340
        emu = emulator("window_splash_message_loop.exe")
        user32 = emu.load_module("user32.dll")
        for idx, name in enumerate(
            ("RegisterClassExA", "CreateWindowExA", "GetMessageA", "DispatchMessageA", "PostQuitMessage",
             "DefWindowProcA")
        ):  # fmt: skip
            address = emu.resolve_export(user32, name)
            assert address is not None
            emu.write_u32(slots + 4 * idx, address)
        emu.write(wc, struct.pack("<12I", 48, 0, base + 0x100, 0, 0, IMAGE_BASE, 0, 0, 0, 0, wc + 0x30, 0))
        emu.write(wc + 0x30, b"S\0")
        emu.start()
        stop = emu.run(max_blocks=100000)
        assert stop.reason is StopReason.RETURNED, stop
        assert emu.read_u32(cell) == 1 and emu.read_u32(cell + 4) == 1

    def test_window_rectangles(self):
        emu = emulator()
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        buf = emu.alloc(0x1000)
        emu.write(buf + 0x100, b"Plain\0")
        emu.write(buf, struct.pack("<12I", 48, 0, 0, 0, 0, IMAGE_BASE, 0, 0, 0, 0, buf + 0x100, 0))
        assert call("RegisterClassExA", buf)
        # CW_USEDEFAULT for the position and the size
        hwnd = call("CreateWindowExA", 0, buf + 0x100, 0, 0, 0x80000000, 0, 0x80000000, 0, 0, 0, 0, 0)
        rect = lambda name, window: (call(name, window, buf + 0x200), struct.unpack("<4i", emu.read(buf + 0x200, 16)))
        assert rect("GetWindowRect", hwnd) == (1, (0, 0, 640, 480))
        assert call("MoveWindow", hwnd, 5, 0xFFFFFFFA, 100, 50, 1) == 1
        assert rect("GetWindowRect", hwnd) == (1, (5, -6, 105, 44))
        assert rect("GetClientRect", hwnd) == (1, (0, 0, 100, 50))
        # the desktop window covers the screen
        desktop = call("GetDesktopWindow")
        assert rect("GetWindowRect", desktop) == (1, (0, 0, call("GetSystemMetrics", 0), call("GetSystemMetrics", 1)))
        assert call("GetWindowRect", 0x7777, buf + 0x200) == 0


class TestTimers(unittest.TestCase):
    def test_time_get_time_polling(self):
        # we count the polls until timeGetTime changes, like WinLicense does
        emu = emulator("blank_0x40.exe")
        slot = emu.resolve_export(emu.load_module("winmm.dll"), "timeGetTime")
        assert slot is not None
        code = (
            b"\xbe"
            + struct.pack("<I", slot)  # mov esi, slot
            + bytes.fromhex("31 db ff d6 89 c7 43 ff d6 39 f8 74 f9 89 d8 c3")
        )  # xor ebx, ebx; call esi; mov edi, eax; poll: inc ebx; call esi; cmp eax, edi; je poll; mov eax, ebx; ret
        emu.write(IMAGE_BASE + CODE_RVA, code)
        emu.start()
        assert emu.run(max_blocks=1_000_000).reason is StopReason.RETURNED
        assert 2 <= emu.reg("eax") <= emu.CLOCK_READS_PER_MS + 1
        before = emu.clock_ms()
        API_HANDLERS["Sleep"].func(emu, [50])
        assert emu.clock_ms() - before >= 50

    def test_time_get_time_and_tick_count_are_one_clock(self):
        emu = emulator()
        call = lambda name: API_HANDLERS[name].func(emu, [])
        # GetTickCount alone advances by 16 ms per call
        first = call("GetTickCount")
        assert call("GetTickCount") == first + 16
        # timeGetTime counts the work, and a later GetTickCount is not behind timeGetTime
        emu.blocks += 300 * emu.WORK_PER_MS
        worked = call("timeGetTime")
        assert worked >= first + 16 + 300
        assert call("timeGetTime") == worked
        tick = call("GetTickCount")
        assert worked <= tick <= worked + 16
        # we do not count the work a second time
        assert tick <= call("timeGetTime") <= tick + 1
        last = 0
        for step in range(200):
            emu.blocks += (step % 7) * emu.WORK_PER_MS
            now = call(("timeGetTime", "GetTickCount", "timeGetTime", "GetTickCount64")[step % 4])
            assert now >= last, (step, now, last)
            last = now
        assert last - tick < 200 * 16 + 200 * 6 + 16


class TestImportWrappers(unittest.TestCase):
    def test_trace_to_api(self):
        emu = emulator()
        emu.start()
        sleep = emu.resolve_export(emu.load_module("kernel32.dll"), "Sleep")
        assert sleep is not None
        wrapper = emu.alloc(0x1000)
        # import wrappers carry a relocated copy of the first instructions of the API
        emu.write(wrapper, b"\x50\x58" + emu.read(sleep, 12))
        # junk, then a jump past the API's first instruction
        emu.write(wrapper + 0x100, b"\x8b\xff\x90\xe9" + struct.pack("<i", sleep + 2 - (wrapper + 0x108)))
        emu.write(wrapper + 0x200, b"\x31\xc0\xc3")
        # "push eax; jmp Sleep" is not a wrapper because the API would not return to the caller
        emu.write(wrapper + 0x300, b"\x50\xe9" + struct.pack("<i", sleep - (wrapper + 0x306)))
        pc = emu.pc
        assert emu.trace_to_api(wrapper) == sleep
        assert emu.trace_to_api(wrapper + 0x100) == sleep
        assert emu.trace_to_api(wrapper + 0x200) is None
        assert emu.trace_to_api(wrapper + 0x300) is None
        assert emu.pc == pc

    def test_trace_api_entry(self):
        emu = emulator()
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        sleep, close = emu.resolve_export(kernel32, "Sleep"), emu.resolve_export(kernel32, "CloseHandle")
        assert sleep is not None and close is not None
        stub = emu.alloc(0x1000)
        jmp = lambda src, dst: b"\xe9" + struct.pack("<i", dst - (src + 5))
        # inc dword [esp]; mov ecx, 1; jmp Sleep
        emu.write(stub, b"\xff\x04\x24\xb9\x01\x00\x00\x00" + jmp(stub + 8, sleep))
        # call stub
        emu.write(stub + 0x100, b"\xe8" + struct.pack("<i", -0x105))
        pc, ecx = emu.pc, emu.reg("ecx")
        entry = emu.trace_api_entry(stub + 0x100, resume=stub + 0x106, fill_registers=True)
        assert entry == (sleep, -4, stub + 0x106, frozenset({"ecx"}))
        assert (emu.pc, emu.reg("ecx")) == (pc, ecx)
        # add esp, 4; jmp CloseHandle
        emu.write(stub + 0x200, b"\x83\xc4\x04" + jmp(stub + 0x203, close))
        entry = emu.trace_api_entry(stub + 0x200)
        assert entry is not None and (entry.api, entry.stack_delta, entry.changed_registers) == (close, 4, frozenset())

    def test_trace_without_a_stack(self):
        emu = emulator()
        emu.start()
        sleep = emu.resolve_export(emu.load_module("kernel32.dll"), "Sleep")
        assert sleep is not None
        wrapper = emu.alloc(0x1000)
        emu.write(wrapper, b"\xe9" + struct.pack("<i", sleep - (wrapper + 5)))
        assert emu.trace_to_api(wrapper) == sleep
        # the program can leave the stack pointer at an address that is not mapped
        emu._set_sp(0x30340)  # pylint:disable=protected-access
        assert emu.trace_to_api(wrapper) is None

    def test_trace_runs_calls_that_only_read(self):
        emu = emulator()
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        names = ("Sleep", "lstrlenA", "GetLastError", "CloseHandle", "SetLastError")
        sleep, strlen, last_error, close, set_error = (emu.resolve_export(kernel32, name) for name in names)
        assert None not in (sleep, strlen, last_error, close, set_error)
        wrapper = emu.alloc(0x1000)
        emu.write(wrapper + 0x800, b"four\0")

        def write_wrapper(offset: int, first: int, target: int) -> None:
            # pushad; push 0; call Sleep; push text; call first; cmp eax, 4; popad; je +1; ret; jmp target
            code = bytearray(b"\x60\x6a\x00\xe8....\x68" + struct.pack("<I", wrapper + 0x800))
            code += b"\xe8....\x83\xf8\x04\x61\x74\x01\xc3\xe9...."
            base = wrapper + offset
            for pos, api in ((3, sleep), (13, first), (25, target)):
                struct.pack_into("<i", code, pos + 1, api - (base + pos + 5))
            emu.write(base, bytes(code))

        # the wrapper only reaches CloseHandle when lstrlenA returns the length of the text
        write_wrapper(0, strlen, close)
        assert emu.trace_to_api(wrapper) == close
        entry = emu.trace_api_entry(wrapper)
        assert entry is not None and not entry.changed_registers
        # GetLastError takes no argument, so the wrapper leaves the stack unbalanced and never reaches the jump
        write_wrapper(0x100, last_error, close)
        assert emu.trace_to_api(wrapper + 0x100) is None
        # we cannot run SetLastError on a throw-away copy, so the trace stops at the call
        write_wrapper(0x200, set_error, close)
        entry = emu.trace_api_entry(wrapper + 0x200)
        assert entry is not None and entry.api == set_error and entry.stack_delta < 0
        assert emu.trace_to_api(wrapper + 0x200) is None
        # an API that returns to `resume` is where the trace ends, even when we could run the API
        emu.write(wrapper + 0x300, b"\xe8" + struct.pack("<i", strlen - (wrapper + 0x305)))
        entry = emu.trace_api_entry(wrapper + 0x300, resume=wrapper + 0x305)
        assert entry == (strlen, -4, wrapper + 0x305, frozenset())
        assert emu.trace_api_entry(wrapper + 0x300) is None

    def test_trace_api_entry_64bit(self):
        emu = emulator(is_64bit=True)
        emu.start()
        sleep = emu.resolve_export(emu.load_module("kernel32.dll"), "Sleep")
        assert sleep is not None
        stub = emu.alloc(0x1000)
        # mov rax, Sleep; mov r10, rax; jmp rax
        emu.write(stub, b"\x48\xb8" + struct.pack("<Q", sleep) + b"\x49\x89\xc2\xff\xe0")
        for fill_registers in (False, True):
            entry = emu.trace_api_entry(stub, fill_registers=fill_registers)
            assert entry == (sleep, 0, 0, frozenset({"rax", "r10"}))


class TestImportRecovery(unittest.TestCase):
    def test_wrapped_imports_and_rewritten_calls(self):
        # the sample has an empty writable .text and an entry stub in a section of its own
        core = GenericUnpackerCore(sample_path("import_recovery_wrapped.exe"), engine=ENGINE)
        emu = core.emu
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        sleep, close = emu.resolve_export(kernel32, "Sleep"), emu.resolve_export(kernel32, "CloseHandle")
        assert sleep is not None and close is not None
        wrapper = emu.alloc(0x1000)
        emu.write(wrapper, emu.read(close, 12))
        text = IMAGE_BASE + CODE_RVA
        iat = text + 0x800
        emu.write(iat, struct.pack("<II", sleep, wrapper))
        # call Sleep; nop   /   nop; jmp wrapper   /   an ordinary call inside the section
        emu.write(text, b"\xe8" + struct.pack("<i", sleep - (text + 5)) + b"\x90")
        emu.write(text + 0x10, b"\x90\xe9" + struct.pack("<i", wrapper - (text + 0x16)))
        emu.write(text + 0x20, b"\xe8" + struct.pack("<i", 0x100) + b"\x90")

        layer = core._snapshot(None, text)  # pylint:disable=protected-access
        assert [(imp.iat_rva, imp.dll, imp.name) for imp in layer.imports] == [
            (CODE_RVA + 0x800, "kernel32.dll", "Sleep"),
            (CODE_RVA + 0x804, "kernel32.dll", "CloseHandle"),
        ]
        assert layer.restored_calls == 2
        code = layer.image[CODE_RVA : CODE_RVA + 0x30]
        assert code[:6] == b"\xff\x15" + struct.pack("<I", iat)
        assert code[0x10:0x16] == b"\xff\x25" + struct.pack("<I", iat + 4)
        assert code[0x20] == 0xE8

    def test_constants_are_not_imports(self):
        # the sample has an empty .text, 0x8000 bytes of .data and an entry stub in a section of its own
        core = GenericUnpackerCore(sample_path("import_recovery_constants.exe"), engine=ENGINE)
        emu = core.emu
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        emu.load_module("user32.dll")
        sleep, close = emu.resolve_export(kernel32, "Sleep"), emu.resolve_export(kernel32, "CloseHandle")
        assert sleep is not None and close is not None
        # We place DLLs and allocations so that no aligned constant, text or float is the address of an API and no text
        # points into an allocation.
        for addr in emu.api_slots:
            assert addr & 1 and (addr >> 16) & 0x80 and 0x70 <= addr >> 24 < 0x7F, hex(addr)
        wrapper = emu.alloc(0x10000)
        heap = emu.heap_alloc(0x100)
        for addr in (wrapper, heap, emu.process_heap):
            assert addr >> 24 < 0x20 and addr >> 24 not in (0, 9, 10, 13), hex(addr)
        emu.write(wrapper, emu.read(close, 12))
        # "push eax; jmp API" at two places reaches an API but is not a wrapper
        for offset, api in ((0x300, close), (0x310, sleep)):
            emu.write(wrapper + offset, b"\x50\xe9" + struct.pack("<i", api - (wrapper + offset + 6)))
        data = IMAGE_BASE + 0x2000
        emu.write(data, struct.pack("<II", sleep, wrapper))
        # a table of multiples of 0x100 that runs through all DLLs and allocations
        lo = min(m.base for m in emu.module_order)
        hi = max(m.base + m.size for m in emu.module_order)
        table = [
            *range(lo, hi, 0x100),
            *range(wrapper, wrapper + 0x1000, 0x100),
            *range(heap & ~0xFF, heap + 0x400, 0x100),
        ]
        assert len(table) < 0x1800
        emu.write(data + 0x100, struct.pack(f"<{len(table)}I", *table))
        # text, 16-bit values read at an odd offset, floats, and pointers into the middle of the wrappers
        tail = data + 0x6400
        emu.write(tail, b"Requested SSL level failed. OpenSSL DSA method v u w x  " * 4)
        emu.write(tail + 0x100, bytes.fromhex("00b40070007f0070008c0075001100760037007700") * 4)
        emu.write(tail + 0x200, struct.pack("<8f", 1e30, 3e33, 7e35, 2e36, float("inf"), 3.4e38, 1e31, 5e34))
        emu.write(tail + 0x300, struct.pack("<II", wrapper + 0x300, wrapper + 0x310))

        layer = core._snapshot(None, IMAGE_BASE + CODE_RVA)  # pylint:disable=protected-access
        assert [(imp.iat_rva, imp.dll, imp.name) for imp in layer.imports] == [
            (0x2000, "kernel32.dll", "Sleep"),
            (0x2004, "kernel32.dll", "CloseHandle"),
        ]

    def test_copies_in_packed_table_are_dropped(self):
        core = GenericUnpackerCore(sample_path("import_recovery_constants.exe"), engine=ENGINE)
        emu = core.emu
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        sleep, close = emu.resolve_export(kernel32, "Sleep"), emu.resolve_export(kernel32, "CloseHandle")
        assert sleep is not None and close is not None
        # the table that the loader filled is at 0x2000, and the table that the protector filled is at 0x2100
        data = IMAGE_BASE + 0x2000
        emu.write(data, struct.pack("<II", sleep, close))
        emu.write(data + 0x100, struct.pack("<II", sleep, close))
        # call [0x2100]; mov eax, [0x2004]
        emu.write(
            IMAGE_BASE + CODE_RVA, b"\xff\x15" + struct.pack("<I", data + 0x100) + b"\xa1" + struct.pack("<I", data + 4)
        )

        def slots() -> list[int]:
            layer = core._snapshot(None, IMAGE_BASE + CODE_RVA)  # pylint:disable=protected-access
            return [imp.iat_rva for imp in layer.imports]

        assert slots() == [0x2000, 0x2004, 0x2100, 0x2104]
        with mock.patch.object(core, "_packed_import_table", return_value={0x2000, 0x2004}):
            # the slot at 0x2004 stays because an instruction reads it
            assert slots() == [0x2004, 0x2100, 0x2104]
            # a slot of the packed table stays when it is the only slot of its import
            emu.write(data + 0x100, struct.pack("<II", close, close))
            assert slots() == [0x2000, 0x2004, 0x2100, 0x2104]

    def test_lone_slot_that_code_reads_is_an_import(self):
        core = GenericUnpackerCore(sample_path("import_recovery_constants.exe"), engine=ENGINE)
        emu = core.emu
        emu.start()
        sleep = emu.resolve_export(emu.load_module("kernel32.dll"), "Sleep")
        assert sleep is not None
        data = IMAGE_BASE + 0x2000
        emu.write(data, struct.pack("<I", sleep))
        emu.write(data + 0x100, struct.pack("<I", sleep))
        # jmp [0x2100]
        emu.write(IMAGE_BASE + CODE_RVA, b"\xff\x25" + struct.pack("<I", data + 0x100))
        layer = core._snapshot(None, IMAGE_BASE + CODE_RVA)  # pylint:disable=protected-access
        assert [imp.iat_rva for imp in layer.imports] == [0x2100]

    def test_lone_slot_of_packed_table_is_an_import(self):
        core = GenericUnpackerCore(sample_path("import_recovery_constants.exe"), engine=ENGINE)
        emu = core.emu
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        sleep, close = emu.resolve_export(kernel32, "Sleep"), emu.resolve_export(kernel32, "CloseHandle")
        assert sleep is not None and close is not None
        data = IMAGE_BASE + 0x2000
        emu.write(data, struct.pack("<I", sleep))
        emu.write(data + 0x100, struct.pack("<I", close))

        def slots() -> list[int]:
            layer = core._snapshot(None, IMAGE_BASE + CODE_RVA)  # pylint:disable=protected-access
            return [imp.iat_rva for imp in layer.imports]

        assert not slots()
        with mock.patch.object(core, "_packed_import_table", return_value={0x2000}):
            assert slots() == [0x2000]

    def test_wrappers_in_protector_section(self):
        # the sample has an empty writable .text at 0x1000 and the section .stub at 0x3000, which we do not watch
        core = GenericUnpackerCore(sample_path("import_recovery_wrapped.exe"), engine=ENGINE)
        emu = core.emu
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        sleep, close, strlen = (emu.resolve_export(kernel32, name) for name in ("Sleep", "CloseHandle", "lstrlenA"))
        assert sleep is not None and close is not None and strlen is not None
        text = IMAGE_BASE + CODE_RVA
        stub = IMAGE_BASE + 0x3000
        jmp = lambda src, dst: b"\xe9" + struct.pack("<i", dst - (src + 5))
        call = lambda src, dst: b"\xe8" + struct.pack("<i", dst - (src + 5))
        # a wrapper that jumps to CloseHandle
        emu.write(stub + 0x20, jmp(stub + 0x20, close))
        # a wrapper that calls Sleep(0) before it jumps to lstrlenA: push 0; call Sleep; jmp lstrlenA
        emu.write(stub + 0x30, b"\x6a\x00" + call(stub + 0x32, sleep) + jmp(stub + 0x37, strlen))
        # a function that calls CloseHandle and returns: push 0; call CloseHandle; ret
        emu.write(stub + 0x40, b"\x6a\x00" + call(stub + 0x42, close) + b"\xc3")
        iat = text + 0x800
        emu.write(iat, struct.pack("<IIII", sleep, stub + 0x20, stub + 0x30, stub + 0x40))
        # the same pointers in a section that we do not watch, and a wrapper pointer that has no neighbor
        emu.write(stub + 0x100, struct.pack("<II", stub + 0x20, stub + 0x30))
        emu.write(text + 0xA00, struct.pack("<I", stub + 0x20))

        layer = core._snapshot(None, text)  # pylint:disable=protected-access
        assert [(imp.iat_rva, imp.dll, imp.name) for imp in layer.imports] == [
            (CODE_RVA + 0x800, "kernel32.dll", "Sleep"),
            (CODE_RVA + 0x804, "kernel32.dll", "CloseHandle"),
            (CODE_RVA + 0x808, "kernel32.dll", "lstrlenA"),
        ]

    def test_calls_into_protector_stubs(self):
        core = GenericUnpackerCore(sample_path("import_recovery_wrapped.exe"), engine=ENGINE)
        emu = core.emu
        emu.start()
        kernel32, user32 = emu.load_module("kernel32.dll"), emu.load_module("user32.dll")
        sleep, close, strlen = (emu.resolve_export(kernel32, name) for name in ("Sleep", "CloseHandle", "lstrlenA"))
        beep = emu.resolve_export(user32, "MessageBeep")
        assert sleep is not None and close is not None and strlen is not None and beep is not None
        text = IMAGE_BASE + CODE_RVA
        stub = IMAGE_BASE + 0x3000
        jmp = lambda src, dst: b"\xe9" + struct.pack("<i", dst - (src + 5))
        call = lambda src, dst: b"\xe8" + struct.pack("<i", dst - (src + 5))
        # the table of the program has Sleep and CloseHandle
        iat = text + 0x800
        emu.write(iat, struct.pack("<II", sleep, close))
        stubs = {
            # inc dword [esp]; jmp Sleep                 `call stub; junk` is `call [Sleep]`
            0x20: b"\xff\x04\x24" + jmp(stub + 0x23, sleep),
            # pop dword [esp]; jmp lstrlenA              `push ecx; call stub` is `call [lstrlenA]`
            0x30: b"\x8f\x04\x24" + jmp(stub + 0x33, strlen),
            # add esp, 4; jmp MessageBeep                `call stub; junk` is `jmp [MessageBeep]`
            0x40: b"\x83\xc4\x04" + jmp(stub + 0x43, beep),
            # add esp, 8; jmp CloseHandle                `push edx; call stub` is `jmp [CloseHandle]`
            0x50: b"\x83\xc4\x08" + jmp(stub + 0x53, close),
            # jmp lstrlenA                               `nop; call stub` is `call [lstrlenA]`
            0x60: jmp(stub + 0x60, strlen),
            # inc dword [esp]; xor eax, eax; jmp Sleep   the stub changes a register that may hold an argument
            0x70: b"\xff\x04\x24\x31\xc0" + jmp(stub + 0x75, sleep),
            # push 0; call Sleep; ret                    a function that calls an API
            0x80: b"\x6a\x00" + call(stub + 0x82, sleep) + b"\xc3",
            # ret
            0x90: b"\xc3",
        }
        for offset, code in stubs.items():
            emu.write(stub + offset, code)
        sites = {
            0x00: call(text, stub + 0x20) + b"\xcc",
            0x10: b"\x51" + call(text + 0x11, stub + 0x30),
            0x20: call(text + 0x20, stub + 0x40) + b"\xcc",
            0x30: b"\x52" + call(text + 0x31, stub + 0x50),
            0x40: b"\x90" + call(text + 0x41, stub + 0x60),
            0x50: jmp(text + 0x50, stub + 0x60) + b"\xcc",
            # a jump has the nop before it when the byte after it is not a nop
            0x60: b"\x90" + jmp(text + 0x61, stub + 0x60) + b"\x55",
            0x70: call(text + 0x70, stub + 0x70) + b"\xcc",
            0x80: call(text + 0x80, stub + 0x80) + b"\xcc",
            0x90: call(text + 0x90, stub + 0x90) + b"\xcc",
            # the protector can jump to a `ret` after the call, so we keep the `ret`
            0xA0: call(text + 0xA0, stub + 0x20) + b"\xc3",
        }
        for offset, code in sites.items():
            emu.write(text + offset, code)

        layer = core._snapshot(None, text)  # pylint:disable=protected-access
        # the image has no slot for lstrlenA and MessageBeep, so their slots follow the last section
        end = 0x4000
        assert emu.image_size == end
        assert [(imp.iat_rva, imp.dll, imp.name) for imp in layer.imports] == [
            (CODE_RVA + 0x800, "kernel32.dll", "Sleep"),
            (CODE_RVA + 0x804, "kernel32.dll", "CloseHandle"),
            (end, "kernel32.dll", "lstrlenA"),
            (end + 8, "user32.dll", "MessageBeep"),
        ]
        assert layer.image[end:] == struct.pack("<III", strlen, 0, beep)
        assert layer.restored_calls == 7
        base = IMAGE_BASE
        expected = {
            0x00: b"\xff\x15" + struct.pack("<I", iat),
            0x10: b"\xff\x15" + struct.pack("<I", base + end),
            0x20: b"\xff\x25" + struct.pack("<I", base + end + 8),
            0x30: b"\xff\x25" + struct.pack("<I", iat + 4),
            0x40: b"\xff\x15" + struct.pack("<I", base + end),
            0x50: b"\xff\x25" + struct.pack("<I", base + end),
            0x60: b"\xff\x25" + struct.pack("<I", base + end) + b"\x55",
        }
        for offset, code in sites.items():
            found = layer.image[CODE_RVA + offset : CODE_RVA + offset + len(code)]
            assert found == expected.get(offset, code), hex(offset)
        # we still watch the section of the sites
        assert emu.perms(text) & 4 == 0

        pe = pefile.PE(data=layer.rebuild(base))
        section = pe.sections[-1]
        assert (section.Name, section.VirtualAddress) == (b".angr_i\0", end)
        rebuilt = {
            (imp.address - base, entry.dll, imp.name) for entry in pe.DIRECTORY_ENTRY_IMPORT for imp in entry.imports
        }
        assert rebuilt == {(imp.iat_rva, imp.dll.encode(), (imp.name or "").encode()) for imp in layer.imports}

    def test_calls_into_protector_stubs_64bit(self):
        core = GenericUnpackerCore(sample_path("import_recovery_wrapped.exe", is_64bit=True), engine=ENGINE)
        emu = core.emu
        emu.start()
        kernel32 = emu.load_module("kernel32.dll")
        sleep, close = emu.resolve_export(kernel32, "Sleep"), emu.resolve_export(kernel32, "CloseHandle")
        assert sleep is not None and close is not None
        text = IMAGE_BASE_64 + CODE_RVA
        stub = IMAGE_BASE_64 + 0x3000
        call = lambda src, dst: b"\xe8" + struct.pack("<i", dst - (src + 5))
        # mov rax, Sleep; inc qword [rsp]; jmp rax
        emu.write(stub + 0x20, b"\x48\xb8" + struct.pack("<Q", sleep) + b"\x48\xff\x04\x24\xff\xe0")
        # mov rcx, CloseHandle; inc qword [rsp]; jmp rcx, which changes the register of the first argument
        emu.write(stub + 0x40, b"\x48\xb9" + struct.pack("<Q", close) + b"\x48\xff\x04\x24\xff\xe1")
        emu.write(text, call(text, stub + 0x20) + b"\xcc")
        emu.write(text + 0x10, call(text + 0x10, stub + 0x40) + b"\xcc")

        layer = core._snapshot(None, text)  # pylint:disable=protected-access
        end = 0x4000
        assert [(imp.iat_rva, imp.dll, imp.name) for imp in layer.imports] == [(end, "kernel32.dll", "Sleep")]
        assert layer.image[end:] == struct.pack("<Q", sleep)
        assert layer.restored_calls == 1
        # call [rip + operand]
        assert layer.image[CODE_RVA : CODE_RVA + 6] == b"\xff\x15" + struct.pack("<i", end - (CODE_RVA + 6))
        assert layer.image[CODE_RVA + 0x10] == 0xE8
        pe = pefile.PE(data=layer.rebuild(IMAGE_BASE_64))
        (entry,) = pe.DIRECTORY_ENTRY_IMPORT
        assert [(imp.address - IMAGE_BASE_64, imp.name) for imp in entry.imports] == [(end, b"Sleep")]


class TestExecutionWatch(unittest.TestCase):
    def test_trap_at_the_watched_entry_point(self):
        emu = emulator()
        entry = IMAGE_BASE + CODE_RVA
        emu.watch_exec(entry, 0x1000)
        emu.start()
        stop = emu.run(max_blocks=64)
        assert (stop.reason, stop.addr) == (StopReason.EXEC_TRAP, entry)
        assert emu.at_entry_stack_level()
        assert emu.unwatch_exec(entry) == (entry, entry + 0x1000)
        assert emu.unwatch_exec(entry) is None
        assert emu.run(max_blocks=64).reason is StopReason.RETURNED

    def test_stop_watching_one_page(self):
        emu = emulator()
        buf = emu.alloc(0x5000, perms=7)
        emu.watch_exec(buf, 0x2000)
        # the second range touches the first range, so the two ranges become one range
        emu.watch_exec(buf + 0x2000, 0x3000)
        emu.unwatch_exec_range(buf + 0x1000, 0x1000)
        assert [emu.perms(buf + offset) for offset in range(0, 0x5000, 0x1000)] == [3, 7, 3, 3, 3]
        assert emu.unwatch_exec(buf + 0x1000) is None
        assert emu.unwatch_exec(buf + 0x4FFF) == (buf + 0x2000, buf + 0x5000)
        assert emu.unwatch_exec(buf) == (buf, buf + 0x1000)
        assert [emu.perms(buf + offset) for offset in range(0, 0x5000, 0x1000)] == [7] * 5

    def test_trap_when_code_runs_on_into_a_watched_page(self):
        # The last instruction of the first page ends in the second page, which we watch. `nops` is the number of
        # instructions in front of this instruction.
        for is_64bit, last in ((False, "b8 07 00 00 00"), (True, "48 b8 07 00 00 00 00 00 00 00")):  # mov eax/rax, 7
            for nops in (0, 3):
                emu = emulator(is_64bit=is_64bit)
                buf = emu.alloc(0x2000, perms=7)
                code = b"\x90" * nops + bytes.fromhex(last + "ff c0 c3")  # inc eax; ret
                emu.write(buf + 0xFFC - nops, code)
                emu.watch_exec(buf + 0x1000, 0x1000)
                results: list[int] = []
                emu.call_guest(buf + 0xFFC - nops, (), results.append)
                stop = emu.run(max_blocks=64)
                assert (stop.reason, stop.addr & ~0xFFF) == (StopReason.EXEC_TRAP, buf + 0x1000)
                emu.unwatch_exec_range(buf + 0x1000, 0x1000)
                emu.run(max_blocks=64)
                assert results == [8]

    def test_branch_that_ends_in_a_watched_page(self):
        # The last byte of a branch is the first byte of the second page, which we watch. `nops` is the number of
        # instructions in front of the branch. We stop in front of the branch with the registers of the program.
        for is_64bit in (False, True):
            names = ("rbx", "rsi", "rdi", "rax") if is_64bit else ("ebx", "esi", "edi", "eax")
            values = [0x11111111, 0x22222222, 0x33333333, 5]
            for branch in ("0f 82 00 01 00 00", "e9 00 01 00 00"):  # jb +0x100; jmp +0x100
                for nops in (0, 4):
                    emu = emulator(is_64bit=is_64bit)
                    buf = emu.alloc(0x2000, perms=7)
                    code = b"\x90" * nops + bytes.fromhex(branch)
                    start = buf + 0x1001 - len(code)
                    emu.write(start, code + bytes.fromhex("ff c0 c3"))  # inc eax; ret
                    emu.write(buf + 0x1101, bytes.fromhex("ff c0 c3"))
                    emu.watch_exec(buf + 0x1000, 0x1000)
                    results: list[int] = []
                    emu.call_guest(start, (), results.append)
                    for name, value in zip(names, values):
                        emu.set_reg(name, value)
                    sp = emu.sp
                    stop = emu.run(max_blocks=64)
                    assert (stop.reason, stop.addr) == (StopReason.EXEC_TRAP, buf + 0x1000)
                    assert emu.pc == start + nops
                    assert [emu.reg(name) for name in names] == values
                    assert emu.sp == sp
                    emu.unwatch_exec_range(buf + 0x1000, 0x1000)
                    emu.run(max_blocks=64)
                    assert results == [6]

    def test_instructions_in_front_of_a_watched_page(self):
        emu = emulator(is_64bit=True)
        buf = emu.alloc(0x2000, perms=7)
        emu.watch_exec(buf + 0x1000, 0x1000)
        count = emu._instructions_before_watched_page  # pylint:disable=protected-access
        # mov eax, [rbp+0x20]; shl rax, 0x20; lea rcx, [rbp+0x10]; mov rcx, 0xffffffffffff
        code = bytes.fromhex("8b4520 48c1e020 488d4d10 48b9ffffffffffff0000")
        emu.write(buf + 0x1004 - len(code), code)
        assert count(buf + 0x1004 - len(code)) == 3
        assert count(buf + 0xFFA) == 0
        # a block that ends with a jump does not run on into the watched page
        emu.write(buf + 0xFF6, bytes.fromhex("eb 00 90 90"))
        assert count(buf + 0x1004 - len(code)) is None
        emu.unwatch_exec_range(buf + 0x1000, 0x1000)
        assert count(buf + 0xFFA) is None


class TestImageLayout(unittest.TestCase):
    def test_raw_data_past_virtual_size(self):
        # with VirtualSize 0x45 and SizeOfRawData 0x200, the loader keeps the raw bytes up to the end of the page
        raw = bytes((i * 7 + 1) & 0xFF or 1 for i in range(0x48))
        emu = emulator("raw_data_past_virtual_size.exe")
        assert emu.read(IMAGE_BASE + 0x2000, 0x48) == raw
        # the memory after the padded raw data and the gap after .text are zero
        assert emu.read(IMAGE_BASE + 0x2048, 0xFB8) == bytes(0xFB8)
        assert emu.read(IMAGE_BASE + CODE_RVA + 1, 0xFFF) == bytes(0xFFF)


class TestFakeModule(unittest.TestCase):
    def test_scan_for_dos_stub(self):
        # packers find kernel32 by walking down from an address in kernel32 until the text of the DOS stub is at 0x4E
        # and ebx, ~0xfff; again: cmp dword [ebx + 0x4e], "This"; je done; sub ebx, 0x100; jmp again; done: ret
        emu = emulator("scan_for_dos_stub.exe")
        kernel32 = emu.load_module("kernel32.dll")
        emu.start()
        emu.set_reg("ebx", kernel32.exports["GetProcAddress"])
        assert emu.run(max_blocks=10000).reason is StopReason.RETURNED
        assert emu.reg("ebx") == kernel32.base
        assert pefile.PE(data=kernel32.image).DOS_HEADER.e_lfanew == 0x80

    def test_export_ordinals(self):
        base = 0x10000000
        module = FakeModule("demo.dll", base, ["Alpha", "Beta"], False, {100: "Beta", 105: None})
        assert module.resolve_ordinal(100) == module.exports["Beta"]
        unnamed = module.resolve_ordinal(105)
        assert unnamed is not None and module.unnamed_ordinal(unnamed) == 105
        assert module.unnamed_ordinal(module.exports["Alpha"]) is None
        # the export directory gives Alpha an ordinal that we made up, so this ordinal does not resolve to Alpha
        made_up = module.resolve_ordinal(106)
        assert module.resolve_ordinal(107, create=False) is None
        assert made_up not in (None, module.exports["Alpha"]) and module.unnamed_ordinal(made_up) == 106
        # code that walks the export directory finds the same exports
        pe = pefile.PE(data=module.image)
        exports = {(sym.ordinal, sym.name, base + sym.address) for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        assert exports == {
            (100, b"Beta", module.exports["Beta"]),
            (105, None, unnamed),
            (106, b"Alpha", module.exports["Alpha"]),
        }

    def test_ntdll_c_runtime_exports(self):
        # the C runtime exports of ntdll are in a separate list
        with tempfile.TemporaryDirectory() as tmpdir:
            for stem, names in (("ntdll", ["NtClose"]), ("ntdllcrt", ["strcspn"])):
                with open(os.path.join(tmpdir, stem + ".json"), "w", encoding="ascii") as f:
                    json.dump(dict.fromkeys(names), f)
            emu = emulator(exports_dir=tmpdir)
            ntdll = emu.load_module("ntdll.dll")
        pe = pefile.PE(data=ntdll.image)
        names = {sym.name for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        assert {b"NtClose", b"strcspn"} <= names

    def test_handler_names_stay_in_their_own_dll(self):
        export_names = lambda module: {sym.name for sym in pefile.PE(data=module.image).DIRECTORY_ENTRY_EXPORT.symbols}
        lists = {
            "kernel32": {"Sleep": 1, "RegCloseKey": 1},
            "ntdll": {"NtClose": 1},
            "user32": {"MessageBoxA": 4},
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            for stem, names in lists.items():
                with open(os.path.join(tmpdir, stem + ".json"), "w", encoding="ascii") as f:
                    json.dump(names, f)
            emu = emulator(exports_dir=tmpdir)
            kernel32, ntdll = emu.load_module("kernel32.dll"), emu.load_module("ntdll.dll")
            # a DLL with an export list exports the names in the list instead of every handler
            assert {b"Sleep", b"RegCloseKey"} <= export_names(kernel32)
            assert not {b"MessageBoxA", b"wsprintfA", b"RegOpenKeyA", b"NtClose"} & export_names(kernel32)
            assert b"NtClose" in export_names(ntdll)
            assert not {b"malloc", b"timeGetTime", b"Sleep"} & export_names(ntdll)
            assert b"MessageBoxA" in export_names(emu.load_module("user32.dll"))
            # kernelbase has no export list here, so kernelbase exports the handlers
            assert {b"VirtualAlloc", b"MessageBoxA"} <= export_names(emu.load_module("kernelbase.dll"))
        # without any export data, we split the handlers between ntdll and kernel32
        with tempfile.TemporaryDirectory() as tmpdir:
            emu = emulator(exports_dir=tmpdir)
        kernel32, ntdll = emu.load_module("kernel32.dll"), emu.load_module("ntdll.dll")
        assert {b"VirtualAlloc", b"Sleep", b"MessageBoxA", b"lstrlenA"} <= export_names(kernel32)
        assert {b"NtClose", b"RtlAllocateHeap", b"memcpy"} <= export_names(ntdll)
        assert b"NtClose" not in export_names(kernel32)

    def test_export_list_file_names(self):
        # the export list of a DLL is <name without extension>.json for any module name
        with tempfile.TemporaryDirectory() as tmpdir:
            for stem, name in (("libwinpthread-1", "pthread_create"), ("pthread.dll", "unreachable")):
                with open(os.path.join(tmpdir, stem + ".json"), "w", encoding="ascii") as f:
                    json.dump({name: None}, f)
            emu = emulator(exports_dir=tmpdir)
            assert "pthread_create" in emu.load_module("LIBWINPTHREAD-1.DLL").exports
            assert "unreachable" not in emu.load_module("pthread.dll").exports

    def test_shipped_export_lists_are_reachable(self):
        directory = emulator()._export_db_dir  # pylint:disable=protected-access
        if not os.path.isdir(directory):
            self.skipTest("no export lists installed")
        extensions = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl")
        for file_name in os.listdir(directory):
            stem, ext = os.path.splitext(file_name)
            assert ext == ".json", file_name
            # The stem is a lower-case module name without its extension. We redirect API sets, so they have no list.
            for suffix in (".ordinals", ".ordinal_args"):
                stem = stem.removesuffix(suffix)
            assert stem == stem.lower() and not stem.endswith(extensions), file_name
            assert not stem.startswith(("api-ms-", "ext-ms-")), file_name
        # the API set table is next to the export lists, and its hosts are lower-case module names with an extension
        table = os.path.join(os.path.dirname(os.path.normpath(directory)), "api_sets.json")
        if os.path.isfile(table):
            with open(table, "rb") as f:
                for api_set, host in json.load(f).items():
                    assert api_set == api_set.lower() and api_set.startswith(("api-ms-", "ext-ms-")), api_set
                    assert host is None or (host == host.lower() and "." in host), api_set

    @staticmethod
    def _importing_emulator(
        lists: dict[str, dict], dll: str = "thirdparty.dll", api_sets: dict[str, str | None] | None = None
    ):
        """
        This function returns an emulator for an image that imports `ThirdParty@@` and ordinal 7 from a DLL.
        We install the given export lists and the given API set table for the emulator.
        """
        path = sample_path({"thirdparty.dll": "imports_thirdparty.exe", IMPORTED_API_SET: "imports_api_set.exe"}[dll])
        with tempfile.TemporaryDirectory() as tmpdir:
            exports_dir = os.path.join(tmpdir, "win_exports")
            os.mkdir(exports_dir)
            for stem, names in lists.items():
                with open(os.path.join(exports_dir, stem + ".json"), "w", encoding="ascii") as f:
                    json.dump(names, f)
            if api_sets is not None:
                with open(os.path.join(tmpdir, "api_sets.json"), "w", encoding="ascii") as f:
                    json.dump(api_sets, f)
            emu = GenericUnpackerCore(path, watch_sections=set(), engine=ENGINE, exports_dir=exports_dir).emu
            for stem in lists:
                if "." not in stem:
                    emu.load_module(stem + ".dll")
        return emu

    def test_lookups_in_unknown_modules_and_of_empty_names(self):
        for lists in ({"kernel32": {"Sleep": 1}, "ntdll": {"NtClose": 1}}, {}):
            emu = self._importing_emulator(lists)
            call = lambda name, *args, emu=emu: API_HANDLERS[name].func(emu, list(args))
            kernel32, third = emu.load_module("kernel32.dll"), emu.load_module("thirdparty.dll")
            buf = emu.alloc(0x1000)
            sleep = emu.alloc_cstr("Sleep")
            emu.write(buf, struct.pack("<HHI", 5, 6, sleep) + struct.pack("<HHI", 0, 1, buf + 0x40))
            # 0x12340000 is not a module handle
            assert call("GetProcAddress", 0x12340000, sleep) == 0
            assert call("GetLastError") == 126  # ERROR_MOD_NOT_FOUND
            emu.write_ptr(buf + 0x20, 0x1111)
            assert call("LdrGetProcedureAddress", 0x12340000, buf, 0, buf + 0x20) == 0xC0000135  # DLL_NOT_FOUND
            assert emu.read_ptr(buf + 0x20) == 0
            # A DLL with or without a list exports neither an empty name nor a null name. A null name is ordinal 0.
            for module in (kernel32, third):
                slots = len(module.exports)
                assert call("GetProcAddress", module.base, emu.alloc_cstr("")) == 0
                assert call("GetLastError") == 127  # ERROR_PROC_NOT_FOUND
                assert call("GetProcAddress", module.base, 0) == 0
                assert call("LdrGetProcedureAddress", module.base, buf + 8, 0, buf + 0x20) == 0xC0000139
                assert call("LdrGetProcedureAddress", module.base, 0, 0, buf + 0x20) == 0xC0000138
                assert len(module.exports) == slots
            assert not emu.unlisted_exports

    def test_com_api_sets_are_combase(self):
        emu = self._importing_emulator({"combase": {"RoInitialize": 1}, "kernel32": {"Sleep": 1}})
        combase, kernel32 = emu.modules["combase.dll"], emu.modules["kernel32.dll"]
        assert emu.load_module("api-ms-win-core-winrt-l1-1-0.dll") is combase
        assert emu.load_module("API-MS-Win-Core-Com-L1-1-0") is combase
        # the comm API set covers serial ports, so its host is kernel32
        assert emu.load_module("api-ms-win-core-comm-l1-1-0.dll") is kernel32
        call = lambda name, *args: API_HANDLERS[name].func(emu, list(args))
        handle = call("LoadLibraryA", emu.alloc_cstr("api-ms-win-core-winrt-string-l1-1-0.dll"))
        assert call("GetProcAddress", handle, emu.alloc_cstr("RoInitialize")) == combase.exports["RoInitialize"]

    def test_api_set_hosts(self):
        api_sets = {
            "api-ms-win-core-synch-l1-1-0": "kernelbase.dll",
            "api-ms-win-core-apiquery-l1-1-0": "ntdll.dll",
            "api-ms-win-core-apiquery-l2-1-0": "kernelbase.dll",
            "api-ms-win-security-lsalookup-l1-1-0": "Sechost.dll",
            "ext-ms-win-nobody-l1-1-0": None,
        }
        lists = {"kernel32": {"Sleep": 1}, "kernelbase": {"SleepEx": 2}, "ntdll": {"NtClose": 1}}
        imported = IMPORTED_API_SET
        emu = self._importing_emulator(lists, imported, api_sets)
        kernel32, kernelbase = emu.modules["kernel32.dll"], emu.modules["kernelbase.dll"]
        # An API set loads as its host. The layer number selects the host, and we ignore what follows the layer number.
        assert emu.load_module("API-MS-Win-Core-Synch-L1-1-0") is kernelbase
        assert emu.load_module("api-ms-win-core-apiquery-l1-1-1.dll") is emu.modules["ntdll.dll"]
        assert emu.load_module("api-ms-win-core-apiquery-l2-1-0.dll") is kernelbase
        assert emu.load_module("api-ms-win-security-lsalookup-l1-1-0.dll").name == "sechost.dll"
        # we use the built-in rules for the API sets that the table gives no host
        assert emu.load_module("ext-ms-win-nobody-l1-1-0.dll") is kernel32
        assert emu.load_module("api-ms-win-crt-heap-l1-1-0.dll").name == "ucrtbase.dll"
        # neither export list has the imported name, so the host exports it
        assert emu.read_ptr(IMAGE_BASE + 0x2080) == kernelbase.exports["ThirdParty@@"]
        assert kernelbase.unnamed_ordinal(emu.read_ptr(IMAGE_BASE + 0x2084)) == 7
        assert emu.unlisted_exports == [("kernelbase.dll", "ThirdParty@@", True), ("kernelbase.dll", "#7", True)]
        # only the list of kernel32 has the name, so kernel32 exports it and we record the gap in the list of the host
        emu = self._importing_emulator(lists | {"kernel32": {"ThirdParty@@": 2}}, imported, api_sets)
        kernel32, kernelbase = emu.modules["kernel32.dll"], emu.modules["kernelbase.dll"]
        assert emu.read_ptr(IMAGE_BASE + 0x2080) == kernel32.exports["ThirdParty@@"]
        assert "ThirdParty@@" not in kernelbase.exports
        assert ("kernelbase.dll", "ThirdParty@@", True) in emu.unlisted_exports
        # the export list of the host has the name
        emu = self._importing_emulator(lists | {"kernelbase": {"ThirdParty@@": 2}}, imported, api_sets)
        assert emu.read_ptr(IMAGE_BASE + 0x2080) == emu.modules["kernelbase.dll"].exports["ThirdParty@@"]
        assert emu.unlisted_exports == [("kernelbase.dll", "#7", True)]
        # without a table, the API set loads as kernel32
        emu = self._importing_emulator(lists, imported)
        assert emu.read_ptr(IMAGE_BASE + 0x2080) == emu.modules["kernel32.dll"].exports["ThirdParty@@"]

    def test_static_imports_are_exported(self):
        # a third-party DLL without an export list exports the names in the import directory of the image
        emu = self._importing_emulator({})
        module = emu.load_module("thirdparty.dll")
        names = {sym.name for sym in pefile.PE(data=module.image).DIRECTORY_ENTRY_EXPORT.symbols}
        assert b"ThirdParty@@" in names
        assert emu.read_ptr(IMAGE_BASE + 0x2080) == module.exports["ThirdParty@@"]
        assert not emu.unlisted_exports

    def test_static_imports_missing_from_an_export_list(self):
        # the export list lacks the import, so we give the import a slot and record the gap
        emu = self._importing_emulator({"thirdparty": {"Listed": 1}})
        module = emu.modules["thirdparty.dll"]
        assert emu.read_ptr(IMAGE_BASE + 0x2080) == module.exports["ThirdParty@@"]
        assert emu.api_slots[emu.read_ptr(IMAGE_BASE + 0x2084)] == (module, "ordinal_7")
        assert emu.unlisted_exports == [("thirdparty.dll", "ThirdParty@@", True), ("thirdparty.dll", "#7", True)]

    def test_ordinals_without_an_ordinal_list(self):
        call = lambda emu, name, *args: API_HANDLERS[name].func(emu, list(args))
        names = dict.fromkeys(("A", "B", "C", "D", "E", "F", "G", "H"), 1)
        # With names only, the 7th name is not ordinal 7. The import gets a slot of its own and stays an ordinal import.
        emu = self._importing_emulator({"thirdparty": names})
        module = emu.modules["thirdparty.dll"]
        slot = emu.read_ptr(IMAGE_BASE + 0x2084)
        assert emu.api_slots[slot] == (module, "ordinal_7") and module.unnamed_ordinal(slot) == 7
        assert slot not in [module.exports[name] for name in names]
        assert call(emu, "GetProcAddress", module.base, 7) == slot
        assert call(emu, "GetProcAddress", module.base, 3) == 0
        assert emu.unlisted_exports == [
            ("thirdparty.dll", "ThirdParty@@", True),
            ("thirdparty.dll", "#7", True),
            ("thirdparty.dll", "#3", False),
        ]
        # Without a list, the imported name is not ordinal 1 either. We know nothing about the DLL and record nothing.
        emu = self._importing_emulator({})
        module = emu.load_module("thirdparty.dll")
        assert module.unnamed_ordinal(emu.read_ptr(IMAGE_BASE + 0x2084)) == 7
        by_ordinal = call(emu, "GetProcAddress", module.base, 1)
        assert by_ordinal and by_ordinal != module.exports["ThirdParty@@"] and not emu.unlisted_exports
        # With an ordinal list, the DLL exports the listed ordinals. An unnamed ordinal can have an argument count.
        lists = {"thirdparty.ordinals": {"7": None, "9": "B", "11": None}, "thirdparty.ordinal_args": {"7": 3}}
        for with_names in (True, False):
            emu = self._importing_emulator(lists | ({"thirdparty": names} if with_names else {}))
            module = emu.load_module("thirdparty.dll")
            slot = emu.read_ptr(IMAGE_BASE + 0x2084)
            assert slot == module.exports["ordinal_7"] and module.unnamed_ordinal(slot) == 7
            assert emu.api_nargs(module, "ordinal_7") == 3 and emu.api_nargs(module, "ordinal_11") is None
            assert call(emu, "GetProcAddress", module.base, 9) == module.exports["B"]
            assert call(emu, "GetProcAddress", module.base, 1) == 0
            assert ("thirdparty.dll", "#1", False) in emu.unlisted_exports
            assert ("thirdparty.dll", "#7", True) not in emu.unlisted_exports

    def test_lookups_of_unlisted_exports_fail(self):
        lists = {"kernel32": {"Sleep": 1, "GetProcAddress": 2}, "ntdll": {"NtClose": 1}}
        for is_listed in (True, False):
            emu = self._importing_emulator(lists if is_listed else {})
            call = lambda name, *args, emu=emu: API_HANDLERS[name].func(emu, list(args))
            kernel32, third = emu.load_module("kernel32.dll"), emu.load_module("thirdparty.dll")
            buf = emu.alloc(0x1000)
            name = emu.alloc_cstr("wine_get_version")
            emu.write(buf, struct.pack("<HHI", 16, 17, name))
            assert call("GetProcAddress", kernel32.base, emu.alloc_cstr("Sleep")) == kernel32.exports["Sleep"]
            assert call("SetLastError", 0) is not None
            found = call("GetProcAddress", kernel32.base, name)
            by_ordinal = call("GetProcAddress", kernel32.base, 0x4321)
            native = call("LdrGetProcedureAddress", kernel32.base, buf, 0, buf + 0x10)
            native_ordinal = call("LdrGetProcedureAddress", kernel32.base, 0, 0x4322, buf + 0x14)
            if is_listed:
                # a DLL with an export list does not have other names or ordinals
                assert (found, by_ordinal) == (0, 0)
                assert call("GetLastError") == 127  # ERROR_PROC_NOT_FOUND
                assert (native, native_ordinal) == (0xC0000139, 0xC0000138)
                assert struct.unpack("<II", emu.read(buf + 0x10, 8)) == (0, 0)
                assert emu.unlisted_exports == [
                    ("kernel32.dll", "wine_get_version", False),
                    ("kernel32.dll", "#17185", False),
                    ("kernel32.dll", "#17186", False),
                ]
                assert "wine_get_version" not in kernel32.exports
            else:
                # without export data, every name exists
                assert found == kernel32.exports["wine_get_version"] == emu.read_ptr(buf + 0x10)
                assert by_ordinal and (native, native_ordinal) == (0, 0)
            # a DLL without an export list has every export that a program asks for
            assert call("GetProcAddress", third.base, name) == third.exports["wine_get_version"]
            assert all(entry.dll == "kernel32.dll" for entry in emu.unlisted_exports)

    def test_system_call_stubs_follow_their_numbers(self):
        # Like in ntdll, the Zw stubs sorted by address are in the order of their system call numbers. The name table
        # stays sorted by name.
        for is_64bit in (False, True):
            emu = emulator(is_64bit=is_64bit)
            ntdll = emu.load_module("ntdll.dll")
            table = WIN7_X64_SYSCALLS if is_64bit else WIN7_X86_SYSCALLS
            assert len(table) == 401
            numbers = {name: number for number, name in table.items()}
            stubs = sorted(
                (addr, numbers["Nt" + name[2:]])
                for name, addr in ntdll.exports.items()
                if name.startswith("Zw") and "Nt" + name[2:] in numbers
            )
            assert len(stubs) >= 10
            assert [number for _, number in stubs] == sorted(number for _, number in stubs)
            offset = 4 if is_64bit else 1
            for addr, number in stubs:
                assert emu.read_u32(addr + offset) == number
            # we can still find every export by name through the export directory
            for name in ("ZwClose", "NtQueryInformationProcess", "ZwQueryInformationProcess"):
                assert emu.resolve_export(ntdll, name) == ntdll.exports[name]
        assert (table[0x90], table[0x49]) == ("NtCreateDebugObject", "NtApphelpCacheControl")


class TestBrokenImages(unittest.TestCase):
    def test_tls_directory_outside_the_image(self):
        # IMAGE_TLS_DIRECTORY32 at +0x100: raw data start and end, index, callbacks, zero fill, characteristics
        for what in ("raw data", "index", "callback list"):
            emu = emulator(f"tls_bad_{what.replace(' ', '_')}.exe")
            emu.start()
            stop = emu.run(max_blocks=1000)
            # the emulator raises no Python exception and stops with an error that names the TLS directory
            assert stop.reason is StopReason.ERROR
            assert "TLS directory" in stop.detail and what in stop.detail

    def test_tls_directory_inside_the_image(self):
        emu = emulator("tls_inside_image.exe")
        emu.start()
        assert emu.run(max_blocks=1000).reason is StopReason.RETURNED


class TestExceptions(unittest.TestCase):
    def _single_step(self, name: str, stepped_size: int):
        # a spin loop that makes the rest run natively; pushfd; or dword [esp], 0x100; popfd; the stepped instruction;
        # nop; ret. The vectored handler at +0x80 stores the exception code and address and continues.
        cell = IMAGE_BASE + CODE_RVA + 0x100
        emu = emulator(name)
        emu.exceptions.vectored.append(IMAGE_BASE + CODE_RVA + 0x80)
        emu.start()
        stop = emu.run(max_blocks=100000)
        assert stop.reason is StopReason.RETURNED
        assert emu.exceptions.count == 1
        assert emu.read_u32(cell) == 0x80000004
        # the CPU takes the trap after the instruction that follows popfd
        assert emu.read_u32(cell + 4) == IMAGE_BASE + CODE_RVA + 17 + stepped_size

    def test_write_to_read_only_page(self):
        # mov dword [eax], 0x11223344; ret
        emu = emulator()
        code = emu.alloc(0x1000, perms=7)
        data = emu.alloc(0x1000)
        emu.write(code, bytes.fromhex("c7 00 44 33 22 11 c3"))
        emu.write(data, b"read-only")
        emu.protect(data, 0x1000, 1)
        emu.call_guest(code, (), lambda _: None)
        emu.set_reg("eax", data)
        stop = emu.run(max_blocks=64)
        assert stop.reason is StopReason.ERROR
        assert stop.detail == f"unhandled exception 0xc0000005 at {code:#x}", stop
        # the write did not happen, and the engine did not change the bytes when the engine undid the block
        assert emu.read(data, 9) == b"read-only"

    def test_hlt_faults_at_the_instruction(self):
        # nop; hlt; ret
        emu = emulator("hlt.exe")
        emu.start()
        stop = emu.run(max_blocks=1000)
        assert stop.reason is StopReason.ERROR
        assert stop.detail == f"unhandled exception 0xc0000096 at {IMAGE_BASE + CODE_RVA + 1:#x}", stop

    def test_unhandled_exception_filter(self):
        # entry: push 0x1234; call [UnhandledExceptionFilter]; ret
        slot = IMAGE_BASE + CODE_RVA + 0x100
        # top-level filter at +0x80: mov [cell], arg; mov eax, -1 (EXCEPTION_CONTINUE_EXECUTION); ret 4
        cell = slot + 4
        for top_level, expected in ((0, 1), (IMAGE_BASE + CODE_RVA + 0x80, 0xFFFFFFFF)):
            emu = emulator("unhandled_exception_filter.exe")
            api = emu.resolve_export(emu.load_module("kernel32.dll"), "UnhandledExceptionFilter")
            assert api is not None
            emu.write_u32(slot, api)
            emu.exceptions.unhandled_filter = top_level
            emu.start()
            assert emu.run(max_blocks=10000).reason is StopReason.RETURNED
            # we return EXCEPTION_EXECUTE_HANDLER without a top-level filter and the result of the filter otherwise
            assert emu.reg("eax") == expected
            assert emu.read_u32(cell) == (0x1234 if top_level else 0)

    def test_x86_seh_handler_leaves_through_nested_frame(self):
        # The handler never returns. As with ExecuteHandler2 of ntdll, fs:[0] points at a frame whose next link is
        # the frame of the faulting function, and the handler unlinks the frame of the faulting function itself.
        # main: push an SEH frame, fault, int3; handler: mov eax, fs:[0]; mov esp, [eax]; jmp resume;
        # resume: pop fs:[0]; add esp, 4; mov eax, 7; ret
        emu = emulator("seh_nested_frame.exe")
        emu.start()
        chain = emu.read_u32(emu.teb)
        stop = emu.run(max_blocks=100000)
        assert stop.reason is StopReason.RETURNED, stop
        assert emu.reg("eax") == 7
        assert emu.read_u32(emu.teb) == chain

    def test_trap_flag_single_step(self):
        self._single_step("trap_flag_nop.exe", 1)

    def test_trap_flag_single_step_over_cpuid(self):
        # protectors time the trap against cpuid, which the native engine does not execute itself
        self._single_step("trap_flag_cpuid.exe", 2)

    def test_x86_rtl_unwind(self):
        base = IMAGE_BASE + CODE_RVA
        # main: push frames A and B; RtlUnwind(frame A, after, NULL, 0x55); after: cell[2] = eax; cell[1] = fs:[0];
        # cell[4] = frame A; pop frame A; ret. Handler B records the ExceptionFlags in cell[0] and counts its calls in
        # cell[3].
        cell, slot = base + 0x300, base + 0x2F0
        emu = emulator("rtl_unwind.exe")
        unwind = emu.resolve_export(emu.load_module("ntdll.dll"), "RtlUnwind")
        assert unwind is not None
        emu.write_ptr(slot, unwind)
        emu.start()
        stop = emu.run(max_blocks=100000)
        assert stop.reason is StopReason.RETURNED
        assert emu.read_u32(cell) & 2  # EXCEPTION_UNWINDING
        assert emu.read_u32(cell + 12) == 1  # RtlUnwind only calls the handler of the frame above the target
        assert emu.read_u32(cell + 8) == 0x55
        # the chain now starts at the target frame
        assert emu.read_u32(cell + 4) == emu.read_u32(cell + 16)

    def test_fault_on_small_heap_stack(self):
        # the VM of Themida runs on an 8 KB heap block, so we put the exception frame right below esp like Windows does
        # mov ebp, esp; mov esp, top; xor eax, eax; mov [eax], eax; mov esp, ebp; ret
        # vectored handler at +0x80: save CONTEXT.EFlags, skip the faulting mov, continue execution
        cell = IMAGE_BASE + CODE_RVA + 0x100
        emu = emulator("fault_on_small_stack.exe")
        block = emu.alloc(0x2000)
        emu.write(IMAGE_BASE + CODE_RVA + 3, struct.pack("<I", block + 0x1FF0))
        emu.exceptions.vectored.append(IMAGE_BASE + CODE_RVA + 0x80)
        emu.start()
        stop = emu.run(max_blocks=100000)
        assert stop.reason is StopReason.RETURNED, stop
        assert emu.exceptions.count == 1
        # IF and the reserved bit always read as set in a user-mode CONTEXT
        assert emu.read_u32(cell) & 0x202 == 0x202

    def test_x64_try_except(self):
        # main calls a function that faults inside a __try whose filter returns EXCEPTION_EXECUTE_HANDLER. The __except
        # block stores the exception code and rbx. The exception directory holds both functions.
        rva = CODE_RVA
        emu = emulator("try_except.exe", is_64bit=True)
        handler = emu.resolve_export(emu.load_module("ntdll.dll"), "__C_specific_handler")
        assert handler is not None
        base = IMAGE_BASE_64 + rva
        emu.write_ptr(base + 0x100, handler)
        emu.start()
        stop = emu.run(max_blocks=100000)
        assert stop.reason is StopReason.RETURNED
        assert emu.read_u32(base + 0x108) == 0xC0000005
        assert emu.read_ptr(base + 0x110) == 0x7777


class TestSystemCallStubs(unittest.TestCase):
    def test_x86_stub_called_past_its_first_instruction(self):
        # entry: mov eax, [ZwClose + 1]; push HANDLE; call rest; ret
        # rest:  mov edx, 0x7ffe0300; call [edx]; ret 4, which is a copy of the stub without its first instruction
        emu = emulator("syscall_stub_tail.exe")
        ntdll = emu.load_module("ntdll.dll")
        close, query = ntdll.resolve("ZwClose"), ntdll.resolve("NtQueryInformationProcess")
        assert close is not None and query is not None
        stub, other = emu.read(close, 16), emu.read(query, 16)
        # mov eax, number; mov edx, 0x7ffe0300; call [edx]; ret 4
        assert stub[0] == 0xB8 and stub[5:15] == bytes.fromhex("ba0003fe7f ff12 c20400")
        assert other[0] == 0xB8 and other[1:5] != stub[1:5] and other[5:12] == stub[5:12]

        emu.write(IMAGE_BASE + CODE_RVA + 1, struct.pack("<I", close + 1))
        emu.start()
        stop = emu.run(timeout=20)
        assert stop.reason is StopReason.RETURNED
        assert ("NtClose", (HANDLE,)) in [(name, args) for name, _, args in emu.api_trace]


if __name__ == "__main__":
    unittest.main()
