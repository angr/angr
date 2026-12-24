#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.procedures.linux_kernel"  # pylint:disable=redefined-builtin

import inspect
import os
import unittest

import archinfo

import angr
from angr.procedures.definitions import SIM_LIBRARIES, SimSyscallLibrary
from angr.sim_type import SimStruct, SimTypeFunction, SimTypePointer
from tests.common import bin_location


class TestLinuxSyscallPrototypes(unittest.TestCase):
    """
    The Linux syscall definitions declare what their numbering names. A syscall with no
    declaration gets its prototype from whichever userspace library exports the same name:
    i386 number 126 used to arrive with libc's ``int sigprocmask(int, int *, int *)`` rather
    than the kernel's ``long sys_sigprocmask(int, old_sigset_t *, old_sigset_t *)``.
    """

    def _linux_syscall_library(self) -> SimSyscallLibrary:
        lib = SIM_LIBRARIES["linux"][0]
        assert isinstance(lib, SimSyscallLibrary)
        return lib

    @staticmethod
    def _pointee_struct(proto: SimTypeFunction, index: int) -> SimStruct:
        arg = proto.args[index]
        assert isinstance(arg, SimTypePointer) and isinstance(arg.pts_to, SimStruct), arg
        return arg.pts_to

    def test_every_numbered_abi_has_prototypes(self):
        lib = self._linux_syscall_library()
        numbered = set(lib.syscall_number_mapping)
        assert numbered, "the linux definitions declare no syscall numbering"
        assert numbered <= set(lib.syscall_prototypes), sorted(numbered - set(lib.syscall_prototypes))
        for abi in sorted(numbered):
            # aarch64 had a numbering of 259 syscalls and no prototype table at all.
            assert lib.has_prototype(abi, "read"), abi

    def test_no_declaration_is_a_placeholder(self):
        lib = self._linux_syscall_library()
        placeholders = sorted(
            (abi, name)
            for abi, protos in lib.syscall_prototypes.items()
            for name, proto in protos.items()
            if proto is None
        )
        assert placeholders == [], placeholders

    def test_i386_sigprocmask_is_the_kernel_prototype(self):
        lib = self._linux_syscall_library()
        proto = lib.get_prototype("i386", "sigprocmask", arch=archinfo.arch_from_id("x86"))
        assert proto is not None
        assert len(proto.args) == 3
        assert proto.c_repr("sigprocmask") == "long (sigprocmask)(int, unsigned long *, unsigned long *)"

    def test_the_signal_return_entry_points_are_declared(self):
        lib = self._linux_syscall_library()
        # The architectures' own entry points, which include/linux/syscalls.h does not
        # declare and the amd64 list the base table comes from therefore does not either.
        for name in ("sigreturn", "rt_sigreturn"):
            proto = lib.get_prototype("i386", name)
            assert proto is not None, name
            assert len(proto.args) == 0, name

    def test_a_name_that_is_not_its_entry_point_takes_the_entry_point_s_declaration(self):
        lib = self._linux_syscall_library()
        # i386 59 "oldolduname" dispatches sys_olduname; on the generic ABI 80
        # "fstat" dispatches sys_newfstat and 71 "sendfile" sys_sendfile64.
        for abi, name, entry in (
            ("i386", "oldolduname", "olduname"),
            ("aarch64", "fstat", "newfstat"),
            ("aarch64", "sendfile", "sendfile64"),
        ):
            got = lib.get_prototype(abi, name)
            want = lib.get_prototype("amd64", entry) or lib.get_prototype("i386", entry)
            assert got is not None and want is not None, (abi, name, entry)
            assert got.c_repr(name) == want.c_repr(name), (abi, name, entry)

    def test_a_struct_angr_defines_with_the_kernel_layout_keeps_its_members(self):
        lib = self._linux_syscall_library()
        # The declarations were generated with no struct definitions in scope, so each
        # struct they name was empty, and a decompiled sched_setscheduler call printed
        # `typedef struct sched_param { }` where angr's own sched_param has the kernel's
        # one int member.
        for abi in ("aarch64", "amd64", "i386"):
            proto = lib.get_prototype(abi, "sched_setscheduler")
            assert proto is not None, abi
            assert list(self._pointee_struct(proto, 2).fields) == ["sched_priority"], abi
            proto = lib.get_prototype(abi, "prlimit64")
            assert proto is not None, abi
            assert list(self._pointee_struct(proto, 2).fields) == ["rlim_cur", "rlim_max"], abi

    def test_a_struct_angr_does_not_define_has_the_kernel_layout(self):
        lib = self._linux_syscall_library()
        # These syscalls had no declaration on aarch64 or as oldolduname on i386, and their
        # first one named an empty struct, so a decompiled sigaltstack wrapper's read of
        # ss_flags printed as *(int *)&a0[8], an index into a struct of no size.
        for abi, arch, flags, size in (
            ("aarch64", archinfo.ArchAArch64(), 8, 16),
            ("i386", archinfo.ArchX86(), 4, 8),
            ("mips-n64", archinfo.ArchMIPS64(), 16, 8),
        ):
            proto = lib.get_prototype(abi, "sigaltstack", arch=arch)
            assert proto is not None, abi
            offsets = self._pointee_struct(proto, 0).offsets
            assert (offsets["ss_sp"], offsets["ss_flags"], offsets["ss_size"]) == (0, flags, size), abi
        for abi, arch, expected in (
            ("aarch64", archinfo.ArchAArch64(), (8, 80, 88, 104)),
            ("i386", archinfo.ArchX86(), (4, 40, 44, 52)),
        ):
            proto = lib.get_prototype(abi, "sysinfo", arch=arch)
            assert proto is not None, abi
            offsets = self._pointee_struct(proto, 0).offsets
            assert (offsets["loads"], offsets["procs"], offsets["totalhigh"], offsets["mem_unit"]) == expected, abi
        proto = lib.get_prototype("i386", "oldolduname", arch=archinfo.ArchX86())
        assert proto is not None
        uts = self._pointee_struct(proto, 0)
        assert (uts.name, uts.offsets["machine"], uts.size) == ("oldold_utsname", 36, 45 * 8)

    def test_a_robust_futex_list_head_has_the_kernel_layout(self):
        lib = self._linux_syscall_library()
        for abi, arch, word in (
            ("aarch64", archinfo.ArchAArch64(), 8),
            ("amd64", archinfo.ArchAMD64(), 8),
            ("i386", archinfo.ArchX86(), 4),
        ):
            set_proto = lib.get_prototype(abi, "set_robust_list", arch=arch)
            get_proto = lib.get_prototype(abi, "get_robust_list", arch=arch)
            assert set_proto is not None and get_proto is not None, abi
            head = self._pointee_struct(set_proto, 0)
            head_ptr = get_proto.args[1]
            assert isinstance(head_ptr, SimTypePointer), abi
            assert isinstance(head_ptr.pts_to, SimTypePointer) and head_ptr.pts_to.pts_to == head, abi
            offsets = head.offsets
            assert (head.name, head.size) == ("robust_list_head", 3 * word * 8), abi
            assert (offsets["list"], offsets["futex_offset"], offsets["list_op_pending"]) == (0, word, 2 * word), abi
            # each link of the list points to the next one
            link = head.fields["list"]
            assert isinstance(link, SimStruct) and list(link.fields) == ["next"], abi
            next_link = link.fields["next"]
            assert isinstance(next_link, SimTypePointer) and next_link.pts_to == link, abi
            pending = head.fields["list_op_pending"]
            assert isinstance(pending, SimTypePointer) and pending.pts_to == link, abi

    def test_a_siginfo_has_the_kernel_layout(self):
        lib = self._linux_syscall_library()
        # The four syscalls that take a struct siginfo named an empty struct, so the store of
        # si_signo in sigqueue of the x86-64 libc.so.6 in the ioctl tests printed as
        # `v0 = (siginfo)a1;`. It is 128 bytes on every ABI, and the union after si_code is
        # word-aligned; mips swaps si_errno and si_code.
        for abi, arch, errno, code, sifields in (
            ("amd64", archinfo.ArchAMD64(), 4, 8, 16),
            ("aarch64", archinfo.ArchAArch64(), 4, 8, 16),
            ("i386", archinfo.ArchX86(), 4, 8, 12),
            ("arm", archinfo.ArchARMEL(), 4, 8, 12),
            ("mips-n64", archinfo.ArchMIPS64(), 8, 4, 16),
            ("mips-o32", archinfo.ArchMIPS32(), 8, 4, 12),
        ):
            for name, index in (
                ("rt_sigqueueinfo", 2),
                ("rt_tgsigqueueinfo", 3),
                ("rt_sigtimedwait", 1),
                ("waitid", 2),
            ):
                proto = lib.get_prototype(abi, name, arch=arch)
                assert proto is not None, (abi, name)
                siginfo = self._pointee_struct(proto, index)
                offsets = siginfo.offsets
                assert (siginfo.name, siginfo.size) == ("siginfo", 128 * 8), (abi, name)
                assert (offsets["si_signo"], offsets["si_errno"], offsets["si_code"]) == (0, errno, code), (abi, name)
                assert offsets["_sifields"] == sifields, (abi, name)

    def test_fcntl_s_argument_is_a_word(self):
        lib = self._linux_syscall_library()
        # fcntl's arg is often a pointer, such as F_SETLK's struct flock *. Declared int, an
        # aarch64 caller passing one printed it truncated, as (unsigned int)&v3.
        for abi, arch in (("aarch64", archinfo.ArchAArch64()), ("amd64", archinfo.ArchAMD64())):
            proto = lib.get_prototype(abi, "fcntl", arch=arch)
            assert proto is not None, abi
            assert proto.args[2].size == arch.bits, abi

    def test_ioctl_s_argument_is_a_word(self):
        lib = self._linux_syscall_library()
        # ioctl's arg is a pointer for most requests, such as TCGETS's struct termios *.
        # Declared int, a caller passing one printed it truncated, as (unsigned int)&v0.
        for abi, arch in (("aarch64", archinfo.ArchAArch64()), ("amd64", archinfo.ArchAMD64())):
            proto = lib.get_prototype(abi, "ioctl", arch=arch)
            assert proto is not None, abi
            assert proto.args[2].size == arch.bits, abi

    def test_aarch64_fstat_fills_the_kernel_s_struct_stat(self):
        lib = self._linux_syscall_library()
        # aarch64 fstat used to take libc's declaration, with angr's stat: glibc's generic
        # listing, which starts with st_mode, so a decompiled fstat caller's read of offset
        # 16 printed as st_dev. The kernel's struct stat is asm-generic's.
        arch = archinfo.ArchAArch64()
        for name, index in (("fstat", 1), ("newfstatat", 2)):
            proto = lib.get_prototype("aarch64", name, arch=arch)
            assert proto is not None, name
            stat = self._pointee_struct(proto, index)
            assert stat.name == "stat", name
            offsets = stat.offsets
            assert (offsets["st_dev"], offsets["st_ino"], offsets["st_mode"], offsets["st_nlink"]) == (0, 8, 16, 20)
            assert (offsets["st_size"], offsets["st_blocks"], offsets["st_atime"], offsets["st_ctime"]) == (
                48,
                64,
                72,
                104,
            )
            assert stat.size == 128 * 8, name

    def test_aarch64_rt_sigaction_reads_the_kernel_s_struct_sigaction(self):
        lib = self._linux_syscall_library()
        # With the empty struct sigaction, a caller that zeroes one on the stack
        # printed `v3 = (sigaction)0;`, a cast to a struct.
        proto = lib.get_prototype("aarch64", "rt_sigaction", arch=archinfo.ArchAArch64())
        assert proto is not None
        for index in (1, 2):
            sigaction = self._pointee_struct(proto, index)
            assert sigaction.name == "sigaction"
            offsets = sigaction.offsets
            assert (offsets["sa_handler"], offsets["sa_flags"], offsets["sa_restorer"], offsets["sa_mask"]) == (
                0,
                8,
                16,
                24,
            )
            assert sigaction.size == 32 * 8

    def test_a_kernel_sigset_t_is_eight_bytes(self):
        lib = self._linux_syscall_library()
        # The kernel's sigset_t holds 64 signals: one unsigned long on a 64-bit ABI, two on a
        # 32-bit one. Declared as a four-byte int, a set its caller wrote with one 64-bit store
        # printed as `int v2[2];` and `*(uint64_t *)v2 = 32; rt_sigprocmask(1, v2, NULL, 8);`.
        for abi, arch in (
            ("aarch64", archinfo.ArchAArch64()),
            ("amd64", archinfo.ArchAMD64()),
            ("i386", archinfo.ArchX86()),
        ):
            proto = lib.get_prototype(abi, "rt_sigprocmask", arch=arch)
            assert proto is not None, abi
            for index in (1, 2):
                arg = proto.args[index]
                assert isinstance(arg, SimTypePointer) and arg.pts_to.size == 64, (abi, index)

    def test_every_declaration_can_call_its_procedure(self):
        lib = self._linux_syscall_library()
        # SimProcedure.execute builds one argument per declared parameter and calls
        # run(*args), so a declaration whose arity run() cannot be called with raises
        # TypeError on every call to that syscall. One arch does for every ABI: these
        # definitions hold one procedure per name, and neither its signature nor the
        # number of declared parameters depends on the arch.
        arch = archinfo.arch_from_id("amd64")
        uncallable = []
        for abi in sorted(lib.syscall_number_mapping):
            for number, name in sorted(lib.syscall_number_mapping[abi].items()):
                procedure = lib.get(number, arch, [abi])
                prototype = procedure.prototype
                if prototype is None:
                    continue
                assert isinstance(prototype, SimTypeFunction), (abi, number, name)
                signature = inspect.signature(procedure.run)
                if any(p.kind is p.VAR_POSITIONAL for p in signature.parameters.values()):
                    continue  # run(*args) takes any arity
                try:
                    signature.bind(*[None] * len(prototype.args))
                except TypeError:
                    uncallable.append((abi, number, name, len(prototype.args), str(signature)))
        assert not uncallable, uncallable

    @staticmethod
    def _aarch64_libc_function(name: str):
        return TestLinuxSyscallPrototypes._libc_function(("aarch64", "libc.so.6"), name)

    @staticmethod
    def _libc_function(path: tuple[str, ...], name: str):
        proj = angr.Project(os.path.join(bin_location, "tests", *path), auto_load_libs=False)
        symbol = proj.loader.main_object.get_symbol(name)
        assert symbol is not None, name
        cfg = proj.analyses.CFGFast(
            normalize=True,
            data_references=False,
            function_starts=[symbol.rebased_addr],
            regions=[(symbol.rebased_addr, symbol.rebased_addr + symbol.size)],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
            force_complete_scan=False,
        )
        proj.analyses.CompleteCallingConventions(recover_variables=True, cfg=cfg.model)
        return proj, cfg, cfg.functions[symbol.rebased_addr]

    def test_an_aarch64_syscall_result_has_no_bits_of_the_register_s_old_value(self):
        # open() calls openat with AT_FDCWD (-100) in x0. openat returns an fd_t, a 32-bit int,
        # and the kernel writes all of x0; while the svc was not known to write x0, the 64-bit
        # copy of the result took its upper half from the -100:
        # `v32 = (unsigned long long)openat(0xffffff9c, a0, v22, v31) | 0xffffffff00000000;`
        proj, cfg, func = self._aarch64_libc_function("open")
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "openat(" in text, text
        assert "0xffffffff00000000" not in text, text

    def test_at_fdcwd_passed_as_an_fd_prints_as_an_int(self):
        # openat takes dfd as an fd_t, a 32-bit type with no sign of its own. A file descriptor is
        # an int, so open()'s AT_FDCWD prints as -0x64, as it did under libc's int declaration,
        # not as 0xffffff9c.
        proj, cfg, func = self._aarch64_libc_function("open")
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "openat(-0x64, " in text, text

    def test_a_siginfo_filled_on_the_stack_prints_its_members(self):
        # sigqueue fills a siginfo on its stack and passes it to rt_sigqueueinfo. While the
        # syscall named an empty struct siginfo, the store of si_signo printed as
        # `v0 = (siginfo)a1;`.
        proj, cfg, func = self._libc_function(("x86_64", "ioctl", "libc.so.6"), "sigqueue")
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "rt_sigqueueinfo(" in text, text
        assert "(siginfo)" not in text, text
        assert ".si_signo = a1;" in text, text
        assert ".si_code = " in text, text

    def test_a_pointer_passed_to_ioctl_prints_whole(self):
        # tcgetattr passes ioctl TCGETS (0x5401) the address of a struct on its stack. While
        # ioctl's arg was declared int, it printed as `ioctl(a0, 21505, (unsigned int)&v0)`.
        proj, cfg, func = self._libc_function(("x86_64", "ioctl", "libc.so.6"), "tcgetattr")
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "ioctl(a0, 21505, &v" in text, text
        assert "(unsigned int)&" not in text, text

    def test_an_aarch64_syscall_wrapper_takes_the_syscall_s_arguments(self):
        # These wrappers pass their arguments straight to the svc, and the syscalls declare
        # them int, so the only reads of x0, x1 and x2 are of their 32-bit halves w0, w1 and w2.
        for name, nargs in (("dup", 1), ("listen", 2), ("socket", 3)):
            _, _, func = self._aarch64_libc_function(name)
            assert func.prototype is not None, name
            assert len(func.prototype.args) == nargs, (name, func.prototype.c_repr(name))

    def test_an_aarch64_futex_wake_adds_no_parameters(self):
        # random() and funlockfile() each make a FUTEX_WAKE call that leaves x4 and x5
        # unset; rand() only calls random().
        proj = angr.Project(os.path.join(bin_location, "tests", "aarch64", "libc.so.6"), auto_load_libs=False)
        random = proj.loader.main_object.get_symbol("random")
        rand = proj.loader.main_object.get_symbol("rand")
        funlockfile = proj.loader.main_object.get_symbol("funlockfile")
        assert random is not None and rand is not None and funlockfile is not None
        cfg = proj.analyses.CFGFast(
            normalize=True,
            data_references=False,
            function_starts=[random.rebased_addr, rand.rebased_addr, funlockfile.rebased_addr],
            regions=[
                (random.rebased_addr, rand.rebased_addr + rand.size),
                (funlockfile.rebased_addr, funlockfile.rebased_addr + funlockfile.size),
            ],
            start_at_entry=False,
            symbols=False,
            function_prologues=False,
            force_smart_scan=False,
            force_complete_scan=False,
        )
        proj.analyses.CompleteCallingConventions(recover_variables=True, cfg=cfg.model)
        for symbol, nargs in ((random, 0), (rand, 0), (funlockfile, 1)):
            prototype = cfg.functions[symbol.rebased_addr].prototype
            assert prototype is not None, symbol.name
            assert len(prototype.args) == nargs, (symbol.name, prototype.c_repr(symbol.name))


if __name__ == "__main__":
    unittest.main()
