#!/usr/bin/env python3
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import logging
import os
import re
import time
import unittest
from functools import wraps

import archinfo
import cle
import networkx

import angr
from angr.analyses import Decompiler
from angr.analyses.calling_convention import FactCollector
from angr.analyses.calling_convention.utils import is_sane_register_variable
from angr.analyses.complete_calling_conventions import (
    DEAD_WORKER_GRACE_PERIOD,
    CallingConventionAnalysisMode,
    CompleteCallingConventionsAnalysis,
)
from angr.calling_conventions import (
    SimCC,
    SimCCCdecl,
    SimCCMicrosoftAMD64,
    SimCCMicrosoftAMD64NoStructReturn,
    SimCCMicrosoftCdecl,
    SimCCMicrosoftFastcall,
    SimCCStdcall,
    SimCCSystemVAMD64,
    SimFunctionArgument,
    SimRegArg,
    SimStackArg,
)
from angr.errors import AngrRuntimeError
from angr.sim_type import (
    SimTypeBottom,
    SimTypeDouble,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeInt128,
    SimTypeLongLong,
    SimTypePointer,
)
from angr.utils.graph import GraphUtils
from angr.utils.ssa import get_reg_offset_base
from tests.common import bin_location, load_project_with_scoped_cfg, requires_binaries_private

test_location = os.path.join(bin_location, "tests")


def cca_mode(modes: str):
    def wrapper(func):
        @wraps(func)
        def inner(*args, **kwargs):
            for mode_str in modes.split(","):
                mode = CallingConventionAnalysisMode[mode_str.upper()]
                func(*args, mode=mode, **kwargs)

        return inner

    return wrapper


def _reg_names(locs: list[SimFunctionArgument]) -> list[str]:
    names = []
    for loc in locs:
        assert isinstance(loc, SimRegArg), loc
        names.append(loc.reg_name)
    return names


def _callsite_arg_count(
    binary: tuple[str, str], func_addr: int, block_addr: int, insn_addr: int, window: int, include_plt: bool = False
) -> int:
    proj, _ = load_project_with_scoped_cfg(
        os.path.join(test_location, *binary),
        func_addr,
        window=window,
        expand_call_tree=False,
        include_plt=include_plt,
        run_ccc=False,
        project_kwargs={"auto_load_libs": False},
    )
    cca = proj.analyses.CallingConvention(
        None,
        analyze_callsites=True,
        caller_func_addr=func_addr,
        callsite_block_addr=block_addr,
        callsite_insn_addr=insn_addr,
    )
    assert cca.prototype is not None
    return len(cca.prototype.args)


# pylint: disable=missing-class-docstring
# pylint: disable=no-self-use
class TestCallingConventionAnalysis(unittest.TestCase):
    def test_schedule_parallel_calls_and_recursion(self):
        # pylint: disable=protected-access
        proj = angr.load_shellcode(b"\xc3" * 8, arch="amd64")
        for addr in range(8):
            proj.kb.functions.function(addr=addr, create=True)
        graph = proj.kb.functions.callgraph
        graph.add_edges_from([(0, 1), (0, 1), (1, 2), (2, 1), (2, 3), (3, 3), (3, 5), (5, 6)])
        before = list(graph.edges(keys=True))
        # Include an isolated function, an absent address, parallel edges, and a recursive pair.
        for selected in (None, {0, 1, 2, 3, 4, 42}):
            with self.subTest(selected=selected):
                simple = networkx.DiGraph(graph)
                if selected:
                    simple = simple.subgraph(selected)
                expected = GraphUtils.quasi_topological_sort_nodes(simple)
                analysis = proj.analyses.CompleteCallingConventions(
                    prioritize_func_addrs=selected, skip_other_funcs=bool(selected), force=True, auto_start=False
                )
                assert analysis._func_addrs == expected[::-1]
                assert list(graph.edges(keys=True)) == before

    def test_itanium_qualified_free_function_does_not_gain_this(self):
        """Machine facts must disambiguate namespace functions from members."""
        binary = os.path.join(test_location, "x86_64", "cpp_qualified_symbols.so")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        project.analyses.CompleteCallingConventions(recover_variables=True, cfg=cfg.model, analyze_callsites=True)
        free = project.kb.functions["_ZN4demo10free_valueEv"]
        assert free.prototype is not None
        assert len(free.prototype.args) == 0
        assert isinstance(free.prototype.returnty, SimTypeInt)
        member = project.kb.functions["_ZN4demo3Box3addEi"]
        assert member.prototype is not None
        assert len(member.prototype.args) == 2

    def _run_fauxware(self, arch, function_and_cc_list):
        binary_path = os.path.join(test_location, arch, "fauxware")
        fauxware = angr.Project(binary_path, auto_load_libs=False)

        cfg = fauxware.analyses.CFG()

        for func_name, expected_cc in function_and_cc_list:
            authenticate = cfg.functions[func_name]
            _ = fauxware.analyses.VariableRecoveryFast(authenticate)

            cc_analysis = fauxware.analyses.CallingConvention(authenticate, cfg=cfg.model, analyze_callsites=True)
            cc = cc_analysis.cc

            assert cc == expected_cc

    def _run_cgc(self, binary_name):
        pass
        # binary_path = os.path.join(bin_location, '..', 'binaries-private', 'cgc_qualifier_event', 'cgc', binary_name)
        # project = angr.Project(binary_path, auto_load_libs=False)
        #
        # categorization = project.analyses.FunctionCategorizationAnalysis()

        # tag_manager = categorization.function_tag_manager
        # print "INPUT:", map(hex, tag_manager.input_functions())
        # print "OUTPUT:", map(hex, tag_manager.output_functions())

    def test_fauxware_i386(self):
        self._run_fauxware("i386", [("authenticate", SimCCCdecl(archinfo.arch_from_id("i386")))])

    def test_fauxware_x86_64(self):
        amd64 = archinfo.arch_from_id("amd64")
        self._run_fauxware(
            "x86_64",
            [
                (
                    "authenticate",
                    SimCCSystemVAMD64(
                        amd64,
                    ),
                ),
            ],
        )

    @requires_binaries_private
    def test_cgc_binary1(self):
        self._run_cgc("002ba801_01")

    @requires_binaries_private
    def test_cgc_binary2(self):
        self._run_cgc("01cf6c01_01")

    #
    # Full-binary calling convention analysis
    #

    def check_arg(self, arg, expected_str):
        if isinstance(arg, SimRegArg):
            arg_str = f"r_{arg.reg_name}"
        else:
            raise TypeError(f"Unsupported argument type {type(arg)}.")
        return arg_str == expected_str

    def check_args(self, func_name, args, expected_arg_strs):
        assert len(args) == len(expected_arg_strs), (
            f"Wrong number of arguments for function {func_name}. Got {len(args)}, expect {len(expected_arg_strs)}."
        )

        for idx, (arg, expected_arg_str) in enumerate(zip(args, expected_arg_strs)):
            r = self.check_arg(arg, expected_arg_str)
            assert r, f"Incorrect argument {idx} for function {func_name}. Got {arg}, expect {expected_arg_str}."

    def _a(self, funcs, func_name):
        func = funcs[func_name]
        return func.calling_convention.arg_locs(func.prototype)

    @cca_mode("fast,variables")
    def test_x8664_dir_gcc_O0(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        proj = angr.Project(binary_path, auto_load_libs=False, load_debug_info=False)

        cfg = proj.analyses.CFG()  # fill in the default kb

        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        funcs = cfg.kb.functions

        # check args
        expected_args = {
            "c_ispunct": ["r_rdi"],
            "file_failure": ["r_rdi", "r_rsi", "r_rdx"],
            "to_uchar": ["r_rdi"],
            "dot_or_dotdot": ["r_rdi"],
            "emit_mandatory_arg_note": [],
            "emit_size_note": [],
            "emit_ancillary_info": ["r_rdi"],
            "emit_try_help": [],
            "dev_ino_push": ["r_rdi", "r_rsi"],
            "main": ["r_rdi", "r_rsi"],
            "queue_directory": ["r_rdi", "r_rsi", "r_rdx"],
        }

        for func_name, args in expected_args.items():
            self.check_args(func_name, self._a(funcs, func_name), args)

    @cca_mode("fast,variables")
    def test_armel_fauxware(self, *, mode):
        binary_path = os.path.join(test_location, "armel", "fauxware")
        proj = angr.Project(binary_path, auto_load_libs=False, load_debug_info=False)

        cfg = proj.analyses.CFG()  # fill in the default kb

        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        funcs = cfg.kb.functions

        # check args
        expected_args = {
            # main args are not used
            # "main": ["r_r0", "r_r1"],
            "accepted": [],
            "rejected": [],
            "authenticate": ["r_r0", "r_r1"],
            # or "authenticate": ["r_r0", "r_r1", "r_r2"]
            # TECHNICALLY WRONG but what are you gonna do about it
            # details: open(3) can take either 2 or 3 args. we use the 2 arg version but we have the 3 arg version
            # hardcoded in angr. the third arg is still "live" from the function start.
        }

        for func_name, args in expected_args.items():
            self.check_args(func_name, self._a(funcs, func_name), args)

    @cca_mode("fast,variables")
    def test_x8664_void(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "types", "void")
        proj = angr.Project(binary_path, auto_load_libs=False, load_debug_info=False)

        cfg = proj.analyses.CFG()

        proj.analyses.CompleteCallingConventions(
            mode=mode, recover_variables=True, cfg=cfg.model, analyze_callsites=True
        )

        funcs = cfg.kb.functions

        groundtruth = {
            "func_1": None,
            "func_2": None,
            "func_3": "rax",
            "func_4": None,
            "func_5": None,
            "func_6": "rax",
        }

        for func in funcs.values():
            if func.is_simprocedure or func.is_alignment:
                continue
            if func.calling_convention is None:
                continue
            if func.name in groundtruth:
                r = groundtruth[func.name]
                if r is None:
                    assert isinstance(func.prototype.returnty, SimTypeBottom)
                else:
                    ret_val = func.calling_convention.return_val(func.prototype.returnty)
                    assert isinstance(ret_val, SimRegArg)
                    assert ret_val.reg_name == r

    def test_x86_saved_regs(self):
        # Calling convention analysis should be able to determine calling convention of functions with registers
        # saved on the stack.
        binary_path = os.path.join(test_location, "cgc", "NRFIN_00036")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG()
        func = cfg.functions[0x80494F0]  # int2str

        proj.analyses.VariableRecoveryFast(func)
        cca = proj.analyses.CallingConvention(func)
        cc = cca.cc
        prototype = cca.prototype

        assert cc is not None, (
            "Calling convention analysis failed to determine the calling convention of function 0x80494f0."
        )
        assert isinstance(cc, SimCCCdecl)
        assert prototype is not None
        assert len(prototype.args) == 3
        arg_locs = cc.arg_locs(prototype)
        assert arg_locs[0] == SimStackArg(4, 4)
        assert arg_locs[1] == SimStackArg(8, 4)
        assert arg_locs[2] == SimStackArg(12, 4)

        func_exit = cfg.functions[0x804A1A9]  # exit

        proj.analyses.VariableRecoveryFast(func_exit)
        cca = proj.analyses.CallingConvention(func_exit)
        cc = cca.cc
        prototype = cca.prototype

        assert func_exit.returning is False
        assert cc is not None, (
            "Calling convention analysis failed to determine the calling convention of function 0x804a1a9."
        )
        assert isinstance(cc, SimCCCdecl)
        assert prototype is not None
        assert len(prototype.args) == 1
        assert cc.arg_locs(prototype)[0] == SimStackArg(4, 4)

    def test_callsite_inference_amd64(self):
        # Calling convention analysis should be able to determine calling convention of a library function by
        # analyzing its callsites.
        binary_path = os.path.join(test_location, "x86_64", "decompiler", "morton")
        proj = angr.Project(binary_path, auto_load_libs=False)
        cfg = proj.analyses.CFG(data_references=True, normalize=True)

        func = cfg.functions.function(name="mosquitto_publish", plt=True)
        assert func is not None
        proj.analyses.VariableRecoveryFast(func)
        cca = proj.analyses.CallingConvention(func, analyze_callsites=True)
        assert cca.prototype is not None
        assert len(cca.prototype.args) == 7

    def test_x64_return_value_used(self):
        binary_path = os.path.join(test_location, "x86_64", "cwebp-0.3.1-feh-original")
        proj = angr.Project(binary_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True, force_complete_scan=False)
        func = proj.kb.functions.get_by_addr(0x4046E0)
        proj.analyses.VariableRecoveryFast(func)
        cca = proj.analyses.CallingConvention(func=func, cfg=cfg.model, analyze_callsites=True)

        assert cca.prototype is not None
        assert cca.prototype.returnty is not None

    def test_x64_ignored_return_value_only_demotes_a_leftover(self):
        # A caller that ignores the result is not proof there is none. Call-site evidence makes a prototype void
        # only when the function's own evidence for a return value is a leftover: rax written by a load whose
        # value is then stored or tested, and merely still there at the ret.
        binary_path = os.path.join(test_location, "x86_64", "decompiler", "known_patterns_stl4")
        proj = angr.Project(binary_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        # swap_ints: mov eax,[rdi]; mov edx,[rsi]; mov [rdi],edx; mov [rsi],eax; ret. Void, and main ignores rax
        func = cfg.functions.function(name="swap_ints")
        assert func is not None
        facts = proj.analyses[FactCollector].prep()(func)
        assert facts.retval_size == 4 and facts.retval_incidental
        cca = proj.analyses.CallingConvention(func=func, cfg=cfg.model, analyze_callsites=True, collect_facts=True)
        assert cca.prototype is not None and isinstance(cca.prototype.returnty, SimTypeBottom)

        # f_neg: xorpd xmm0, [mask]; ret. Returns in xmm0, which the call-site fact never looks at
        binary_path = os.path.join(test_location, "x86_64", "decompiler", "known_patterns_libm_bits")
        proj = angr.Project(binary_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.functions.function(name="f_neg")
        assert func is not None
        facts = proj.analyses[FactCollector].prep()(func)
        assert facts.retval_size is None and not facts.retval_incidental
        cca = proj.analyses.CallingConvention(func=func, cfg=cfg.model, analyze_callsites=True, collect_facts=True)
        assert cca.prototype is not None and not isinstance(cca.prototype.returnty, SimTypeBottom)

    def test_rust_overflow_register_set_before_a_call_is_an_argument(self):
        # <alloc::alloc::Global as Allocator>::deallocate: mov rax, rsi; mov rsi, rdx; mov rdx, rax;
        # jmp __rust_dealloc. rdx is __rust_dealloc's third argument, not the high half of a 128-bit return value
        binary_path = os.path.join(test_location, "x86_64", "printenv-rust")
        proj = angr.Project(binary_path, auto_load_libs=False)
        assert proj.is_rust_binary
        cfg = proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions.get_by_addr(0x486890)
        facts = proj.analyses[FactCollector].prep()(func)
        assert facts.retval_size == 8
        cca = proj.analyses.CallingConvention(func=func, cfg=cfg.model, collect_facts=True)
        assert cca.prototype is not None and not isinstance(cca.prototype.returnty, SimTypeInt128)

    def test_rust_path_into_a_function_that_never_returns_has_no_return_value(self):
        # core::panicking::panic is `-> !`: its one block calls core::panicking::panic_fmt, which never returns
        # either. rustc_demangle::v0::Printer::skipping_printing returns `()`; besides its `ret` it has a path that
        # calls core::result::unwrap_failed, which never returns
        binary_path = os.path.join(test_location, "x86_64", "rust_hello_world")
        proj = angr.Project(binary_path, auto_load_libs=False)
        assert proj.is_rust_binary
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model, recover_variables=True)

        panic = cfg.functions.function(name="_ZN4core9panicking5panic17hee69a8315e4031d6E")
        assert panic is not None and panic.returning is False
        assert proj.analyses[FactCollector].prep()(panic).retval_size is None
        assert panic.prototype is not None and isinstance(panic.prototype.returnty, SimTypeBottom)

        skipping = cfg.functions.function(name="_ZN14rustc_demangle2v07Printer17skipping_printing17h67c7d867236d40d2E")
        assert skipping is not None and skipping.returning is True
        assert skipping.prototype is not None and isinstance(skipping.prototype.returnty, SimTypeBottom)

    def test_go_second_result_word_read_by_a_caller(self):
        # regexp/syntax.appendTable returns the []rune its last appendRange call returned, in rax, rbx and rcx, and
        # no block within three blocks of its ret writes them. (*parser).parseUnicodeClass stores rbx and rcx right
        # after calling it
        binary_path = os.path.join(test_location, "x86_64", "go", "corpus", "age-keygen-v1.3.1-linux-amd64")
        loader = cle.Loader(binary_path, auto_load_libs=False)

        def addr_of(name: str) -> int:
            sym = loader.find_symbol(name)
            assert sym is not None, name
            return sym.rebased_addr

        table_addr = addr_of("regexp/syntax.appendTable")
        range_addr = addr_of("regexp/syntax.appendRange")
        caller_addr = addr_of("regexp/syntax.(*parser).parseUnicodeClass")
        proj, _ = load_project_with_scoped_cfg(
            binary_path, table_addr, extra_func_addrs=[range_addr, caller_addr], call_tree_depth=2
        )
        append_range = proj.kb.functions[range_addr]
        assert append_range.prototype is not None and isinstance(append_range.prototype.returnty, SimTypeInt128)
        append_table = proj.kb.functions[table_addr]
        assert append_table.prototype is not None and isinstance(append_table.prototype.returnty, SimTypeInt128)

    def test_go_result_passed_through_from_an_argument(self):
        # time.nextStdChunk returns (prefix string, std int, suffix string), and prefix is a slice of the layout
        # string it was passed, so no instruction writes rax; time.Time.appendFormat reads rbx right after the call.
        # runtime.acquireSudog returns one pointer, written too far from its ret for the scan; runtime.semacquire1
        # stores rax right after calling it
        binary_path = os.path.join(test_location, "x86_64", "go", "corpus", "age-keygen-v1.3.1-linux-amd64")
        loader = cle.Loader(binary_path, auto_load_libs=False)

        def addr_of(name: str) -> int:
            sym = loader.find_symbol(name)
            assert sym is not None, name
            return sym.rebased_addr

        chunk_addr = addr_of("time.nextStdChunk")
        sudog_addr = addr_of("runtime.acquireSudog")
        proj, _ = load_project_with_scoped_cfg(
            binary_path,
            chunk_addr,
            extra_func_addrs=[addr_of("time.Time.appendFormat"), sudog_addr, addr_of("runtime.semacquire1")],
            call_tree_depth=1,
        )
        chunk = proj.kb.functions[chunk_addr]
        assert proj.analyses[FactCollector].prep()(chunk).retval_size == 16
        assert chunk.prototype is not None and isinstance(chunk.prototype.returnty, SimTypeInt128)
        sudog = proj.kb.functions[sudog_addr]
        assert proj.analyses[FactCollector].prep()(sudog).retval_size == 8

    def test_go_result_from_callers_is_one_word_when_only_the_first_is_read(self):
        # on AArch64, runtime.acquireSudog's ret path sets x1 as scratch (the inlined releasem storing stackPreempt),
        # and its x0 write is too far back for the scan. Its callers read x0 after the call and set x1 before reading
        # it, so it returns its one pointer
        binary_path = os.path.join(test_location, "aarch64", "go", "corpus", "age-v1.3.1-darwin-arm64")
        loader = cle.Loader(binary_path, auto_load_libs=False)

        def addr_of(name: str) -> int:
            sym = loader.find_symbol(name)
            assert sym is not None, name
            return sym.rebased_addr

        sudog_addr = addr_of("runtime.acquireSudog")
        callers = ["runtime.chansend", "runtime.chanrecv", "runtime.selectgo", "runtime.semacquire1"]
        proj, _ = load_project_with_scoped_cfg(
            binary_path, sudog_addr, extra_func_addrs=[addr_of(name) for name in callers], call_tree_depth=1
        )
        sudog = proj.kb.functions[sudog_addr]
        assert proj.analyses[FactCollector].prep()(sudog).retval_size == 8

    def test_go_result_a_call_leaves_is_settled_by_callers_reading_result_registers(self):
        # time.quote returns what runtime.slicebytetostring returned (`bl slicebytetostring; ret`), and
        # internal/bytealg.MakeNoZero what mallocgc returned, so their only return value is a callee's result. Some
        # callers read the second or third result register first: time.Time.GoString adds x1, strings.(*Builder).grow
        # compares rcx before rax. runtime.gopark returns nothing and ends by calling runtime.mcall; the nil check
        # runtime.gcBgMarkWorker makes after calling it, `test byte ptr [r9], al`, reads al but consumes no result
        for arch, binary, func_name, callers, returns in (
            (
                "aarch64",
                "age-v1.3.1-darwin-arm64",
                "time.quote",
                ["time.Time.GoString", "time.(*ParseError).Error"],
                True,
            ),
            (
                "x86_64",
                "age-keygen-v1.3.1-linux-amd64",
                "internal/bytealg.MakeNoZero",
                ["strings.(*Builder).grow"],
                True,
            ),
            ("x86_64", "age-keygen-v1.3.1-linux-amd64", "runtime.gopark", ["runtime.gcBgMarkWorker"], False),
        ):
            binary_path = os.path.join(test_location, arch, "go", "corpus", binary)
            loader = cle.Loader(binary_path, auto_load_libs=False)
            func_sym = loader.find_symbol(func_name)
            assert func_sym is not None, func_name
            caller_addrs = []
            for name in callers:
                sym = loader.find_symbol(name)
                assert sym is not None, name
                caller_addrs.append(sym.rebased_addr)
            proj, cfg = load_project_with_scoped_cfg(
                binary_path, func_sym.rebased_addr, extra_func_addrs=caller_addrs, call_tree_depth=1
            )
            func = proj.kb.functions[func_sym.rebased_addr]
            # the decompiler analyzes the function again with its own prototype cleared; otherwise the stack-growth
            # path, which jumps back to the entry, hands the analysis the prototype it is computing
            func.prototype = None
            facts = proj.analyses[FactCollector].prep()(func)
            assert facts.retval_incidental is not returns, func_name
            if returns:
                assert facts.retval_size == 16, func_name
            proj.analyses[Decompiler].prep()(func, cfg=cfg.model)
            assert func.prototype is not None, func_name
            expected = SimTypeInt128 if returns else SimTypeBottom
            assert isinstance(func.prototype.returnty, expected), func_name

    def test_go_result_handed_on_by_a_caller_is_settled_by_its_callers(self):
        # runtime.newarray returns what mallocgc returned, so its only return value is a callee's result. Its caller
        # internal/runtime/maps.newarray returns right after the call and hands the result on, and that function's own
        # callers, such as internal/runtime/maps.(*table).reset, store it. flag.(*FlagSet).defaultUsage returns nothing
        # and ends by calling PrintDefaults; flag.(*FlagSet).usage returns right after calling it, and usage's caller
        # parseOne does not read a result after that call
        binary_path = os.path.join(test_location, "x86_64", "go", "corpus", "age-keygen-v1.3.1-linux-amd64")
        loader = cle.Loader(binary_path, auto_load_libs=False)
        funcs = {sym.name: sym.rebased_addr for sym in loader.main_object.symbols if sym.is_function}
        for func_name, others, returns in (
            (
                "runtime.newarray",
                [
                    "internal/runtime/maps.newarray",
                    "internal/runtime/maps.(*Map).growToSmall",
                    "internal/runtime/maps.(*table).reset",
                ],
                True,
            ),
            (
                "flag.(*FlagSet).defaultUsage",
                ["flag.(*FlagSet).usage", "flag.(*FlagSet).parseOne", "flag.(*FlagSet).defaultUsage-fm"],
                False,
            ),
        ):
            proj, cfg = load_project_with_scoped_cfg(
                binary_path, funcs[func_name], extra_func_addrs=[funcs[n] for n in others], call_tree_depth=1
            )
            func = proj.kb.functions[funcs[func_name]]
            proj.analyses[Decompiler].prep()(func, cfg=cfg.model)
            assert func.prototype is not None, func_name
            assert isinstance(func.prototype.returnty, SimTypeBottom) is not returns, func_name

    def test_go_pointer_method_wrapper_returns_what_the_value_method_returns(self):
        # reflect.(*ChanDir).String and time.(*Time).GoString are the wrappers the compiler generates for value methods.
        # Their only call site is their own stack-growth path jumping back to the entry, which reads nothing. The method
        # value flag.(*FlagSet).defaultUsage-fm wraps a method that returns nothing, and sync.OnceFunc.func1.1.1, a
        # deferred closure, returns nothing either
        binary_path = os.path.join(test_location, "x86_64", "go", "corpus", "age-keygen-v1.3.1-linux-amd64")
        loader = cle.Loader(binary_path, auto_load_libs=False)
        funcs = {sym.name: sym.rebased_addr for sym in loader.main_object.symbols if sym.is_function}
        for func_name, returns in (
            ("reflect.(*ChanDir).String", True),
            ("time.(*Time).GoString", True),
            ("flag.(*FlagSet).defaultUsage-fm", False),
            ("sync.OnceFunc.func1.1.1", False),
        ):
            proj, cfg = load_project_with_scoped_cfg(binary_path, funcs[func_name], call_tree_depth=1)
            func = proj.kb.functions[funcs[func_name]]
            proj.analyses[Decompiler].prep()(func, cfg=cfg.model)
            assert func.prototype is not None, func_name
            assert isinstance(func.prototype.returnty, SimTypeBottom) is not returns, func_name

    def test_go_result_declared_by_go_settles_a_result_a_call_leaves(self):
        # time.(*Timer).Stop returns what stopTimer returned (`call stopTimer; ret`). No instruction in the binary
        # calls it directly, only the jump back from its own stack-growth path, so no caller settles whether the
        # result is returned; Go's signature database says it returns a bool. flag.(*FlagSet).defaultUsage ends by
        # calling PrintDefaults and returns nothing, and the database says so
        binary_path = os.path.join(test_location, "x86_64", "go", "corpus", "age-keygen-v1.3.1-linux-amd64")
        loader = cle.Loader(binary_path, auto_load_libs=False)
        funcs = {sym.name: sym.rebased_addr for sym in loader.main_object.symbols if sym.is_function}
        for func_name, returns in (("time.(*Timer).Stop", True), ("flag.(*FlagSet).defaultUsage", False)):
            proj, cfg = load_project_with_scoped_cfg(binary_path, funcs[func_name], call_tree_depth=1)
            func = proj.kb.functions[funcs[func_name]]
            proj.analyses[Decompiler].prep()(func, cfg=cfg.model)
            assert func.prototype is not None, func_name
            assert isinstance(func.prototype.returnty, SimTypeBottom) is not returns, func_name

    def test_go_second_result_word_not_taken_from_cgo_c_code(self):
        # cgo's C code in a Go binary keeps the System V convention. _cgo_get_context_function returns one pointer in
        # rax; its only caller, _cgo_release_context, reads rbx after the call, but rbx is its own callee-saved value
        binary_path = os.path.join(test_location, "x86_64", "langdetect_go_dyn")
        loader = cle.Loader(binary_path, auto_load_libs=False)
        callee_sym = loader.find_symbol("_cgo_get_context_function")
        caller_sym = loader.find_symbol("_cgo_release_context")
        assert callee_sym is not None and caller_sym is not None
        proj, _ = load_project_with_scoped_cfg(
            binary_path, callee_sym.rebased_addr, extra_func_addrs=[caller_sym.rebased_addr], call_tree_depth=1
        )
        assert proj.is_go_binary
        callee = proj.kb.functions[callee_sym.rebased_addr]
        assert proj.analyses[FactCollector].prep()(callee).retval_size == 8
        assert callee.prototype is not None and not isinstance(callee.prototype.returnty, SimTypeInt128)

    def test_go_second_result_fills_the_first_result_register(self):
        # Go gives each result a register of its own. unicode/utf8.decodeRuneInStringSlow returns (rune, int) and its
        # rets write only the low halves (`mov eax, 0xfffd; mov ebx, 1; ret`). internal/poll.(*errNetClosing).Error
        # returns a string whose pointer is below 4 GiB in this non-PIE binary (`lea rax, [rip + ...]; mov ebx, 0x20;
        # ret`). On AArch64, runtime.allGsSnapshotSortedForGC returns ([]*g, int): the slice pointer is
        # runtime.makeslice's result, and x1 is written after that call
        for arch, binary, func_name in (
            ("x86_64", "age-keygen-v1.3.1-linux-amd64", "unicode/utf8.decodeRuneInStringSlow"),
            ("x86_64", "age-keygen-v1.3.1-linux-amd64", "internal/poll.(*errNetClosing).Error"),
            ("aarch64", "age-v1.3.1-darwin-arm64", "runtime.allGsSnapshotSortedForGC"),
        ):
            binary_path = os.path.join(test_location, arch, "go", "corpus", binary)
            loader = cle.Loader(binary_path, auto_load_libs=False)
            sym = loader.find_symbol(func_name)
            assert sym is not None, func_name
            proj, _ = load_project_with_scoped_cfg(binary_path, sym.rebased_addr, call_tree_depth=1)
            func = proj.kb.functions[sym.rebased_addr]
            retval_size = proj.analyses[FactCollector].prep()(func).retval_size
            assert retval_size is not None and retval_size > proj.arch.bytes, func_name
            assert func.prototype is not None and isinstance(func.prototype.returnty, SimTypeInt128), func_name

    def test_go_record_gives_a_second_result_the_return_block_does_not_write(self):
        # Go's record declares two result registers or more for each of these, and none writes x1 in the block that
        # returns. crypto/internal/fips140/sha256.(*Digest).AppendBinary returns ([]byte, error) and leaves the slice
        # length in x1 from an earlier block; math/big.(*Int).QuoRem returns (*Int, *Int) and loads x1 in an earlier
        # block; flag.funcValue.Set returns error, which is the result of the closure it calls (`blr x3; ret`)
        binary_path = os.path.join(test_location, "aarch64", "go", "corpus", "age-v1.3.1-darwin-arm64")
        loader = cle.Loader(binary_path, auto_load_libs=False)
        for func_name in (
            "crypto/internal/fips140/sha256.(*Digest).AppendBinary",
            "math/big.(*Int).QuoRem",
            "flag.funcValue.Set",
        ):
            sym = loader.find_symbol(func_name)
            assert sym is not None, func_name
            proj, _ = load_project_with_scoped_cfg(binary_path, sym.rebased_addr, call_tree_depth=1)
            func = proj.kb.functions[sym.rebased_addr]
            retval_size = proj.analyses[FactCollector].prep()(func).retval_size
            assert retval_size is not None and retval_size > proj.arch.bytes, func_name
            assert func.prototype is not None and isinstance(func.prototype.returnty, SimTypeInt128), func_name

    def test_go_record_from_dwarf_counts_a_result_listed_twice_once(self):
        # go1.22.5's DWARF lists the result of both functions twice. main.releaseAll is declared
        # `func releaseAll(n int) int` (tests_src/go/defers.go) and runtime.(*_panic).nextFrame returns one bool
        binary_path = os.path.join(test_location, "x86_64", "go", "go1.22.5", "defers")
        loader = cle.Loader(binary_path, auto_load_libs=False)
        for func_name in ("main.releaseAll", "runtime.(*_panic).nextFrame"):
            sym = loader.find_symbol(func_name)
            assert sym is not None, func_name
            proj, _ = load_project_with_scoped_cfg(binary_path, sym.rebased_addr, call_tree_depth=1)
            func = proj.kb.functions[sym.rebased_addr]
            retval_size = proj.analyses[FactCollector].prep()(func).retval_size
            assert retval_size is not None and retval_size <= proj.arch.bytes, func_name
            assert func.prototype is not None and not isinstance(func.prototype.returnty, SimTypeInt128), func_name

    def test_go_second_register_written_on_the_way_to_a_ret_is_not_a_second_result(self):
        # rbx is scratch as well as Go's second result register. internal/runtime/maps.checkMasksAndShiftsAlignment
        # and internal/bisect.(*dedup).seenLossy return a bool: the first does `lea rbx, [...]; or rax, rbx; sete al;
        # ret`, the second uses ebx as a loop counter and a hash. runtime.addExtraM returns nothing and leaves an
        # address in rbx (`lea rbx, [...]; lock xadd [rbx], edx`). Go's signature database declares one result or none
        binary_path = os.path.join(test_location, "x86_64", "go", "corpus", "age-keygen-v1.3.1-linux-amd64")
        loader = cle.Loader(binary_path, auto_load_libs=False)
        for func_name in (
            "internal/runtime/maps.checkMasksAndShiftsAlignment",
            "internal/bisect.(*dedup).seenLossy",
            "runtime.addExtraM",
        ):
            sym = loader.find_symbol(func_name)
            assert sym is not None, func_name
            proj, _ = load_project_with_scoped_cfg(binary_path, sym.rebased_addr, call_tree_depth=1)
            func = proj.kb.functions[sym.rebased_addr]
            retval_size = proj.analyses[FactCollector].prep()(func).retval_size
            assert retval_size is None or retval_size <= proj.arch.bytes, func_name
            assert func.prototype is not None and not isinstance(func.prototype.returnty, SimTypeInt128), func_name

    def test_function_that_never_gets_back_to_its_caller_returns_no_float(self):
        # glibc's err and errx are variadic and never return. On AArch64 each saves q0..q7 for its va_list, so q0 is
        # among its inputs, and its only exit is a call to verr (verrx), which never returns either. With no ret and no
        # tail jump there is no way back to hand q0 through, so the prototype is void, not double. Go's
        # runtime.callbackasm on Windows is a table of calls into runtime.callbackasm1 and has no ret either
        libc_path = os.path.join(test_location, "aarch64", "libc.so.6")
        loader = cle.Loader(libc_path, auto_load_libs=False)
        for func_name in ("err", "errx"):
            sym = loader.find_symbol(func_name)
            assert sym is not None, func_name
            proj, _ = load_project_with_scoped_cfg(libc_path, sym.rebased_addr, include_plt=True)
            func = proj.kb.functions[sym.rebased_addr]
            assert not func.ret_sites and not func.jumpout_sites, func_name
            assert func.prototype is not None and isinstance(func.prototype.returnty, SimTypeBottom), func_name

        go_path = os.path.join(test_location, "x86_64", "windows", "langdetect_go.exe")
        loader = cle.Loader(go_path, auto_load_libs=False)
        sym = loader.find_symbol("runtime.callbackasm")
        assert sym is not None
        proj, _ = load_project_with_scoped_cfg(go_path, sym.rebased_addr, call_tree_depth=1)
        func = proj.kb.functions[sym.rebased_addr]
        assert func.prototype is not None
        assert not isinstance(func.prototype.returnty, (SimTypeDouble, SimTypeFloat))

    def test_armhf_thumb_movcc(self):
        binary_path = os.path.join(test_location, "armhf", "amp_challenge_07.gcc")
        proj = angr.Project(binary_path, auto_load_libs=False)
        _ = proj.analyses.CFGFast(normalize=True, data_references=True, regions=[(0xFEC94, 0xFEF60)])
        f = proj.kb.functions[0xFEC95]
        proj.analyses.VariableRecoveryFast(f)
        cca = proj.analyses.CallingConvention(f)

        assert cca.prototype is not None
        assert cca.cc is not None
        assert isinstance(cca.prototype, SimTypeFunction)
        assert len(cca.prototype.args) == 2

    def test_armhf_thumb_floats(self):
        binary_path = os.path.join(test_location, "armhf", "float_int_conversion.elf")
        proj = angr.Project(binary_path, auto_load_libs=False)
        _ = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions()

        assert proj.kb.functions["float_to_int"].prototype is not None
        assert proj.kb.functions["float_to_int"].prototype.args == (SimTypeFloat(),)
        assert proj.kb.functions["float_to_int"].prototype.returnty == SimTypeInt()
        assert proj.kb.functions["int_to_float"].prototype is not None
        assert proj.kb.functions["int_to_float"].prototype.args == (SimTypeInt(),)
        assert proj.kb.functions["int_to_float"].prototype.returnty == SimTypeFloat()
        assert proj.kb.functions["increment_float"].prototype is not None
        assert proj.kb.functions["increment_float"].prototype.args == (SimTypeFloat(), SimTypeFloat())
        assert proj.kb.functions["increment_float"].prototype.returnty == SimTypeFloat()
        assert proj.kb.functions["float_to_rounded_float"].prototype is not None
        assert proj.kb.functions["float_to_rounded_float"].prototype.args == (SimTypeFloat(),)
        assert proj.kb.functions["float_to_rounded_float"].prototype.returnty == SimTypeFloat()
        assert proj.kb.functions["compare_floats"].prototype is not None
        assert set(proj.kb.functions["compare_floats"].prototype.args) == {SimTypeFloat(), SimTypeFloat(), SimTypeInt()}
        assert proj.kb.functions["compare_floats"].prototype.returnty == SimTypeInt()

    @cca_mode("fast,variables")
    def test_workers(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "1after909")
        proj = angr.Project(binary_path, auto_load_libs=False, load_debug_info=False)

        cfg = proj.analyses.CFG(normalize=True)  # fill in the default kb

        _ = proj.analyses.CompleteCallingConventions(
            mode=mode, cfg=cfg.model, recover_variables=True, workers=4, show_progressbar=True
        )

        assert all(
            func.prototype is not None
            for func in proj.kb.functions.values()
            if not (func.is_alignment or func.is_simprocedure or func.is_plt)
        )

    def test_dead_workers_raise_instead_of_hanging(self):
        """
        Regression test for angr issue #6529.

        If every worker process dies, the result-collection loop used to spin forever waiting for results that could
        never arrive - the analysis "hung forever" with no error. It must now fail loudly instead. Workers can die
        for reasons entirely outside this analysis (an unpicklable analysis under the "spawn" start method, an OOM
        kill, a segfault in a native lifter), so we simply make the worker routine die on purpose.
        """
        binary_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(binary_path, auto_load_libs=False, load_debug_info=False)
        cfg = proj.analyses.CFG(normalize=True)

        def _dying_worker_routine(self, worker_id, initializer):  # pylint:disable=unused-argument
            raise RuntimeError(f"simulated worker {worker_id} crash")

        original = CompleteCallingConventionsAnalysis._worker_routine
        CompleteCallingConventionsAnalysis._worker_routine = _dying_worker_routine
        try:
            start = time.time()
            with self.assertRaises(AngrRuntimeError) as ctx:
                proj.analyses.CompleteCallingConventions(cfg=cfg.model, workers=2)
            elapsed = time.time() - start
        finally:
            CompleteCallingConventionsAnalysis._worker_routine = original

        assert "worker processes exited" in str(ctx.exception)
        # it must give up promptly rather than hang; the grace period is the only intentional delay
        assert elapsed < DEAD_WORKER_GRACE_PERIOD + 60, f"took {elapsed:.1f}s to notice that all workers had died"

    @cca_mode("fast,variables")
    def test_tail_calls(self, *, mode):
        for opt_level in (1, 2):
            binary_path = os.path.join(test_location, "x86_64", f"tailcall-O{opt_level}")
            proj = angr.Project(binary_path, auto_load_libs=False)

            proj.analyses.CFG(normalize=True)
            proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

            for func in ["target", "direct", "plt"]:
                proto = proj.kb.functions[func].prototype
                assert proto is not None
                assert len(proto.args) == 1
                assert isinstance(proto.args[0], SimTypeInt)
                assert isinstance(proto.returnty, SimTypeInt)

    def test_ls_gcc_O0_timespec_cmp(self):
        binary_path = os.path.join(test_location, "x86_64", "decompiler", "ls_gcc_O0")
        proj = angr.Project(binary_path, auto_load_libs=False)

        proj.analyses.CFG(normalize=True)
        proj.analyses.VariableRecoveryFast(proj.kb.functions["timespec_cmp"])
        cca = proj.analyses.CallingConvention(proj.kb.functions["timespec_cmp"])

        assert cca.prototype is not None
        assert len(cca.prototype.args) == 4

    @cca_mode("fast,variables")
    def test_run_multiple_times(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(binary_path, auto_load_libs=False)

        proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        expected_prototype = proj.kb.functions["main"].prototype
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)
        assert proj.kb.functions["main"].prototype == expected_prototype

        proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)
        assert proj.kb.functions["main"].prototype == expected_prototype

    @cca_mode("fast,variables")
    def test_test_three_arguments(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "test.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        # the node 0x401226 must be in its own function
        node = cfg.model.get_any_node(0x401226)
        assert node is not None
        assert node.function_address == 0x401226

        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        assert proj.kb.functions["test_syntax_error"].prototype is not None
        assert proj.kb.functions["test_syntax_error"].prototype.variadic is True
        assert proj.kb.functions["expr"].prototype is not None
        assert len(proj.kb.functions["expr"].prototype.args) == 0

    def test_windows_partial_input_variable_overwrite(self):
        binary_path = os.path.join(test_location, "x86_64", "netfilter_b64.sys")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.VariableRecoveryFast(proj.kb.functions[0x140001A90])
        cc = proj.analyses.CallingConvention(cfg.kb.functions[0x140001A90])
        assert cc.cc is not None
        assert cc.prototype is not None
        assert len(cc.prototype.args) == 3

    def test_windows_call_return_register_overwrite(self):
        binary_path = os.path.join(test_location, "x86_64", "windows", "CorsairLLAccess64.sys")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        func = cfg.kb.functions[0x1400014D0]
        proj.analyses.VariableRecoveryFast(func)
        cc = proj.analyses.CallingConvention(func)
        assert cc.cc is not None
        assert cc.prototype is not None
        assert len(cc.prototype.args) == 6

    @cca_mode("fast,variables")
    def test_cdecl_nonconsecutive_stack_args(self, *, mode):
        binary_path = os.path.join(test_location, "i386", "calling_convention_0.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        func0 = cfg.kb.functions["sub_12000"]
        assert isinstance(func0.calling_convention, SimCCCdecl)
        assert func0.prototype is not None
        assert len(func0.prototype.args) == 4

        func1 = cfg.kb.functions["sub_119320"]
        assert isinstance(func1.calling_convention, SimCCCdecl)
        assert func1.prototype is not None
        assert len(func1.prototype.args) == 2

        func2 = cfg.kb.functions["sub_8D9F0"]
        assert isinstance(func2.calling_convention, SimCCCdecl)
        assert func2.prototype is not None
        assert len(func2.prototype.args) == 4

    @cca_mode("fast,variables")
    def test_call_sites_arguments_csplit(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "csplit.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)
        func0 = cfg.kb.functions["check_for_offset"]
        assert isinstance(func0.calling_convention, SimCCSystemVAMD64)
        assert func0.prototype is not None
        assert len(func0.prototype.args) == 3

        func1 = cfg.kb.functions["xstrtoimax"]
        assert isinstance(func1.calling_convention, SimCCSystemVAMD64)
        assert func1.prototype is not None
        assert len(func1.prototype.args) == 5

        func2 = cfg.kb.functions["remove_line"]
        assert isinstance(func2.calling_convention, SimCCSystemVAMD64)
        assert func2.prototype is not None
        assert len(func2.prototype.args) == 0

        func3 = cfg.kb.functions["dump_rest_of_file"]
        assert isinstance(func3.calling_convention, SimCCSystemVAMD64)
        assert func3.prototype is not None
        assert len(func3.prototype.args) == 0

    @cca_mode("fast,variables")
    def test_call_sites_arguments_test(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "test.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        func0 = cfg.kb.functions["term"]
        assert isinstance(func0.calling_convention, SimCCSystemVAMD64)
        assert func0.prototype is not None
        assert len(func0.prototype.args) == 0

        func1 = cfg.kb.functions["unary_operator"]
        assert isinstance(func1.calling_convention, SimCCSystemVAMD64)
        assert func1.prototype is not None
        assert len(func1.prototype.args) == 0

        func2 = cfg.kb.functions["advance"]
        assert isinstance(func2.calling_convention, SimCCSystemVAMD64)
        assert func2.prototype is not None
        assert len(func2.prototype.args) == 1

        # external function
        func3 = cfg.kb.functions["quote"]
        assert isinstance(func3.calling_convention, SimCCSystemVAMD64)
        assert func3.prototype is not None
        assert len(func3.prototype.args) == 1

        func4 = cfg.kb.functions["posixtest"]
        assert isinstance(func4.calling_convention, SimCCSystemVAMD64)
        assert func4.prototype is not None
        assert len(func4.prototype.args) == 1

    @cca_mode("fast,variables")
    def test_call_sites_arguments_copy(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "copy.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        func0 = cfg.kb.functions["punch_hole"]
        assert isinstance(func0.calling_convention, SimCCSystemVAMD64)
        assert func0.prototype is not None
        assert len(func0.prototype.args) == 3

        func1 = cfg.kb.functions["can_write_any_file"]
        assert isinstance(func1.calling_convention, SimCCSystemVAMD64)
        assert func1.prototype is not None
        assert len(func1.prototype.args) == 0

    @cca_mode("fast,variables")
    def test_call_sites_arguments_mv(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "mv.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        # external function
        func0 = cfg.kb.functions["last_component"]
        assert isinstance(func0.calling_convention, SimCCSystemVAMD64)
        assert func0.prototype is not None
        assert len(func0.prototype.args) == 1

        # external function
        func1 = cfg.kb.functions["strip_trailing_slashes"]
        assert isinstance(func1.calling_convention, SimCCSystemVAMD64)
        assert func1.prototype is not None
        assert len(func1.prototype.args) == 1

    @cca_mode("fast,variables")
    def test_call_sites_arguments_df(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "df.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        func0 = cfg.kb.functions["alloc_table_row"]
        assert isinstance(func0.calling_convention, SimCCSystemVAMD64)
        assert func0.prototype is not None
        assert len(func0.prototype.args) == 0

        func1 = cfg.kb.functions["get_header"]
        assert isinstance(func1.calling_convention, SimCCSystemVAMD64)
        assert func1.prototype is not None
        assert len(func1.prototype.args) == 0

        func2 = cfg.kb.functions["get_field_list"]
        assert isinstance(func2.calling_convention, SimCCSystemVAMD64)
        assert func2.prototype is not None
        assert len(func2.prototype.args) == 0

        func3 = cfg.kb.functions["alloc_field"]
        assert isinstance(func3.calling_convention, SimCCSystemVAMD64)
        assert func3.prototype is not None
        assert len(func3.prototype.args) == 2

    @cca_mode("fast,variables")
    def test_cdecl_nonconsecutive_stack_args_2(self, *, mode):
        binary_path = os.path.join(
            test_location, "i386", "windows", "48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98"
        )
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        func_main = cfg.kb.functions[0x4106F0]
        assert isinstance(func_main.calling_convention, SimCCCdecl)
        assert func_main.prototype is not None
        assert len(func_main.prototype.args) == 4

    @cca_mode("fast,variables")
    def test_cdecl_nonconsecutive_stack_args_3(self, *, mode):
        binary_path = os.path.join(
            test_location, "i386", "windows", "48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98"
        )
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(mode=mode, recover_variables=True)

        func_main = cfg.kb.functions[0x401A90]
        assert func_main.info["bp_as_gpr"] is False
        assert isinstance(func_main.calling_convention, SimCCCdecl)
        assert func_main.prototype is not None
        assert len(func_main.prototype.args) == 1

    def test_overlapping_subregister_reads_make_one_argument(self):
        """Reads of ch and cx describe one rcx argument; a leaked sub-register used to become a phantom stack argument
        whose size depended on set iteration order."""
        binary = os.path.join(
            test_location, "x86_64", "windows", "b97fee512e8f5611aa23a86bbbad3844556ddfe191c331e93cccef2603825d5e"
        )
        project = angr.Project(binary, auto_load_libs=False)
        project.analyses.CFGFast(normalize=True, force_smart_scan=False)
        func = project.kb.functions[0x25622]

        # the lifter may model the reads as ch/cx or as narrowed rcx reads; either way, one argument per register
        arch = project.arch
        facts = project.analyses.FunctionFactCollector(func)
        base_regs = [get_reg_offset_base(arch.registers[arg.reg_name][0], arch) for arg in facts.input_args]
        assert base_regs == [arch.registers[reg][0] for reg in ("rcx", "rdx", "rsi", "rdi")]

        dec = project.analyses.Decompiler(func)
        assert func.prototype is not None
        assert len(func.prototype.args) == 2
        assert dec.codegen is not None
        assert re.search(r"sub_25622\([^,()]+, [^,()]+\)", dec.codegen.text) is not None

    def test_amd64_va_start_xmm_save_area_is_not_fp_args(self):
        """version_etc(FILE*, cmd, pkg, ver, ...) spills xmm0-xmm7 into the va_start register save area; those reads
        must not become FP arguments (and then leak into every caller's prototype)."""
        binary = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        project, cfg = load_project_with_scoped_cfg(
            binary,
            0x41567C,  # version_etc
            expand_call_tree=False,
            project_kwargs={"auto_load_libs": False, "load_debug_info": False},
            run_ccc=False,
        )
        func = cfg.kb.functions[0x41567C]
        project.analyses.VariableRecoveryFast(func)
        cca = project.analyses.CallingConvention(func, cfg=cfg.model)
        assert cca.has_va_xmm_save_area_amd64(func)
        assert cca.cc is not None and cca.prototype is not None
        arg_locs = cca.cc.arg_locs(cca.prototype)
        # gcc -O0 spills the four named args first, then r8/r9 into the register save area
        assert cca.is_va_start_amd64(func) == (True, 4)
        assert cca.prototype.variadic is True
        assert [a.reg_name for a in arg_locs if isinstance(a, SimRegArg)] == ["rdi", "rsi", "rdx", "rcx"]

        func.prototype = cca.prototype
        func.calling_convention = cca.cc
        dec = project.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert re.search(r"version_etc\([^()]*, \.\.\.\)", dec.codegen.text) is not None

    def test_amd64_sse_fp_arg_registers_follow_arch_layout(self):
        """The accepted xmm range must come from arch.registers: with the AVX-512 guest layout xmm registers are 64
        bytes apart, so a literal pre-AVX-512 range only covered xmm0-xmm3."""
        arch = archinfo.ArchAMD64()
        for i in range(8):
            off = arch.registers[f"xmm{i}"][0]
            assert is_sane_register_variable(arch, off, 8, def_cc=SimCCSystemVAMD64)
            assert is_sane_register_variable(arch, off + 8, 8, def_cc=SimCCSystemVAMD64)  # xmmNhq
            assert is_sane_register_variable(arch, off, 8, def_cc=SimCCMicrosoftAMD64) == (i < 4)
        assert not is_sane_register_variable(arch, arch.registers["xmm8"][0], 8, def_cc=SimCCSystemVAMD64)
        assert not is_sane_register_variable(arch, arch.registers["ymm0"][0] + 16, 8, def_cc=SimCCSystemVAMD64)

    def test_amd64_six_double_args(self):
        """deep_stack_f64(double x6) reads xmm0-xmm5; arguments 5 and 6 used to be dropped by the xmm range filter."""
        binary = os.path.join(test_location, "decompiler_fp", "fp_basic_amd64_default_O1")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        func = cfg.kb.functions["deep_stack_f64"]

        facts = project.analyses.FunctionFactCollector(func)
        assert [a.reg_name for a in facts.input_args] == [f"xmm{i}" for i in range(6)]

        project.analyses.VariableRecoveryFast(func)
        cca = project.analyses.CallingConvention(func, cfg=cfg.model, analyze_callsites=False)
        assert cca.cc is not None and cca.prototype is not None
        assert _reg_names(cca.cc.arg_locs(cca.prototype)) == [f"xmm{i}" for i in range(6)]
        assert all(isinstance(a, SimTypeDouble) for a in cca.prototype.args)

    def test_amd64_fp_arg_width_from_scalar_lane(self):
        """addss reads xmm0/xmm1 as V128; the Add32F0x4 lane width (4) is the argument width, not the register width."""
        binary = os.path.join(test_location, "decompiler_fp", "fp_basic_amd64_default_O1")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)

        facts = project.analyses.FunctionFactCollector(cfg.kb.functions["add_f32"])
        assert [(a.reg_name, a.size) for a in facts.input_args] == [("xmm0", 4), ("xmm1", 4)]
        facts = project.analyses.FunctionFactCollector(cfg.kb.functions["add_f64"])
        assert [(a.reg_name, a.size) for a in facts.input_args] == [("xmm0", 8), ("xmm1", 8)]

        cca = project.analyses.CallingConvention(cfg.kb.functions["add_f32"], cfg=cfg.model, collect_facts=True)
        assert cca.prototype is not None
        assert all(isinstance(a, SimTypeFloat) for a in cca.prototype.args)

    def test_amd64_movmsk_lane_reads_are_one_arg(self):
        """movmskps/movmskpd read xmm0 as GET:I32 lanes at +0/+4/+8/+12; the upper lanes are not extra arguments."""
        binary = os.path.join(test_location, "decompiler_fp", "sse_movmsk_amd64.o")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)

        for name, arg_ty in (("sign_f", SimTypeFloat), ("sign_d", SimTypeDouble)):
            cca = project.analyses.CallingConvention(cfg.kb.functions[name], cfg=cfg.model, collect_facts=True)
            assert cca.cc is not None and cca.prototype is not None
            assert _reg_names(cca.cc.arg_locs(cca.prototype)) == ["xmm0"]
            assert isinstance(cca.prototype.args[0], arg_ty)

    def test_microsoft_amd64_float_arg_copied_whole(self):
        """fmt_float(void **, unsigned *, float): the float arrives in xmm2, is copied whole into xmm6 (movaps) and
        only consumed as 32-bit lanes. Microsoft x64 slots are positional, so rcx, rdx, xmm2 are three arguments
        (no padding xmm0/xmm1), and the lane width makes the third one a float."""
        binary = os.path.join(test_location, "decompiler_fp", "float_arg_copy_win64.exe")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True, data_references=True)
        project.analyses.CompleteCallingConventions(cfg=cfg.model)

        func = cfg.kb.functions["fmt_float"]
        assert isinstance(func.calling_convention, SimCCMicrosoftAMD64)
        assert func.prototype is not None
        assert len(func.prototype.args) == 3
        assert isinstance(func.prototype.args[2], SimTypeFloat)
        assert _reg_names(func.calling_convention.arg_locs(func.prototype)) == ["rcx", "rdx", "xmm2"]

        sgn = cfg.kb.functions["sgn"]
        assert sgn.prototype is not None
        assert len(sgn.prototype.args) == 1
        assert isinstance(sgn.prototype.args[0], SimTypeDouble)

        dec = project.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "float a2)" in dec.codegen.text
        assert "a3" not in dec.codegen.text

    def test_microsoft_amd64_flags_returned_by_sse_parser(self):
        """parse(s, end, sep, *exp, *mant) does SSE math internally but returns status flags in eax; the
        whole-function xmm0 scan must not turn that into a double return. scale() reads xmm0 right after a call
        returning a double: the callee's result, not a sixth argument of parse (xmm2 is volatile)."""
        binary = os.path.join(test_location, "decompiler_fp", "flags_ret_win64.exe")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True, data_references=True)
        project.analyses.CompleteCallingConventions(cfg=cfg.model)

        scale = cfg.kb.functions["scale"]
        assert scale.prototype is not None
        assert len(scale.prototype.args) == 1
        assert isinstance(scale.prototype.returnty, SimTypeDouble)

        parse = cfg.kb.functions["parse"]
        assert isinstance(parse.calling_convention, SimCCMicrosoftAMD64)
        assert parse.prototype is not None
        assert len(parse.prototype.args) == 5
        assert isinstance(parse.prototype.returnty, SimTypeInt)
        locs = parse.calling_convention.arg_locs(parse.prototype)
        assert _reg_names(locs[:4]) == ["rcx", "rdx", "r8", "r9"]
        assert isinstance(locs[4], SimStackArg) and locs[4].stack_offset == 0x28

        dec = project.analyses[Decompiler].prep(fail_fast=True)(cfg.kb.functions["caller"], cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        call = re.search(r"(\w+) = parse\(([^;]*)\);", text)
        assert call is not None, text
        assert call.group(2).count(",") == 4
        assert f"{call.group(1)} & 7" in text

    def test_reorder_args_merges_overlapping_register_args(self):
        binary = os.path.join(test_location, "x86_64", "fauxware")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        func = cfg.kb.functions["authenticate"]

        cca = project.analyses.CallingConvention(
            func, input_args=[SimRegArg("dil", 1), SimRegArg("di", 2), SimRegArg("sil", 1)], retval_size=8
        )
        assert isinstance(cca.cc, SimCCSystemVAMD64)
        assert cca.prototype is not None
        assert [arg.size for arg in cca.prototype.args] == [16, 8]

    def test_reorder_args_merges_same_offset_stack_args(self):
        binary = os.path.join(test_location, "x86_64", "fauxware")
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        func = cfg.kb.functions["authenticate"]

        cca = project.analyses.CallingConvention(
            func, input_args=[SimRegArg("rdi", 8), SimStackArg(8, 1), SimStackArg(8, 8)], retval_size=8
        )
        assert isinstance(cca.cc, SimCCSystemVAMD64)
        assert cca.prototype is not None
        # rdi, five filler register arguments, and one 8-byte stack argument
        assert len(cca.prototype.args) == 7
        assert cca.prototype.args[-1].size == 64

    def _check_return_type_comprehensive(self, funcs, func_name, expected_type_cls):
        func = funcs[func_name]
        ret_type = func.prototype.returnty
        is_match = ret_type == expected_type_cls()
        self.assertTrue(is_match)

    def test_return_typecheck(self):
        for arch in ["x86_64", "riscv64", "aarch64"]:
            binary_path = os.path.join(test_location, arch, f"test_return_type_{arch}.elf")
            proj = angr.Project(binary_path, auto_load_libs=False)
            cfg = proj.analyses.CFG(normalize=True)
            proj.analyses.CompleteCallingConventions(recover_variables=True, cfg=cfg)
            funcs = proj.kb.functions

            self._check_return_type_comprehensive(funcs, "ret_add_int", SimTypeInt)
            self._check_return_type_comprehensive(funcs, "ret_sub_int", SimTypeInt)
            self._check_return_type_comprehensive(funcs, "ret_mul_int", SimTypeInt)

            if arch == "riscv64":
                self._check_return_type_comprehensive(funcs, "ret_or_int", SimTypeLongLong)
                self._check_return_type_comprehensive(funcs, "ret_xor_int", SimTypeLongLong)
            else:
                self._check_return_type_comprehensive(funcs, "ret_or_int", SimTypeInt)
                self._check_return_type_comprehensive(funcs, "ret_xor_int", SimTypeInt)

            if arch == "aarch64":
                self._check_return_type_comprehensive(funcs, "ret_cast_int", SimTypeLongLong)
            else:
                self._check_return_type_comprehensive(funcs, "ret_cast_int", SimTypeInt)
            self._check_return_type_comprehensive(funcs, "ret_add_long", SimTypeLongLong)
            self._check_return_type_comprehensive(funcs, "ret_or_long", SimTypeLongLong)

            if "ret_ptr" in funcs and funcs["ret_ptr"].prototype:
                ret_size = funcs["ret_ptr"].prototype.returnty.size
                self.assertEqual(ret_size, 64)

    @cca_mode("fast")
    def test_void_tail_call(self, *, mode):
        binary_path = os.path.join(test_location, "x86_64", "g_game.o")
        proj = angr.Project(binary_path, auto_load_libs=False)

        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(
            mode=mode, recover_variables=True, cfg=cfg.model, analyze_callsites=True
        )

        func_reborn = cfg.kb.functions["G_PlayerReborn"]
        assert func_reborn.prototype is not None
        assert isinstance(func_reborn.prototype.returnty, SimTypeBottom), (
            f"G_PlayerReborn should be void, got {func_reborn.prototype.returnty}"
        )

        func_init = cfg.kb.functions["G_InitPlayer"]
        assert func_init.prototype is not None
        assert isinstance(func_init.prototype.returnty, SimTypeBottom), (
            f"G_InitPlayer should be void (tail-calls void function), got {func_init.prototype.returnty}"
        )

    def test_find_cc_with_unknown_cleanup(self):
        arch = archinfo.ArchX86()

        def find_cc(args, extra_pop):
            return SimCC.find_cc(arch, list(args), 4, platform="Win32", extra_pop=extra_pop)

        stack_args = [SimStackArg(4, 4), SimStackArg(8, 4)]
        # unknown cleanup does not prove callee cleanup
        assert type(find_cc(stack_args, None)) is SimCCMicrosoftCdecl
        assert type(find_cc(stack_args, 8)) is SimCCStdcall
        # only a callee-cleanup convention reads ecx and edx; with unknown cleanup it is still the best fit
        reg_args = [SimRegArg("ecx", 4), SimRegArg("edx", 4), SimStackArg(4, 4)]
        assert type(find_cc(reg_args, None)) is SimCCMicrosoftFastcall
        assert type(find_cc(reg_args, 4)) is SimCCMicrosoftFastcall
        # but not when the callee is known to pop nothing
        assert find_cc(reg_args, 0) is None

    def test_x86_jmp_thunk_to_cdecl_is_caller_cleanup(self):
        # sub_40187f is `jmp free`. Its caller cleans up with `pop ecx`, so it must not be inferred as stdcall.
        binary_path = os.path.join(test_location, "i386", "windows", "known_patterns_stl_msvc_17_x86.exe")
        proj = angr.Project(binary_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(workers=0)

        thunk = proj.kb.functions[0x40187F]
        assert type(thunk.calling_convention) is SimCCMicrosoftCdecl
        assert thunk.prototype is not None and len(thunk.prototype.args) == 1

    def test_x86_jmp_thunk_to_stdcall_is_callee_cleanup(self):
        # sub_405094 is `jmp WriteFile` and sub_405088 is `jmp HeapDestroy`; they inherit the targets' cleanup
        binary_path = os.path.join(
            test_location, "i386", "windows", "00f53f8bf3df545f0422a7c68170ac379ec8d78bee9782b49ce05b14f8bcc7d5"
        )
        proj, _ = load_project_with_scoped_cfg(binary_path, 0x405094, extra_func_addrs=[0x405088], window=0x20)

        for addr, arg_count in ((0x405094, 5), (0x405088, 1)):
            thunk = proj.kb.functions[addr]
            assert type(thunk.calling_convention) is SimCCStdcall
            assert thunk.prototype is not None and len(thunk.prototype.args) == arg_count

    def test_amd64_mixed_int_fp_args_follow_library_prototype(self):
        # int and FP argument registers are separate sequences on SysV amd64; local functions named after libm
        # functions take their parameter order from the library prototype
        binary_path = os.path.join(test_location, "decompiler_fp", "libm_names_amd64")
        expected = {
            0x401136: ["xmm0", "rdi"],  # ldexp(double, int)
            0x401158: ["xmm0", "rdi"],  # frexp(double, int *)
            0x40118A: ["rdi", "xmm0"],  # jn(int, double)
        }
        proj, _ = load_project_with_scoped_cfg(binary_path, 0x401136, extra_func_addrs=[0x401158, 0x40118A])
        arch = proj.arch
        for addr, regs in expected.items():
            func = proj.kb.functions[addr]
            assert func.calling_convention is not None and func.prototype is not None
            locs = func.calling_convention.arg_locs(func.prototype)
            assert all(isinstance(loc, SimRegArg) for loc in locs)
            bases = [get_reg_offset_base(arch.registers[name][0], arch) for name in _reg_names(locs)]
            assert bases == [arch.registers[r][0] for r in regs], (func.name, locs)

    def test_win64_rust_pair_return(self):
        # issue #7729: rustc returns pairs in rax:rdx on Windows x64, while the Microsoft x64 convention returns any
        # value wider than rax through a hidden pointer in rcx
        binary_path = os.path.join(
            test_location,
            "x86_64",
            "windows",
            "bed50bc879465dbc83a3baec5b005a526216e5d4ce9afce9684fdb17fbf7816a",
        )
        proj, _ = load_project_with_scoped_cfg(
            binary_path, 0x18000F580, extra_func_addrs=[0x180048BC0, 0x180042640], expand_call_tree=False
        )
        funcs = proj.kb.functions
        for addr, arg_regs in ((0x18000F580, ["rcx", "rdx"]), (0x180048BC0, ["rcx"])):
            func = funcs[addr]
            assert isinstance(func.calling_convention, SimCCMicrosoftAMD64NoStructReturn), func.name
            assert func.prototype is not None
            assert _reg_names(func.calling_convention.arg_locs(func.prototype)) == arg_regs, func.name
        # a hidden result pointer in rcx and returned in rax. rdx is only a leftover on some paths.
        func = funcs[0x180042640]
        assert isinstance(func.calling_convention, SimCCMicrosoftAMD64NoStructReturn)
        assert func.prototype is not None
        assert _reg_names(func.calling_convention.arg_locs(func.prototype)) == ["rcx", "rdx"]
        assert isinstance(func.prototype.returnty, SimTypePointer)

    def test_callsite_register_used_in_arithmetic_is_not_an_argument(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "d_net.o"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        # TryRunTics divides by edi and then calls NetUpdate(void)
        cc = proj.analyses.CallingConvention(
            None,
            cfg=cfg.model,
            analyze_callsites=True,
            caller_func_addr=cfg.functions["TryRunTics"].addr,
            callsite_block_addr=0x401481,
            callsite_insn_addr=0x4014A4,
        )
        assert cc.prototype is not None
        assert len(cc.prototype.args) == 0

    def test_callsite_register_used_as_address_is_an_argument(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fmt_0"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        # get_line reads and writes memory through rdi and then calls check_punctuation(rdi)
        cc = proj.analyses.CallingConvention(
            None,
            cfg=cfg.model,
            analyze_callsites=True,
            caller_func_addr=cfg.functions["get_line"].addr,
            callsite_block_addr=0x4029D7,
            callsite_insn_addr=0x4029F5,
        )
        assert cc.prototype is not None
        assert len(cc.prototype.args) == 1

    def test_plt_stub_keeps_the_prototype_source_of_its_target(self):
        bin_path = os.path.join(test_location, "x86_64", "ALLSTAR_android-libzipfile-dev_liblog.so.0.21.0")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x401B60, include_plt=True, run_ccc=False, project_kwargs={"auto_load_libs": False}
        )
        stubs = {f.name: f.addr for f in proj.kb.functions.values() if f.is_plt}
        targets = {f.name: f.addr for f in proj.kb.functions.values() if f.is_simprocedure and f.name in stubs}
        assert {"strtoul", "__strdup", "free", "android_closeEventTagMap"} <= set(stubs)
        proj.analyses.CompleteCallingConventions(
            cfg=cfg.model,
            prioritize_func_addrs=sorted(targets.values()) + sorted(stubs.values()),
            skip_other_funcs=True,
        )

        # a prototype is a guess on the stub when it is a guess on the external function
        guessed = 0
        for name, addr in targets.items():
            target = proj.kb.functions[addr]
            stub = proj.kb.functions[stubs[name]]
            if target.prototype is None:
                continue
            assert stub.prototype is not None
            assert stub.prototype_source == target.prototype_source, name
            guessed += target.is_prototype_guessed
        assert guessed > 0
        # the target of this stub is a function of the binary that we did not analyze
        assert proj.kb.functions[stubs["android_closeEventTagMap"]].is_prototype_guessed
        # the declaration of __strdup is the one of strdup, and the SimProcedure of free comes with a declaration
        for name in ("__strdup", "free"):
            for addr in (targets[name], stubs[name]):
                func = proj.kb.functions[addr]
                assert func.prototype is not None
                assert func.prototype_libname == "libc.so.0"
                assert not func.is_prototype_guessed
                assert func.is_prototype_groundtruth

    def test_tail_jump_to_a_plt_stub_passes_arguments(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "lighttpd")
        # fdevent_dup_cloexec sets two more arguments and jumps to the PLT stub of fcntl64
        func_addr = 0x432D00
        # fdevent_fcntl_set_nb_cloexec_sock calls fcntl64, so there is a call site to guess the prototype from
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            func_addr,
            extra_func_addrs=(0x432BC0,),
            include_plt=True,
            run_ccc=False,
            project_kwargs={"auto_load_libs": False},
        )
        stub = next(f for f in proj.kb.functions.values() if f.is_plt and f.name == "fcntl64")
        target = next(f for f in proj.kb.functions.values() if f.is_simprocedure and f.name == "fcntl64")
        proj.analyses.CompleteCallingConventions(
            cfg=cfg.model, prioritize_func_addrs=[target.addr, stub.addr, func_addr], skip_other_funcs=True
        )
        stub_proto = proj.kb.functions[stub.addr].prototype
        assert stub_proto is not None
        assert len(stub_proto.args) >= 1
        proto = proj.kb.functions[func_addr].prototype
        assert proto is not None
        assert len(proto.args) == 1

    def test_callsite_arguments_in_mips_delay_slots(self):
        # addiu $a1, $zero, 0x30; jalr $t9; move $a0, $s1 calls strchr
        assert _callsite_arg_count(("mips", "dir"), 0x4178E0, 0x4178E0, 0x4178E8, 0x100, include_plt=True) == 2
        # move $a1, $s1; jalr $t9; move $a0, $s0
        assert _callsite_arg_count(("mips", "busybox"), 0x44A68C, 0x44A708, 0x44A71C, 0x200) == 2
        # bal 0x402690; daddiu $a0, $s1, 6
        assert _callsite_arg_count(("mips64", "ld.so.1"), 0x402EA8, 0x405CB0, 0x405CB8, 0x3200) == 1
        # the delay slot stores the fifth argument with sw $v0, 0x10($sp)
        assert _callsite_arg_count(("mipsel", "busybox"), 0x462564, 0x4632E8, 0x46330C, 0x1000) == 5

    def test_callsite_arguments_are_not_inherited_from_the_preceding_call(self):
        # abort is called after a call with four arguments
        assert (
            _callsite_arg_count(("mips64", "true"), 0x120002450, 0x1200024B0, 0x1200024B8, 0x100, include_plt=True) == 0
        )
        assert _callsite_arg_count(("mips", "dir"), 0x417440, 0x4174A0, 0x4174A8, 0x100, include_plt=True) == 0
        # sync is called after a call with one argument
        assert _callsite_arg_count(("mipsel", "busybox"), 0x4506DC, 0x450700, 0x450708, 0x100, include_plt=True) == 0
        # mov w19, w0; bl 0x413210 after a call with five arguments
        assert _callsite_arg_count(("aarch64", "ld-linux-aarch64.so.1"), 0x410BC4, 0x410C7C, 0x410C80, 0x200) == 1


if __name__ == "__main__":
    # logging.getLogger("angr.analyses.variable_recovery.variable_recovery_fast").setLevel(logging.DEBUG)
    logging.getLogger("angr.analyses.calling_convention").setLevel(logging.INFO)
    unittest.main()
