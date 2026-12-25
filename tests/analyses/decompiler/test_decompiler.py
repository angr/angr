#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long,no-member
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import logging
import os
import re
import time
import unittest
from functools import wraps
from typing import Any
from unittest import mock

import networkx

import angr
from angr import ailment
from angr.analyses import (
    CallingConventionAnalysis,
    CFGFast,
    CompleteCallingConventionsAnalysis,
    Decompiler,
    SReachingDefinitions,
    VariableRecoveryFast,
)
from angr.analyses.complete_calling_conventions import CallingConventionAnalysisMode
from angr.analyses.decompiler import DECOMPILATION_PRESETS, DecompilationStage
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.decompiler.decompilation_options import (
    PARAM_TO_OPTION,
    DecompilationOption,
    get_structurer_option,
)
from angr.analyses.decompiler.optimization_passes import (
    CONDENSING_OPTS,
    DUPLICATING_OPTS,
    CrossJumpReverter,
    DuplicationReverter,
    InlinedStringTransformationSimplifier,
    ITERegionConverter,
    LoopConditionMSERewriter,
    LoweredSwitchSimplifier,
    ReturnDuplicatorHigh,
    ReturnDuplicatorLow,
)
from angr.analyses.decompiler.optimization_passes.expr_op_swapper import OpDescriptor
from angr.analyses.decompiler.structuring import STRUCTURER_CLASSES, PhoenixStructurer, SAILRStructurer
from angr.analyses.decompiler.structuring.phoenix import MultiStmtExprMode
from angr.analyses.decompiler.utils import sequence_to_blocks
from angr.calling_conventions import default_cc
from angr.codenode import FuncNode
from angr.knowledge_base import KnowledgeBaseSnapshot
from angr.knowledge_plugins.cfg import IndirectJump, IndirectJumpType
from angr.knowledge_plugins.functions.function import Function, PrototypeSource
from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
from angr.sim_type import (
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypePointer,
    SimTypeShort,
)
from angr.sim_variable import SimStackVariable
from angr.utils.library import convert_cproto_to_py
from tests.common import (
    WORKER,
    bin_location,
    broken,
    complete_calling_conventions_for,
    load_project_with_scoped_cfg,
    print_decompilation_result,
    set_decompiler_option,
)

test_location = os.path.join(bin_location, "tests")

l = logging.getLogger(__name__)


def normalize_whitespace(s: str) -> str:
    """
    Strips whitespace from start/end of lines, and replace newlines with space.
    """
    return " ".join([l for l in [s.strip() for s in s.splitlines()] if l])


DecompilerOptionsDict = dict[str, list[tuple[DecompilationOption | str, Any]]]
# decompilation recovers variables into a temporary knowledge base and publishes them through dec_variables, so
# kb.variables need not be rolled back between structuring algorithms
SNAPSHOT_PLUGINS = tuple(p for p in KnowledgeBaseSnapshot.COPIED_PLUGINS if p != "variables")


def for_all_structuring_algos(func):
    """
    A helper wrapper that wraps a unittest function that has an option for 'decompiler_options_dict', a mapping from
    structuring algorithm name to the decompiler options that select it. The test runs its setup once and decompiles
    once per algorithm:

    p, cfg = self._setup_xxx()
    snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
    for algo, decompiler_options in decompiler_options_dict.items():
        snapshot.restore()
        angr.analyses.Decompiler(f, cfg=..., options=decompiler_options)
    """

    @wraps(func)
    def _for_all_structuring_algos(*args, **kwargs):
        structurer_option = get_structurer_option()
        # skip Phoenix since SAILR supersedes it and is a subclass
        options_dict: DecompilerOptionsDict = {
            algo: [(structurer_option, algo)] for algo in STRUCTURER_CLASSES if algo != PhoenixStructurer.NAME
        }
        func(*args, decompiler_options_dict=options_dict, **kwargs)

    return _for_all_structuring_algos


def structuring_algo(algo: str):
    def _structuring_algo(func):
        @wraps(func)
        def inner(*args, **kwargs):
            options_dict: DecompilerOptionsDict = {algo: [(get_structurer_option(), algo)]}
            func(*args, decompiler_options_dict=options_dict, **kwargs)

        return inner

    return _structuring_algo


class TestDecompiler(unittest.TestCase):
    def _setup_decompiling_all_x86_64(self):
        bin_path = os.path.join(test_location, "x86_64", "all")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        return p, cfg

    @for_all_structuring_algos
    def test_decompiling_all_x86_64(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg = self._setup_decompiling_all_x86_64()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            for f in cfg.functions.values():
                if f.is_simprocedure or f.is_plt or f.is_syscall or f.is_alignment:
                    l.debug("Skipping SimProcedure %s.", repr(f))
                    continue
                dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)

                if dec.codegen is not None and f.name not in {
                    "deregister_tm_clones",
                    "register_tm_clones",
                    "frame_dummy",
                    "__libc_csu_init",
                }:
                    print_decompilation_result(dec)
                    assert dec.codegen.text is not None
                    assert "(true)" not in dec.codegen.text and "(false)" not in dec.codegen.text

    def _setup_decompiling_babypwn_i386(self):
        bin_path = os.path.join(test_location, "i386", "decompiler", "codegate2017_babypwn")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)
        p.analyses[CompleteCallingConventionsAnalysis].prep()()
        return p, cfg

    @for_all_structuring_algos
    def test_decompiling_babypwn_i386(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg = self._setup_decompiling_babypwn_i386()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            for f in cfg.functions.values():
                if f.is_simprocedure:
                    l.debug("Skipping SimProcedure %s.", repr(f))
                    continue
                if f.addr not in (0x8048A71, 0x8048C6B):
                    continue
                dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
                assert dec.codegen is not None, f"Failed to decompile function {f!r}."
                print_decompilation_result(dec)

    def _setup_decompiling_loop_x86_64(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "loop")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)
        f = cfg.functions["loop"]
        return p, cfg, f

    def test_while_header_keeps_phi_inputs(self):
        # The header contains just a phi and the loop test. Losing the phi would let one-use
        # folding remove the incoming definition if it also feeds a spill before the loop.
        p, _, func = self._setup_decompiling_loop_x86_64()
        manager = ailment.Manager()

        def reg(varid):
            return ailment.Expr.VirtualVariable(
                manager.next_atom(), varid, 64, ailment.Expr.VirtualVariableCategory.REGISTER, oident=16
            )

        def const(value):
            return ailment.Expr.Const(manager.next_atom(), value, 64)

        entry, head, body, exit_ = (func.addr + i * 16 for i in range(4))
        start = ailment.Block(entry, 4, statements=[ailment.Stmt.Assignment(0, reg(1), const(5), ins_addr=entry)])
        phi = ailment.Expr.Phi(manager.next_atom(), 64, [((entry, 0), reg(1)), ((body, 0), reg(3))])
        test = ailment.BinaryOp(manager.next_atom(), ailment.BinaryOpKind.CmpNE, [reg(2), const(0)], False, bits=1)
        jump = ailment.Stmt.ConditionalJump(2, test, const(body), const(exit_), ins_addr=head)
        header = ailment.Block(head, 4, statements=[ailment.Stmt.Assignment(1, reg(2), phi, ins_addr=head), jump])
        step = ailment.BinaryOp(manager.next_atom(), ailment.BinaryOpKind.Sub, [reg(2), const(1)], False)
        latch = ailment.Block(body, 4, statements=[ailment.Stmt.Assignment(3, reg(3), step, ins_addr=body)])
        end = ailment.Block(exit_, 4, statements=[ailment.Stmt.Return(4, [reg(2)], ins_addr=exit_)])
        graph = networkx.DiGraph([(start, header), (header, latch), (latch, header), (header, end)])
        ri = p.analyses.RegionIdentifier(func, graph=graph, entry_node_addr=(entry, start.idx), ail_manager=manager)
        rs = p.analyses.RecursiveStructurer(
            ri.region, cond_proc=ri.cond_proc, ail_manager=manager, func=func, structurer_cls=SAILRStructurer
        )
        assert rs.result is not None and not rs.result_incomplete
        assert any(
            isinstance(stmt, ailment.Stmt.Assignment) and stmt.src == phi
            for block in sequence_to_blocks(rs.result)
            for stmt in block.statements
        )

    @structuring_algo("dream")
    def test_decompiling_loop_x86_64(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_loop_x86_64()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            # it should be properly structured to a while loop with conditional breaks.
            assert dec.codegen.text is not None
            assert "break" in dec.codegen.text

    def _setup_decompiling_all_i386(self):
        bin_path = os.path.join(test_location, "i386", "all")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        f = cfg.functions["main"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_all_i386(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_all_i386()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_switch_armel_ldrls_pc(self):
        bin_path = os.path.join(test_location, "armel", "cfg_switches")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        f = cfg.functions["main"]
        return p, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_switch_armel_ldrls_pc(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_switch_armel_ldrls_pc()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)

            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert "switch (a0)" in code
            assert "case 2:" in code
            assert "case 44:" in code
            assert "default:" in code
            assert "goto" not in code

    def _setup_decompiling_aes_armel(self):
        bin_path = os.path.join(test_location, "armel", "aes")
        # TODO: FIXME: EDG says: This binary is actually CortexM
        # It is incorrectly linked. We override this here
        p = angr.Project(bin_path, arch="ARMEL", auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        f = cfg.functions["main"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_aes_armel(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_aes_armel()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_mips_allcmps(self):
        bin_path = os.path.join(test_location, "mips", "allcmps")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(collect_data_references=True, normalize=True)

        f = cfg.functions["main"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_mips_allcmps(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_mips_allcmps()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_linked_list(self):
        bin_path = os.path.join(test_location, "x86_64", "linked_list")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        f = cfg.functions["sum"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_linked_list(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_linked_list()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_dir_gcc_O0_free_ent(self):
        bin_path = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True)

        f = cfg.functions["free_ent"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_dir_gcc_O0_free_ent(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_dir_gcc_O0_free_ent()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_dir_gcc_O0_quote_name(self):
        bin_path = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        p, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x4099CD,  # quote_name
            project_kwargs={"load_debug_info": True},
            run_ccc=False,
        )

        f = cfg.functions["quote_name"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_dir_gcc_O0_quote_name(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_dir_gcc_O0_quote_name()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            for needed in ("mbrtowc(", "mbsinit(", "wcwidth(", "fwrite_unlocked("):
                assert needed in code, (
                    f"quote_name decompilation is missing {needed!r}; structuring likely produced an incomplete "
                    f"(too short) result."
                )

    def _setup_decompiling_dir_gcc_O0_mbsnwidth_single_loop(self):
        bin_path = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        p, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x41002C,  # mbsnwidth
            project_kwargs={"load_debug_info": True},
            run_ccc=False,
        )

        f = cfg.functions["mbsnwidth"]
        return p, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_dir_gcc_O0_mbsnwidth_single_loop(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_dir_gcc_O0_mbsnwidth_single_loop()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            # used to be two nested "while (1)" loops with breaks; now a single loop with a real condition
            assert "while (1)" not in code
            assert "while (true)" not in code

    def _setup_decompiling_dir_gcc_O0_extract_dirs_from_files_single_loop(self):
        bin_path = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        p, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x4070EE,  # extract_dirs_from_files
            project_kwargs={"load_debug_info": True},
            run_ccc=False,
        )

        f = cfg.functions["extract_dirs_from_files"]
        return p, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_dir_gcc_O0_extract_dirs_from_files_single_loop(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        p, cfg, f = self._setup_decompiling_dir_gcc_O0_extract_dirs_from_files_single_loop()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert not re.search(r"\bdo\b", code)
            assert len(re.findall(r"\b(while|for) \(", code)) == 2  # the main loop and the trailing compaction loop
            assert "goto " not in code

    def _setup_decompiling_dir_gcc_O0_main(self):
        bin_path = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True)

        f = cfg.functions["main"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_dir_gcc_O0_main(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_dir_gcc_O0_main()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_dir_gcc_O0_emit_ancillary_info(self):
        bin_path = os.path.join(test_location, "x86_64", "dir_gcc_-O0")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True)

        f = cfg.functions["emit_ancillary_info"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_dir_gcc_O0_emit_ancillary_info(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_dir_gcc_O0_emit_ancillary_info()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_switch0_x86_64(self):
        bin_path = os.path.join(test_location, "x86_64", "switch_0")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        f = cfg.functions["main"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_switch0_x86_64(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_switch0_x86_64()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)

            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code is not None
            assert "switch" in code
            assert "case 1:" in code
            assert "case 2:" in code
            assert "case 3:" in code
            assert "case 4:" in code
            assert "case 5:" in code
            assert "case 6:" in code
            assert "case 7:" in code
            assert "default:" in code

    def _setup_decompiling_switch1_x86_64(self):
        bin_path = os.path.join(test_location, "x86_64", "switch_1")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        # disable duplicating code
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = cfg.functions["main"]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_switch1_x86_64(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_switch1_x86_64()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code is not None
            assert "switch" in code
            assert "case 1:" in code
            assert "case 2:" in code
            assert "case 3:" in code
            assert "case 4:" in code
            assert "case 5:" in code
            assert "case 6:" in code
            assert "case 7:" in code
            assert "case 8:" in code
            assert "default:" not in code

    def _setup_decompiling_switch2_x86_64(self):
        bin_path = os.path.join(test_location, "x86_64", "switch_2")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        # disable duplicating code
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = cfg.functions["main"]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_switch2_x86_64(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_switch2_x86_64()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code is not None
            assert "switch" in code
            assert "case 1:" in code
            assert "case 2:" in code
            assert "case 3:" in code
            assert "case 4:" in code
            assert "case 5:" in code
            assert "case 6:" in code
            assert "case 7:" in code
            assert "case 8:" not in code
            assert "default:" in code

            assert code.count("break;") == 4

    def _setup_decompiling_switch_head_targeted_by_jumptable_entry(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "binutils_ld_bfd_O2")
        p = angr.Project(bin_path)

        func_addr = 0x4C6F30
        # scope the CFG to the function to keep the test fast; the switch and its jump table are self-contained
        cfg = p.analyses[CFGFast].prep()(
            normalize=True,
            regions=[(func_addr, func_addr + 0x95)],
            function_starts=[func_addr],
        )

        f = cfg.functions[func_addr]
        return p, f

    @structuring_algo("sailr")
    def test_decompiling_switch_head_targeted_by_jumptable_entry(self, decompiler_options_dict: DecompilerOptionsDict):
        p, f = self._setup_decompiling_switch_head_targeted_by_jumptable_entry()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code is not None
            # the switch head was recovered as a real switch-case construct rather than crashing structuring
            assert "switch (" in code
            assert "case 0:" in code
            assert "case 1:" in code
            assert "case 2:" in code
            assert "default:" in code
            # no unstructured switch head statement leaked into the output
            assert "IncompleteSwitchCaseHeadStatement" not in code

    def _setup_decompiling_switch_case_with_continue_in_loop(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "redis_server_O2")
        p = angr.Project(bin_path)

        func_addr = 0x4CF3D0
        # scope the CFG around the function; the do-while loop with the nested switch spans several kilobytes
        cfg = p.analyses[CFGFast].prep()(
            normalize=True,
            regions=[(func_addr, func_addr + 0x1770)],
            function_starts=[func_addr],
        )
        # the ContinueNode arises during loop refinement, which needs recovered calling conventions for the callees
        p.analyses[CompleteCallingConventionsAnalysis].prep()(analyze_callsites=True)

        f = cfg.functions[func_addr]
        return p, f

    @structuring_algo("sailr")
    def test_decompiling_switch_case_with_continue_in_loop(self, decompiler_options_dict: DecompilerOptionsDict):
        p, f = self._setup_decompiling_switch_case_with_continue_in_loop()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code is not None
            # the switch nested inside the loop was recovered rather than crashing structuring
            assert "switch (" in code
            assert "case 0:" in code
            assert "continue;" in code
            assert "IncompleteSwitchCaseHeadStatement" not in code

    def _setup_decompiling_lowered_switch_with_copied_case_bodies(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "du.o")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)
        p.analyses[CompleteCallingConventionsAnalysis].prep()(recover_variables=False, analyze_callsites=True)

        f = cfg.functions["process_file"]
        return p, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_lowered_switch_with_copied_case_bodies(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_lowered_switch_with_copied_case_bodies()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code is not None
            # the reconstructed switch and its case bodies survive: without the fix, structuring drops the outer switch
            # entirely, leaving only a small fragment (~1.4k chars) that is missing these cases and their bodies.
            assert "switch (" in code
            assert "case 4:" in code
            assert "case 6:" in code
            # the copied case bodies (assignments) are preserved rather than bypassed by spurious direct head edges
            assert "duinfo_set(" in code
            assert "print_size(" in code
            # no unstructured switch head statement leaked into the output
            assert "IncompleteSwitchCaseHeadStatement" not in code

    def _setup_decompiling_true_x86_64_0(self):
        bin_path = os.path.join(test_location, "x86_64", "true_ubuntu_2004")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        # disable duplicating code
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = cfg.functions[0x4048C0]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_true_x86_64_0(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_true_x86_64_0()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code is not None
            assert "switch" in code
            assert "case" in code

    def _setup_decompiling_true_x86_64_1(self):
        bin_path = os.path.join(test_location, "x86_64", "true_ubuntu_2004")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        # disable duplicating code
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = cfg.functions[0x404DC0]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_true_x86_64_1(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_true_x86_64_1()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            code: str = dec.codegen.text

            # constant propagation was failing. see https://github.com/angr/angr/issues/2659
            assert (
                code.count("32 <=") == 0
                and code.count("32 >") == 0
                and code.count("((int)32) <=") == 0
                and code.count("((int)32) >") == 0
            )
            if "*(&stack_base-56:32)" in code:
                assert code.count("32") == 3
            else:
                assert code.count("32") == 2

    def test_short_circuit_does_not_absorb_a_block_with_another_predecessor(self, decompiler_options=None):
        # human_readable: block 0x407240 is the second condition of a short-circuit `||`, but a goto from the else
        # branch also reaches it (its phi assignments show it). Absorbing it into the condition dropped that goto, and
        # the else path skipped the space store at ptr1[647].
        bin_path = os.path.join(test_location, "x86_64", "df_gcc_-O1")
        p, cfg = load_project_with_scoped_cfg(bin_path, 0x406BAA)
        dec = p.analyses[Decompiler].prep(fail_fast=True)(0x406BAA, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert "goto LABEL_407240;" in dec.codegen.text
        assert "LABEL_407240:" in dec.codegen.text

    def test_decompiling_true_va_arg_loop_keeps_phi_source_def(self, decompiler_options=None):
        # the do-while head reads v4 through a phi assignment. Phoenix structuring should never drop the phi-only block
        bin_path = os.path.join(test_location, "x86_64", "true")
        p, cfg = load_project_with_scoped_cfg(bin_path, 0x403D10)
        dec = p.analyses[Decompiler].prep(fail_fast=True)(0x403D10, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        m = re.search(r"\bv\d+ = (a4->field_8);\s+a4->field_8 = v\d+ \+ 1;", dec.codegen.text)
        assert m is not None, dec.codegen.text

    def _setup_decompiling_true_a_x86_64_0(self):
        bin_path = os.path.join(test_location, "x86_64", "true_a")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep(show_progressbar=not WORKER)(normalize=True, data_references=True)

        # disable any optimization which may duplicate code to remove gotos since we need them for the switch
        # structure to be recovered
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = cfg.functions[0x401E60]
        return p, cfg, all_optimization_passes, f

    @broken
    @for_all_structuring_algos
    def test_decompiling_true_a_x86_64_0(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_true_a_x86_64_0()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(show_progressbar=not WORKER)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

            assert dec.codegen.text.count("switch (") == 3  # there are three switch-cases in total

    def _setup_decompiling_true_a_x86_64_1(self):
        bin_path = os.path.join(test_location, "x86_64", "true_a")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=True)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        # since this is a case we know where DuplicationReverter eliminates some bad code, we should
        # disable it for this since we want to test the decompiler's ability to handle this case when it has
        # these messed up loops
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=[*DUPLICATING_OPTS, DuplicationReverter]
        )

        f = cfg.functions[0x404410]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_true_a_x86_64_1(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_true_a_x86_64_1()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f,
                cfg=cfg.model,
                options=set_decompiler_option(decompiler_options, [("cstyle_ifs", False)]),
                optimization_passes=all_optimization_passes,
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

            # the decompilation output should somewhat make sense
            assert 'getenv("CHARSETALIASDIR");' in dec.codegen.text
            assert "fscanf(" in dec.codegen.text
            assert '"%50s %50s"' in dec.codegen.text

            # make sure all "break;" is followed by a curly brace
            dec_no_spaces = dec.codegen.text.replace("\n", "").replace(" ", "")
            replaced = dec_no_spaces.replace("break;}", "")
            # TODO: we really should not be making a switch in this function, but the sensitivity needs to be
            #   improved to avoid this. See test_true_a_graph_deduplication to see original source for this func.
            replaced = replaced.replace("break;case", "")
            replaced = replaced.replace("break;default", "")

            assert "break" not in replaced

    def _setup_decompiling_true_1804_x86_64(self):
        bin_path = os.path.join(test_location, "x86_64", "true_ubuntu1804")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFG(normalize=True, data_references=True)

        f = cfg.functions["usage"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_true_1804_x86_64(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_true_1804_x86_64()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_true_mips64(self):
        bin_path = os.path.join(test_location, "mips64", "true")
        p = angr.Project(bin_path, auto_load_libs=False, load_debug_info=False)
        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes("MIPS64", "linux")

        f = cfg.functions["main"]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_true_mips64(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_true_mips64()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)
            # make sure strings exist
            assert '"coreutils"' in dec.codegen.text
            assert '"/usr/local/share/locale"' in dec.codegen.text
            assert '"--help"' in dec.codegen.text
            assert '"Jim Meyering"' in dec.codegen.text
            # make sure function calls exist
            assert "set_program_name(" in dec.codegen.text
            assert "setlocale(" in dec.codegen.text
            assert "usage(0);" in dec.codegen.text

    def _setup_decompiling_1after909_verify_password(self):
        bin_path = os.path.join(test_location, "x86_64", "1after909")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        # verify_password
        f = cfg.functions["verify_password"]
        # recover calling convention
        p.analyses[VariableRecoveryFast].prep()(f)
        cca = p.analyses[CallingConventionAnalysis].prep()(f)
        f.calling_convention = cca.cc
        f.prototype = cca.prototype
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_1after909_verify_password(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_1after909_verify_password()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

            code = dec.codegen.text
            assert "stack_base" not in code, "Some stack variables are not recognized"

            m = re.search(r"strncmp\(a1, \S+, 64\)", code)
            assert m is not None
            strncmp_expr = m.group(0)
            strncmp_stmt = strncmp_expr + ";"
            assert strncmp_stmt not in code, "Call expressions folding failed for strncmp()"

            lines = code.split("\n")
            for line in lines:
                if '"%02x"' in line:
                    assert "sprintf(" in line
                    assert ("v0" in line and "v1" in line and "v2" in line) or (
                        "v2" in line and "v3" in line and "v4" in line
                    ), "Failed to find v0, v1, and v2 in the same line. Is propagator over-propagating?"

            assert "= sprintf" not in code, "Failed to remove the unused return value of sprintf()"

            # the stack variable at bp-0x58 is a char array of 64 bytes
            v2 = next(
                iter(
                    v
                    for v in dec.codegen.cfunc.variables_in_use
                    if isinstance(v, SimStackVariable) and v.offset == -0x58
                ),
                None,
            )
            assert v2 is not None
            cv2 = dec.codegen.cfunc.variables_in_use[v2]
            assert isinstance(cv2.type, SimTypeArray)
            assert isinstance(cv2.type.elem_type, SimTypeChar)
            assert cv2.type.length == 64

    def _setup_decompiling_1after909_doit(self):
        bin_path = os.path.join(test_location, "x86_64", "1after909")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True, data_references=True)

        # doit
        f = cfg.functions["doit"]
        optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            p.arch, p.simos.name, additional_opts=DUPLICATING_OPTS
        )
        return p, cfg, f, optimization_passes

    @for_all_structuring_algos
    def test_decompiling_1after909_doit(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        The doit() function has an abnormal loop at 0x1d47 - 0x1da1 - 0x1d73.
        The original source code can be found here:
        https://github.com/shellphish/ictf20-challenges/blob/1e0b7c1fde9b5c8ff2d3e1ca428c4396d63e046e/1after909/src/1after909.c#L298
        """
        p, cfg, f, optimization_passes = self._setup_decompiling_1after909_doit()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=optimization_passes
            )
            assert dec.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(dec)

            code = dec.codegen.text
            assert code is not None
            # with ReturnDuplicatorLow applied, there should be no goto!
            assert "goto" not in code.lower(), "Found goto statements. ReturnDuplicator might have failed."
            # with global variables discovered, there should not be any loads of constant addresses.
            assert "fflush(stdout);" in code.lower()

            access_count = code.count("access(")
            assert access_count == 2, (
                f"The decompilation should contain 2 calls to access(), but instead {access_count} calls are present."
            )

            m = re.search(r"if \([\S]*access\([\S]+, [\S]+\) == -1\)", code)
            if m is None:
                # Try with 0xffff_ffff
                m = re.search(r"if \([\S]*access\([\S]+, [\S]+\) == 0xffffffff\)", code)
            assert m is not None, (
                "The if branch at 0x401c91 is not found. Structurer is incorrectly removing conditionals."
            )

            # Arguments to the convert call should be fully folded into the call statement itself
            code_lines = [line.strip(" ") for line in code.split("\n")]
            for i, line in enumerate(code_lines):
                if "convert(" in line:
                    # the previous line must be a curly brace
                    assert i > 0
                    assert code_lines[i - 1] == "{", (
                        "Some arguments to convert() are probably not folded into this call statement."
                    )
                    break
            else:
                assert False, "Call to convert() is not found in decompilation output."

            # propagator should not replace stack variables
            assert "free(" in code
            assert "free(NULL" not in code and "free(0" not in code

            assert "return 0xffffffff;" in code or "return -1;" in code

            # the while loop containing puts("Empty title"); must have both continue and break
            for i, line in enumerate(code_lines):
                if line == 'puts("Empty title");':
                    assert "break;" in code_lines[i - 9 : i + 9]
                    break
            else:
                assert False, "Did not find statement 'puts(\"Empty title\");'"

    def _setup_decompiling_libsoap(self):
        bin_path = os.path.join(test_location, "armel", "libsoap.so")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions[0x41D000]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_libsoap(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_libsoap()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)

    def _setup_decompiling_libsoap_cdata_exit_continues_the_loop(self):
        bin_path = os.path.join(test_location, "armel", "libsoap.so")
        p = angr.Project(bin_path, auto_load_libs=False)
        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions[0x41D000]
        return p, cfg, func

    @structuring_algo("sailr")
    def test_decompiling_libsoap_cdata_exit_continues_the_loop(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_libsoap_cdata_exit_continues_the_loop()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None and dec.codegen.text is not None
            print_decompilation_result(dec)
            assert re.search(
                r"case 91:.*?->field_30a8 = 1;.*?\n\s*v\d+ = [^;\n]+;\n\s*continue;\n\s*case 45:",
                dec.codegen.text,
                re.DOTALL,
            )

    def _setup_decompiling_no_arguments_in_variable_list(self):
        bin_path = os.path.join(test_location, "x86_64", "test_arrays")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_no_arguments_in_variable_list(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_no_arguments_in_variable_list()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            print_decompilation_result(dec)
            code = dec.codegen.text
            decls = code.split("\n\n")[0]

            argc_name = " a0"  # update this variable once the decompiler picks up
            # argument names from the common definition of main()
            assert argc_name in decls
            assert code.count(decls) == 1  # it should only appear once

    def test_decompiling_strings_c_representation(self):
        input_expected = [("""Foo"bar""", '"Foo\\"bar"'), ("""Foo'bar""", '"Foo\'bar"')]

        for _input, expected in input_expected:
            result = angr.analyses.decompiler.structured_codegen.c.CConstant.str_to_c_str(_input)
            assert result == expected

    def _setup_decompiling_strings_local_strlen(self):
        bin_path = os.path.join(test_location, "x86_64", "types", "strings")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["local_strlen"]

        _ = p.analyses[VariableRecoveryFast].prep()(func)
        cca = p.analyses[CallingConventionAnalysis].prep()(func, cfg=cfg.model)
        func.calling_convention = cca.cc
        func.prototype = cca.prototype
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_strings_local_strlen(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_strings_local_strlen()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)

            code = dec.codegen.text
            # Make sure argument a0 is correctly typed to char*
            lines = code.split("\n")
            assert "local_strlen(char *a0)" in lines[0], f"Argument a0 seems to be incorrectly typed: {lines[0]}"

    def _setup_decompiling_strings_local_strcat(self):
        bin_path = os.path.join(test_location, "x86_64", "types", "strings")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["local_strcat"]

        _ = p.analyses[VariableRecoveryFast].prep()(func)
        cca = p.analyses[CallingConventionAnalysis].prep()(func, cfg=cfg.model)
        func.calling_convention = cca.cc
        func.prototype = cca.prototype
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_strings_local_strcat(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_strings_local_strcat()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)

            code = dec.codegen.text
            # Make sure argument a0 is correctly typed to char*
            lines = code.split("\n")
            assert "local_strcat(char *a0, char *a1)" in lines[0], (
                f"Argument a0 and a1 seem to be incorrectly typed: {lines[0]}"
            )

    def _setup_decompiling_strings_local_strcat_with_local_strlen(self):
        bin_path = os.path.join(test_location, "x86_64", "types", "strings")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func_strlen = cfg.functions["local_strlen"]
        _ = p.analyses[VariableRecoveryFast].prep()(func_strlen)
        cca = p.analyses[CallingConventionAnalysis].prep()(func_strlen, cfg=cfg.model)
        func_strlen.calling_convention = cca.cc
        func_strlen.prototype = cca.prototype
        return p, cfg, func_strlen

    @for_all_structuring_algos
    def test_decompiling_strings_local_strcat_with_local_strlen(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func_strlen = self._setup_decompiling_strings_local_strcat_with_local_strlen()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            p.analyses[Decompiler].prep(fail_fast=True)(func_strlen, cfg=cfg.model, options=decompiler_options)

            func = cfg.functions["local_strcat"]

            _ = p.analyses[VariableRecoveryFast].prep()(func)
            cca = p.analyses[CallingConventionAnalysis].prep()(func, cfg=cfg.model)
            func.calling_convention = cca.cc
            func.prototype = cca.prototype

            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)

            code = dec.codegen.text
            # Make sure argument a0 is correctly typed to char*
            lines = code.split("\n")
            assert "local_strcat(char *a0, char *a1)" in lines[0], (
                f"Argument a0 and a1 seem to be incorrectly typed: {lines[0]}"
            )

    def _setup_decompilation_call_expr_folding(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "call_expr_folding")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func_0 = cfg.functions["strlen_should_fold"]
        opt = next(
            o for o in angr.analyses.decompiler.decompilation_options.options if o.param == "remove_dead_memdefs"
        )
        opt_selection = [(opt, True)]
        return p, cfg, func_0, opt_selection

    @for_all_structuring_algos
    def test_decompilation_call_expr_folding(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func_0, opt_selection = self._setup_decompilation_call_expr_folding()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            options = opt_selection if not decompiler_options else opt_selection + decompiler_options
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func_0, cfg=cfg.model, options=options)
            assert dec.codegen is not None, f"Failed to decompile function {func_0!r}."
            print_decompilation_result(dec)

            code = dec.codegen.text
            m = re.search(r"v(\d+) = (\(.*\))?strlen\(v(\d+)\);", code)  # e.g., s_428 = (int)strlen(s_418);
            assert m is not None, (
                "The result of strlen() should be directly assigned to a stack variable because of call-expression folding."
            )
            assert m.group(1) != m.group(2)

            func_1 = cfg.functions["strlen_should_not_fold"]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func_1, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code.count("strlen(") == 1

            func_2 = cfg.functions["strlen_should_not_fold_into_loop"]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func_2, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(dec)
            code = dec.codegen.text
            assert code.count("strlen(") == 1

    def _setup_decompilation_call_expr_folding_mips64_true(self):
        bin_path = os.path.join(test_location, "mips64", "true")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func_0 = cfg.functions["version_etc"]
        return p, cfg, func_0

    @for_all_structuring_algos
    def test_decompilation_call_expr_folding_mips64_true(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func_0 = self._setup_decompilation_call_expr_folding_mips64_true()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func_0, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func_0!r}."
            l.debug("Decompiled function %s\n%s", repr(func_0), dec.codegen.text)

            code = dec.codegen.text
            assert "version_etc_va(" in code

    def _setup_decompilation_call_expr_folding_x8664_calc(self):
        bin_path = os.path.join(test_location, "x86_64", "calc")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        # unfortunately we cannot correctly figure out the calling convention of "root" by just analyzing the call
        # site... yet
        p.analyses[CompleteCallingConventionsAnalysis].prep()(cfg=cfg.model)

        func_0 = cfg.functions["main"]
        return p, cfg, func_0

    @for_all_structuring_algos
    def test_decompilation_call_expr_folding_x8664_calc(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func_0 = self._setup_decompilation_call_expr_folding_x8664_calc()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func_0, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func_0!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            assert "root(" in code
            assert "strlen(" in code  # incorrect call expression folding would
            # fold root() into printf() and remove strlen()
            assert "printf(" in code

    def _setup_decompilation_call_expr_folding_into_if_conditions(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stat.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["find_bind_mount"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompilation_call_expr_folding_into_if_conditions(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompilation_call_expr_folding_into_if_conditions()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            # hack: work around the problem that `stat()` is undefiend and thus we consider it as returning long long
            dec_text = d.codegen.text.replace("(int)stat(", "stat(")

            m = re.search(
                r"if \([^\n]+ == 47 "
                r"&& !strcmp\([^\n]+\) "
                r"&& !stat\([^\n]+\) "
                r"&& [^\n]+ == [^\n]+ "
                r"&& [^\n]+ == [^\n]+\)",
                dec_text,
            )
            assert m is not None

    def _setup_decompilation_stat_human_fstype(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stat.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x401A70]

        # enable Lowered Switch Simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_decompilation_stat_human_fstype(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_decompilation_stat_human_fstype()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            # we structure the giant if-else tree into a switch-case
            assert "switch (" in d.codegen.text
            assert "if (" not in d.codegen.text

    def _setup_decompilation_stat_human_fstype_no_eager_returns(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stat.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x401A70]

        # enable Lowered Switch Simplifier, disable duplication
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier], disable_opts=DUPLICATING_OPTS
        )
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_decompilation_stat_human_fstype_no_eager_returns(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_decompilation_stat_human_fstype_no_eager_returns()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            # we structure the giant if-else tree into a switch-case
            assert "switch (" in d.codegen.text
            assert "break;" in d.codegen.text
            assert "if (" not in d.codegen.text

    def _setup_decompilation_stat_human_fstype_eager_returns_before_lowered_switch_simplifier(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stat.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x401A70]

        # enable Lowered Switch Simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_decompilation_stat_human_fstype_eager_returns_before_lowered_switch_simplifier(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, f, all_optimization_passes = (
            self._setup_decompilation_stat_human_fstype_eager_returns_before_lowered_switch_simplifier()
        )
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            # we structure the giant if-else tree into a switch-case
            assert "switch (" in d.codegen.text
            assert (
                "break;" not in d.codegen.text
            )  # eager return has duplicated the switch-case successor. no break exists
            assert "if (" not in d.codegen.text

    def _setup_decompilation_excessive_condition_removal(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "bf")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions[0x100003890]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompilation_excessive_condition_removal(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompilation_excessive_condition_removal()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            code = code.replace(" ", "").replace("\n", "")
            # s_1a += 1 should not be wrapped inside any if-statements. it is always reachable.
            assert re.search(r"}\w+\+=1;}", code) is not None

    def _setup_decompilation_excessive_goto_removal(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "bf")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions[0x100003890]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompilation_excessive_goto_removal(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompilation_excessive_goto_removal()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)

            code = dec.codegen.text

            assert "goto" not in code

    def _setup_decompilation_switch_case_structuring_with_removed_nodes(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "union")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions["build_date"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompilation_switch_case_structuring_with_removed_nodes(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        p, cfg, func = self._setup_decompilation_switch_case_structuring_with_removed_nodes()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            n = code.count("switch")
            assert n == 2, f"Expect two switch-case constructs, only found {n} instead."

    def _setup_decompilation_x86_64_stack_arguments(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "union")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions["build_date"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompilation_x86_64_stack_arguments(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompilation_x86_64_stack_arguments()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            lines = code.split("\n")
            for line in lines:
                if "snprintf" in line:
                    # The line should look like this:
                    #   v0 = (int)snprintf(v32[8], (v43 + 0x1) * 0x2 + 0x1a, "%s, %.2d %s %d %.2d:%.2d:%.2d GMT\r\n", &v34,
                    #   ((long long)v35), &v33, ((long long)v36 + 1900), ((long long)v35), ((long long)v35),
                    #   ((long long)v35));
                    assert line.count(",") == 10, "There is a missing stack argument."
                    break
            else:
                assert False, "The line with snprintf() is not found."

            # with dead memdef removal
            opt = next(
                o for o in angr.analyses.decompiler.decompilation_options.options if o.param == "remove_dead_memdefs"
            )
            # kill the cache since variables to statements won't match any more - variables are re-discovered with the new
            # option.
            p.kb.decompilations.cached.clear()
            options = [(opt, True)] if not decompiler_options else [(opt, True), *decompiler_options]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            lines = code.split("\n")
            for line in lines:
                if "snprintf" in line:
                    # The line should look like this:
                    #   v0 = (int)snprintf(v32[8], (v43 + 0x1) * 0x2 + 0x1a, "%s, %.2d %s %d %.2d:%.2d:%.2d GMT\r\n", &v34,
                    #   ((long long)v35), &v33, ((long long)v36 + 1900), ((long long)v35), ((long long)v35),
                    #   ((long long)v35));
                    assert line.count(",") == 10, "There is a missing stack argument."
                    break
            else:
                assert False, "The line with snprintf() is not found."

    def _setup_decompiling_amp_challenge03_arm(self):
        bin_path = os.path.join(test_location, "armhf", "decompiler", "challenge_03")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_amp_challenge03_arm(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_amp_challenge03_arm()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                func, cfg=cfg.model, options=set_decompiler_option(decompiler_options, [("show_local_types", False)])
            )
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            # make sure there are no empty code blocks
            code = code.replace(" ", "").replace("\n", "")
            assert "{}" not in code, (
                "Found empty code blocks in decompilation output. This may indicate some "
                "assignments are incorrectly removed."
            )
            assert '"o"' in code and '"x"' in code, "CFG failed to recognize single-byte strings."

    def _setup_decompiling_amp_challenge03_arm_expr_swapping(self):
        bin_path = os.path.join(test_location, "armhf", "decompiler", "challenge_03")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["main"]

        binop_operators = {
            OpDescriptor(0x400A1D, 0, 0x400A27, ailment.BinaryOpKind.CmpGT, signed): ailment.BinaryOpKind.CmpLE
            for signed in (False, True)
        }
        return p, cfg, func, binop_operators

    @for_all_structuring_algos
    def test_decompiling_amp_challenge03_arm_expr_swapping(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func, binop_operators = self._setup_decompiling_amp_challenge03_arm_expr_swapping()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                func, cfg=cfg.model, options=decompiler_options, binop_operators=binop_operators
            )
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            # make sure there are no empty code blocks
            lines = [line.strip(" ") for line in code.split("\n")]
            #   v25 = select(v27, &stack_base-200, NULL, NULL, &v19);
            select_var = None
            select_line = None
            for idx, line in enumerate(lines):
                m = re.search(r"(\w+) = select\(\w+,", line)
                if m is not None:
                    select_line = idx
                    select_var = m.group(1)
                    break

            assert select_var, "Failed to find the variable that stores the result from select()"
            #   if (0 <= v25)
            assert select_line is not None
            next_lines = " ".join(lines[select_line + 1 : select_line + 3])
            assert next_lines.startswith(f"if (0 <= {select_var})") or re.search(
                r"(\w+) = " + select_var + r"; if \(0 <= \1\)", next_lines
            )  # non-folded

    def _setup_decompiling_fauxware_mipsel(self):
        bin_path = os.path.join(test_location, "mipsel", "fauxware")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_fauxware_mipsel(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_fauxware_mipsel()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            # The function calls must be correctly decompiled
            assert "puts(" in code
            assert "read(" in code
            assert "authenticate(" in code
            # The string references must be correctly recovered
            assert '"Username: "' in code
            assert '"Password: "' in code

    def test_decompiling_fauxware_ppc64_callsite_prototypes(self):
        # callsite prototype recovery runs RDA on the caller; on PPC64 it must pick up the TOC pointer from the loader
        # ELFv2: every function; ELFv1: one function whose callee has no prototype
        for arch_dir, func_addrs in (("ppc64el", None), ("ppc64", [0x10000900])):
            bin_path = os.path.join(test_location, arch_dir, "fauxware")
            p = angr.Project(bin_path, auto_load_libs=False)
            cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
            funcs = (
                [cfg.functions[addr] for addr in func_addrs]
                if func_addrs is not None
                else [f for f in cfg.functions.values() if not (f.is_plt or f.is_simprocedure or f.is_alignment)]
            )
            for func in funcs:
                dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model)
                assert dec.codegen is not None and dec.codegen.text, f"Failed to decompile function {func!r}."

    def _setup_stack_canary_removal_x8664_extra_exits(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "babyheap_level1_teaching1")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_stack_canary_removal_x8664_extra_exits(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_stack_canary_removal_x8664_extra_exits()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            # We should not find "__stack_chk_fail" in the code
            assert "__stack_chk_fail" not in code

    def _setup_ifelseif_x8664(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "babyheap_level1_teaching1")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_ifelseif_x8664(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_ifelseif_x8664()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for algo, decompiler_options in decompiler_options_dict.items():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            # it should make somewhat sense
            assert 'printf("[*] flag_buffer = malloc(%d)\\n",' in code

            if algo == "dream":
                assert code.count("else if") == 3

    def _setup_decompiling_missing_function_call(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "adams")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_missing_function_call(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_missing_function_call()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options.append((PARAM_TO_OPTION["show_local_types"], False))

            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                func,
                cfg=cfg.model,
                options=decompiler_options,
            )
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            # the call to fileno() should not go missing
            assert code.count("fileno") == 1

            code_without_spaces = code.replace(" ", "").replace("\n", "")
            # make sure all break statements are followed by either "case " or "}"
            replaced = code_without_spaces.replace("break;case", "")
            replaced = replaced.replace("break;default:", "")
            replaced = replaced.replace("break;", "")
            assert "break" not in replaced

            # ensure if-else removal does not incorrectly remove else nodes
            assert "emaillist=strdup(" in code_without_spaces or re.search(
                r"(\w+)=strdup[^\;]+;emaillist=\1", code_without_spaces
            )

    def _setup_decompiling_morton_my_message_callback(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "morton")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions["my_message_callback"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_morton_my_message_callback(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_morton_my_message_callback()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            # we should not propagate generate_random() calls into function arguments without removing the original call
            # statement.
            assert code.count("generate_random(") == 3
            # we should be able to correctly figure out all arguments for mosquitto_publish() by analyzing call sites
            assert code.count("mosquitto_publish()") == 0
            assert code.count("mosquitto_publish(") == 6

    def _setup_decompiling_morton_lib_handle__suback(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "morton.libmosquitto.so.1")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions.function(name="handle__suback", plt=False)
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_morton_lib_handle__suback(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_morton_lib_handle__suback()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            assert "__stack_chk_fail" not in code  # stack canary checks should be removed by default

    def _setup_decompiling_newburry_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "newbury")
        p, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x40F696,  # main
            extra_func_addrs=(
                0x4190E3,  # log_failed_assert: noreturn, must be analyzed or the call is not marked as such
                0x4388B0,  # plugins_call_handle_request_env: only referenced as a function pointer
            ),
            window=0x800,  # main is 0x3ea bytes long
            expand_call_tree=False,
            include_plt=True,
            run_ccc=False,
        )

        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_decompiling_newburry_main(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_decompiling_newburry_main()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(show_progressbar=not WORKER)(
                func, cfg=cfg.model, options=decompiler_options
            )
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            assert dec.codegen is not None and dec.codegen.text is not None
            code = dec.codegen.text

            # return statements should not be wrapped into a for statement
            assert re.search(r"for[^\n]*return[^\n]*;", code) is None

    def _setup_single_instruction_loop(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "level_12_teaching")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)

        func = cfg.functions["main"]
        return p, cfg, func

    @for_all_structuring_algos
    def test_single_instruction_loop(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, func = self._setup_single_instruction_loop()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=decompiler_options)
            assert dec.codegen is not None, f"Failed to decompile function {func!r}."
            print_decompilation_result(dec)
            code = dec.codegen.text

            code_without_spaces = code.replace(" ", "").replace("\n", "")
            assert "while(true" not in code_without_spaces
            # the rep stosq instruction is transformed into a memset call
            assert "memset(v6,0,0x100);" in code_without_spaces
            assert "for(" not in code_without_spaces
            m = re.search(r"if\([^=]+==0\)", code_without_spaces)
            assert m is None

    def _setup_simple_strcpy(self):
        bin_path = os.path.join(test_location, "x86_64", "test_simple_strcpy")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFGFast(normalize=True)

        f = p.kb.functions["simple_strcpy"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_simple_strcpy(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Original C: while (( *dst++ = *src++ ));
        Ensures incremented src and dst are not accidentally used in copy statement.
        """
        p, cfg, f = self._setup_simple_strcpy()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(d)
            assert d.codegen.cfunc is not None
            dw = d.codegen.cfunc.statements.statements[1]
            assert isinstance(dw, angr.analyses.decompiler.structured_codegen.c.CDoWhileLoop)
            stmts = dw.body.statements
            assert len(stmts) == 5
            # Current decompilation output:
            # do
            # {
            #     v3 = v2;
            #     v1 = v0 + 1;
            #     v2 = v3 + 1;
            #     *(v3) = *(v0);
            #     v0 = v1;
            # } while (*(v3));
            # We can improve it by re-arranging these statements or control what to propagate; we leave it as future work
            assert stmts[0].lhs.unified_variable == stmts[2].rhs.lhs.unified_variable
            assert stmts[0].rhs.unified_variable == stmts[2].lhs.unified_variable
            assert stmts[1].lhs.unified_variable == stmts[4].rhs.unified_variable
            # *v3 = *v0;
            assert stmts[3].lhs.operand.variable == stmts[2].rhs.lhs.variable
            assert stmts[3].rhs.operand.variable == stmts[1].rhs.lhs.variable
            # v0 = v0; is incorrect
            assert stmts[3].lhs.operand.unified_variable != stmts[3].rhs.operand.unified_variable, (
                "Variable unification went wrong."
            )
            assert stmts[4].lhs.unified_variable != stmts[4].rhs.unified_variable, "Variable unification went wrong."
            # condition should be based on the value of *v3
            assert dw.condition.lhs.operand.variable == stmts[3].lhs.operand.variable

    def _setup_decompiling_nl_i386_pie(self):
        bin_path = os.path.join(test_location, "i386", "nl")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFGFast(normalize=True)

        f = p.kb.functions["usage"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_nl_i386_pie(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_nl_i386_pie()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)
            print_decompilation_result(d)

            assert '"Usage: %s [OPTION]... [FILE]...\\n"' in d.codegen.text
            assert (
                '"Write each FILE to standard output, with line numbers added.\\nWith no FILE, or when FILE is -,'
                ' read standard input.\\n\\n"' in d.codegen.text
            )
            assert "\"For complete documentation, run: info coreutils '%s invocation'\\n\"" in d.codegen.text

    def _setup_decompiling_x8664_cvs(self):
        bin_path = os.path.join(test_location, "x86_64", "cvs")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFGFast(normalize=True, show_progressbar=not WORKER)

        f = p.kb.functions["main"]
        return p, cfg, f

    @unittest.skip("Disabled until https://github.com/angr/angr/issues/4406 fixed")
    @for_all_structuring_algos
    def test_decompiling_x8664_cvs(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_x8664_cvs()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses[Decompiler].prep(show_progressbar=not WORKER)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(d)

            # at the very least, it should decompile within a reasonable amount of time...
            # the switch-case must be recovered
            assert "switch (" in d.codegen.text

    def _setup_decompiling_short_circuit_O0_func_1(self):
        bin_path = os.path.join(test_location, "x86_64", "short_circuit_O0")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFGFast(normalize=True)

        # disable code duplication
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = p.kb.functions["func_1"]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_short_circuit_O0_func_1(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_short_circuit_O0_func_1()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert d.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(d)

            assert "goto" not in d.codegen.text

    def _setup_decompiling_short_circuit_O0_func_2(self):
        bin_path = os.path.join(test_location, "x86_64", "short_circuit_O0")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFGFast(normalize=True)

        # disable eager returns simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = p.kb.functions["func_2"]
        return p, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_short_circuit_O0_func_2(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, all_optimization_passes, f = self._setup_decompiling_short_circuit_O0_func_2()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert d.codegen is not None, f"Failed to decompile function {f!r}."
            print_decompilation_result(d)

            assert "goto" not in d.codegen.text

    def _setup_decompiling_x8664_mv_O2(self):
        bin_path = os.path.join(test_location, "x86_64", "mv_-O2")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFGFast(normalize=True, show_progressbar=not WORKER)

        f = p.kb.functions["main"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_decompiling_x8664_mv_O2(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_decompiling_x8664_mv_O2()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses[Decompiler].prep(show_progressbar=not WORKER)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            assert "(False)" not in d.codegen.text
            assert "None" not in d.codegen.text

    def _setup_extern_decl(self):
        bin_path = os.path.join(test_location, "x86_64", "test_gdb_plugin")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses.CFGFast(normalize=True)

        f = p.kb.functions["set_globals"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_extern_decl(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_extern_decl()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            l.debug("Decompiled function %s\n%s", repr(f), d.codegen.text)

            assert "extern unsigned int a;" in d.codegen.text
            assert "extern unsigned int b;" in d.codegen.text
            assert "extern unsigned int c;" in d.codegen.text

    def _setup_decompiling_amp_challenge_07(self):
        bin_path = os.path.join(test_location, "armhf", "amp_challenge_07.gcc.dyn.unstripped")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x401865]
        proj.analyses.VariableRecoveryFast(f)
        cca = proj.analyses.CallingConvention(f)
        f.prototype = cca.prototype
        f.calling_convention = cca.cc
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_amp_challenge_07(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_amp_challenge_07()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            # make sure the types of extern variables are correct
            assert "extern char num_connections;" in d.codegen.text
            assert "extern char num_packets;" in d.codegen.text
            assert "extern char src;" in d.codegen.text

            # make sure there are no unidentified stack variables
            assert "stack_base" not in d.codegen.text

            lines = [line.strip(" ") for line in d.codegen.text.split("\n")]

            # make sure the line with printf("Recieved packet %d for connection with %d\n"...) does not have
            # "v23->field_5 + 1". otherwise it's an incorrect variable folding result
            line_0s = [
                line for line in lines if "printf(" in line and "Recieved packet %d for connection with %d" in line
            ]
            assert len(line_0s) == 1
            line_0 = line_0s[0].replace(" ", "")
            assert "+1" not in line_0

            # make sure v % 7 is present
            line_mod_7 = [line for line in lines if re.search(r"[^v]*\w+[)]* % 7", line)]
            assert len(line_mod_7) == 1

            # make sure all "connection_infos" are followed by a square bracket
            # we don't allow bizarre expressions like (&connection_infos)[1234]...
            assert "connection_infos" in d.codegen.text
            for line in lines:
                if line.startswith("extern "):
                    continue
                for m in re.finditer(r"connection_infos", line):
                    assert line[m.end()] == "["

    def _setup_decompiling_fmt_put_space(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["put_space"]
        assert f.info.get("bp_as_gpr", False) is True

        proj.analyses.VariableRecoveryFast(f)
        cca = proj.analyses.CallingConvention(f)
        f.prototype = cca.prototype
        f.calling_convention = cca.cc
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_fmt_put_space(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_fmt_put_space()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            # bitshifts should be properly simplified into signed divisions
            assert "/ 8" in d.codegen.text
            assert "* 8" in d.codegen.text
            assert ">>" not in d.codegen.text

    def _setup_decompiling_fmt_get_space(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x4020F0]
        proj.analyses.VariableRecoveryFast(f)
        cca = proj.analyses.CallingConvention(f)
        f.prototype = cca.prototype
        f.calling_convention = cca.cc
        f.prototype_source = PrototypeSource.USER  # so it's not overwritten

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes("AMD64", "linux")
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_decompiling_fmt_get_space(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_decompiling_fmt_get_space()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            assert re.search(r"if \([^v]*v1 [=!]= 32\)", d.codegen.text) is not None
            assert re.search(r"if \([^v]*v1 [=!]= 9\)", d.codegen.text) is not None
            assert d.codegen.text.count("return v1;") == 1

    def _setup_decompiling_fmt_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        xdectoumax = proj.kb.functions[0x406010]
        proj.analyses.VariableRecoveryFast(xdectoumax)
        cca = proj.analyses.CallingConvention(xdectoumax)
        assert cca.prototype is not None
        xdectoumax.prototype = cca.prototype
        xdectoumax.calling_convention = cca.cc
        assert isinstance(xdectoumax.prototype.returnty, SimTypeInt)

        f = proj.kb.functions[0x401900]
        proj.analyses.VariableRecoveryFast(f)
        cca = proj.analyses.CallingConvention(f)
        f.prototype = cca.prototype
        f.calling_convention = cca.cc
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_fmt_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_fmt_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            # optind is only compared as a signed int; the flags thunk of `cmp eax, ebp` zero-extends it into cc_dep1,
            # which must not type it as unsigned
            assert "extern int optind;" in d.codegen.text

            # function arguments must be a0 and a1. they cannot be renamed
            assert re.search(r"int main\([\s\S]+ a0, [\s\S]+a1[\S]*\)", d.codegen.text) is not None

            assert (
                "max_width = (int)xdectoumax(" in d.codegen.text
                or "max_width = xdectoumax(" in d.codegen.text
                or re.search(r"(\w+) = xdectoumax[^;]+;\s*max_width = \1;", d.codegen.text)
            )
            assert "goal_width = xdectoumax(" in d.codegen.text or re.search(
                r"(\w+) = xdectoumax[^;]+;\s*goal_width = \1;", d.codegen.text
            )
            assert (
                "max_width = goal_width + 10;" in d.codegen.text
                or "max_width = ((int)(goal_width + 10));" in d.codegen.text
            )

            # by default, largest_successor_tree_outside_loop in RegionIdentifier is set to True, which means the
            # getopt_long() == -1 case should be entirely left outside the loop. by ensuring the call to error(0x1) is
            # within the last few lines of decompilation output, we ensure the -1 case is indeed outside the loop.
            last_lines = "\n".join(line.strip(" ") for line in d.codegen.text.split("\n")[-10:])
            # the dereference of __errno_location() renders as `errno`
            assert 'error(1, errno, "%s");' in last_lines

    def _setup_decompiling_fmt_paragraph_dowhile(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt_O0")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x403C78]
        cca = proj.analyses.CallingConvention(f)
        f.prototype = cca.prototype
        f.calling_convention = cca.cc
        return proj, cfg, f

    @structuring_algo("phoenix")
    def test_decompiling_fmt_paragraph_dowhile(self, decompiler_options_dict: DecompilerOptionsDict):
        """Test that a while(true) with two breaks to the same exit is structured as do-while with break."""
        proj, cfg, f = self._setup_decompiling_fmt_paragraph_dowhile()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            code = d.codegen.text

            # the inner loop should be a do-while, not while(true)
            assert "} while (" in code, "Inner loop should be structured as do-while"
            # there should be a break inside the do-while for the mid-loop exit
            assert "break;" in code, "do-while should contain a break for the mid-loop exit"
            # there should be no spurious continue that makes code unreachable
            assert "\n            continue;\n" not in code, "No spurious continue should appear in the do-while body"

    def _setup_decompiling_fmt0_main(self):
        bin_path = os.path.join(test_location, "x86_64", "fmt_0")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["main"]
        cca = proj.analyses.CallingConvention(f)
        f.prototype = cca.prototype
        f.calling_convention = cca.cc
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_fmt0_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_fmt0_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            # ensure the default case node is not duplicated
            cases = set(re.findall(r"case \d+:", d.codegen.text))
            assert cases.issuperset(
                {"case 99:", "case 103:", "case 112:", "case 115:", "case 116:", "case 117:", "case 119:"}
            )

    def _setup_expr_collapsing(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "deep_expr")
        proj = angr.Project(bin_path, auto_load_libs=False)

        proj.analyses.CFGFast(normalize=True)
        return proj

    @for_all_structuring_algos
    def test_expr_collapsing(self, decompiler_options_dict: DecompilerOptionsDict):
        proj = self._setup_expr_collapsing()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(proj.kb.functions["main"], options=decompiler_options, expr_collapse_depth=5)
            assert d.codegen is not None and isinstance(d.codegen.text, str) and d.codegen.map_pos_to_node is not None

            assert "..." in d.codegen.text, "codegen should have a too-deep expression replaced with '...'"
            collapsed = d.codegen.map_pos_to_node.get_node(d.codegen.text.find("..."))
            assert collapsed is not None, "collapsed node should appear in map"
            assert collapsed.collapsed, "collapsed node should be marked as collapsed"
            collapsed.collapsed = False
            old_len = len(d.codegen.text)
            d.codegen.regenerate_text()
            new_len = len(d.codegen.text)
            assert new_len > old_len, "un-collapsing node should expand decompilation output"

    def _setup_decompiling_dirname_x2nrealloc(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dirname")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["x2nrealloc"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_dirname_x2nrealloc(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_dirname_x2nrealloc()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert "__CFADD__" in d.codegen.text

    def _setup_decompiling_division3(self):
        bin_path = os.path.join(test_location, "i386", "decompiler", "division3")
        proj = angr.Project(bin_path, auto_load_libs=False)

        proj.analyses.CFGFast(normalize=True)

        # disable eager returns simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )
        return proj, all_optimization_passes

    @for_all_structuring_algos
    def test_decompiling_division3(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, all_optimization_passes = self._setup_decompiling_division3()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(
                proj.kb.functions["division3"], optimization_passes=all_optimization_passes, options=decompiler_options
            )
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            # get the returned expression from the return statement
            # e.g., retexpr will be "v2" if the return statement is "  return v2;"
            lines = d.codegen.text.split("\n")
            retexpr = next(line for line in lines if "return " in line).strip(" ;")[7:]

            # find the statement "v2 = v0 / 3"
            div3 = [line for line in lines if re.match(retexpr + r" = [av]\d+ / 3;", line.strip(" ")) is not None]
            assert len(div3) == 1, f"Cannot find statement {retexpr} = v0 / 3."
            # find the statement "v2 = v0 * 7"
            mul7 = [line for line in lines if re.match(retexpr + r" = [av]\d+ \* 7;", line.strip(" ")) is not None]
            assert len(mul7) == 1, f"Cannot find statement {retexpr} = v0 * 7."

    def test_decompiling_modulo_7ffffff(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "divisions_gcc_O1.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        proj.analyses.CFGFast(normalize=True)

        d = proj.analyses.Decompiler(proj.kb.functions["lehmer_rng"], options=decompiler_options)
        assert d.codegen is not None and isinstance(d.codegen.text, str)

        print_decompilation_result(d)
        assert re.search(r"\([av]\d \* 48271\) % 0x7fffffff;", d.codegen.text) is not None

    # @for_all_structuring_algos
    def _setup_decompiling_dirname_quotearg_n_options(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dirname")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["quotearg_n_options"]
        return proj, cfg, f

    # @for_all_structuring_algos
    @structuring_algo("dream")
    def test_decompiling_dirname_quotearg_n_options(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_dirname_quotearg_n_options()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

    def _setup_decompiling_simple_ctfbin_modulo(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "simple_ctfbin_modulo")
        proj = angr.Project(bin_path, auto_load_libs=False)

        proj.analyses.CFGFast(normalize=True)
        return proj

    @for_all_structuring_algos
    def test_decompiling_simple_ctfbin_modulo(self, decompiler_options_dict: DecompilerOptionsDict):
        proj = self._setup_decompiling_simple_ctfbin_modulo()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(proj.kb.functions["encrypt"], options=decompiler_options)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            assert "% 61" in d.codegen.text, "Modulo simplification failed."

    def _setup_struct_access(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "struct_access")
        proj = angr.Project(bin_path, auto_load_libs=False)

        proj.analyses.CFGFast(normalize=True)

        typedefs = angr.types.parse_file("""
        struct A {
            int a1;
            int a2;
            int a3;
        };

        struct B {
            struct A b1;
            struct A b2;
        };

        struct C {
            int c1;
            struct B c2[10];
            int c3[10];
            struct C *c4;
        };
        """)
        return proj, typedefs

    @for_all_structuring_algos
    def test_struct_access(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, typedefs = self._setup_struct_access()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(proj.kb.functions["main"], options=decompiler_options)
            assert d.cache is not None and d.cache.clinic is not None
            assert d.func.addr in proj.kb.dec_variables

            vmi: VariableManagerInternal = proj.kb.dec_variables["main"]
            vmi.set_variable_type(
                next(iter(vmi.find_variables_by_stack_offset(-0x148))),
                SimTypePointer(typedefs[1]["struct C"]),
                all_unified=True,
                mark_manual=True,
            )
            unified = vmi.unified_variable(next(iter(vmi.find_variables_by_stack_offset(-0x148))))
            assert unified is not None
            unified.name = "c_ptr"
            unified.renamed = True

            vmi.set_variable_type(
                next(iter(vmi.find_variables_by_stack_offset(-0x140))),
                SimTypePointer(typedefs[1]["struct B"]),
                all_unified=True,
                mark_manual=True,
            )
            unified = vmi.unified_variable(next(iter(vmi.find_variables_by_stack_offset(-0x140))))
            assert unified is not None
            unified.name = "b_ptr"
            unified.renamed = True

            # NOTE TO WHOEVER SEES THIS
            # this is an INCOMPLETE way to set the type of an argument
            # you also need to change the function prototype
            vmi.set_variable_type(
                next(iter(vmi.find_variables_by_register("rdi"))), SimTypeInt(), all_unified=True, mark_manual=True
            )
            unified = vmi.unified_variable(next(iter(vmi.find_variables_by_register("rdi"))))
            assert unified is not None
            unified.name = "argc"
            unified.renamed = True
            # variable types were edited on kb.dec_variables; force a fresh decompilation so the new
            # types drive codegen (the default reuses the cached codegen AST as-is).
            d = proj.analyses.Decompiler(
                proj.kb.functions["main"],
                options=decompiler_options,
                regen_clinic=True,
            )
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            print_decompilation_result(d)

            # TODO c_val
            assert "b_ptr = &c_ptr->c2[argc];" in d.codegen.text
            assert "c_ptr->c3[argc] = argc;" in d.codegen.text
            assert "c_ptr->c2[argc].b2.a2 = argc;" in d.codegen.text
            assert "b_ptr += 1;" in d.codegen.text
            assert "return c_ptr->c4->c2[argc].b2.a2;" in d.codegen.text

    def _setup_call_return_variable_folding(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ls_gcc_O0")
        proj = angr.Project(bin_path, auto_load_libs=False)

        # a region-scoped CFG subtly changes the recovered return type of align_nstrftime, so the
        # whole-binary CFG must stay; CompleteCallingConventions is scoped to the call tree instead.
        cfg = proj.analyses.CFGFast(normalize=True)
        callgraph = proj.kb.functions.callgraph.to_networkx()
        funcs = networkx.descendants(callgraph, 0x40ADE4) | {0x40ADE4}  # print_long_format
        proj.analyses.CompleteCallingConventions(cfg=cfg, prioritize_func_addrs=funcs, skip_other_funcs=True)
        return proj

    @for_all_structuring_algos
    def test_call_return_variable_folding(self, decompiler_options_dict: DecompilerOptionsDict):
        proj = self._setup_call_return_variable_folding()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = proj.analyses.Decompiler(proj.kb.functions["print_long_format"], options=decompiler_options)
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)

            print_decompilation_result(dec)

            assert "if (timespec_cmp(" in dec.codegen.text or "if ((int)timespec_cmp(" in dec.codegen.text
            assert "&& localtime_rz(" in dec.codegen.text

    def _setup_cascading_boolean_and(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "test_cascading_boolean_and")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)

        # disable deoptimizations based on optimizations (it's a non-optimized simple binary)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS + CONDENSING_OPTS
        )
        return proj, cfg, all_optimization_passes

    @structuring_algo("sailr")
    def test_cascading_boolean_and(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes = self._setup_cascading_boolean_and()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = proj.analyses.Decompiler(
                proj.kb.functions["foo"],
                cfg=cfg,
                options=decompiler_options,
                optimization_passes=all_optimization_passes,
            )
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)
            print_decompilation_result(dec)
            assert dec.codegen.text.count("goto") == 1  # should have only one goto

    def _setup_decompiling_tee_O2_x2nrealloc(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tee_O2")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["x2nrealloc"]

        # disable eager returns simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )
        return proj, cfg, f, all_optimization_passes

    @for_all_structuring_algos
    def test_decompiling_tee_O2_x2nrealloc(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_decompiling_tee_O2_x2nrealloc()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f,
                cfg=cfg.model,
                options=decompiler_options,
                optimization_passes=all_optimization_passes,
            )
            print_decompilation_result(d)

            # ensure xalloc_die() is within its own block
            lines = [line.strip("\n ") for line in d.codegen.text.split("\n")]
            for i, line in enumerate(lines):
                if line.startswith("xalloc_die();"):
                    assert lines[i - 1].strip().startswith("if")
                    assert lines[i + 1].strip() == "}"
                    break
            else:
                assert False, "xalloc_die() is not found"

    def _setup_decompiling_mv0_main(self):
        bin_path = os.path.join(test_location, "x86_64", "mv_0")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["main"]

        # disable eager returns simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )
        return proj, cfg, f, all_optimization_passes

    @for_all_structuring_algos
    def test_decompiling_mv0_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_decompiling_mv0_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

    def _setup_decompiling_dirname_last_component_missing_loop(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dirname")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["last_component"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_dirname_last_component_missing_loop(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_dirname_last_component_missing_loop()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert d.codegen.text.count("for (") == 2  # two loops

    def _setup_decompiling_tee_O2_tail_jumps(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tee_O2")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        # argmatch_die
        f = proj.kb.functions["__argmatch_die"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_tee_O2_tail_jumps(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_tee_O2_tail_jumps()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)
            assert "usage(" in d.codegen.text

            # setlocale_null_androidfix
            f2 = proj.kb.functions["setlocale_null_androidfix"]
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f2, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)
            assert "setlocale(" in d.codegen.text
            assert "NULL);" in d.codegen.text, "The arguments for setlocale() are missing"

    def _setup_decompiling_du_di_set_alloc(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "du")
        # di_ent_hash/di_ent_compare/di_ent_free are never called, only passed as function pointers;
        # they must exist in the CFG for the function-pointer resolution this test asserts on.
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x406918,  # di_set_alloc
            extra_func_addrs=(0x40683C, 0x4068AB, 0x4068E1),  # di_ent_hash, di_ent_compare, di_ent_free
            expand_call_tree=False,
            run_ccc=False,
        )

        f = proj.kb.functions["di_set_alloc"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_du_di_set_alloc(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_du_di_set_alloc()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            # addresses in function pointers should be correctly resolved into function pointers
            assert "di_ent_hash, di_ent_compare, di_ent_free" in d.codegen.text

    def _setup_decompiling_du_humblock_missing_conditions(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "du")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x410069,  # humblock
            run_ccc=False,
        )

        f = proj.kb.functions["humblock"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_du_humblock_missing_conditions(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_du_humblock_missing_conditions()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert d.codegen.text.count("goto") == 0
            assert d.codegen.text.count("break;") > 0

    def _setup_decompiling_setb(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "basenc")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["c_isupper"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_setb(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_setb()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert f.prototype is not None and f.prototype.returnty is not None and f.prototype.returnty.size == 8
            assert "a0 - 65 < 26;" in d.codegen.text

    def _setup_decompiling_tac_base_len(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tac")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["base_len"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_tac_base_len(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_tac_base_len()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            spaceless_text = d.codegen.text.replace(" ", "").replace("\n", "")
            assert "==47" in spaceless_text or "!=47" in spaceless_text

    def _setup_decompiling_dd_argmatch_to_argument_noeagerreturns(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dd")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        # disable code duplication
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = proj.kb.functions["argmatch_to_argument"]
        return proj, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_dd_argmatch_to_argument_noeagerreturns(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_decompiling_dd_argmatch_to_argument_noeagerreturns()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f,
                cfg=cfg.model,
                options=set_decompiler_option(decompiler_options, [("cstyle_ifs", False)]),
                optimization_passes=all_optimization_passes,
            )
            print_decompilation_result(d)

            # break should always be followed by a curly brace, not another statement
            t = d.codegen.text.replace(" ", "").replace("\n", "")
            if "break;" in t:
                assert "break;}" in t
                t = t.replace("break;}", "")
                assert "break;" not in t

            # continue should always be followed by a curly brace, not another statement
            if "continue;" in t:
                assert "continue;}" in t
                t = t.replace("continue;}", "")
                assert "continue;" not in t

    def _setup_decompiling_dd_argmatch_to_argument_eagerreturns(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dd")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["argmatch_to_argument"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_dd_argmatch_to_argument_eagerreturns(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_dd_argmatch_to_argument_eagerreturns()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=set_decompiler_option(decompiler_options, [("cstyle_ifs", False)])
            )
            print_decompilation_result(d)

            # return should always be followed by a curly brace, not another statement
            t = d.codegen.text.replace(" ", "").replace("\n", "")
            return_stmt_ctr = 0
            for m in re.finditer(r"return[^;]+;", t):
                return_stmt_ctr += 1
                assert t[m.start() + len(m.group(0))] == "}"

            if return_stmt_ctr == 0:
                assert False, "Cannot find any return statements."

            # continue should always be followed by a curly brace, not another statement
            if "continue;}" in t:
                t = t.replace("continue;}", "")
                assert "continue;" not in t

    def _setup_decompiling_remove_write_protected_non_symlink(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "remove.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)

        # disable code duplication
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = proj.kb.functions["write_protected_non_symlink"]
        return proj, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_decompiling_remove_write_protected_non_symlink(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_decompiling_remove_write_protected_non_symlink()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for algo, decompiler_options in decompiler_options_dict.items():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            assert "faccessat(" in d.codegen.text
            if algo == SAILRStructurer.NAME:
                # make sure there is one label
                all_labels = set()
                all_gotos = set()
                for m in re.finditer(r"LABEL_[^:;]+:", d.codegen.text):
                    all_labels.add(m.group(0)[:-1])
                for m in re.finditer(r"goto ([^;]+);", d.codegen.text):
                    all_gotos.add(m.group(1))
                assert len(all_labels) == 2
                assert len(all_gotos) == 2
                assert all_labels == all_gotos
            else:
                # dream
                assert "LABEL_" not in d.codegen.text
                assert "goto" not in d.codegen.text

            # ensure all return values are still there
            assert "1;" in d.codegen.text
            assert "0;" in d.codegen.text
            assert "-1;" in d.codegen.text or "0xffffffff" in d.codegen.text

    def _setup_decompiling_split_lines_split(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "split.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["lines_split"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_split_lines_split(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_split_lines_split()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert d.codegen.text.count("goto ") == 1

    def _setup_decompiling_ptx_fix_output_parameters(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ptx.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["fix_output_parameters"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_ptx_fix_output_parameters(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_ptx_fix_output_parameters()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert len(list(re.findall(r"LABEL_[^;:]+:", d.codegen.text))) in {1, 2}

    def _setup_decompiling_dd_advance_input_after_read_error(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dd.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["advance_input_after_read_error"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_dd_advance_input_after_read_error(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_dd_advance_input_after_read_error()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            condensed = d.codegen.text.replace(" ", "").replace("\n", "")
            #         if (*((int *)&input_seek_errno) == 29)
            #             return 1;
            #         v1 = __errno_location();
            #         *(v1) = *((int *)&input_seek_errno);
            m = re.search(r"[*(]*(\w+)\)*=[^=;]*input_seek_errno[^=;]*;", condensed)
            assert m is not None
            v_input_seed_errno = m.group(1)
            assert re.search(v_input_seed_errno + r"=__errno_location\(\);", condensed)

    def _setup_decompiling_dd_iwrite(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dd.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x401820]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_dd_iwrite(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_dd_iwrite()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert "amd64g_calculate_condition" not in d.codegen.text  # we should rewrite the ccall to expr == 0
            assert "a1 == a1" not in d.codegen.text

    def _setup_decompiling_uname_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "uname.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_uname_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_uname_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            # the ternary expression should not be propagated, if a ternary expression exists at all.
            assert d.codegen.text.count("?") in {0, 1}

    def _setup_decompiling_prototype_recovery_two_blocks(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stty.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["screen_columns"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_prototype_recovery_two_blocks(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_prototype_recovery_two_blocks()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)

            assert proj.kb.functions["xstrtol"].prototype is not None
            assert proj.kb.functions["xstrtol"].prototype.args is not None
            assert len(proj.kb.functions["xstrtol"].prototype.args) == 5
            assert re.search(r"xstrtol\([^\n,]+, [^\n,]+, [^\n,]+, [^\n,]+, [^\n,]+\)", d.codegen.text) is not None

    def _setup_decompiling_rewrite_negated_cascading_logical_conjunction_expressions(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stty.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x4013E0]

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_decompiling_rewrite_negated_cascading_logical_conjunction_expressions(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, f, all_optimization_passes = (
            self._setup_decompiling_rewrite_negated_cascading_logical_conjunction_expressions()
        )
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            # expected: if (*(v4) || *((char *)*((long long *)a1)) != (char)a3 || a0 == *((long long *)a1) || (v5 & -0x100))
            # also acceptable: if (!v3 && *(a1)->field_0 == a3 && a0 != *(a1) && !(v2 & 0xffffffffffffff00))
            and_count = d.codegen.text.count("&&")
            or_count = d.codegen.text.count("||")
            assert (or_count == 3 and and_count == 0) or (and_count == 3 and or_count == 0)

    def _setup_decompiling_base32_basenc_do_decode(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "base32-basenc.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)

        f = proj.kb.functions["do_decode"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_base32_basenc_do_decode(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_base32_basenc_do_decode()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert "finish_and_exit(" in d.codegen.text
            assert "goto" not in d.codegen.text

    def _setup_decompiling_sort_specify_nmerge(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "sort.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["specify_nmerge"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_sort_specify_nmerge(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_sort_specify_nmerge()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert "goto" not in d.codegen.text

    def _setup_decompiling_ls_print_many_per_line(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ls.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["print_many_per_line"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_ls_print_many_per_line(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_ls_print_many_per_line()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            # it should make somewhat sense
            assert "calculate_columns(" in d.codegen.text
            assert "putchar_unlocked(eolbyte)" in d.codegen.text

    def _setup_who_condensing_opt_reversion(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "who.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["scan_entries"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_who_condensing_opt_reversion(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        This testcase verifies that all the Irreducible Statement Condensing (ISC) optimizations are reverted by
        the ReturnDuplicatorLow and the CrossJumpReverter optimizations passes. These optimization passes implement
        the deoptimization techniques described in the SAILR paper for dealing with ISC opts.

        Additionally, there is some special ordering to edge virtualization that is required to make this testcase
        work. The default edge virtualization order (post-ordering) will lead to two gotos.
        virtualizing 0x401361 -> 0x4012b5 will lead to only one goto (because it's the edge that the
        compiler's optimizations created). Either way, these gotos can be eliminated by the CrossJumpReverter
        duplicating the statement at the end of the goto, after ReturnDuplicatorLow has fixed up the return statements.
        """
        proj, cfg, f = self._setup_who_condensing_opt_reversion()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, preset=DECOMPILATION_PRESETS["full"]
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("goto ") == 0

    def _setup_decompiling_tr_build_spec_list(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tr.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)

        # Interestingly, this case needs the DuplicationReverter to be disabled because it creates code that is in
        # many ways better than the source code, but divergent from it.
        # See testcase test_tr_build_spec_list_deduplication for more information.
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=[DuplicationReverter]
        )
        f = proj.kb.functions["build_spec_list"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_decompiling_tr_build_spec_list(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_decompiling_tr_build_spec_list()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            # Without the CrossJumpReverter this function structures with four gotos. The pass used to bring that to
            # zero only because the copies it made of the goto target had no outgoing edge: the two duplicated
            # find_bracketed_repeat() calls fell out of their branches and skipped the `if (!err)` handling that follows
            # the call. With the copies wired to the target's successor the join stays, and three gotos remain.
            assert d.codegen is not None and d.codegen.text is not None
            assert d.codegen.text.count("goto") < 4
            assert d.codegen.text.count("find_bracketed_repeat(") == 3

    def _setup_decompiling_sha384sum_digest_bsd_split_3(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "sha384sum-digest.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=[CrossJumpReverter, ReturnDuplicatorLow]
        )
        f = proj.kb.functions["bsd_split_3"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_decompiling_sha384sum_digest_bsd_split_3(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_decompiling_sha384sum_digest_bsd_split_3()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            # there should be two goto statements when only high return duplication is available
            assert d.codegen.text.count("goto ") == 2

    def _setup_eliminating_stack_canary_reused_stack_chk_fail_call(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "cksum-digest.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["split_3"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_eliminating_stack_canary_reused_stack_chk_fail_call(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_eliminating_stack_canary_reused_stack_chk_fail_call()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert "return " in d.codegen.text
            assert "stack_chk_fail" not in d.codegen.text

    def _setup_decompiling_tr_card_of_complement(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tr.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes("AMD64", "linux")
        f = proj.kb.functions["card_of_complement"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_decompiling_tr_card_of_complement(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_decompiling_tr_card_of_complement()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)
            assert "goto " not in d.codegen.text

    def _setup_decompiling_printenv_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "printenv.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_printenv_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_printenv_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)
            text = d.codegen.text
            # the matching loop switches on the next environment character: '=' with more argument characters left
            # advances both pointers like the default case does (0x400964 -> 0x400944), which takes one goto since
            # the default case cannot follow case 61; a NUL character or a match leaves the matching loop
            assert text.count("goto ") <= 1
            assert re.search(r"case 0:\s*break;", text) is not None
            assert re.search(r"continue;\s*\}\s*break;\s*\}", text) is not None

    def _setup_decompiling_ls_ubuntu2204_sub_414cb0(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ls_ubuntu2204")
        proj = angr.Project(bin_path)
        cfg = proj.analyses.CFGFast(normalize=True)
        f = proj.kb.functions[0x414CB0]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_ls_ubuntu2204_sub_414cb0(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_ls_ubuntu2204_sub_414cb0()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)
            code = d.codegen.text
            for needed in ("iswprint(", "mbsinit(", "memcmp(", "dcgettext(", "strlen("):
                assert needed in code, (
                    f"sub_414cb0 decompilation is missing {needed!r}; structuring likely discarded most of the "
                    f"function body."
                )

    def _setup_decompiling_functions_with_unknown_simprocedures(self):
        bin_path = os.path.join(test_location, "i386", "cgc_HIGHCOO.elf")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses[CompleteCallingConventionsAnalysis].prep()()
        f = proj.kb.functions["cgc_recv_haiku"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_decompiling_functions_with_unknown_simprocedures(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_functions_with_unknown_simprocedures()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            cgc_allocate_call = re.search(r"cgc_allocate\(([^\n]+)\)", d.codegen.text)
            assert cgc_allocate_call is not None, "Expect a call to cgc_allocate(), found None"
            comma_count = cgc_allocate_call.group(1).count(",")
            assert comma_count == 2, f"Expect cgc_allocate() to have three arguments, found {comma_count + 1}"

    def _setup_reverting_switch_lowering_cksum_digest_print_filename(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "cksum-digest.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )

        proj.analyses[CompleteCallingConventionsAnalysis].prep()()
        f = proj.kb.functions["print_filename"]
        # force the return type to void to avoid an over-aggressive region-to-ITE conversion
        assert f.prototype is not None
        f.prototype.returnty = SimTypeBottom("void")
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_reverting_switch_lowering_cksum_digest_print_filename(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, all_optimization_passes, f = self._setup_reverting_switch_lowering_cksum_digest_print_filename()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert "switch" in d.codegen.text
            assert "case 10:" in d.codegen.text
            assert "case 13:" in d.codegen.text
            assert "case 92:" in d.codegen.text
            assert "default:" in d.codegen.text
            assert "goto" not in d.codegen.text
            assert "continue;" in d.codegen.text

            # ensure continue appears in between case 92: and default:
            case_92_index = d.codegen.text.find("case 92:")
            continue_index = d.codegen.text.find("continue;")
            default_index = d.codegen.text.find("default:")
            assert case_92_index < continue_index < default_index

            # ensure the logic after switch-case remains (incorrect structuring may drop it)
            lines = [line.strip(" \n") for line in d.codegen.text.split("\n")]
            default_line = next((i for i, line in enumerate(lines) if line == "default:"), None)
            assert default_line is not None, "default case not found"
            end_switch_line = next((i for i, line in enumerate(lines[default_line:]) if line == "}"), None)
            assert end_switch_line is not None, "end of switch-case not found"
            end_switch_line += default_line
            following_logic = lines[end_switch_line + 1 : end_switch_line + 6]
            assert len(following_logic) == 5, "Unexpected number of lines after switch-case"
            # expected:
            #     v1 = p[1];
            #     ptr = &p[1];   (or "ptr = p + 1;" when the local is typed as an element pointer)
            #     if (!p[1])
            #         return;
            # }
            expected = [
                r"[a-zA-Z0-9]+ = [a-zA-Z0-9\[\]]+;",
                r"[a-zA-Z0-9]+ = (?:&[a-zA-Z0-9\[\]]+|[a-zA-Z0-9]+ \+ \d+);",
                r"if \(![a-zA-Z0-9\[\]]+\)",
                r"return;",
                r"}",
            ]
            for line, exp in zip(following_logic, expected):
                assert re.fullmatch(exp, line) is not None, f"Expected line matching '{exp}', found '{line}'"

    def _setup_disabled_test_reverting_switch_lowering_cksum_digest_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "cksum-digest.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )

        f = proj.kb.functions["main"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def disabled_test_reverting_switch_lowering_cksum_digest_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_disabled_test_reverting_switch_lowering_cksum_digest_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert "case 4294967165:" in d.codegen.text
            assert "case 4294967166:" in d.codegen.text

    def _setup_reverting_switch_lowering_filename_unescape(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "b2sum-digest.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )

        f = proj.kb.functions["filename_unescape"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_reverting_switch_lowering_filename_unescape(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_reverting_switch_lowering_filename_unescape()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("switch ") == 2
            assert d.codegen.text.count("case 92:") == 2
            assert d.codegen.text.count("case 0:") == 1
        # TODO: structuring failed when removing this goto with ReturnDuplicatorLow.
        #  Fix in: https://github.com/angr/angr/issues/4252
        # assert "goto" not in d.codegen.text
        # TODO: the following check requires angr decompiler to implement assignment de-duplication
        # assert d.codegen.text.count("case 110:") == 1
        # TODO: the following check requires angr decompiler correctly support rewriting gotos inside nested loops and
        # switch-cases into break nodes.
        # assert d.codegen.text.count("break;") == 5

    def _setup_reverting_switch_lowering_range_check_unzip(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "unzip_gcc17_O0.stripped")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )

        # TestExtraField(): a loop around a switch on the extra-field ID, whose cases switch again on a status
        # code. PK_MEM3 (6) and PK_MEM4 (7) are the two consecutive values behind the range check.
        f = proj.kb.functions[0x4131E7]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_reverting_switch_lowering_range_check_unzip(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_reverting_switch_lowering_range_check_unzip()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen is not None
            text = d.codegen.text
            assert text is not None
            # every goto needs a label to jump to; these used to point at blocks that were thrown away
            used_labels = set(re.findall(r"goto\s+(LABEL_\w+);", text))
            defined_labels = set(re.findall(r"^\s*(LABEL_\w+):", text, re.MULTILINE))
            assert not used_labels - defined_labels, f"undefined labels: {sorted(used_labels - defined_labels)}"

            # the range check covers 6 and 7, so both must appear as plain cases
            assert "case 6:" in text
            assert "case 7:" in text

            # the outer switch and its shared-body group must still be there
            for case_value in (9, 13133, 19521, 25922, 29761):
                assert f"case {case_value}:" in text

    def _setup_reverting_switch_clustering_and_lowering_cat_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "cat.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier]
        )

        f = proj.kb.functions["main"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_reverting_switch_clustering_and_lowering_cat_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_reverting_switch_clustering_and_lowering_cat_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("switch (") == 1
        # FIXME: Test default case handling

    def _setup_reverting_switch_clustering_and_lowering_cat_main_no_endpoint_dup(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "cat.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        # enable Lowered Switch Simplifier, disable duplication
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", additional_opts=[LoweredSwitchSimplifier], disable_opts=DUPLICATING_OPTS
        )

        f = proj.kb.functions["main"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_reverting_switch_clustering_and_lowering_cat_main_no_endpoint_dup(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, all_optimization_passes, f = (
            self._setup_reverting_switch_clustering_and_lowering_cat_main_no_endpoint_dup()
        )
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("switch (") == 1
            assert "case 65:" in d.codegen.text
            assert "case 69:" in d.codegen.text
            assert "case 84:" in d.codegen.text
            assert "case 98:" in d.codegen.text
            assert "case 101:" in d.codegen.text
            assert "case 110:" in d.codegen.text
            assert "case 115:" in d.codegen.text
            assert "case 116:" in d.codegen.text
            assert "case 117:" in d.codegen.text
            assert "case 118:" in d.codegen.text
        # FIXME: Test default case handling

    def _setup_reverting_switch_clustering_and_lowering_fmt_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        all_optimization_passes = DECOMPILATION_PRESETS["fast"].get_optimization_passes(
            "AMD64",
            "linux",
            disable_opts=CONDENSING_OPTS,
        )

        f = proj.kb.functions["main"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_reverting_switch_clustering_and_lowering_fmt_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_reverting_switch_clustering_and_lowering_fmt_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("switch (") == 1
            cases = [
                112,
                116,
                4294967166,
                117,
                115,
                99,
                4294967165,
                119,
                103,
            ]
            for case_ in cases:
                assert f"case {case_}:" in d.codegen.text
            assert "default:" in d.codegen.text

            # ensure "v14 = fmt(stdin, "-");" shows up before "optind < a0"
            lines = d.codegen.text.split("\n")
            a0_assignment_line = next(line for line in lines if " = a0;" in line)
            a0_var = a0_assignment_line.split(" = ")[0].strip()
            fmt_line = next(i for i, line in enumerate(lines) if 'fmt(stdin, "-");' in line)
            # optind and a0 are typed unsigned; jge compares signed
            optind_cmp = re.compile(rf"(?:\(int\))?optind < (?:\(int\))?{re.escape(a0_var)}\b")
            optind_line = next(i for i, line in enumerate(lines) if optind_cmp.search(line))
            return_line = next(i for i, line in enumerate(lines) if "do not return" not in line and "return " in line)
            assert 0 <= fmt_line < return_line and 0 <= optind_line < return_line

    def _setup_reverting_switch_clustering_and_lowering_mv_o2_main(self):
        bin_path = os.path.join(test_location, "x86_64", "mv_-O2")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions()
        all_optimization_passes = DECOMPILATION_PRESETS["fast"].get_optimization_passes(
            "AMD64",
            "linux",
            disable_opts=CONDENSING_OPTS,
        )

        f = proj.kb.functions["main"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_reverting_switch_clustering_and_lowering_mv_o2_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_reverting_switch_clustering_and_lowering_mv_o2_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("switch (") == 1
            cases = [
                102,
                116,
                118,
                128,
                105,
                110,
                83,
                4294967165,  # -131
                4294967166,  # -130
                90,
                98,
            ]
            for case_ in cases:
                assert f"case {case_}:" in d.codegen.text
            assert "default:" in d.codegen.text

            # we test a few other things
            # 1. after proper structuring, the function returns a variable (e.g., "return v55 ^ 1;"), and this variable
            #    must be defined above it like the following:
            #        v55 &= do_move(v1, v58, v5, *((long long *)&v6), v3);
            #    The assignment of v55 could have been removed due to the incorrect logic in
            #    _find_cyclic_dependent_phis_and_dirty_vvars()
            lines = [line.strip() for line in d.codegen.text.split("\n") if line.strip()]
            assert lines[-1] == "}"
            ret_idx, found = next(
                (i, m)
                for i, m in ((i, re.match(r"return \(?([a-zA-Z_]\w*)", line)) for i, line in enumerate(lines))
                if m
            )
            retvar = found.group(1)
            assert retvar, "Cannot find the variable in the return statement"
            # somewhere above the return statement, there should be a line defining the variable
            assert any(f"{retvar} &= " in line and r"do_move(" in line for line in lines[:ret_idx])

            # 2. the last do-while loop ends with a call to rpl_free(), and there is no goto statement after
            #    we were adding an extra goto statement after the do-while loop due to assignment re-use in
            #    RedundantLableRemover.
            #         v52 = 1;
            #         v53 = 0;
            #         v3 = &v7;
            #         do
            #         {
            #             v54 = v35;
            #             v53 += 1;
            #             v23 = v53 == v34;
            #             v2 = v54[0];
            #             v56 = file_name_concat(v30, last_component(v54[0]), v3);
            #             strip_trailing_slashes(*((long long *)&v7));
            #             v52 &= (int)do_move(v2, v56, v6, *((long long *)&v7), v4);
            #             rpl_free(v56);
            #             v35 = &v54[1];
            #         } while (v53 < v34);
            #     }
            rpl_free_line_id = next(i for i, line in enumerate(lines) if "rpl_free(" in line)
            assert lines[rpl_free_line_id + 2].startswith("} while (")
            assert lines[rpl_free_line_id + 3] == "}" or lines[rpl_free_line_id + 3].startswith("return ")

            # 3. there are no var_xxx in the decompilation output; all virtual variables must be converted to variables
            #    this bug was caused by the incorrect logic in _find_cyclic_dependent_phis_and_dirty_vvars, where
            #    the two assignments above the last do-while loop were incorrectly removed.
            assert "vvar_" not in d.codegen.text

            # 4. there are no existence of "& 0xffffffff00000000". these masking expressions were the result of redundant
            #    full stack variables that were created during SSA and previously not eliminated only because they were
            #    stack variables.
            assert "0xffffffff00000000" not in d.codegen.text

    def _setup_comma_separated_statement_expression_whoami(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "whoami.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_comma_separated_statement_expression_whoami(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_comma_separated_statement_expression_whoami()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert "goto" not in d.codegen.text
            assert d.codegen is not None and d.codegen.text is not None
            # the dereference of __errno_location() now renders as `errno`, so the
            # comma expression this test is about reads `(v = NULL, !errno)`
            assert (
                re.search(r"if \(\w+ != 0xffffffff \|\| \(\w+ = NULL, !errno\)\)", d.codegen.text) is not None
                or re.search(r"if \(\w+ != -1 \|\| \(\w+ = NULL, !errno\)\)", d.codegen.text) is not None
            )

    def _setup_complex_stack_offset_calculation(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "babyheap_level1.1")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions["main"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_complex_stack_offset_calculation(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_complex_stack_offset_calculation()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f,
                cfg=cfg.model,
                options=decompiler_options,
            )
            print_decompilation_result(d)

            # The highest level symptom here is that two variable used are
            # confused and this shows up in the addition types.
            assert "Other Possible Types" not in d.codegen.text

            # check that the variable used in free is different from the one used in atoi
            m = re.search(r"free\([^v]*([^)]+)", d.codegen.text)
            assert m

            var_name = m.group(1)
            assert not re.search(f"atoi.*{var_name}", d.codegen.text)

    def _setup_switch_case_shared_case_nodes_b2sum_digest(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "b2sum-digest_shared_switch_nodes.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["main"]
        return proj, all_optimization_passes, cfg, f

    @for_all_structuring_algos
    def test_switch_case_shared_case_nodes_b2sum_digest(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, all_optimization_passes, cfg, f = self._setup_switch_case_shared_case_nodes_b2sum_digest()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            assert d.codegen.text.count("switch") == 1
            assert d.codegen.text.count("while ") == 2, "Expect two loops"

    def _setup_no_switch_case_touch_touch(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "touch_touch_no_switch.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["touch"]
        return proj, all_optimization_passes, cfg, f

    @for_all_structuring_algos
    def test_no_switch_case_touch_touch(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, all_optimization_passes, cfg, f = self._setup_no_switch_case_touch_touch()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("switch") == 0

    def _setup_disabled_test_continuous_small_switch_cluster(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "touch_touch_no_switch.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes("AMD64", "linux")

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["main"]
        return proj, all_optimization_passes, cfg, f

    @structuring_algo("sailr")
    def disabled_test_continuous_small_switch_cluster(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, all_optimization_passes, cfg, f = self._setup_disabled_test_continuous_small_switch_cluster()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)
            text = d.codegen.text
            text = text.replace("4294967166", "-130")
            text = text.replace("4294967165", "-131")

            assert text.count("switch") == 1
            assert text.count("case -130:") == 1
            assert text.count("case -131:") == 1

    def _setup_eager_returns_simplifier_no_duplication_of_default_case(self):
        bin_path = os.path.join(test_location, "x86_64", "ls_ubuntu_2004")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_eager_returns_simplifier_no_duplication_of_default_case(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, f = self._setup_eager_returns_simplifier_no_duplication_of_default_case()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert "default:" in d.codegen.text
            assert "case 49:" in d.codegen.text
            assert "case 50:" not in d.codegen.text
            assert "case 51:" not in d.codegen.text
            assert "case 52:" not in d.codegen.text

    def _setup_codegen_accessing_negative_offsets(self):
        bin_path = os.path.join(test_location, "x86_64", "ls_ubuntu_2004")
        proj = angr.Project(bin_path)
        _ = proj.analyses.CFGFast(normalize=True, regions=[(0x410FC0, 0x410FC0 + 1000)])
        f = proj.kb.functions[0x410FC0]
        return proj, f

    @structuring_algo("sailr")
    def test_codegen_accessing_negative_offsets(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, f = self._setup_codegen_accessing_negative_offsets()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            # the write cursor into the buffer at a1 + 20 walks backwards: `char *iter; ... iter -= 1; *iter = ...;`
            m = re.search(r"([\w]+) -= 1;", d.codegen.text)
            assert m is not None
            assert re.search(rf"char \*{m.group(1)};", d.codegen.text) is not None
            assert f"*{m.group(1)} = " in d.codegen.text

    def _setup_cssa_incorrect_loop_condition(self):
        bin_path = os.path.join(test_location, "x86_64", "ls_ubuntu_2004")
        proj = angr.Project(bin_path)
        _ = proj.analyses.CFGFast(normalize=True, regions=[(0x416C60, 0x416C60 + 1000)])
        f = proj.kb.functions["_obstack_memory_used"]
        return proj, f

    @structuring_algo("sailr")
    def test_cssa_incorrect_loop_condition(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, f = self._setup_cssa_incorrect_loop_condition()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            # there is a loop in this function. if the loop is discovered as `do { } while (cond);`, the condition must be
            # v3->field_8 where v3 = v1. Incorrect CSSA translation may result in v3 being assigned to v1->field_8.
            #
            # Correct:
            #
            # v1 = a0->field_8;
            # v2 = 0;
            # if (a0->field_8)
            # {
            #     do
            #     {
            #         v3 = v1;
            #         v4 = v3->field_8;
            #         v2 = v2 + v3->field_0 - (char *)v3;
            #         v1 = v4;
            #     } while (v3->field_8);
            # }
            #
            # Incorrect:
            #
            # v1 = a0->field_8;
            # v2 = 0;
            # if (a0->field_8)
            # {
            #     do
            #     {
            #         v3 = v1->field_8;
            #         v2 = v2 + v1->field_0 - (char *)v1;
            #         v1 = v3;
            #     } while (v1->field_8);
            # }
            #
            # We may do better in the future by not propagating the memory read into the loop condition, in which case the
            # loop body will be shorter.

            # find the loop
            loop_match = re.search(r"do\s*\{([^}]*)\}\s*while\s*\(([^)]*)\);", d.codegen.text, re.MULTILINE)
            assert loop_match is not None, "Cannot find the do-while loop in the decompilation output."
            loop_body = loop_match.group(1)
            loop_condition = loop_match.group(2)
            # extract the variable used in the loop condition
            condition_var_match = re.search(r"([\w\d_]+)->field_8", loop_condition)
            assert condition_var_match is not None, "Cannot find the variable used in the loop condition."
            condition_var = condition_var_match.group(1)
            # find all assignments in the loop body
            assignments = re.findall(r"([\w\d_]+)\s*=\s*([^;]+);", loop_body)
            # find the assignment to the condition var
            condition_var_assignment = next(i for i, (var, expr) in enumerate(assignments) if var == condition_var)
            assert condition_var_assignment is not None, (
                f"Cannot find the assignment to {condition_var} in the loop body."
            )
            assert condition_var_assignment == 0, (
                f"The assignment to {condition_var} should be the first assignment in the loop body."
            )

    def _setup_df_add_uint_with_neg_flag_ite_expressions(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "df.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions[0x400EA0]
        all_optimization_passes = DECOMPILATION_PRESETS["fast"].get_optimization_passes(
            "AMD64", "linux", disable_opts=[ITERegionConverter]
        )
        return proj, cfg, f, all_optimization_passes

    @for_all_structuring_algos
    def test_df_add_uint_with_neg_flag_ite_expressions(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_df_add_uint_with_neg_flag_ite_expressions()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f,
                cfg=cfg.model,
                options=decompiler_options,
                optimization_passes=all_optimization_passes,
            )
            print_decompilation_result(d)

            # ITE expressions should not exist. we convert them to if-then-else properly.
            assert "?" not in d.codegen.text
            # ensure there are no empty scopes
            assert "{}" not in d.codegen.text.replace(" ", "").replace("\n", "")

    def _setup_od_else_simplification(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "od_gccO2.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["skip"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_od_else_simplification(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_od_else_simplification()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=set_decompiler_option(decompiler_options, [("cstyle_ifs", False)])
            )
            print_decompilation_result(d)

            text = d.codegen.text
            # find an if-stmt that has the following properties:
            # 1. Condition: (!a0)
            # 2. Has a scope ending in a return
            # 3. Has no else scope after the return
            a0_name = d.clinic.kb.dec_variables[d.func.addr].unified_variable(d.clinic.arg_list[0]).name
            good_if_pattern = r"if \(!" + a0_name + r"\)\s*\{[^}]*return 1;\s*\}(?!\s*else)"
            good_if = re.search(good_if_pattern, text)
            assert good_if is not None

            first_if_location = text.find("if")
            assert first_if_location != -1

            # the first if in the program should have no else, and that first else should be a simple return
            assert first_if_location == good_if.start()

    def _setup_sensitive_eager_returns(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "test_sensitive_eager_returns")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        # eager returns should trigger here
        f1 = proj.kb.functions["bar"]

        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes("AMD64", "linux")
        all_optimization_passes = [
            p
            for p in all_optimization_passes
            if p is not angr.analyses.decompiler.optimization_passes.CrossJumpReverter
        ]
        return proj, cfg, f1, all_optimization_passes

    @structuring_algo("sailr")
    def test_sensitive_eager_returns(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Tests the feature to stop eager returns from triggering on return sites that have
        too many calls. In the `foo` function, this should cause no return duplication.
        See test_sensitive_eager_returns.c for more details.
        """
        proj, cfg, f1, all_optimization_passes = self._setup_sensitive_eager_returns()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](
                f1, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)
            assert d.codegen.text.count("goto ") == 0

            # eager returns should not trigger here
            f2 = proj.kb.functions["foo"]
            d = proj.analyses[Decompiler](
                f2, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)
            assert d.codegen.text.count("goto ") == 1

    def _setup_proper_argument_simplification(self):
        bin_path = os.path.join(test_location, "x86_64", "true_a")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True, show_progressbar=not WORKER)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions[0x404410]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_proper_argument_simplification(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_proper_argument_simplification()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options, save_unoptimized_graph=True)
            print_decompilation_result(d)

            target_addrs = {0x4045D8, 0x404575}
            target_nodes = [node for node in d.clinic.unoptimized_graph if node.addr in target_addrs]

            for target_node in target_nodes:
                # these are the two calls, their last arg should actually be r14
                assert target_node.statements
                assert isinstance(target_node.statements[-1], ailment.Stmt.SideEffectStatement)
                arg = target_node.statements[-1].expr.args[2]
                assert isinstance(arg, ailment.Expr.VirtualVariable)
                assert arg.was_reg
                assert arg.reg_offset == proj.arch.registers["r14"][0]

    def _setup_else_if_scope_printing(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions[0x401900]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_else_if_scope_printing(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_else_if_scope_printing()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text
            # all scopes in the program should never be followed by code or tabs
            for i in re.finditer("{", text):
                idx = i.start()
                assert text[idx + 1] == "\n"

    def _setup_fauxware_read_packet_call_folding_into_store_stmt(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fauxware_read_packet")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_fauxware_read_packet_call_folding_into_store_stmt(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_fauxware_read_packet_call_folding_into_store_stmt()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text
            assert re.search(r"\[read_packet\([^)]*\)\] = 0;", text) is not None

    def _setup_ifelsesimplifier_insert_node_into_while_body(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "angr_4082_cache")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        return proj, cfg

    @structuring_algo("sailr")
    def test_ifelsesimplifier_insert_node_into_while_body(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg = self._setup_ifelsesimplifier_insert_node_into_while_body()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            f = proj.kb.functions[0x4030D0]
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text
            text = text.replace(" ", "").replace("\n", "")
            # Incorrect:
            #     while (true)
            #     {
            #         if (v9 >= v10)
            #             return v9;
            #     }
            # Expected:
            #     while (true)
            #     {
            #         if (v9 >= v10)
            #             return v9;
            #         v8 = 0;
            #         if (read(0x29, &v8, 0x4) != 4)
            #         {
            #             printf("failed to get number\n");
            #             exit(0x1); /* do not return */
            #         }
            #
            # we should not see a right curly brace after return v9;
            assert (
                re.search(r"while\(true\){if\(\w+>=\w+\)return\w+;\w+=0;", text) is not None
                or re.search(r"for\(\w+=0;\w+<\w+;\w+\+=1\){\w+=0", text) is not None
            )

    def _setup_automatic_ternary_creation_1(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "coreutils_test.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["find_int"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_automatic_ternary_creation_1(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Tests that the decompiler can automatically create ternary expressions from regions that look like:
        if (c) {x = a} else {x = b}

        In this sample, the very first if-else structure in the code should be transformed to a ternary expression.
        """
        proj, cfg, f = self._setup_automatic_ternary_creation_1()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text
            # there should be a ternary assignment in the code: x = (c ? a : b);
            assert re.search(r".+ = \(.+\?.+:.+\);", text) is not None

    def _setup_automatic_ternary_creation_2(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "head.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )
        f = proj.kb.functions["head"]
        return proj, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_automatic_ternary_creation_2(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_automatic_ternary_creation_2()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )

            print_decompilation_result(d)
            text = d.codegen.text
            # there should be at least 1 ternary in the code: (c ? a : b);
            assert re.search(r"\(.+\?.+:.+\);", text) is not None

    def _setup_ternary_propagation_1(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stty.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["display_speed"]
        return proj, cfg, f

    @unittest.skip("Disabled until https://github.com/angr/angr/issues/4474 fixed")
    @for_all_structuring_algos
    def test_ternary_propagation_1(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Previously this testcase was enabled because it was testing for something we thought was right.
        Currently, a failure in variable argument causes the CodeMotion optimization to change the code in this
        function, which should otherwise not be changed.

        See the linked issue to know when this can be re-enabled.
        """
        proj, cfg, f = self._setup_ternary_propagation_1()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text
            # all ternary assignments should be destroyed
            assert re.search(r".+ = \(.+\?.+:.+\);", text) is None

            # normal ternary expressions should exist in both calls
            ternary_exprs = re.findall(r"\(.+\?.+:.+\);", text)
            assert len(ternary_exprs) == 2

    def _setup_ternary_propagation_2(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "du.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)

        # disable eager returns simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        # note that this test case will not fold the ternary expression into the call when it's like the following:
        #      fputs_unlocked(v3, *((long long *)&stdout));
        # this is to preserve the original execution order between calls and the load of stdout (we do not know if the
        # calls will alter stdout or not).
        # as such, we must alter the function prototype of fputs_unlocked to get rid of the second argument for this
        # test case to work.
        fputs = proj.kb.functions["fputs_unlocked"]
        assert fputs.prototype is not None
        fputs.prototype.args = (fputs.prototype.args[0],)

        f = proj.kb.functions["print_only_size"]
        return proj, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_ternary_propagation_2(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Tests that single-use ternary expression assignments are propagated:
        x = (c ? a : b);
        puts(x)

        =>

        puts(c ? a : b);
        """
        proj, cfg, all_optimization_passes, f = self._setup_ternary_propagation_2()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )

            print_decompilation_result(d)
            text = d.codegen.text
            # all ternary assignments should be destroyed
            assert re.search(r".+ = \(.+\?.+:.+\);", text) is None

            # normal ternary expressions should exist in both calls
            ternary_exprs = re.findall(r"\(.+\?.+:.+\)", text)
            assert len(ternary_exprs) == 1

    def _setup_return_deduplication(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tsort.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["record_relation"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_return_deduplication(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_return_deduplication()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None

            print_decompilation_result(d)
            text = d.codegen.text

            assert text.count("return") == 1

    def _setup_bool_flipping_type2(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tsort.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["record_relation"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_bool_flipping_type2(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Assures Type2 Boolean Flips near the last statement of a function are not triggered.
        This testcase can also fail if `test_return_deduplication` fails.
        """
        proj, cfg, f = self._setup_bool_flipping_type2()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text

            text = text.replace(" ", "").replace("\n", "")
            # Incorrect:
            #   (unsigned int)v5[0] = strcmp(a0[0], *(a1));
            #   if (!(unsigned int)v5)
            #       return v5;
            #   v6 = v1[6];
            #   v5[0] = a1;
            #   v5[1] = v6;
            #   v1[6] = v5;
            #
            # Expected:
            #   (unsigned int)v5[0] = strcmp(a0[0], *(a1));
            #   if ((unsigned int)v5)
            #   {
            #       v6 = v1[6];
            #       v5[0] = a1;
            #       v5[1] = v6;
            #       v1[6] = v5;
            #   }
            #   return v5;
            assert re.search(r"if\(.+?\)\{.+?\}return", text) is not None

    def _setup_ret_dedupe_fakeret_1(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ptx.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["sort_found_occurs"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_ret_dedupe_fakeret_1(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Tests that returns created during structuring (such as returns in Tail Call optimizations)
        are deduplicated after they have been created.
        """
        proj, cfg, f = self._setup_ret_dedupe_fakeret_1()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text

            text = text.replace(" ", "").replace("\n", "")
            # Incorrect:
            #     v1 = number_of_occurs;
            #     if (!number_of_occurs)
            #         return;
            #     v2 = occurs_table;
            #     v3 = &compare_occurs;
            #     v4 = 48;
            #     qsort();
            # Expected (global variable types inferred from symbol table, no cast needed):
            #     if (number_of_occurs)
            #         qsort(occurs_table, number_of_occurs, 48, compare_occurs);
            assert re.search(r"if\(.+?\).*qsort\(.*\);.*return", text) is not None

    def _setup_ret_dedupe_fakeret_2(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "mkdir.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["announce_mkdir"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_ret_dedupe_fakeret_2(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Tests that returns created during structuring (such as returns in Tail Call optimizations)
        are deduplicated after they have been created.
        """
        proj, cfg, f = self._setup_ret_dedupe_fakeret_2()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text

            text = text.replace(" ", "").replace("\n", "")
            # Incorrect:
            #     if (a1->field_20) {
            #         v0 = v2;
            #         v4 = a1->field_20;
            #         v5 = stdout;
            #         v6 = quotearg_style(0x4, a0);
            #         v7 = v0;
            #         prog_fprintf();
            #     }
            #     while (true) {
            #         return;
            #     }
            # Expected:
            #     if (a1->field_20) {
            #         v0 = v2;
            #         v4 = a1->field_20;
            #         v5 = stdout;
            #         v6 = quotearg_style(0x4, a0);
            #         v7 = v0;
            #         prog_fprintf();
            #     }
            #     return;
            assert re.search(r"if\(.+?\)\{.+?\}return", text) is not None

    def _setup_numfmt_process_field(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "numfmt.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)

        proj.analyses.CompleteCallingConventions(mode=CallingConventionAnalysisMode.VARIABLES, recover_variables=True)

        # disable eager returns simplifier
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )

        f = proj.kb.functions["process_field"]
        return proj, cfg, all_optimization_passes, f

    @structuring_algo("sailr")
    def test_numfmt_process_field(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_numfmt_process_field()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )

            print_decompilation_result(d)

            # the two function arguments that are passed through stack into prepare_padded_number must have been eliminated
            # at this point, leaving block 401f40 empty.
            the_block = next(nn for nn in d.ail_graph if nn.addr == 0x401F40)
            assert len(the_block.statements) == 1  # it has an unused label

    def _setup_argument_cvars_in_map_pos_to_node(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        f = cfg.functions["authenticate"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_argument_cvars_in_map_pos_to_node(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f = self._setup_argument_cvars_in_map_pos_to_node()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            codegen = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options).codegen

            assert len(codegen.cfunc.arg_list) == 2
            elements = {n.obj for _, n in codegen.map_pos_to_node.items()}
            for cvar in codegen.cfunc.arg_list:
                assert cvar in elements

    def _setup_prototype_args_preserved(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        f = cfg.functions["authenticate"]

        cproto = "int authenticate(char *username, char *password)"
        _, proto, _ = convert_cproto_to_py(cproto + ";")
        f.prototype = proto.with_arch(p.arch)
        f.prototype_source = PrototypeSource.USER
        f.calling_convention = default_cc(p.arch.name)(p.arch)
        return p, cfg, f, cproto

    @for_all_structuring_algos
    def test_prototype_args_preserved(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f, cproto = self._setup_prototype_args_preserved()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)
            assert cproto in d.codegen.text

    def _setup_adjustable_indent_width(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        p = angr.Project(bin_path)

        cfg = p.analyses[CFGFast].prep()(normalize=True)
        f = cfg.functions["authenticate"]
        return p, cfg, f

    @for_all_structuring_algos
    def test_adjustable_indent_width(self, decompiler_options_dict: DecompilerOptionsDict):
        def indent_levels(text: str) -> set[int]:
            return {len(line) - len(line.lstrip(" ")) for line in text.splitlines() if line.startswith(" ")}

        p, cfg, f = self._setup_adjustable_indent_width()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)
            levels = indent_levels(d.codegen.text)
            assert min(levels) == 4
            assert 8 in levels  # a nested (2x) statement exists at the default width

            for width in (2, 8):
                options = set_decompiler_option(list(decompiler_options or []), [("indent_size", width)])
                # indent_size is a codegen display option, not a cache-validity parameter; force a fresh decompilation
                # so the new width is applied instead of reusing the cached codegen.
                d = p.analyses[Decompiler].prep(fail_fast=True)(f, options=options, regen_clinic=True)
                assert d.codegen is not None and d.codegen.text is not None
                levels = indent_levels(d.codegen.text)
                # every indentation level is a whole multiple of the configured width
                assert all(level % width == 0 for level in levels), (
                    f"indent_size={width}: got non-multiple indentation levels {sorted(levels)}"
                )
                # the shallowest nesting is exactly one level (width spaces) and a 2x nested line exists
                assert min(levels) == width, (
                    f"indent_size={width}: shallowest indent is {min(levels)}, expected {width}"
                )
                assert 2 * width in levels, (
                    f"indent_size={width}: no 2x-nested statement (expected {2 * width}-space indent)"
                )

    def _setup_multistatementexpression_od_read_char(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "od.o")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(data_references=True, normalize=True)
        p.analyses.CompleteCallingConventions()
        f = cfg.functions["read_char"]

        # disable eager returns simplifier
        # we also disable LoopConditionMSERewriter because this test checks the loop condition that the structurer
        # creates
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts=[*DUPLICATING_OPTS, LoopConditionMSERewriter]
        )
        return p, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_multistatementexpression_od_read_char(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, f, all_optimization_passes = self._setup_multistatementexpression_od_read_char()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options_0 = [
                *(decompiler_options or []),
                (PARAM_TO_OPTION["use_multistmtexprs"], MultiStmtExprMode.ALWAYS),
                (PARAM_TO_OPTION["show_casts"], False),
            ]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options_0, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(dec)
            # do
            # {
            #     v3 = fgetc(v2);
            #     *(a0) = v3;
            # } while (v3 == -1 && (v2 = *(&in_stream),
            #                       v1 &= check_and_close(*(__errno_location())) & open_next_file(),
            #                       *(&in_stream)));

            text = dec.codegen.text
            while_offset = text.find("while (")
            while_line = text[while_offset : text.find("\n", while_offset)]
            for substr in ["in_stream", "check_and_close(", "open_next_file("]:
                assert while_line.find(substr) > 0

            # never use multi-statement expressions
            decompiler_options_1 = [
                *(decompiler_options or []),
                (PARAM_TO_OPTION["use_multistmtexprs"], MultiStmtExprMode.NEVER),
                (PARAM_TO_OPTION["show_casts"], False),
            ]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options_1, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(dec)
            assert re.search(r"\w+ = [^\n]*in_stream[^\n]*;", dec.codegen.text)
            assert re.search(r"check_and_close[^;,]+;", dec.codegen.text)
            assert re.search(r"open_next_file[^;,]+;", dec.codegen.text)

            saved = dec.codegen.text

            # less than one call statement/expression
            decompiler_options_2 = [
                *(decompiler_options or []),
                (PARAM_TO_OPTION["use_multistmtexprs"], MultiStmtExprMode.MAX_ONE_CALL),
                (PARAM_TO_OPTION["show_casts"], False),
            ]
            dec = p.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options_2, optimization_passes=all_optimization_passes
            )
            assert dec.codegen is not None and dec.codegen.text is not None
            print_decompilation_result(dec)
            assert dec.codegen.text == saved

    def _setup_function_pointer_identification(self):
        bin_path = os.path.join(test_location, "x86_64", "rust_hello_world")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x408A50,  # main
            window=0x400,
            run_ccc=False,
        )

        f = proj.kb.functions["main"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_function_pointer_identification(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_function_pointer_identification()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            assert d.codegen is not None and d.codegen.text is not None
            text = d.codegen.text
            assert "extern" not in text
            assert "std::rt::lang_start(rust_hello_world::main" in text

    def _setup_decompiling_incorrect_duplication_chcon_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "chcon.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)

        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_incorrect_duplication_chcon_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_incorrect_duplication_chcon_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            # incorrect region replacement was causing the while loop be duplicated, so we would end up with four while
            # loops. In the original source, there is only a single while loop.
            assert d.codegen.text.count("while (") == 1

    def _setup_decompiling_function_with_long_cascading_data_flows(self):
        bin_path = os.path.join(test_location, "x86_64", "netfilter_b64.sys")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x140002918]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_function_with_long_cascading_data_flows(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_function_with_long_cascading_data_flows()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            # each line as at most one __ROL__ or __ROR__
            lines = d.codegen.text.split("\n")
            rol_count = 0
            ror_count = 0
            for line in lines:
                rol_count += line.count("__ROL__")
                ror_count += line.count("__ROR__")
                count = line.count("__ROL__") + line.count("__ROR__")
                assert count <= 1

                assert "tmp" not in line
                assert "..." not in line
            assert rol_count == 44
            assert ror_count == 20

    def _setup_decompiling_function_with_inline_unicode_strings(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "aaba7db353eb9400e3471eaaa1cf0105f6d1fab0ce63f1a2665c8ba0e8963a05.bin"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        f = proj.kb.functions[0x1A590]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_function_with_inline_unicode_strings(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_function_with_inline_unicode_strings()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert 'L"\\\\Registry\\\\Machine\\\\SYSTEM\\\\CurrentControlSet\\\\Control\\\\WinApi"' in d.codegen.text
            assert 'L"WinDeviceAddress"' in d.codegen.text

    def _setup_ifelseflatten_iplink_bridge(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "iplink_bridge.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        return proj, cfg

    @structuring_algo("sailr")
    def test_ifelseflatten_iplink_bridge(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg = self._setup_ifelseflatten_iplink_bridge()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            f = proj.kb.functions["bridge_print_opt"]
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text
            # bridge_print_opt is void; do not accept a stack-canary comparison as its return value.
            good_if_return_pattern = r"if \(\!a2\)\s+return;"
            good_if_return = re.search(good_if_return_pattern, text)
            assert good_if_return is not None

            first_if_location = text.find("if")
            assert first_if_location != -1

            # TODO: this is broken right now on the 1 goto for a bad else. It may not be relevant for this testcase.
            # there should be no else and no gotos!
            # assert "goto" not in text
            # assert "else" not in text

            # the first if in the program should have no else, and that first else should be a simple return
            assert first_if_location == good_if_return.start()
            assert not text[first_if_location + len(good_if_return.group(0)) :].startswith("    else")

    def _setup_ifelseflatten_gzip(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "gzip.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["treat_file"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_ifelseflatten_gzip(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_ifelseflatten_gzip()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text.replace("\n", " ")
            first_if_location = text.find("if (")
            # the very first if-stmt in this function should be a single scope with a return.
            # there should be no else scope as well.
            correct_ifs = list(re.finditer(r"if [^{]+\{.*? return; {5}}", text))
            assert len(correct_ifs) >= 1

            first_correct_if = correct_ifs[0]
            assert first_correct_if.start() == first_if_location

    def _setup_ifelseflatten_iprule(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "iprule.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["flush_rule"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_ifelseflatten_iprule(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_ifelseflatten_iprule()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            # XXX: this a hack that should be fixed in some other place
            text = d.codegen.text.replace("0xffffffff", "-1")
            text = text.replace("0xfffffffe", "-2")
            text = text.replace("\n", " ")

            first_if_location = text.find("if (")
            # the very first if-stmt in this function should be a single scope with a return.
            # there should be no else scope as well and the return should be -1.
            correct_ifs = list(re.finditer(r"if \(.*?\) {9}return -1; {5}", text))
            assert len(correct_ifs) >= 1

            first_correct_if = correct_ifs[0]
            assert first_correct_if.start() == first_if_location

    def _setup_ifelseflatten_clientloop(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "clientloop.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["client_request_tun_fwd"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_ifelseflatten_clientloop(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_ifelseflatten_clientloop()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)
            text = d.codegen.text

            # find all ifs
            all_if_stmts = list(re.finditer("if \\(.*?\\)", text))
            assert all_if_stmts is not None
            assert len(all_if_stmts) >= 2

            # first if-stmt should be a single scope with a return.
            first_good_if = re.search("if \\(.*?\\)\n {8}return 0;", text)
            assert first_good_if is not None
            assert first_good_if.start() == all_if_stmts[0].start()

            # the if-stmt immediately after the first one should be a true check on -1
            second_good_if = re.search("if \\(.*? == -1\\)", text) or re.search("if \\(.*? == 0xffffffff\\)", text)
            assert second_good_if is not None
            assert second_good_if.start() == all_if_stmts[1].start()

            # ensure the memory read exists
            mem_read = re.search(r"\bg_[0-9a-f]+ == 1", text)
            assert mem_read is not None

    def _setup_ifelseflatten_certtool_common(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "certtool-common.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["cipher_to_flags"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_ifelseflatten_certtool_common(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_ifelseflatten_certtool_common()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)

            print_decompilation_result(d)
            text = d.codegen.text

            # If any incorrect if-else flipping occurs, then there will be an if-stmt inside an if-stmt.
            # In the correct output, there should only ever be 2 scopes (the function, and a single if-scope) of
            # deepness in the full function. To verify this, we check that no scope of 3 deepness exists.

            scope_prefix = "    "
            bad_scope_prefix = scope_prefix * 3

            assert scope_prefix in text
            assert bad_scope_prefix not in text

        # TODO: fix me, this is a real bug
        # To double-check the structure, we will also verify that all if-conditions are of form `if(!<condition>)`,
        # since that is the correct form for this program.
        # bad_matches = re.findall(r'\bif\s*\(\s*[^!].*\)', text)
        # assert len(bad_matches) == 0

    def _setup_sort_zaptemp_if_choices(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "sort.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["zaptemp"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_sort_zaptemp_if_choices(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_sort_zaptemp_if_choices()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            text = d.codegen.text
            assert text.count("goto") == 0

            total_ifs = text.count("if")
            # TODO: there should actually be only **3** in the source, however, we fail for-loop recovery
            #   in the future we should fix this case to recover for-loop from while.
            assert total_ifs <= 4

            null_if_cases = re.findall(r"if \(!\w+\)", text)
            assert len(null_if_cases) == 1

    def _setup_decompiling_tr_O2_parse_str(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tr_O2.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions["parse_str"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_tr_O2_parse_str(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_tr_O2_parse_str()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            line_count = d.codegen.text.count("\n")
            assert line_count > 20  # there should be at least 20 lines of code. it was failing structuring

    def _setup_decompiling_sioctl_140005250(self):
        bin_path = os.path.join(test_location, "x86_64", "windows", "sioctl.sys")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)
        f = proj.kb.functions[0x140005250]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_sioctl_140005250(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_sioctl_140005250()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert 'DbgPrint("SIOCTL.SYS: ");' in d.codegen.text

    def _setup_decompiling_devinv_18001722c_ccall_dce(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "ddc2b4cbf6ac841524375cdf82b93b9948f8ea09bbf6e8bf3410e6bc410a9d95"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x18001722C)
        f = proj.kb.functions[0x18001722C]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_devinv_18001722c_ccall_dce(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_decompiling_devinv_18001722c_ccall_dce()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            text = d.codegen.text
            for token in ("cc_op", "cc_dep1", "cc_dep2", "cc_ndep", "_ccall"):
                assert token not in text, f"leaked condition-code token {token!r} in decompilation output"

    def _setup_decompiling_devinv_18002b1b8_no_unreferenced_struct_typedefs(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "ddc2b4cbf6ac841524375cdf82b93b9948f8ea09bbf6e8bf3410e6bc410a9d95"
        )
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x18002B1B8,
        )
        f = proj.kb.functions[0x18002B1B8]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_decompiling_devinv_18002b1b8_no_unreferenced_struct_typedefs(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, f = self._setup_decompiling_devinv_18002b1b8_no_unreferenced_struct_typedefs()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            text = d.codegen.text

            # Locate every emitted `typedef struct NAME { ... } NAME;` block.
            typedef_blocks = {}
            for m in re.finditer(r"typedef struct (st_\w+) \{", text):
                name = m.group(1)
                end_marker = "} " + name + ";"
                end = text.index(end_marker, m.start()) + len(end_marker)
                typedef_blocks[name] = (m.start(), end)

            # This function is expected to emit some (referenced) struct typedefs; if it stops doing so
            # the test target is no longer meaningful.
            assert typedef_blocks, "expected sub_18002B1B8 to emit struct typedefs"

            # A struct typedef is "referenced" iff its name appears somewhere outside of its own typedef
            # block (a self-reference inside its own body does not count as being used). Any struct whose
            # name only occurs inside its own definition is a dead typedef and must not be emitted.
            unreferenced = []
            for name, (start, end) in typedef_blocks.items():
                outside = text[:start] + text[end:]
                if re.search(r"\b" + re.escape(name) + r"\b", outside) is None:
                    unreferenced.append(name)

            assert not unreferenced, (
                f"the decompilation output contains struct typedef(s) that nothing references: {unreferenced}"
            )

    def _setup_decompiling_03fb29da_132b0_bp_as_gpr_reg_spill(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "03fb29dab8ab848f15852a37a1c04aa65289c0160d9200dceff64d890b3290dd"
        )
        proj, _ = load_project_with_scoped_cfg(bin_path, 0x132B0)
        f = proj.kb.functions[0x132B0]
        assert f.info.get("bp_as_gpr", None) is True
        return proj, f

    @structuring_algo("sailr")
    def test_decompiling_03fb29da_132b0_bp_as_gpr_reg_spill(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, f = self._setup_decompiling_03fb29da_132b0_bp_as_gpr_reg_spill()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            assert "unsupported instruction" not in d.codegen.text

            # The shrink-wrapped callee-saved spill previously showed up as a run of four consecutive dead
            # "vX = vY;" register-copy statements. After the fix no such spill block survives.
            copy_re = re.compile(r"^\s*v\d+ = v\d+;\s*$")
            max_run = run = 0
            for line in d.codegen.text.splitlines():
                run = run + 1 if copy_re.match(line) else 0
                max_run = max(max_run, run)
            assert max_run < 3, f"a callee-saved register spill block survived: {max_run} consecutive copy statements"

            # A mismatch on any character of "VEN_" advances cx at 0x133cc. The updated index
            # feeds both the bounds check and the next iteration, so it must be written back.
            mismatch = re.search(
                r"if \((\w+)\[(\w+)\] != 86 \|\| \1\[1 \+ \2\] != 69 \|\| \1\[2 \+ \2\] != 78 \|\| \1\[3 \+ \2\] != 95\)"
                r"\s*\{\s*\*\(unsigned short \*\)&(\w+) = \(unsigned short\)\3 \+ 1;"
                r"\s*if \([^\n]*\b\3\b[^\n]* >= [^\n]*\)\s*break;",
                d.codegen.text,
            )
            assert mismatch is not None
            assert f"{mismatch[2]} = {mismatch[3]} & 0xffff;" in d.codegen.text

    def test_test_binop_ret_dup(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "test.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["binop"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        text = d.codegen.text

        assert "{\n}" not in text
        # TODO: although there is no gotos, there are way too many returns. This code should be fixed to be a single
        #  if-stmt with many && leading to a single return
        assert "goto" not in text

    def test_tail_tail_bytes_ret_dup(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tail.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["tail_bytes"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        text = d.codegen.text

        assert "{\n}" not in text
        # TODO: and our virtualization choice is not optimal
        assert text.count("goto") <= 1

    def test_dd_iread_ret_dup_region(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "dd.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["iread"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        text = d.codegen.text

        assert "{\n}" not in text
        assert "goto" not in text
        # there are 4 or less in the source
        assert text.count("return") <= 4

    def test_stty_recover_mode_ret_dup_region(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stty.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["recover_mode"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)
        text = d.codegen.text

        # all calls should still be there
        assert "strtoul_tcflag_t" in text
        assert "strtoul_cc_t" in text

        assert "{\n}" not in text
        assert "goto" not in text
        # there are 4 or less in the source
        assert text.count("return") <= 4
        # constant propagation should correctly transform all returns to constant returns
        assert "return 0;" in text
        assert "return 1;" in text

    def test_plt_stub_annotation(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)

        func = proj.kb.functions.function(name="puts", plt=True)
        d = proj.analyses[Decompiler](func, cfg=cfg.model)
        assert "PLT stub" in d.codegen.text

    def test_name_disambiguation(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg, analyze_callsites=True)

        # Test function has same name as local variable
        d = proj.analyses[Decompiler]("main", cfg=cfg.model)
        vars_in_use = list(d.codegen.cfunc.variables_in_use.values())
        vars_in_use[0].unified_variable.name = "puts"
        vars_in_use[0].unified_variable.renamed = True
        d.codegen.regenerate_text()
        print_decompilation_result(d)
        assert "::puts" in d.codegen.text

        # Test function has same name as another function
        d = proj.analyses[Decompiler]("main", cfg=cfg.model)
        proj.kb.functions["authenticate"].name = "puts"
        d.codegen.regenerate_text()
        print_decompilation_result(d)
        assert "::0x400510::puts" in d.codegen.text

        # Test function has same name as calling function (PLT stub)
        d = proj.analyses[Decompiler](proj.kb.functions.function(name="puts", plt=True), cfg=cfg.model)
        print_decompilation_result(d)
        assert "::libc.so.0::puts" in d.codegen.text

    def _setup_code_motion_down_opt(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "code_motion_1")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @unittest.skip("This test is disabled until CodeMotion is reimplemented")
    @for_all_structuring_algos
    def test_code_motion_down_opt(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_code_motion_down_opt()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)
            text = d.codegen.text

            assert text.count("v2 = 2") == 1
            assert text.count("v3 = 3") == 1
            assert "else" not in text

    def _setup_propagation_gs_data_processor(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "gs_data_processor")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["science_process"]
        return proj, cfg, f

    @for_all_structuring_algos
    def test_propagation_gs_data_processor(self, decompiler_options_dict: DecompilerOptionsDict):
        """
        Tests that assignments to RAX still exist in the decompilation after one of the assignments
        gets propagated to be RSI, which can results in the removal of the RAX assignment with bad propagation.
        """
        proj, cfg, f = self._setup_propagation_gs_data_processor()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            text = d.codegen.text
            text = text.replace("4294967295", "-1")

            assert "-1" in text or "0xffffffff" in text
            assert "16" in text

    def _setup_infinite_loop_arm(self):
        bin_path = os.path.join(test_location, "aarch64", "decompiler", "test_inf_loop_arm")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_infinite_loop_arm(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_infinite_loop_arm()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)

            assert d.codegen is not None
            assert "while (1)" in d.codegen.text

    def _setup_ail_graph_access(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "stty.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["recover_mode"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_ail_graph_access(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_ail_graph_access()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f,
                cfg=cfg.model,
                options=decompiler_options,
                end_stage=DecompilationStage.REGION_SIMPLIFICATION,
                save_unoptimized_graph=True,
            )

            # we should have skipped generating code
            assert d.codegen is None
            assert d.seq_node is None

            # in this function, recover_mode, we should have triggered the ReturnDuplicator, which will duplicate
            # a few nodes found at the end of this graph
            assert len(d.unoptimized_ail_graph.nodes) < len(d.ail_graph.nodes)
            unopt_rets = sum(
                1
                for n in d.unoptimized_ail_graph.nodes
                if n.statements and isinstance(n.statements[-1], ailment.statement.Return)
            )
            opt_rets = sum(
                1 for n in d.ail_graph.nodes if n.statements and isinstance(n.statements[-1], ailment.statement.Return)
            )
            assert unopt_rets < opt_rets

    def test_end_stage(self):
        proj, cfg, f = self._setup_ail_graph_access()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for stage in DecompilationStage:
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, end_stage=stage)
            assert d.clinic is not None and d.ail_graph is not None, stage
            assert (d.region_identifier is not None) is (stage >= DecompilationStage.REGION_SIMPLIFICATION), stage
            assert (d.seq_node is not None) is (stage >= DecompilationStage.STRUCTURING), stage
            assert (d.codegen is not None) is (stage >= DecompilationStage.CODEGEN), stage

        # generate_code=False is the deprecated spelling of end_stage=REGION_SIMPLIFICATION
        snapshot.restore()
        with self.assertWarns(DeprecationWarning):
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, generate_code=False)
        assert d.region_identifier is not None
        assert d.seq_node is None and d.codegen is None

    def _setup_decompiling_cancel_sys_incorrect_memory_write_removal(self):
        bin_path = os.path.join(test_location, "x86_64", "windows", "cancel.sys")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions[0x140005234]

        # disable string obfuscation removal
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts={InlinedStringTransformationSimplifier}
        )
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_decompiling_cancel_sys_incorrect_memory_write_removal(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, f, all_optimization_passes = self._setup_decompiling_cancel_sys_incorrect_memory_write_removal()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )

            print_decompilation_result(d)
            text = d.codegen.text
            # v5[v26] = v5[v26] ^ 145 + (unsigned short)v26;  (with a cast on the left when v5 is not typed as an
            # unsigned short array)
            m1 = re.search(r"(\*\(unsigned short \*\)&)?\w+\[\w+\] = \w+\[\w+\] \^ 145 \+ [^;\n]*\w+;", text)
            assert m1 is not None

    def _setup_less_ret_dupe_gs_data_processor(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "gs_data_processor")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["science_process"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_less_ret_dupe_gs_data_processor(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_less_ret_dupe_gs_data_processor()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)

            text = d.codegen.text
            text = text.replace("4294967295", "-1")
            assert text.count("return -1;") <= 2

    def _setup_phoenix_last_resort_refinement_on_region_with_multiple_successors(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "1179ea5ceedaa1ae4014666f42a20e976701d61fe52f1e126fc78066fddab4b7.exe"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions[0x140005980]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_phoenix_last_resort_refinement_on_region_with_multiple_successors(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, cfg, f = self._setup_phoenix_last_resort_refinement_on_region_with_multiple_successors()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)
            text = d.codegen.text
            # should not crash!
            assert text.count("407710288") == 1 or text.count("0x184d2a50") == 1

    def _setup_hostname_bad_mem_read(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "hostname")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_hostname_bad_mem_read(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_hostname_bad_mem_read()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)

            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            for case_no in [63, 65, 70, 73, 86, 97, 98, 100, 102, 104, 105, 115, 121]:
                assert f"case {case_no}:" in d.codegen.text

    def test_call_with_pointer_write_side_effect_not_folded(self, decompiler_options=None):
        # Regression test: a call that fills a stack buffer through a pointer argument (a side-effect write captured
        # as an "extra_def") whose return value is unused must not be folded into its return-value use site. Folding
        # it would move the call (and its buffer write) away, leaving the buffer reads referencing a stack variable
        # that is never written -- a used-but-undefined value.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "hostname")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["main"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.clinic is not None

        rd = SReachingDefinitions(proj, subject=f, func_graph=d.ail_graph, func_args=set()).model
        used_but_undefined_stack_vars = [
            str(rd.varid_to_vvar[vid])
            for vid, loc in rd.all_vvar_definitions.items()
            if loc.is_extern
            and getattr(rd.varid_to_vvar.get(vid), "was_stack", False)
            and any(expr is not None for expr, _ in rd.all_vvar_uses.get(vid, []))
        ]
        assert not used_but_undefined_stack_vars, (
            "Stack variables are read without ever being written (a side-effecting call was likely folded away): "
            f"{used_but_undefined_stack_vars}"
        )

    def _setup_incorrect_function_argument_unification(self):
        bin_path = os.path.join(test_location, "x86_64", "liblzma.so.5.6.1")
        # sub_40d450 calls nothing, so a region-scoped CFG is enough and skips the whole-binary scan
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x40D450,
            expand_call_tree=False,
            project_kwargs={"auto_load_libs": False},
            run_ccc=False,
        )
        f = proj.kb.functions[0x40D450]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_incorrect_function_argument_unification(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_incorrect_function_argument_unification()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)
            text = d.codegen.text
            # should not simplify away the bitwise-or operation
            assert text.count(" |= ") == 1 or text.count("0x5e20000 | a") == 1

    def _setup_simplifying_string_transformation_loops(self):
        bin_path = os.path.join(test_location, "x86_64", "windows", "cancel.sys")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions[0x140005234]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_simplifying_string_transformation_loops(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_simplifying_string_transformation_loops()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert d.codegen is not None
            assert "IoDriverObjectType" in d.codegen.text
            assert "wcsncpy(" in d.codegen.text
            assert "ObMakeTemporaryObject" in d.codegen.text
            # the destination of the inlined wcsncpy must be a stack variable instead of sp-N
            assert re.search(r'wcsncpy\(v\d+, L"ObMakeTemporaryObject", 21\);', d.codegen.text) is not None
            # ensure the stack canary is removed
            assert "_security_check_cookie" not in d.codegen.text
            assert " ^ " not in d.codegen.text

    def test_decoded_wide_string_copied_into_stack_variable(self, decompiler_options=None):
        # issue 7285: the decoded path must be copied in full with its terminator, into a stack variable, and the
        # decoded bytes after the terminator must be kept
        bin_path = os.path.join(
            test_location, "i386", "windows", "82ce4d6615793fec42a57571f6161794de24362be69a5103cf3c1192aa4b6ecb"
        )
        # 0x4402e0 and 0x440350 are the targets of the allocation thunks; without them the first one is non-returning
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x4290E0,
            extra_func_addrs=[0x4402E0, 0x440350],
            expand_call_tree=False,
            cfg_kwargs={"data_references": True},
        )
        f = proj.kb.functions[0x4290E0]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        assert d.codegen is not None and d.codegen.text is not None
        assert re.search(r'wcscpy\(v\d+, L"%AppData%\\\\Thunderbird\\\\Profiles"\);', d.codegen.text) is not None
        assert "stack_base" not in d.codegen.text
        for value in range(222, 228):
            assert f" = {value};" in d.codegen.text

    @staticmethod
    def _setup_thunderbird_profile_path_builder(run_ccc: bool):
        bin_path = os.path.join(
            test_location, "i386", "windows", "82ce4d6615793fec42a57571f6161794de24362be69a5103cf3c1192aa4b6ecb"
        )
        # 0x40c710 and 0x40c720 are thunks to 0x4402e0 and 0x440350. 0x423a40 is a helper whose epilogue the CFG
        # splits off into 0x423b0f, 0x423aea, and 0x423b00.
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x4290E0,
            extra_func_addrs=[0x40C710, 0x40C720, 0x4402E0, 0x440350, 0x423A40, 0x423B0F, 0x423AEA, 0x423B00],
            expand_call_tree=False,
            run_ccc=run_ccc,
        )
        return proj, cfg.kb.functions[0x4290E0]

    @staticmethod
    def _decompile_thunderbird_profile_path_builder(proj: angr.Project, f: Function, decompiler_options: list[tuple]):
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
        print_decompilation_result(d)

        assert d.codegen is not None and d.codegen.text is not None
        # all three decoder loops are gone
        assert "while" not in d.codegen.text
        assert d.codegen.text.count('L"%AppData%\\\\Thunderbird\\\\Profiles"') == 2
        assert 'L"Thunderbird"' in d.codegen.text
        # the encoded bytes are not outlined into string copies
        assert "{'e!" not in d.codegen.text
        # the two six-argument indirect calls pop their arguments (angr issue #7288), so the stack pointer does not
        # drift and all three strings are copied into the same buffer
        dsts = re.findall(r"wcscpy\((v\d+), L", d.codegen.text)
        assert len(dsts) == 3
        assert len(set(dsts)) == 1
        return d.codegen.text, dsts[0]

    @structuring_algo("sailr")
    def test_simplifying_string_transformation_loops_with_split_loads_and_pointers(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        # regression: angr issues #7286 and #7288
        proj, f = self._setup_thunderbird_profile_path_builder(True)
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            self._decompile_thunderbird_profile_path_builder(proj, f, decompiler_options)

    @structuring_algo("sailr")
    def test_simplifying_string_transformation_loops_with_split_loads_and_pointers_without_ccc(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        # regression: angr issues #7286 and #7288. Without CompleteCallingConventions, callees have no calling
        # conventions, and the call-site analysis recovers all five arguments of the helper, the third being the buffer.
        proj, f = self._setup_thunderbird_profile_path_builder(False)
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            text, buffer = self._decompile_thunderbird_profile_path_builder(proj, f, decompiler_options)
            assert re.search(rf"sub_423a40\(v\d+, v\d+, {buffer}, 0, 0\)", text) is not None

    def _setup_win_security_cookie_removal_with_interleaved_ip_writes(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "ddc2b4cbf6ac841524375cdf82b93b9948f8ea09bbf6e8bf3410e6bc410a9d95"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x180036940, expand_call_tree=False, run_ccc=False)
        f = cfg.kb.functions[0x180036940]  # GetAndSendSigningInfo
        return proj, f

    @structuring_algo("sailr")
    def test_win_security_cookie_removal_with_interleaved_ip_writes(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, f = self._setup_win_security_cookie_removal_with_interleaved_ip_writes()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
            print_decompilation_result(d)

            assert d.codegen is not None and d.codegen.text is not None
            # the /GS cookie load/xor and the epilogue check call must be stripped
            assert "_security_check_cookie" not in d.codegen.text
            assert "security_cookie" not in d.codegen.text

    def _setup_win_security_cookie_removal_with_fp_relative_reload(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "ddc2b4cbf6ac841524375cdf82b93b9948f8ea09bbf6e8bf3410e6bc410a9d95"
        )
        proj, _ = load_project_with_scoped_cfg(bin_path, 0x18003786C)

        f = proj.kb.functions[0x18003786C]
        return proj, f

    @structuring_algo("sailr")
    def test_win_security_cookie_removal_with_fp_relative_reload(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, f = self._setup_win_security_cookie_removal_with_fp_relative_reload()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            text = d.codegen.text
            # the /GS cookie check call and the cookie-init xor idiom must be fully stripped
            assert "_security_check_cookie" not in text
            assert "__security_check_cookie" not in text
            assert "security_check_cookie" not in text
            # no reference to the __security_cookie global must remain
            assert "g_180163b80" not in text
            assert "0x180163b80" not in text
            # no leftover canary XOR artifact
            assert "^" not in text

    def _setup_ite_region_converter_missing_break_statement(self):
        bin_path = os.path.join(test_location, "x86_64", "ite_region_converter_missing_breaks")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["authenticate"]

        # disable return duplicator
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts={ReturnDuplicatorLow, ReturnDuplicatorHigh}
        )
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_ite_region_converter_missing_break_statement(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_ite_region_converter_missing_break_statement()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)

            assert d.codegen.text.count("break;") == 2 or d.codegen.text.count("goto LABEL_402417;") == 1

    def _setup_ternary_expression_over_propagation(self):
        bin_path = os.path.join(test_location, "x86_64", "ite_region_converter_missing_breaks")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["authenticate"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_ternary_expression_over_propagation(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_ternary_expression_over_propagation()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            # the ITE expression should not be propagated into the dst of an assignment
            # the original assignment (rax = memcmp(xxx)? 0, 1) should be removed as well
            assert d.codegen.text.count('"Welcome to the admin console, trusted user!"') == 1

    def _setup_const_prop_reverter_fmt(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        all_optimization_passes = DECOMPILATION_PRESETS["full"].get_optimization_passes(
            "AMD64", "linux", disable_opts={DuplicationReverter}
        )
        f = proj.kb.functions["main"]
        return proj, cfg, all_optimization_passes, f

    @for_all_structuring_algos
    def test_const_prop_reverter_fmt(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, all_optimization_passes, f = self._setup_const_prop_reverter_fmt()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for algo, decompiler_options in decompiler_options_dict.items():
            snapshot.restore()
            d = proj.analyses[Decompiler](
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)
            text = d.codegen.text

            xdectoumax_calls = re.findall("xdectoumax(.+?,.+?,(.+?),.+)", text)
            assert len(xdectoumax_calls) > 0
            third_args = [c[1].strip() for c in xdectoumax_calls]

            # we should've eliminated all instances of 75 being in the third argument
            assert third_args.count("75") == 0, "Failed to remove the constant from the call"
            # additionally, we should've replaced them (1) with its variable
            assert third_args.count("max_width") == 2

            # as a side-test, we should validate that replacing the constant does not mess up the
            # structure of the loop. The code containing the de-propagated call should never
            # be inside the loop (only valid in Phoenix based algorithms)
            if algo == SAILRStructurer.NAME:
                # we should never have more than 2 indents because that would mean the code is inside the loop
                indent = " " * 4
                max_width_assigns = re.findall(rf"{indent * 2}max_width = xdectoumax\(", text)
                assert len(max_width_assigns) == 1

    def test_deterministic_sorting_c_variables(self, decompiler_options=None):
        # https://github.com/angr/angr/issues/4746
        bin_path = os.path.join(test_location, "x86_64", "BitBlaster.exe")

        first = None
        options = decompiler_options or []
        options += [(PARAM_TO_OPTION["show_casts"], False)]
        for _ in range(5):
            # TODO: the following lines (CFG creation) are supposed to be deterministic as well, but are not.
            #  this should be fixed in another PR and moved out of the loop in this testcase.
            proj = angr.Project(bin_path, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(normalize=True)
            function = cfg.functions[4203344]
            function.normalize()
            # re-create decompilation
            decomp = proj.analyses.Decompiler(func=function, cfg=cfg, options=options)
            assert decomp.codegen is not None
            if first is None:
                first = decomp.codegen.text
            else:
                assert first == decomp.codegen.text, "Decompilation is not deterministic"

    def _setup_stop_iteration_in_canary_init_stmt(self):
        bin_path = os.path.join(test_location, "x86_64", "hello_gcc9_reassembler")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        function = cfg.functions[4198577]
        function.normalize()
        return proj, cfg, function

    @for_all_structuring_algos
    def test_stop_iteration_in_canary_init_stmt(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, function = self._setup_stop_iteration_in_canary_init_stmt()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(func=function, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

    def _setup_sailr_motivating_example(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "sailr_motivating_example")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)

        f = proj.kb.functions["schedule_job"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_sailr_motivating_example(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_sailr_motivating_example()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](
                f, cfg=cfg.model, options=decompiler_options, preset=DECOMPILATION_PRESETS["full"]
            )
            print_decompilation_result(d)

            text = d.codegen.text

            # there should be a singular goto that jumps to the end of the function (the LABEL)
            assert text.count("goto") == 1
            assert text.count("LABEL") == 2

            assert text.count("refresh_jobs") == 1

    def _setup_fmt_deduplication(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)

        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["main"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_fmt_deduplication(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_fmt_deduplication()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](
                f, cfg=cfg.model, options=decompiler_options, preset=DECOMPILATION_PRESETS["full"]
            )
            print_decompilation_result(d)
            text = d.codegen.text

            assert text.count("invalid width") == 2
            assert text.count("xdectoumax") == 2

    def _setup_true_a_graph_deduplication(self):
        bin_path = os.path.join(test_location, "x86_64", "true_a")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)

        f = proj.kb.functions[0x404410]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_true_a_graph_deduplication(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_true_a_graph_deduplication()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](
                f, cfg=cfg.model, options=decompiler_options, preset=DECOMPILATION_PRESETS["full"]
            )
            print_decompilation_result(d)

            text = d.codegen.text
            assert text.count("malloc") == 2
        # TODO: there is some inconsistency in generating the conditions to bound the successors of this region
        #   so this can most-likely be re-enabled with virtual variable insertion
        # assert text.count("sub_404860") == 1

    def _setup_deduplication_too_sensitive_split_3(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "cksum-digest.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions["split_3"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def test_deduplication_too_sensitive_split_3(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_deduplication_too_sensitive_split_3()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)
            text = d.codegen.text

            # If this testcase should fail in finding this assignment in the decompilation than do a search for
            # anywhere that algorithm_bits is used. It's possible we messed up the regex here.
            # What we are looking for is that the use of this value is used at least two times.
            assign_vars = re.findall("(v[0-9]{1,2}) = .*algorithm_bits.*;", text)
            assert len(assign_vars) == 1
            assign_var = assign_vars[0]

            assert text.count(f"digest_length = {assign_var};") >= 2

    def _setup_disabled_test_tr_build_spec_list_deduplication(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tr.o")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg)
        f = proj.kb.functions["build_spec_list"]
        return proj, cfg, f

    @structuring_algo("sailr")
    def disabled_test_tr_build_spec_list_deduplication(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f = self._setup_disabled_test_tr_build_spec_list_deduplication()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(d)

            assert d.codegen.text.count("goto ") == 0
            assert d.codegen.text.count("star_digits_closebracket") == 1

    def test_decompiling_sp_altering_function(self, decompiler_options=None):
        # function 4011de has a loop that subtracts constants from esp. ensure SPTracker reaches a fixed point in this
        # case.

        bin_path = os.path.join(
            test_location, "i386", "windows", "00f53f8bf3df545f0422a7c68170ac379ec8d78bee9782b49ce05b14f8bcc7d5"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions[0x4011DE]

        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # basic check to ensure the output is not nothing
        assert "sub_40dbca(" in d.codegen.text

    def test_decompiling_no_phivar_in_call_statements(self, decompiler_options=None):
        # Phi variables should never be folded into call statements

        bin_path = os.path.join(
            test_location, "i386", "windows", "9f2ef84bde1e4ef445708cc5a605a09226363d502b1f5b5bf4a1cfc6dd5fc41e"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        f = proj.kb.functions[0x401000]

        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # basic check to ensure the output is not nothing; crashes didn't happen during decompilation
        assert 'RegisterWindowMessageA("ISDEL_MSG_DELDONE32");' in d.codegen.text
        assert "𝜙" not in d.codegen.text
        assert "Phi" not in d.codegen.text

    def test_decompiling_phoenix_natural_loop_region_head_in_body(self, decompiler_options=None):
        # region head should not be the second node (or onwards) in the body (the sequence node) of a loop
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "059ef54d0a97345369d236aafb051917c50680020a1bc532236072f4d341d9e3"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(force_smart_scan=False, normalize=True, data_references=True)
        f = proj.kb.functions[0x442300]

        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)
        # we are good if decompiling this function does not raise any exception

    def test_conflicting_load_exprs_causing_unsat_blocks(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "netfilter_b64.sys")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(force_smart_scan=False, normalize=True)
        f = proj.kb.functions[0x1400035A0]

        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)
        assert d.codegen.text.count("wcscat(") == 6

    def test_decompiling_reused_entries_between_switch_cases(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "i386", "windows", "064e1d62c8542d658d83f7e231cc3b935a1f18153b8aea809dcccfd446a91c93"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(
            force_smart_scan=True,
            normalize=True,
            regions=[(0x40D760, 0x40DD50), (0x451C3F, 0x452E0F)],
            start_at_entry=False,
        )
        assert len(cfg.jump_tables) == 8  # there are 8 jump tables in the function
        f = proj.kb.functions[0x40D760]

        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)
        assert d.codegen.text.count("switch") == 8

    def test_decompiling_abnormal_switch_case_within_a_loop_case_1(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "i386", "windows", "736cb27201273f6c4f83da362c9595b50d12333362e02bc7a77dd327cc6b045a"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(force_smart_scan=False, normalize=True)
        f = proj.kb.functions[0x41D560]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        # should not crash, and should generate a switch-case construct
        assert d.codegen.text.count("switch") == 1
        for i in range(10):
            assert f"case {i}:" in d.codegen.text
        # this function triggers ReturnDuplicatorLow; phi source vvars in duplicated blocks should have variables
        # associated with them
        assert "{reg" not in d.codegen.text

    def test_decompiling_abnormal_switch_case_within_a_loop_case_2(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "i386", "windows", "736cb27201273f6c4f83da362c9595b50d12333362e02bc7a77dd327cc6b045a"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(force_smart_scan=False, normalize=True)
        f = proj.kb.functions[0x41DCE0]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        # should not crash, and should generate two switch-case constructs
        assert d.codegen.text.count("switch") == 2
        for i in range(10):
            assert f"case {i}:" in d.codegen.text

    def test_decompiling_optimized_memcpy(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "i386", "windows", "736cb27201273f6c4f83da362c9595b50d12333362e02bc7a77dd327cc6b045a"
        )
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x42CCA0,
            window=0x10000,
            run_ccc=False,
        )
        f = proj.kb.functions[0x42CCA0]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        # should not crash, and should generate eight switch-case constructs. The four jumps after `rep movsd` with
        # the index `edx & 3` are switches as well.
        assert d.codegen.text.count("switch") == 8

    def test_decompiling_abnormal_switch_case_case3(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "windows", "msvcr120.dll")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(
            force_smart_scan=False, normalize=True, regions=[(0x18003C330, 0x18003C330 + 0x1000)]
        )
        f = proj.kb.functions[0x18003C330]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)
        assert d.codegen.text.count("switch") == 1
        # assert d.codegen.text.count("goto LABEL_18003c3fc;") == 2
        # assert d.codegen.text.count("LABEL_18003c3fc:") == 1
        # 16 cases without a default case
        for i in range(16):
            assert f"case {i}:" in d.codegen.text
        assert "default:" not in d.codegen.text

        # a0 should be an integer and a1 should be a char pointer
        assert len(d.codegen.cfunc.arg_list) == 3
        arg0, arg1, arg2 = d.codegen.cfunc.arg_list
        arg0_type = arg0.type
        arg1_type = arg1.type
        arg2_type = arg2.type
        assert isinstance(arg0_type, SimTypePointer), f"Unexpected arg0 type: {arg0_type}"
        assert isinstance(arg0_type.pts_to, SimTypeBottom), f"Unexpected arg0 pointer type: {arg0_type.pts_to}"
        assert isinstance(arg1_type, SimTypePointer), f"Unexpected arg1 type: {arg1_type}"
        assert isinstance(arg1_type.pts_to, SimTypeBottom), f"Unexpected arg1 pointer type: {arg1_type.pts_to}"
        assert isinstance(arg2_type, SimTypeLongLong), f"Unexpected arg2 type: {arg2_type}"
        assert arg2_type.signed is False

    def test_decompiling_msvcr120_csqrtf_converted_double_stays_double(self, decompiler_options=None):
        # ldexp() returns a double in xmm0, `cvtsd2ss xmm0, xmm0` overwrites its low 4 bytes, and `addss xmm0, xmm6`
        # then reads the whole register. The double's def survives in xmm0's bytes 4..7 only as the base of the
        # conversion's Insert, so it must not be widened along with the read: it stays a double
        bin_path = os.path.join(test_location, "x86_64", "windows", "msvcr120.dll")
        proj, _ = load_project_with_scoped_cfg(bin_path, 0x18008ADE4)
        f = proj.kb.functions[0x18008ADE4]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        text = d.codegen.text
        m = re.search(r"\b(v\d+) = ldexp\(", text)
        assert m is not None, "the result of ldexp() is not assigned to a variable as is"
        assert re.search(rf"\bdouble {m.group(1)};", text), f"{m.group(1)} is not declared as a double"
        assert "__longlong_as_double" not in text

    def test_decompiling_float_reloaded_around_a_loop_stays_float(self, decompiler_options=None):
        # sub_742eca squares its float argument with mulss, stores it back to the argument's stack slot and passes it
        # to sub_742f3a in a loop, reloading it with movss after each call. VEX lifts that movss as the value, a 4-byte
        # zero and an 8-byte zero written into xmm0, and the loop header merges them with the mulss result. Merging
        # them into one 16-byte variable leaves an Insert chain the narrower cannot undo, so the float is printed as an
        # integer
        bin_path = os.path.join(
            test_location, "i386", "windows", "a71a3c3b922705cb5e2d8aa9c74f5c73c47fb27f10b1327eb2bb054d99a14397"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x742ECA, call_tree_depth=1)
        f = proj.kb.functions[0x742ECA]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        text = d.codegen.text
        assert "__float_as_int(" not in text
        assert "_INSERT(" not in text

    def test_decompiling_abnormal_switch_case_within_a_loop_with_redundant_jump(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "0a9bd4898d4c966cda1102952a74b3b829581c5b6bbeb4c4e6a09cefde8c0d26"
        )
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x1400040C0,
            expand_call_tree=False,
            project_kwargs={"auto_load_libs": False},
            run_ccc=False,
        )
        f = proj.kb.functions[0x1400040C0]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)
        # should not crash, and should generate at least one switch-case construct
        assert d.codegen.text.count("switch") >= 1
        for i in range(10):
            assert f"case {i}:" in d.codegen.text
        assert "default:" in d.codegen.text

    def test_decompiling_merged_xmm_double_compared_as_a_double(self, decompiler_options=None):
        # sub_72fbf6 keeps two doubles at [ebp-0x20] and [ebp-0x38]. On the paths into 0x72fdb7 it reloads one of them
        # into xmm2 (movsd at 0x72fd7b, 0x72fda9 and 0x72fdb2), and `ucomisd xmm2, [1.0]` tests the merged value.
        # xmm2 is a 16-byte variable typed as an integer, so its low 8 bytes are read as *(unsigned long long *)&v. An
        # FP compare must read those bytes as a double rather than convert the integer to double.
        bin_path = os.path.join(
            test_location, "i386", "windows", "a71a3c3b922705cb5e2d8aa9c74f5c73c47fb27f10b1327eb2bb054d99a14397"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x72FBF6, call_tree_depth=1)
        f = proj.kb.functions[0x72FBF6]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)
        text = d.codegen.text
        cmp_op = r"(?:[=!<>]=|<|>)"
        tests = re.findall(rf"(\*\([^()]*\)&)?\b(v\d+) {cmp_op} 1\.0\b", text)
        assert tests, "nothing is compared with 1.0"
        for view, v in tests:
            is_double = view == "*(double *)&" or (not view and re.search(rf"\bdouble {v};", text))
            assert is_double, f"{view}{v} is compared with 1.0 but is not a double"
        # the 1.0 tests after the join at 0x72fdb7 read the value merged from both slots (angr's [bp-0x24] and
        # [bp-0x3c]), not the one at [ebp-0x38] alone
        slots = []
        for off in ("0x24", "0x3c"):
            slot = re.search(rf"\b(v\d+);  // \[bp-{off}\]", text)
            assert slot is not None, f"no variable is declared at [bp-{off}]"
            slots.append(slot.group(1))
        assert any(
            all(re.search(rf"^\s*{v} = .*\b{slot};$", text, re.MULTILINE) for slot in slots) for _, v in tests
        ), f"no variable compared with 1.0 is assigned from both {slots[0]} and {slots[1]}"
        # ucomisd/comisd xmm2, xmm4 at 0x72fc77 and 0x72fc9c compare the low doubles too
        int_view = r"\*\(unsigned long long \*\)&v\d+"
        m = re.search(rf"{int_view} {cmp_op} | {cmp_op} {int_view}|(isnan|isunordered)\({int_view}", text)
        assert m is None, f"an FP compare reads an integer: {m.group(0)}"

    def test_decompiling_ite_function_arguments_missing_assignments(self, decompiler_options=None):
        # https://github.com/angr/angr/issues/5077
        bin_path = os.path.join(test_location, "x86_64", "test_cmovneq")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(force_smart_scan=False, normalize=True)
        f = proj.kb.functions["test"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)
        lines = [line.strip(" ") for line in d.codegen.text.split("\n")]
        start_pos = lines.index("{")
        assert (
            lines[start_pos + 1 :][:4]
            == [
                "if (!a1)",
                "a1 = a0;",
                "g_1234 = a1;",
                "return 4660;",
            ]
            or lines[start_pos + 1 :][:4]
            == [
                "if (a1)",
                "a0 = a1;",
                "g_1234 = a0;",
                "return 4660;",
            ]
            or lines[start_pos + 1 :][:2]
            == [
                "*(int *)&g_1234 = (a1 ? a1 : a0);",
                "return 4660;",
            ]
        )

        # the small constant 0x1234 is tied to g_1234; the codegen must still serialize (#5199 stashed a str-keyed
        # CExpression in CConstant.reference_values, which broke DecompilationCache spilling)
        back = type(d.codegen).parse(d.codegen.serialize(), project=proj, kb=proj.kb)
        assert back.text == d.codegen.text

    def test_decompiling_rust_binary_rust_probestack(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "x86_64", "1cbbf108f44c8f4babde546d26425ca5340dccf878d306b90eb0fbec2f83ab51"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        f = proj.kb.functions[0x40B720]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        assert "linux_encryptor::files::create_note" in d.codegen.text
        assert "Luna.ini.exe.dll.lnk" in d.codegen.text  # sanity check
        assert "probe_stack" not in d.codegen.text
        # "{reg 48}" would show up if SPTracker does not understand __rust_probestack
        assert "{reg " not in d.codegen.text

    def test_decompiling_amd64_single_block_jumptable(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "x86_64", "1cbbf108f44c8f4babde546d26425ca5340dccf878d306b90eb0fbec2f83ab51"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        f = proj.kb.functions[0x40BCF0]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        assert d.codegen.text.count("switch") == 2

    def test_decompiling_lighttpd_expression_over_folding(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "lighttpd")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x422E80,
        )
        f = proj.kb.functions[0x422E80]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(
            f, cfg=cfg.model, options=set_decompiler_option(decompiler_options, [("rewrite_ites_to_diamonds", False)])
        )
        print_decompilation_result(d)

        assert "chunkqueue_compact_mem(" in d.codegen.text
        lines = [line.strip(" ") for line in d.codegen.text.split("\n")]
        line_idx, the_line = next(
            iter((idx, line) for idx, line in enumerate(lines) if "chunkqueue_compact_mem(" in line)
        )

        assert len(the_line) < 55  # can't be too long
        assert line_idx > 3
        # we should find three consecutive assignments before this line
        assert re.match(r"\w+ = ", lines[line_idx - 1])
        assert re.match(r"\w+ = ", lines[line_idx - 2])
        assert re.match(r"\w+ = ", lines[line_idx - 3])

        # there can be at most 5 variables (we no longer under-propagate)
        for i in range(6, 100):
            assert f"v{i}" not in d.codegen.text

    def test_decompiling_armhf_float_int_conversion(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "armhf", "float_int_conversion.elf")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        f = proj.kb.functions["main"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        assert '"current_angle_int: %d\\n"' in d.codegen.text
        assert "10.0" in d.codegen.text
        assert re.search(r"int_to_float\(\w+\)", d.codegen.text) is not None
        assert re.search(r"increment_float\(current_angle, 10.0f?\)", d.codegen.text) is not None
        assert re.search(r"increment_float\(prev_angle, 8.0f?\)", d.codegen.text) is not None
        assert "if (!compare_floats(30, current_angle, prev_angle))" in d.codegen.text or re.search(
            r"(\w+) = compare_floats\(30, current_angle, prev_angle\);\s*if \(!\1\)", d.codegen.text
        )

    def test_decompiling_cortexm_vfp_compare_flags(self, decompiler_options=None):
        # gravityLight: vcmpe.f32 / vmrs APSR_nzcv, fpscr / ble and bpl. The NZCV bit arithmetic VEX derives from
        # CmpF used to survive as huge FPSCR expressions (collapsed into "..." by the codegen).
        bin_path = os.path.join(test_location, "armel", "decompiler", "cf2.elf")
        proj = angr.Project(bin_path, auto_load_libs=False)
        func_addr = 0x800B811
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(func_addr & ~1, (func_addr & ~1) + 0xDC)],
            function_starts=[func_addr],
            force_smart_scan=False,
        )
        f = proj.kb.functions[func_addr]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)

        text = d.codegen.text
        assert "fpscr" not in text
        assert "..." not in text
        assert "isnan" not in text
        assert re.search(r"if \(v\d+ (<=|>) 255\.0f?\)", text) is not None
        assert re.search(r"if \(v\d+ (>=|<) 0\.0f?\)", text) is not None

    def test_decompiling_cortexm_vfp_compare_flags_cross_block(self, decompiler_options=None):
        # pidUpdate: "vcmpe.f32 / vmrs APSR_nzcv, fpscr" followed by an it-block ("it gt / vsubgt.f32"). The
        # conditional instruction lands in its own AIL block, whose condition reads the flag (and FPSCR) registers
        # defined in the predecessor. The flag test used to survive as NZCV bit arithmetic, which also kept the whole
        # chain of FPSCR definitions alive.
        bin_path = os.path.join(test_location, "armel", "decompiler", "cf2.elf")
        proj = angr.Project(bin_path, auto_load_libs=False)
        func_addr = 0x803A6C5
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(func_addr & ~1, (func_addr & ~1) + 0x300)],
            function_starts=[func_addr],
            force_smart_scan=False,
        )
        f = proj.kb.functions[func_addr]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert d.codegen is not None and d.codegen.text is not None
        print_decompilation_result(d)

        text = d.codegen.text
        assert "fpscr" not in text
        assert "0xf0000000" not in text
        assert "0x40000000" not in text
        # the comparisons against +-180.0 of the vcmpe instructions, including the one guarding the it-block
        assert re.search(r"if \(\w+ (<|>=) -180\.0f?\)", text) is not None
        assert re.search(r"if \(\w+ (<=|>) 180\.0f?\)", text) is not None
        assert re.search(r"\(v\d+ (<=|>) 180\.0f? \? ", text) is not None
        # vldrgt only loads 360.0 when the comparison holds
        assert (
            re.search(r"\(v\d+ <= 180\.0f? \? v\d+ : 360\.0f?\)|\(v\d+ > 180\.0f? \? 360\.0f? : v\d+\)", text)
            is not None
        )

    def test_decompiling_msvcrt_IsExceptionObjectToBeDestroyed(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "vcruntime_test.exe")

        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()

        # IsExceptionObjectToBeDestroyed
        f = proj.kb.functions[0x140015BC4]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        assert "for (" in d.codegen.text
        assert "return 1;" in d.codegen.text  # ConditionConstantPropagation must run
        assert "return 0;" in d.codegen.text

    def test_decompiling_msvcrt_fclose_nolock_internal(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "vcruntime_test.exe")

        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()

        # fclose_nolock_internal
        f = proj.kb.functions[0x14001D9A8]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # x | 0xffff_ffff   ==>   0xffff_ffff
        # ReturnDuplicatorHigh must run before the last run of function simplification for proper constant propagation
        assert "return -1;" in d.codegen.text or "return 0xffffffff;" in d.codegen.text

    def test_decompiling_msvcrt_setsbuplow(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "vcruntime_test.exe")

        # keep all functions and CFG nodes resident: the default size-derived limits spill most of this
        # binary's 1579 functions to LMDB and the whole-graph CFG phases then miss on nearly every access
        proj = angr.Project(bin_path, auto_load_libs=False, cache_limits={"functions": None, "cfg_nodes": None})

        cfg = proj.analyses.CFGFast(normalize=True)
        # decompiling setSBUpLow cannot be affected by prototypes of functions it never reaches
        complete_calling_conventions_for(proj, [0x14002EC04])

        # setSBUpLow
        f = proj.kb.functions[0x14002EC04]
        decompiler_options = decompiler_options or []
        decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # ensure the block at 0x14002EC60 is not simplified into an infinite loop; both variables should be incremented
        # intended:
        #   do
        #   {
        #       *(v12) = v11;
        #       v11 += 1;
        #       v12 += 1;
        #   } while (v11 < 0x100);
        lines = [line.strip(" ") for line in d.codegen.text.split("\n")]
        while True:
            # find the do-while loop
            try:
                start_idx = next(idx for idx, line in enumerate(lines) if line == "do")
            except StopIteration:
                assert False, "Cannot find the do-while loop in this function"
            if (
                lines[start_idx + 1] == "{"
                # regex should match both the case above and the case where v12 is an array pointer
                and re.match(r"(\*\w+|\w+\[0\]) = \w+;", lines[start_idx + 2])
                # the counter increment may come back as a widened form
                and re.match(r"\w+ (\+= 1|= \((?:unsigned )?int\)\w+ \+ 1);", lines[start_idx + 3])
                and re.match(r"(\w+ \+= 1|\w+ = &\w+\[1\]);", lines[start_idx + 4])
                and re.match(r"} while \((?:\((?:unsigned )?int\))?\w+ < 0x100\);", lines[start_idx + 5])
            ):
                # found it!
                break
            lines = lines[start_idx + 1 :]

    def test_decompiling_livectf_dc30_shell_me_maybe_main(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "livectf-dc30-shell-me-maybe")

        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()

        f = proj.kb.functions["main"]
        decompiler_options = decompiler_options or []
        decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # printf has eight arguments, and the last seven are assigned to before the call
        lines = [line.strip(" ") for line in d.codegen.text.split("\n")]
        printf_line_idx = next(iter(idx for idx, line in enumerate(lines) if "printf(" in line))
        # extract printf args
        printf_args = [
            arg.strip(" ") for arg in lines[printf_line_idx].split('\\n"')[1].split(");")[0].split(",") if arg
        ]
        assert len(printf_args) == 7
        # extract variables that have been assigned before printf
        starting_line = lines.index("{", lines.index("{") + 1)
        assert starting_line >= 0
        assignment_lines = lines[starting_line + 1 : printf_line_idx]

        var_map = {}
        for line in assignment_lines:
            lhs, rhs = line.rstrip(";").split(" = ")
            var_map[lhs] = var_map.get(rhs, rhs)

        assert [var_map[v] for v in printf_args] == [
            'read_int("What syscall number to call?")',
            'read_int("What do you want for rdi?")',
            'read_int("What do you want for rsi?")',
            'read_int("What do you want for rdx?")',
            'read_int("What do you want for r10?")',
            'read_int("What do you want for r8?")',
            'read_int("What do you want for r9?")',
        ]

    def test_decompiling_livectf_dc30_shell_me_maybe_read_int(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "livectf-dc30-shell-me-maybe")

        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()

        f = proj.kb.functions["read_int"]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # there is only one variable
        # it's a char buffer of 256 bytes; it should not overlap with the stored base pointer
        assert d.codegen is not None and d.codegen.cfunc is not None and d.codegen.text is not None
        local_vars = [v for v in d.codegen.cfunc.variables_in_use.values() if v.variable.ident.startswith("is")]
        assert len(local_vars) == 1
        variable = local_vars[0]
        assert isinstance(variable.type, SimTypeArray)
        assert isinstance(variable.type.elem_type, SimTypeChar)
        assert variable.type.length == 256
        # there are two stack items: saved base pointer and the return address
        assert d.clinic is not None
        assert len(d.clinic.stack_items) == 2
        assert -8 in d.clinic.stack_items and d.clinic.stack_items[-8].name == "saved_bp"
        assert 0 in d.clinic.stack_items and d.clinic.stack_items[0].name == "ret_addr"
        # also check we are accessing the variable by indexing into it
        variable_name = variable.name
        assert f"{variable_name}[strcspn(" in d.codegen.text

    def _setup_call_expr_folding_call_order(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "call_expr_folding_call_order.o")

        p = angr.Project(bin_path, auto_load_libs=False)
        cfg = p.analyses.CFGFast(normalize=True)
        p.analyses.CompleteCallingConventions()
        return p, cfg

    @for_all_structuring_algos
    def test_call_expr_folding_call_order(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg = self._setup_call_expr_folding_call_order()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses.Decompiler(p.kb.functions[p.entry], cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)
            text = dec.codegen.text

            # Ensure f1 is called before f2
            expected = """
            v1 = f1();
            if (f2() != v1)
        """
            assert normalize_whitespace(expected) in normalize_whitespace(text)

    def _setup_call_expr_folding_load_order(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "call_expr_folding_load_order.o")

        p = angr.Project(bin_path, auto_load_libs=False)
        cfg = p.analyses.CFGFast(normalize=True)
        p.analyses.CompleteCallingConventions()
        return p, cfg

    @for_all_structuring_algos
    def test_call_expr_folding_load_order(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg = self._setup_call_expr_folding_load_order()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses.Decompiler(p.kb.functions[p.entry], cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)
            text = dec.codegen.text

            # Ensure call is made before global is read
            expected = """
            g_12345678 = 1;
            v1 = f1();
            if (!g_12345678)
        """
            assert normalize_whitespace(expected) in normalize_whitespace(text)

    def _setup_call_expr_folding_store_order(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "call_expr_folding_store_order.o")

        p = angr.Project(bin_path, auto_load_libs=False)
        cfg = p.analyses.CFGFast(normalize=True)
        p.analyses.CompleteCallingConventions()
        return p, cfg

    @for_all_structuring_algos
    def test_call_expr_folding_store_order(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg = self._setup_call_expr_folding_store_order()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses.Decompiler(p.kb.functions[p.entry], cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)
            text = dec.codegen.text

            # Ensure store 0 happens before call happens before store 1
            expected = """
            g_12345678 = 0;
            v1 = f1();
            g_12345678 = 1;
        """
            assert normalize_whitespace(expected) in normalize_whitespace(text)

    def _setup_call_expr_folding_call_loop(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "call_expr_folding_call_loop.o")

        p = angr.Project(bin_path, auto_load_libs=False)
        cfg = p.analyses.CFGFast(normalize=True)
        p.analyses.CompleteCallingConventions()
        # we alter the function prototype of f1 and entry to make this test case work as expected
        f1 = p.kb.functions["f1"]
        assert f1 is not None
        f1.prototype = SimTypeFunction([], SimTypeLongLong(signed=True)).with_arch(p.arch)
        f1.prototype_source = PrototypeSource.USER
        entry = p.kb.functions[p.entry]
        assert entry is not None
        entry.prototype = SimTypeFunction([], SimTypeLongLong(signed=True)).with_arch(p.arch)
        entry.prototype_source = PrototypeSource.USER
        return p, cfg, entry

    @for_all_structuring_algos
    def test_call_expr_folding_call_loop(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, entry = self._setup_call_expr_folding_call_loop()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            decompiler_options = decompiler_options or []
            decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
            dec = p.analyses.Decompiler(entry, cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)
            print_decompilation_result(dec)
            text = dec.codegen.text

            # Ensure call to f1 is not moved out of loop
            expected = """
            for (v1 = 0; v1 < 3; v1 += 1)
            {
                v2 = f1();
            }
            return v2;
        """

            assert normalize_whitespace(expected) in normalize_whitespace(text)

    def _setup_call_expr_folding_call_before_cond(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "call_expr_folding_call_before_cond.o")

        p = angr.Project(bin_path, auto_load_libs=False)
        cfg = p.analyses.CFGFast(normalize=True)
        p.analyses.CompleteCallingConventions()
        return p, cfg

    @for_all_structuring_algos
    def test_call_expr_folding_call_before_cond(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg = self._setup_call_expr_folding_call_before_cond()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses.Decompiler(p.kb.functions[p.entry], cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)
            text = dec.codegen.text

            # Ensure call to f2 is not moved beyond the condition
            expected = """
            v1 = (unsigned long long)f2();
            if (v2 != 3)
                return 0;
            return v1;
        """

            assert normalize_whitespace(expected) in normalize_whitespace(text)

    def _setup_call_expr_folding_cond_call(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "call_expr_folding_cond_call.o")

        p = angr.Project(bin_path, auto_load_libs=False)
        cfg = p.analyses.CFGFast(normalize=True)
        p.analyses.CompleteCallingConventions()

        # we alter the function prototype of f1 and entry to make this test case work as expected
        f1 = p.kb.functions["f1"]
        assert f1 is not None and f1.prototype is not None
        f1.prototype.returnty = SimTypeLongLong(signed=True).with_arch(p.arch)
        f1.prototype_source = PrototypeSource.USER
        entry = p.kb.functions[p.entry]
        assert entry is not None and entry.prototype is not None
        entry.prototype.returnty = SimTypeLongLong(signed=True).with_arch(p.arch)
        entry.prototype_source = PrototypeSource.USER
        return p, cfg, entry

    @for_all_structuring_algos
    def test_call_expr_folding_cond_call(self, decompiler_options_dict: DecompilerOptionsDict):
        p, cfg, entry = self._setup_call_expr_folding_cond_call()
        snapshot = KnowledgeBaseSnapshot(p.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = p.analyses.Decompiler(entry, cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and isinstance(dec.codegen.text, str)
            text = dec.codegen.text

            # Ensure call to f2 is not moved outside the condition
            expected = """
            if (a0 == 3)
                v1 = (unsigned long long)f2();
            return
        """
            # FIXME: Should return v1, but there is a bug in unification

            assert normalize_whitespace(expected) in normalize_whitespace(text)

    def test_decompiling_livectf_dc30_open_to_interpretation(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "livectf-dc30-open-to-interpretation")

        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)

        f = proj.kb.functions[0x4012F0]
        decompiler_options = decompiler_options or []
        decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # there are only three variables (two when _fold_call_exprs is fixed re-enabled)
        all_vars = set(re.findall(r" \w+;  // ", d.codegen.text))
        assert len(all_vars) == 2
        # the function is a void function
        assert "void " in d.codegen.text
        # the function has a for loop
        assert "for (" in d.codegen.text
        # return is duplicated and appears five times
        assert d.codegen.text.count("return;\n") == 5
        # the puts statement is duplicated as well
        assert d.codegen.text.count('puts("Out of bounds");\n') == 2
        # there are five break statements
        assert d.codegen.text.count("break;\n") == 5
        # all cases
        case_numbers = [
            63,
            97,
            100,
            115,
            119,
            120,
        ]
        for case_number in case_numbers:
            assert f"case {case_number}:" in d.codegen.text
        assert "default:" in d.codegen.text

    def test_decompiling_stack_argument_propagation(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "0822d4c51c466544072ac07dd5c2dbf4143431fb6955a05911600fed50d0229a"
        )

        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)

        f = proj.kb.functions[0x14000579C]
        d = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        print_decompilation_result(d)

        # all arguments of CreateFileA should have been propagated to inside the call statement, so CreateFileA()
        # should be within a single scope
        assert d.codegen is not None
        assert normalize_whitespace("{ CreateFileA(") in normalize_whitespace(d.codegen.text)

    def _setup_boolean_no_flip_fmt_main(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)

        f = proj.kb.functions["main"]
        # this test case only matters when we do not duplicate returns
        all_optimization_passes = DECOMPILATION_PRESETS["fast"].get_optimization_passes(
            "AMD64", "linux", disable_opts=DUPLICATING_OPTS
        )
        return proj, cfg, f, all_optimization_passes

    @structuring_algo("sailr")
    def test_boolean_no_flip_fmt_main(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, f, all_optimization_passes = self._setup_boolean_no_flip_fmt_main()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses.Decompiler(
                f, cfg=cfg.model, options=decompiler_options, optimization_passes=all_optimization_passes
            )
            print_decompilation_result(d)
            assert d.codegen is not None and isinstance(d.codegen.text, str)

            code = d.codegen.text.replace("\n", " ")
            # The original way we would output the if statement would be:
            #
            # """
            # if (v15)
            # {
            # LABEL_401cab:
            #     if (rpl_fclose(stdin))
            #     {
            #         dcgettext(NULL, "closing standard input", 5);
            #         v29 = __errno_location();
            #         error(1, *(v29), "%s");
            #     }
            # }
            # return v14 ^ 1;
            # """
            #
            # But if we do a flip we should not be doing, it turns out like the following (near the bottom):
            # """
            # if (!v15)
            #   return v14 ^ 1
            # """
            #
            # Make sure this case does not exist. Note: in the entire output there should be no other if statements
            # with a null compare (or no compare) that have an early return.
            bad_flipped_returns = re.findall(r"if \(!*v[0-9]{1,5}\)\s+return .+?;", code)
            assert len(bad_flipped_returns) == 0

    def test_decompiler_type_reflowing_no_changes(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)

        f = proj.kb.functions["main"]
        dec = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None
        print_decompilation_result(dec)
        out_0 = dec.codegen.text

        assert f.prototype is not None
        assert len(f.prototype.args) == 2
        # reflow it
        dec.reflow_variable_types(dec.cache)

        print_decompilation_result(dec)
        out_1 = dec.codegen.text

        assert out_0 == out_1

    def test_decompiling_rep_stosq(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location,
            "x86_64",
            "windows",
            "fc7a8e64d88ad1d8c7446c606731901063706fd2fb6f9e237dda4cb4c966665b",
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)

        f = proj.kb.functions[0x403670]
        decompiler_options = decompiler_options or []
        decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
        dec = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # rep stosq instructions with constant counts are transformed into memset calls
        assert re.search(r"memset\(&g_40a240, 0, 384\);", dec.codegen.text) is not None
        assert re.search(r"memset\(&g_40a140[^,]*, 0, 0x100\);", dec.codegen.text) is not None
        assert "for (" not in dec.codegen.text

    def test_decompiling_fprintf_multiple_format_string_args(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location,
            "x86_64",
            "windows",
            "fc7a8e64d88ad1d8c7446c606731901063706fd2fb6f9e237dda4cb4c966665b",
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)
        memcpy = proj.kb.functions[0x4043C0]
        # ensure this PLT function stub is properly named; we weren't naming it because it was first seen as part of
        # sub_404350
        assert memcpy.name == "memcpy"

        f = proj.kb.functions[0x402EE0]
        dec = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None and dec.codegen.cfunc is not None

        # there are only two variables in the decompilation; more variables probably means RegisterSaveAreaSimplifier
        # failed, and we kept xmm-spilling statements around.
        # we also ensure the jump table address is not displayed as an extern variable (which is why it's excluded from
        # .variables_in_use).
        assert {v.ident for v in dec.codegen.cfunc.variables_in_use} == {
            "arg_0",
            "ir_0",
            "ir_1",
        }

        print_decompilation_result(dec)

        fprintf = proj.kb.functions[0x404430]
        assert fprintf.is_plt is True
        assert fprintf.prototype is not None
        assert fprintf.prototype.variadic is True

        all_strings = [
            '"Argument domain error (DOMAIN)"',
            '"Argument singularity (SIGN)"',
            '"Overflow range error (OVERFLOW)"',
            '"The result is too small to be represented (UNDERFLOW)"',
            '"Total loss of significance (TLOSS)"',
            '"Partial loss of significance (PLOSS)"',
            '"Unknown error"',
        ]
        assert "fprintf(" in dec.codegen.text
        # strings would have gone missing if we could not correctly resolve the prototype of fprintf
        for s in all_strings:
            assert s in dec.codegen.text

    def test_decompiling_vcstdlib_test_condjump_to_jump(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location,
            "x86_64",
            "windows",
            "vcstdlib_test.exe",
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions[0x14001B6B0]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # bad output:
        #     else if (g_14002bf04)
        #     {
        #         v2 = GetCurrentThreadId();
        #         if ((Not (Not (Load(addr=0x14002bf04<64>, size=4, endness=Iend_LE) == vvar_20{reg 16}))))
        #           { Goto None } else { Goto None }
        #         return;
        #     }
        #
        # good output:
        #     else if (g_14002bf04)
        #     {
        #         GetCurrentThreadId();
        #     }
        #
        # (the function is void: the call's result is only compared, and its callers ignore rax. It used to read
        # `return GetCurrentThreadId();` while rax-written-last alone decided the return value.)
        assert "None" not in dec.codegen.text
        assert "GetCurrentThreadId();" in dec.codegen.text
        assert "return GetCurrentThreadId();" not in dec.codegen.text

    def test_decompiling_many_consecutive_regions(self, decompiler_options=None):
        bin_path = os.path.join(
            test_location,
            "x86_64",
            "decompiler",
            "test_many_regions",
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = proj.kb.functions["main"]
        start = time.time()
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, options=decompiler_options)
        elapsed = time.time() - start
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert elapsed <= 90, f"Decompiling the main function took {elapsed} seconds, which is longer than expected"

        # ensure decompling this function should not take over 30 seconds - it was taking at least two minutes before
        # recent optimizations

    def test_fastfail_intrinsic(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "windows", "fastfail.exe")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)
        dec = proj.analyses.Decompiler(
            proj.kb.functions["fastfail_with_code_if_lt_10"], cfg=cfg, options=decompiler_options
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert "__fastfail(a0)" in dec.codegen.text

    def test_decompiling_48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98_winmain(
        self, decompiler_options=None
    ):
        bin_path = os.path.join(
            test_location, "i386", "windows", "48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = proj.kb.functions[0x4106F0]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # ensure cdq; sub eax, edx; sar eax, 1 is properly optimized into a division
        assert "/ 2 - 305" in dec.codegen.text
        assert "/ 2 - 200" in dec.codegen.text
        # the WNDCLASSEXA variable on the stack must be correctly inferred
        assert "WNDCLASSEXA " in dec.codegen.text
        wndclass_var = re.findall(r"WNDCLASSEXA (\w+);", dec.codegen.text)[0]
        assert f"{wndclass_var}.cbSize = 48;" in dec.codegen.text
        assert (
            f"{wndclass_var}.style = 3;" in dec.codegen.text
            or f"*(unsigned int *)&{wndclass_var}.style = 3;" in dec.codegen.text
        )
        assert f"{wndclass_var}.lpfnWndProc = sub_410880;" in dec.codegen.text
        assert f"{wndclass_var}.cbClsExtra = 0;" in dec.codegen.text
        assert f"{wndclass_var}.cbWndExtra = 0;" in dec.codegen.text
        assert f"{wndclass_var}.hInstance = " in dec.codegen.text
        assert f"{wndclass_var}.hIcon = LoadIconA(" in dec.codegen.text
        assert f"{wndclass_var}.hCursor = LoadCursorA(" in dec.codegen.text
        assert f"{wndclass_var}.hbrBackground = GetStockObject(BLACK_BRUSH);" in dec.codegen.text
        assert f"{wndclass_var}.lpszMenuName = 109;" in dec.codegen.text
        assert f'{wndclass_var}.lpszClassName = "BOLHAS";' in dec.codegen.text
        assert f"{wndclass_var}.hIconSm = 0;" in dec.codegen.text
        assert f"if (!RegisterClassExA(&{wndclass_var}))" in dec.codegen.text
        # ensure the bp saving statement is removed; as a result, the very first statement of this function should be
        # "v4.cbSize = 48;"
        assert f"\n\n    {wndclass_var}.cbSize = 48;" in dec.codegen.text
        # ensure the return statement is returning a field of v0
        # this demonstrates the correct struct field inference of stack variables that we do not see during
        # Ssalification Pass 1
        assert re.search(r"return \S+.wParam;", dec.codegen.text) is not None

    def test_decompiling_48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98_sub_401240(
        self, decompiler_options=None
    ):
        bin_path = os.path.join(
            test_location, "i386", "windows", "48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = proj.kb.functions[0x401240]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # ensure we do not have redundant masking
        assert "& 0xff & 0xff" not in dec.codegen.text and "& 255 & 255" not in dec.codegen.text
        # ensure that we do not have multi-statement expressions in while-loops
        for line in dec.codegen.text.split("\n"):
            if "while" in line:
                assert line.count(";") <= 1, f"Multiple statements in while-loop: {line}"

    def test_decompiling_48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98_sub_4025F0(
        self, decompiler_options=None
    ):
        # we altered the binary to speed up this test case
        bin_path = os.path.join(
            test_location, "i386", "windows", "48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98_altered"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = proj.kb.functions[0x4025F0]
        decompiler_options = decompiler_options or []
        decompiler_options += [("prettify_thiscall", True)]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # ensure the call to _security_check_cookie is removed
        assert "security_check_cookie" not in dec.codegen.text
        assert " ^ " not in dec.codegen.text
        # ensure the strings are around
        assert (
            '"MtBb9zH8LtvuilOPN7q0luBa32ie0ohB2WVuPjWlto0YtgeMoImVy94sugMFRTcv3UCf23PP0/2ScOrYYXc9du431l3/Dy'
            "4iV2xF69IrlscgUbjkwZALua+XmiR2pagfb+oqBnYgncF/9b5mHA1oqZGgwALG3EIDzu+Rp20iLCVfVnNT3pWvqCKBfwTlpy"
            "76nxrsA5DhQJC97MLOwGWdvnzSqHmqlR"
        ) in dec.codegen.text
        assert (
            "N+Q4bkoREDIQBXhd/wLjapNMJePuge+m5sf3vaATritf3gk0n59QcuHY4yv+lSxhuxVY/n/M0XZyrTq1hmoHsw6mPN"
            "H2ot1U3SZjpj3baesq82nSl0yeBzkR9uK2fQX0ltDWq4pFB+ZW8A5jrjdaJWpR/lHjop1mbh74i5ptEpO/7EvXtxZWMZP"
            "evNqGU9fDnzPVPIo6EY3FMe5ckwJmYpyOjmbZ05"
        ) in dec.codegen.text
        # assert C++ class methods are properly rewritten
        m = re.search(r"([^\s=]+)\.size\(\);", dec.codegen.text)
        assert m is not None
        str_name = m.group(1)
        assert f"{str_name}();" in dec.codegen.text
        assert f"{str_name}.c_str()" in dec.codegen.text
        # assert there exists a stack-based buffer that is 16-byte long
        # this is to test the type hint that strcpy provides
        m = re.search(r"char (\w+)\[16];", dec.codegen.text)
        assert m is not None
        bufvar = m.group(1)
        # the terminator is written as well
        assert f'strcpy({bufvar}, "FWe#JID%WkOCZy7");' in dec.codegen.text
        # ensure the stack argument for sub_401a90 is correct
        assert "sub_401a90(-1888440072);" in dec.codegen.text
        # ensure the stack argument for the first indirect call is incorrect
        m = re.search(r"(\w+) = [^;]*sub_401a90\(", dec.codegen.text)
        assert m is not None
        indir_v = m.group(1)
        the_line = next(iter(line for line in dec.codegen.text.split("\n") if f"{indir_v}(" in line), None)
        assert the_line is not None
        assert the_line.count(",") == 2

    def test_decompiling_security_cookie_preserves_return_value(self):
        bin_path = os.path.join(
            test_location, "i386", "windows", "48460c9633d06cad3e3b41c87de04177d129906610c5bbdebc7507a211100e98_altered"
        )
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x4113F0,
            extra_func_addrs=(0x411DB8,),
            window=0x100,
            expand_call_tree=False,
            project_kwargs={"auto_load_libs": False},
            cfg_kwargs={"data_references": True},
        )
        func = proj.kb.functions[0x4113F0]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert not dec.errors
        assert "security_check_cookie" not in dec.codegen.text
        return_expressions = set(re.findall(r"\breturn\s+([^;]+);", dec.codegen.text))
        assert return_expressions == {"0", "1"}

    def test_regs_preserved_across_syscalls(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "regs_preserved_across_syscalls")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = proj.kb.functions["print_hello_world"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        text = normalize_whitespace(dec.codegen.text)
        expected = normalize_whitespace(r"""
            unsigned int print_hello_world(void)
            {
                write(1, "hello", 5);
                write(1, " world\n", 7);
                return 0;
            }""")

        assert text == expected

    def test_flipbooleancmp_fallthru_with_side_effects(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "adds_then_call.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = proj.kb.functions["f"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # Ensure v0 <= 1000 branch is not flipped (the compare is signed; v0 may be typed unsigned)
        text = normalize_whitespace(dec.codegen.text)
        expected = normalize_whitespace(r"""
            (\w+) = 10;
            if \((?:\(int\))?\1 <= 1000\) \{
                \1 \+= 1;
                \1 \+= 2;
                \1 \+= 3;
                \1 \+= 4;
                \1 \+= 5;
                \1 \+= 6;
                \1 \+= 7;
                \1 \+= 8;
                \1 \+= 9;
            \}
            .*g\(\1\)
            """)

        assert re.search(expected, text) is not None

    def test_decompiling_control_flow_guard_protected_binaries(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "windows", "control_flow_guard_test.exe")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = proj.kb.functions[0x140001000]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert proj.kb.functions[0x1400021E0].info.get("jmp_rax", False) is True  # guard_dispatch_icall_fptr
        assert "1400021e0" not in dec.codegen.text.lower()
        assert "140005670(" in dec.codegen.text

    def test_decompiling_rust_fmt_main(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt_rust")
        # turning off cache for better speed
        proj = angr.Project(
            bin_path,
            cache_limits={"functions": None, "cfg_nodes": None},
        )
        cfg = proj.analyses.CFG(normalize=True)
        func = proj.kb.functions[0x469200]
        decompiler_options = decompiler_options or []
        decompiler_options += [("prettify_thiscall", True)]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # expect the following snippet to exist
        #   v24.from_matches(&v3);
        #   if (v24 != 9223372036854775809)
        #   {
        #       ...
        #       v11 = v24;
        #       ...
        #       v24.with_capacity(0x2000, std::io::stdio::stdout());
        #       ...
        #   }
        lines = [line.strip(" ") for line in dec.codegen.text.split("\n")]
        from_matches_line_no = next(iter(i for i, line in enumerate(lines) if ".from_matches(" in line), None)
        assert from_matches_line_no is not None
        from_matches_line = lines[from_matches_line_no]
        v = from_matches_line[: from_matches_line.index(".from_matches(")]
        # the assignments between from_matches() and the if are copies inserted to keep phi congruence classes
        # conventional; how many there are depends on how the classes get split, so allow a little slack here
        for i in range(3):
            if (
                lines[from_matches_line_no + i + 1] == f"if ({v} != 9223372036854775809)"
                and lines[from_matches_line_no + i + 2] == "{"
            ):
                break
        else:
            assert False, "Could not find the if statement following from_matches"
        v11_eq_v24_line_no = None
        v24_with_capacity_line_no = None
        for i in range(from_matches_line_no + 3, len(lines)):
            if lines[i] == "}":
                break
            line = lines[i]
            if re.match(r"\w+ = " + v + ";", line):
                assert v11_eq_v24_line_no is None
                v11_eq_v24_line_no = i
            elif re.match(v + r"\.with_capacity\(", line):
                assert v24_with_capacity_line_no is None
                v24_with_capacity_line_no = i

        assert v11_eq_v24_line_no is not None
        assert v24_with_capacity_line_no is not None
        assert v11_eq_v24_line_no < v24_with_capacity_line_no

        # Variable recovery lifts types through RustTypeTranslator only for the Rust flavor, so the default flavor
        # recovers plain C types on this Rust binary and prints C declarations.
        text = str(dec.codegen.text)
        rust_declarations = [
            line.strip()
            for line in text.split("\n")
            if re.search(r"^\s+(?:[A-Za-z_]\w*: [^;]+|\*u8 [A-Za-z_]\w*);", line)
        ]
        assert not rust_declarations, f"Rust declaration syntax in C output: {rust_declarations[:5]}"
        # 128-bit values are spelled the way C spells a fixed width
        assert re.search(r"\n\s+u?int\d+_t \w+;", text) is not None

    def test_decompiling_rust_fmt_build_best_path_no_ref_using_args(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt_rust")
        # build_best_path is 0x75 bytes long inside a 9k-function Rust binary: a whole-binary CFG costs ~48 s
        # while decompiling this function takes 0.2 s.
        proj, cfg = load_project_with_scoped_cfg(
            bin_path,
            0x4BC130,  # uu_fmt::linebreak::build_best_path
            extra_func_addrs=(0x4BAE60, 0x4BC1B0),  # Iterator::reduce, build_best_path::{{closure}}
            expand_call_tree=False,
            run_ccc=False,
        )
        func = proj.kb.functions[0x4BC130]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # Check if Reference(reg_vvar) exists
        # In this case, &vvar_3 and vvar_3 shouldn't exist in decompilation
        assert re.search(r"vvar_\d+", dec.codegen.text) is None
        assert re.search(r"&a[1-5]", dec.codegen.text) is None
        # FIXME: we generate &a0->field_8, which is a bug that will be fixed at a later time

    def test_decompiling_function_incorrect_one_use_expr_folding(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "angr_issue_5505")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFG(normalize=True)
        func = proj.kb.functions["foo"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # ensure none of the return statements include calls to init
        lines = dec.codegen.text.split("\n")
        for line in lines:
            if "return" in line:
                assert "init(" not in line, f"Found a return statement with init: {line}"
        # ensure the rbp-saving statement is also removed
        assert func.info.get("bp_as_gpr", False) is True
        for line in lines:
            # it was `*((int *)&v1) = vvar_14{reg 56};`
            assert "vvar" not in line and "reg" not in line

    def test_decompiling_budgit_cgc_recvline(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "BudgIT")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFG(normalize=True)
        func = proj.kb.functions[0x402360]
        decompiler_options = decompiler_options or []
        decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # we expect no redundant assignments like "v4 = v4;"
        lines = dec.codegen.text.split("\n")
        for line in lines:
            line = line.strip(" ")
            m = re.match(r"v(\d+) = v(\d+);", line)
            if m is not None:
                v1, v2 = m.groups()
                assert v1 != v2, f"Found a redundant assignment: {line}"
        # we expect two comparisons against v3[1] and 7 (== or != depending on structuring)
        var_ids = []
        for line in lines:
            m = re.search(r"\*\((?:\(char \*\))?v(\d+) - 1\) [!=]= 7", line)
            if m is not None:
                var_ids.append(m.group(1))
        assert len(var_ids) == 2, f"Expected two comparisons with [1] and 7, found {len(var_ids)}: {var_ids}"
        # cgc_receive() takes the pointer before the increment
        m = re.search(r"v(\d+) = v(\d+) \+ 1;\s+if \(cgc_receive\(a0, v(\d+), 1, &v\d+\)\)", dec.codegen.text)
        assert m is not None
        assert m.group(2) == m.group(3)
        assert m.group(1) != m.group(2)

    def test_decompiling_fauxware_wide_scrt_release_startup_lock(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "windows", "fauxware-wide.exe")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=True)

        f = proj.kb.functions[0x140001AC0]
        dec = proj.analyses.Decompiler(f, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # BlockSimplifier should not remove statements with calls inside
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "InterlockedExchange64(" in dec.codegen.text

    def test_tail_calls(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "tail_calls.o")
        proj = angr.Project(bin_path)
        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions(analyze_callsites=False)

        # FIXME: Autodetect
        proj.kb.functions["test_noreturn_tailcall_callee"].returning = False
        proj.kb.functions["test_cond_noreturn_tailcall_jmp_callee"].returning = False
        proj.kb.functions["test_cond_noreturn_tailcall_cjmp_callee"].returning = False

        func = proj.kb.functions["test_tailcall"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        a0 = dec.clinic.kb.dec_variables[dec.func.addr].unified_variable(dec.clinic.arg_list[0]).name
        assert f"return test_tailcall_callee({a0} + 1);" in normalize_whitespace(dec.codegen.text)

        func = proj.kb.functions["test_noreturn_tailcall"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        a0 = dec.clinic.kb.dec_variables[dec.func.addr].unified_variable(dec.clinic.arg_list[0]).name
        assert f"test_noreturn_tailcall_callee({a0} + 1); /* do not return */" in normalize_whitespace(dec.codegen.text)

        func = proj.kb.functions["test_cond_tailcall_jmp"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        a0 = dec.clinic.kb.dec_variables[dec.func.addr].unified_variable(dec.clinic.arg_list[0]).name
        assert normalize_whitespace(f"""
                if ((unsigned int){a0})
                    return test_cond_tailcall_jmp_callee({a0});
                return (unsigned int){a0} - 1;
                """) in normalize_whitespace(dec.codegen.text)

        func = proj.kb.functions["test_cond_noreturn_tailcall_jmp"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        a0 = dec.clinic.kb.dec_variables[dec.func.addr].unified_variable(dec.clinic.arg_list[0]).name
        assert normalize_whitespace(f"""
                if ({a0})
                    test_cond_noreturn_tailcall_jmp_callee(); /* do not return */
                return {a0} - 1;
                """) in normalize_whitespace(dec.codegen.text)

        func = proj.kb.functions["test_cond_tailcall_cjmp"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        a0 = dec.clinic.kb.dec_variables[dec.func.addr].unified_variable(dec.clinic.arg_list[0]).name
        assert normalize_whitespace(f"""
                if ((unsigned int){a0})
                    return test_cond_tailcall_cjmp_callee({a0});
                return (unsigned int){a0} - 1;
                """) in normalize_whitespace(dec.codegen.text)

        func = proj.kb.functions["test_cond_noreturn_tailcall_cjmp"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        a0 = dec.clinic.kb.dec_variables[dec.func.addr].unified_variable(dec.clinic.arg_list[0]).name
        assert normalize_whitespace(f"""
                if ({a0})
                    test_cond_noreturn_tailcall_cjmp_callee(); /* do not return */
                return {a0} - 1;
                """) in normalize_whitespace(dec.codegen.text)

    def test_decompiling_arduino_giga_flash_webhandler_switch_case(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "armhf", "decompiler", "06aa650f61d71744c6709c7c092d9169.hex")
        proj = angr.Project(bin_path, auto_load_libs=False, main_opts={"backend": "hex", "arch": "ARMCortexM"})
        cfg = proj.analyses.CFG(normalize=True, regions=[(0x8040F69, 0x8040F69 + 0x1000)])
        proj.analyses.CompleteCallingConventions(analyze_callsites=False)
        func = proj.kb.functions[0x8040F69]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # we should be properly structuring the switch-case inside this function
        assert "switch (g_24000e6b)" in dec.codegen.text
        for case_no in [0, 2, 3, 4, 5]:
            assert f"case {case_no}:" in dec.codegen.text

    def test_decompiling_nuttx_nxsig_release_cortexm_msr(self, decompiler_options=None):
        # mrs/msr basepri are lifted by pyvex's ARM gym lifter, not libVEX
        bin_path = os.path.join(test_location, "armel", "nuttx_cortexm_stripped")

        def _decompile(disable_opts=None):
            proj = angr.Project(bin_path, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(normalize=True, regions=[(0x8003134, 0x80031B0)], function_starts=[0x8003135])
            dec = proj.analyses.Decompiler(
                proj.kb.functions[0x8003135], cfg=cfg.model, options=decompiler_options, disable_opts=disable_opts
            )
            assert dec.codegen is not None and dec.codegen.text is not None
            print_decompilation_result(dec)
            return dec.codegen.text

        text = _decompile()
        assert "NoDecode" not in text
        assert "sub_8003b7d()" in text
        assert "sub_8003219()" in text
        assert "field_20c" in text
        # the basepri restore after the second loop used to be removed as a dead assignment
        assert text.count("__set_BASEPRI(") == 6

        # with the raw libVEX lift, a dirty statement lands in a loop-condition comma expression; it must render
        # without a statement terminator. we disable LoopConditionMSERewriter to keep the comma expression, and the
        # rewrite of system registers, whose calls would stay in the loop body
        orig_convert_vex = Clinic._convert_vex  # pylint: disable=protected-access

        def _raw_convert_vex(self, block):
            return self._convert_vex_fast(block) or orig_convert_vex(self, block)

        with (
            mock.patch.object(Clinic, "_convert_vex", _raw_convert_vex),
            mock.patch("angr.analyses.decompiler.clinic.rewrite_system_register_accesses"),
        ):
            text = _decompile(disable_opts=[LoopConditionMSERewriter])
        assert "__unsupported_jumpkind_Ijk_NoDecode(), " in text
        assert "__unsupported_jumpkind_Ijk_NoDecode();\n," not in text

    def test_decompiling_assign_ite(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ite.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions()
        func = proj.kb.functions["assign_ite"]
        decompiler_options = decompiler_options or []
        decompiler_options += [("semvar_naming", False), ("loopctr_naming", False)]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        assert "char * assign_ite(unsigned int a0, char *a1, char *a2)" in dec.codegen.text
        assert "char *v0" in dec.codegen.text
        assert "v0 = (!a0 ? a2 : a1)" in dec.codegen.text
        assert "return v0" in dec.codegen.text

    def test_decompiling_ioport_intrinsics(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "intrinsics.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFG(normalize=True)
        proj.analyses.CompleteCallingConventions()
        dec = None

        def decomp(func_name: str) -> str:
            nonlocal dec
            func = proj.kb.functions[func_name]
            dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and dec.codegen.text is not None
            print_decompilation_result(dec)
            return normalize_whitespace(dec.codegen.text)

        assert "__outbyte(233, a0);" in decomp("test_io_outb")
        assert "return __inbyte(233);" in decomp("test_io_inb")
        assert "__outword(a0, a1);" in decomp("test_io_outw")
        assert "return __inword(a0);" in decomp("test_io_inw")
        assert normalize_whitespace("""
            __outdword(3320, a0);
            __outdword(3324, a1);
            """) in decomp("test_io_outl")
        assert normalize_whitespace("""
            __outdword(3320, a0);
            return __indword(3324)
            """) in decomp("test_io_inl")
        assert normalize_whitespace("""
                if (!__inbyte(233))
                    return 456;
                return 123;
                """) in decomp("test_in_cond")

    def test_decompiling_void_function_parameter(self, decompiler_options=None):
        bin_path = os.path.join(test_location, "x86_64", "g_game.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()

        func = proj.kb.functions["G_DoWorldDone"]
        dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)

        # Check that the function definition has (void) not ()
        assert "G_DoWorldDone(void)" in dec.codegen.text, "Function definition should have (void) parameter"

        # Check that callee prototypes with no args also have (void)
        callee = proj.kb.functions["G_DoLoadLevel"]
        assert callee.prototype is not None, "Callee should have a prototype"
        assert len(callee.prototype.args) == 0, "Callee should have no args"
        proto_str = callee.prototype.c_repr("G_DoLoadLevel")
        assert "(void)" in proto_str, f"Callee prototype should have (void), got: {proto_str}"

    def _setup_decompiling_extern_size_hints(self):
        bin_path = os.path.join(test_location, "x86_64", "f_finale.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions()

        func = proj.kb.functions["F_CastResponder"]
        return proj, cfg, func

    @for_all_structuring_algos
    def test_decompiling_extern_size_hints(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, cfg, func = self._setup_decompiling_extern_size_hints()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            dec = proj.analyses.Decompiler(func, cfg=cfg, options=decompiler_options)
            assert dec.codegen is not None and dec.codegen.text is not None
            print_decompilation_result(dec)

            # Check that extern variables with proper size hints are resolved
            assert "g_5000e0" in dec.codegen.text, "Extern variable g_5000e0 should be present"

    def _setup_call_retval_not_dropped_when_stored_in_reused_stackarg_slot(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "ddc2b4cbf6ac841524375cdf82b93b9948f8ea09bbf6e8bf3410e6bc410a9d95"
        )
        proj, _ = load_project_with_scoped_cfg(bin_path, 0x18000CFD4)

        f = proj.kb.functions[0x18000CFD4]
        return proj, f

    @structuring_algo("sailr")
    def test_call_retval_not_dropped_when_stored_in_reused_stackarg_slot(
        self, decompiler_options_dict: DecompilerOptionsDict
    ):
        proj, f = self._setup_call_retval_not_dropped_when_stored_in_reused_stackarg_slot()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            text = d.codegen.text
            assert "GetCurrentThreadId" in text
            # the return value must be preserved as an assignment, not discarded as a bare statement
            assert re.search(r"\b\w+\s*=\s*GetCurrentThreadId\(\)\s*;", text), (
                "GetCurrentThreadId() return value was dropped (emitted as a bare discarded call)"
            )
            for line in text.splitlines():
                stripped = line.strip()
                assert stripped != "GetCurrentThreadId();", "GetCurrentThreadId() result was wrongly eliminated"

    def _setup_winx64_eliminating_call_reg_args(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "ddc2b4cbf6ac841524375cdf82b93b9948f8ea09bbf6e8bf3410e6bc410a9d95"
        )
        proj, _ = load_project_with_scoped_cfg(bin_path, 0x18000A7F8, window=0x4000)

        f = proj.kb.functions[0x18000A7F8]
        # ensure we got the right number of arguments recovered
        assert f.prototype is not None
        assert len(f.prototype.args) == 7, (
            f"expected 7 recovered parameters (with three Win64 stack args), got {len(f.prototype.args)} instead"
        )
        return proj, f

    @structuring_algo("sailr")
    def test_winx64_eliminating_call_reg_args(self, decompiler_options_dict: DecompilerOptionsDict):
        proj, f = self._setup_winx64_eliminating_call_reg_args()
        snapshot = KnowledgeBaseSnapshot(proj.kb, included_plugins=SNAPSHOT_PLUGINS)
        for decompiler_options in decompiler_options_dict.values():
            snapshot.restore()
            d = proj.analyses[Decompiler](f, options=decompiler_options)
            assert d.codegen is not None and d.codegen.text is not None
            print_decompilation_result(d)

            # make sure the first line of code is memset(&buf, 0, 152);
            text = d.codegen.text
            assert re.search(r"\n\s+memset\(&?[0-9a-z]+, 0, 152\);", text) is not None, (
                "First line of code is not memset(&buf, 0, 152);"
            )

            # The third argument of this function (r8 -> a2) must survive __chkstk and flow into the store below
            # GetCurrentThreadId().
            lines = text.splitlines()
            gct_idx = next((i for i, line in enumerate(lines) if "GetCurrentThreadId" in line), None)
            assert gct_idx is not None, "GetCurrentThreadId() call not found in decompilation"
            assign_line = lines[gct_idx + 1]
            assert re.search(r"=\s*a2\b", assign_line), (
                "The third function argument (a2) is not used in the assignment below GetCurrentThreadId(); "
                f"got: {assign_line.strip()!r}"
            )

            # ensure structs are deduplicated
            #
            # Collect every emitted `typedef struct st_<addr>_N { ... } st_<addr>_N;` definition and its (normalized) body.
            struct_defs = re.findall(r"typedef struct (st_\w+) \{(.*?)\}\s*\1;", text, re.DOTALL)
            struct_names = [name for name, _ in struct_defs]

            # Exactly 3 struct typedefs survive: the two genuine, distinct, dereferenced structs plus one shared
            # anonymous struct for all 8 extern function-pointer globals.
            assert len(struct_names) == 3, f"expected 3 struct typedefs, got {len(struct_names)}: {struct_names}"

            # No two structurally-identical struct definitions may be emitted (robust to struct renumbering).
            normalized_bodies = [re.sub(r"\s+", " ", body).strip() for _, body in struct_defs]
            assert len(set(normalized_bodies)) == len(normalized_bodies), (
                f"found structurally-identical struct definitions: {normalized_bodies}"
            )

            # The specific single-u64-field layout must be emitted exactly once (the 8 duplicates collapse to 1).
            u64_layout_count = sum(1 for body in normalized_bodies if body == "unsigned long long field_0;")
            assert u64_layout_count == 1, (
                f"the `{{ unsigned long long field_0; }}` layout must appear exactly once, got {u64_layout_count}"
            )

            # All 8 extern function-pointer globals must share the one canonical struct type.
            u64_struct_name = next(
                name for name, body in zip(struct_names, normalized_bodies) if body == "unsigned long long field_0;"
            )
            extern_ptr_count = len(re.findall(rf"extern {u64_struct_name} \*g_", text))
            assert extern_ptr_count == 8, (
                f"expected 8 extern globals typed as {u64_struct_name} *, got {extern_ptr_count}"
            )

    def test_x86_ccall_rewriter_condbe_sub_width(self, decompiler_options=None):
        # sub_74d6a1 uses unsigned byte comparisons (cmp cl, ...; jbe/jb ...) whose flags are recovered through
        # x86g_calculate_condition ccalls. This regression test covers a bug found in the x86 ccall rewriter.
        #
        # The ccalls under test are produced by sub_74d6a1's own instructions, so the call tree is deliberately
        # not expanded.
        bin_path = os.path.join(
            test_location, "i386", "windows", "a71a3c3b922705cb5e2d8aa9c74f5c73c47fb27f10b1327eb2bb054d99a14397"
        )
        func_addr = 0x74D6A1
        proj, _ = load_project_with_scoped_cfg(
            bin_path,
            func_addr,
            window=0x1000,
            expand_call_tree=False,
            cfg_kwargs={"force_complete_scan": True},
        )

        f = proj.kb.functions[func_addr]
        # guard against the scoped CFG window silently truncating the function under test
        assert f.size >= 0x3F5, f"sub_74d6a1 was truncated by the scoped CFG: size {f.size:#x}."
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(f, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text is not None, f"Failed to decompile function {f!r}."
        print_decompilation_result(dec)

        # Both SUBB-flavored condition ccalls must have been rewritten (and their operands narrowed to byte
        # width): "cmp cl, 8; cmovb ..." at 0x74d7ed and "cmp al, byte ptr [esi + 0x142]; jbe" at 0x74d9b9.
        # Before the fix, the rewriter returned a 1-bit expression for a 32-bit ccall and decompilation crashed.
        text = dec.codegen.text
        assert re.search(r"\bv\d+ < 8\b", text), "the CondB SUBB ccall was not rewritten into a byte comparison"
        assert re.search(r"> \(char\)", text), "the CondBE SUBB ccall operands were not narrowed to byte width"

    def test_widening_conversion_signedness(self, decompiler_options=None):
        # A widening integer conversion carries the signedness of its source operand: a sign-extending Convert
        # (e.g. movswl) implies a signed source, and a zero-extending Convert (e.g. movzwl) implies an unsigned
        # source. Make sure a sign-extended 16-bit parameter is recovered as a signed short (not unsigned short).
        bin_path = os.path.join(test_location, "x86_64", "sign_extend_widen")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)

        expected_signed = {
            "w_s8": (SimTypeChar, True),
            "w_u8": (SimTypeChar, False),
            "w_s16": (SimTypeShort, True),
            "w_u16": (SimTypeShort, False),
        }
        for name, (ty_cls, signed) in expected_signed.items():
            f = proj.kb.functions.function(name=name)
            dec = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
            print_decompilation_result(dec)
            arg0 = f.prototype.args[0]
            assert isinstance(arg0, ty_cls), f"{name}: expected {ty_cls.__name__}, got {arg0!r}"
            assert arg0.signed is signed, f"{name}: expected signed={signed}, got signed={arg0.signed}"

    def test_decompiling_vla_ffs(self, decompiler_options=None):
        # sub_4051d0 declares a variable-length array `uint8_t blk[e->bs];`, which GCC lowers to an inline
        # stack-probe alloca (align rsp, a page-touch probe loop, and a variable remainder subtraction).
        # angr should recover it as an array variable with a runtime dimension instead of leaking raw
        # stack-pointer virtual variables (vvar_*{r48}) and `*(p) = *(p)` no-op page touches.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "ffs")
        p = angr.Project(bin_path, auto_load_libs=False)

        cfg = p.analyses[CFGFast].prep()(normalize=True)
        p.analyses[CompleteCallingConventionsAnalysis].prep()()
        f = cfg.functions[0x4051D0]
        dec = p.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None, f"Failed to decompile function {f!r}."
        print_decompilation_result(dec)

        text = dec.codegen.text
        assert text is not None
        # the VLA is recovered as an array declaration with a runtime dimension, tagged `// alloca`.
        # the dimension may itself contain brackets or parens (e.g. `(int)v8[4]`), so match to end of line.
        m = re.search(r"uint8_t (\w+)\[(.+)\];\s*// alloca", text)
        assert m is not None, "expected a recovered VLA declaration `uint8_t <name>[<dim>];  // alloca`"
        name = m.group(1)
        assert m.group(2).strip(), "expected a non-empty runtime dimension"
        # no raw stack-pointer virtual variables leak into the output
        assert "{r48" not in text and "vvar_" not in text
        # the page-probe loop and its `*(p) = *(p)` no-op touches are gone
        assert re.search(r"do\s*\{\s*\}\s*while", text) is None
        # the pread call addresses the recovered buffer by name (earlier args may contain parens)
        assert re.search(rf"pread\(.*?\b{name}\b", text) is not None

    def test_decompiling_a_caller_after_the_callee_is_removed(self, decompiler_options=None):
        # clear_region_for_reflow removes every function intersecting the region from the knowledge
        # base, but it does not rewrite the transition graphs of their callers, so a caller keeps a
        # FuncNode naming a function that is gone. CFG recovery leaves the same state behind:
        # CFGBase.make_functions removes dummy PLT stubs and empty functions, and CFGFast removes
        # absorbed FDE starts, removed and shrunk nodes and functions that jump into data.
        # FunctionManager.rebuild_callgraph already guards the lookup; decompiling the caller must
        # not raise either.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses[CFGFast].prep()(normalize=True)

        caller = cfg.functions["main"]
        callee = cfg.functions["authenticate"]
        assert any(isinstance(node, FuncNode) and node.addr == callee.addr for node in caller.transition_graph)

        cfg.model.clear_region_for_reflow(callee.addr, size=callee.size, kb=proj.kb)
        assert not proj.kb.functions.contains_addr(callee.addr)
        # the call edge outlives the callee, which is the state the decompiler has to survive
        assert any(isinstance(node, FuncNode) and node.addr == callee.addr for node in caller.transition_graph)

        dec = proj.analyses[Decompiler].prep(fail_fast=True)(caller, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text, f"Failed to decompile function {caller!r}."
        print_decompilation_result(dec)

    def test_decompiling_jumptable_head_with_out_of_function_targets(self, decompiler_options=None):
        # The jump table at 0x441a08 only targets other functions, so the dispatch node has no successors. Phoenix used
        # to wait for a switch handler that never matched it, leaving the function unstructured. The function is
        # built by hand so the test does not depend on how CFGFast recovers it.
        bin_path = os.path.join(
            test_location, "i386", "windows", "50e5f670700243535f8ff558831dbbc314b215092f523355aa7a1c26205ece37"
        )
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses[CFGFast].prep()(
            normalize=True,
            regions=[(0x4137C0, 0x4137F5)],
            function_starts=[0x4137C0],
            resolve_indirect_jumps=False,
        )

        func_addr, dispatch_addr, targets = 0x4137C0, 0x4137D7, [0x4137F5, 0x415784]
        fm = proj.kb.functions
        del fm[func_addr]
        fm.function(addr=func_addr, create=True)
        head = proj.factory.snippet(func_addr, size=0x17)
        dispatch = proj.factory.snippet(dispatch_addr, size=0x1E)
        fm.add_node(func_addr, head)
        fm.add_call_to(func_addr, head, 0x4028A0, retn_node=dispatch, stmt_idx=-2, ins_addr=0x4137D2)
        fm.add_fakeret_to(func_addr, head, dispatch, confirmed=True)
        for target in targets:
            fm.add_outside_transition_to(
                func_addr, dispatch, target, to_function_addr=target, ins_addr=0x4137EE, stmt_idx=-2
            )
        cfg.model.jump_tables[dispatch_addr] = IndirectJump(
            dispatch_addr,
            0x4137EE,
            func_addr,
            "Ijk_Boring",
            -2,
            resolved_targets=targets,
            jumptable=True,
            jumptable_addr=0x441A08,
            jumptable_size=8,
            jumptable_entry_size=4,
            jumptable_entries=targets,
            type_=IndirectJumpType.Jumptable_AddressLoadedFromMemory,
        )
        f = fm[func_addr]
        f.normalize()
        assert sorted(f.block_addrs_set) == [func_addr, dispatch_addr]

        dec = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text, f"Failed to decompile function {f!r}."
        print_decompilation_result(dec)
        assert not dec.structuring_failures
        assert "sub_4028a0(" in dec.codegen.text

    def test_decompiling_straddling_stack_argument_read(self, decompiler_options=None):
        # `mov edx, [esp+0xb]` reads [11, 15), straddling the end of the 4-byte argument at +8 into the 2-byte
        # argument at +12. The extern def must not be seeded as the +8 argument just because the sizes match, or
        # byte 14 is left without a vvar and the later read of [esp+0x12] raises a KeyError.
        bin_path = os.path.join(test_location, "i386", "decompiler", "straddling_stack_arg_read")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses[CFGFast].prep()(normalize=True)
        f = proj.kb.functions["straddle"]
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(f, cfg=cfg.model, options=decompiler_options)
        assert dec.codegen is not None and dec.codegen.text, f"Failed to decompile function {f!r}."
        print_decompilation_result(dec)
        text = dec.codegen.text
        # the straddling read is its own 4-byte variable, and the byte at +14 is read out of it
        m = re.search(r"int (v\d+);\s*// \[bp\+0xb\]", text)
        assert m is not None
        assert f"*(char *)((void*)&{m.group(1)} + 3)" in text


if __name__ == "__main__":
    unittest.main()
