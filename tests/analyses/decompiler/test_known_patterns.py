from __future__ import annotations

# pylint: disable=missing-class-docstring,no-self-use
import ast
import os.path
import re
import unittest
from pathlib import Path
from typing import cast
from unittest import TestCase

import archinfo
import networkx

import angr
from angr.ailment import BinaryOpKind
from angr.ailment import expression as ail_expr
from angr.ailment import statement as ail_stmt
from angr.ailment.expression import (
    BinaryOp,
    Call,
    Const,
    Convert,
    Load,
    Phi,
    StackBaseOffset,
    Symbol,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, ConditionalJump, SideEffectStatement, Store
from angr.analyses.decompiler import known_patterns as known_patterns_pkg
from angr.analyses.decompiler.clinic import ClinicStage
from angr.analyses.decompiler.decompilation_options import PARAM_TO_OPTION, parse_known_patterns
from angr.analyses.decompiler.decompiler import Decompiler
from angr.analyses.decompiler.known_patterns import (
    ALL_KNOWN_PATTERN_TEMPLATES,
    ALL_STRING_DTOR_TEMPLATES,
    ALL_VECTOR_CLAIM_TEMPLATES,
    CONTAINING_RECORD_PATTERN,
    CTYPE_PREDICATES,
    KERNEL_TARGET,
    LINUX_KERNEL,
    OPERATOR_DELETE,
    STD_STRING_DTOR,
    STD_STRING_LENGTH,
    STD_SWAP_TEMPLATES,
    STD_VECTOR_CAPACITY_TEMPLATES,
    STD_VECTOR_INT_SIZE,
    STD_VECTOR_LONG_LONG_SIZE,
    STD_VECTOR_SHORT_SIZE,
    TEMPLATE_BY_CALL_NAME,
    GateContext,
    KnownPattern,
    KnownPatternFinder,
    PatternParam,
    TargetGate,
    UnknownPatternError,
    all_of,
    any_of,
    corroborated_by,
    make_template,
    partition_templates,
    register_pattern_template,
    resolve_pattern_selection,
)
from angr.analyses.decompiler.known_patterns.context import (
    LIBSTDCXX,
    MSVC,
    PatternContext,
    _mangled_symbol_prefixes,
    detect_cxx_runtime,
)
from angr.analyses.decompiler.known_patterns.dsl import (
    PITE,
    MatchCtx,
    MatchState,
    PAssign,
    PatternExpr,
    PBinOp,
    PBlockPat,
    PCall,
    PCallResult,
    PCallStmt,
    PChoice,
    PCondJump,
    PConst,
    PDefOf,
    PField,
    PGraphPat,
    PLoad,
    PPhi,
    PStackField,
    PStmtSeq,
    PStore,
    PVVar,
    expr_anchor_key,
    pattern_anchor_key,
)
from angr.analyses.decompiler.known_patterns.finder import _iter_subexprs
from angr.analyses.decompiler.known_patterns.std_string_length import STRING_WITNESSED
from angr.analyses.decompiler.known_patterns.stl_accessors2 import STD_STRING_FRONT
from angr.analyses.decompiler.optimization_passes import KnownPatternOutliner
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.sim_type import SimStruct, SimTypeArray, SimTypePointer
from tests.common import bin_location, load_project_with_scoped_cfg

STL_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl")
# the glibc <ctype.h> table macros
CTYPE_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_ctype")
# the inlined std::string destructor, in its member / local / by-pointer shapes
STL5_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl5")
# std::vector<T>::size() whose chased definitions are still used by other code
STL3_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl3")
# coreutils mv at -O2: strmode keeps `mode & S_IFMT` in one register and tests it
# from six other blocks, the CSE'd-mask shape (gnulib's ftypelet, inlined)
MV_BIN = os.path.join(bin_location, "tests", "x86_64", "mv_-O2")
STRMODE_ADDR = 0x40B780
CR_BIN = os.path.join(bin_location, "tests", "x86_64", "windows", "known_patterns_containing_record.exe")
MB_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_multiblock")
# statically-linked, stripped MSVC C++ binary: no msvcp dependency, no mangled
# symbols; its C++-ness is only evident from RTTI type descriptors in data.
STATIC_MSVC_BIN = os.path.join(bin_location, "tests", "x86_64", "windows", "known_patterns_msvc_string_cstr.exe")
# binary-evidence fixtures for the criteria gates
KMOD_BIN = os.path.join(bin_location, "tests", "armel", "btrfs.ko")
DRIVER_BIN = os.path.join(bin_location, "tests", "x86_64", "windows", "cancel.sys")
LIST_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_linux_list")
WDK_EXE_BIN = os.path.join(bin_location, "tests", "x86_64", "windows", "known_patterns_wdk_list.exe")


def _ctx(bits: int = 64, runtime: str | None = LIBSTDCXX, platform: str = "linux", arch: str = "AMD64"):
    return PatternContext(arch, bits, bits // 8, platform, runtime, runtime is not None)


def _text(dec: Decompiler) -> str:
    """The decompiled text of a finished decompilation."""
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


def _graph(dec: Decompiler) -> networkx.DiGraph:
    """The final AIL graph of a finished decompilation."""
    assert dec.ail_graph is not None
    return dec.ail_graph


def _expr_pattern(pattern: KnownPattern | None) -> PatternExpr:
    """The expression-level DSL pattern of an instantiated template."""
    assert pattern is not None and isinstance(pattern.pattern, PatternExpr)
    return pattern.pattern


def _vvar(expr: object) -> VirtualVariable:
    assert isinstance(expr, VirtualVariable)
    return expr


def _stack_base(expr: object) -> StackBaseOffset:
    assert isinstance(expr, StackBaseOffset)
    return expr


# concrete patterns for the AMD64/libstdc++ context, used by the DSL-unit tests
_AMD64_CTX = _ctx()
_STRLEN = _expr_pattern(STD_STRING_LENGTH.instantiate(_AMD64_CTX))
_VECSIZE = _expr_pattern(STD_VECTOR_INT_SIZE.instantiate(_AMD64_CTX))


def _decompile(
    bin_path: str,
    func_name: str,
    preset: str = "fast",
    apply_patterns: bool = True,
    include_patterns: list[str] | None = None,
    scoped_addr: int | None = None,
):
    if scoped_addr is None:
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
    else:
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, scoped_addr, project_kwargs={"auto_load_libs": False}, include_plt=True
        )
    func = cfg.functions.function(name=func_name)
    assert func is not None

    options = []
    if include_patterns is not None:
        options += [("known_patterns", include_patterns)]

    dec = proj.analyses[Decompiler].prep(fail_fast=True)(
        func,
        cfg=cfg.model,
        preset=preset,
        disable_opts=None if apply_patterns else [KnownPatternOutliner],
        options=options,
    )
    assert dec.codegen is not None and dec.codegen.text is not None
    return proj, cfg, func, dec


def _redecompile(proj, cfg, func, dec, graph):
    # drop the previous run's recovered variables and prototype so they do not feed Typehoon as ground truth
    del dec.kb.dec_variables.function_managers[func.addr]
    func.prototype_source = PrototypeSource.GUESSED
    dec_outer = proj.analyses[Decompiler].prep(fail_fast=True)(
        func,
        clinic_graph=graph,
        clinic_start_stage=ClinicStage.POST_CALLSITES,
        clinic_arg_vvars=dec.clinic.arg_vvars,
        cfg=cfg.model,
    )
    assert dec_outer.codegen is not None and dec_outer.codegen.text is not None
    return dec_outer


class TestKnownPatternsDsl(TestCase):
    def test_binop_signedness(self):
        s = VirtualVariable(None, 7, 64, VirtualVariableCategory.PARAMETER)
        operands = [s, Const(None, 8, 64)]
        unsigned = BinaryOp(None, BinaryOpKind.CmpLT, operands)
        signed = BinaryOp(None, BinaryOpKind.CmpLT, operands, signed=True)
        pattern_operands = (PVVar("s"), PConst(8))

        pat = PBinOp(BinaryOpKind.CmpLT, pattern_operands)
        assert pat.match(unsigned, MatchState(), MatchCtx()) is not None
        assert pat.match(signed, MatchState(), MatchCtx()) is None

        pat = PBinOp(BinaryOpKind.CmpLT, pattern_operands, signed=True)
        assert pat.match(unsigned, MatchState(), MatchCtx()) is None
        assert pat.match(signed, MatchState(), MatchCtx()) is not None

    def test_match_and_unification(self):
        s = VirtualVariable(None, 7, 64, VirtualVariableCategory.PARAMETER)
        load = Load(None, BinaryOp(None, BinaryOpKind.Add, [s, Const(None, 8, 64)]), 8, "Iend_LE")
        state = _STRLEN.match(load, MatchState(), MatchCtx())
        assert state is not None
        assert state.bindings["s"].likes(s)

        # commutativity: Const + vvar also matches
        load_swapped = Load(None, BinaryOp(None, BinaryOpKind.Add, [Const(None, 8, 64), s]), 8, "Iend_LE")
        assert _STRLEN.match(load_swapped, MatchState(), MatchCtx()) is not None

        # wrong offset does not match
        load_bad = Load(None, BinaryOp(None, BinaryOpKind.Add, [s, Const(None, 16, 64)]), 8, "Iend_LE")
        assert _STRLEN.match(load_bad, MatchState(), MatchCtx()) is None

    def test_string_length_template_is_context_aware(self):
        # one template instantiates the right layout for each context
        s = VirtualVariable(None, 7, 64, VirtualVariableCategory.PARAMETER)
        load16 = Load(None, BinaryOp(None, BinaryOpKind.Add, [s, Const(None, 16, 64)]), 8, "Iend_LE")
        load8 = Load(None, BinaryOp(None, BinaryOpKind.Add, [s, Const(None, 8, 64)]), 8, "Iend_LE")

        gcc = _expr_pattern(STD_STRING_LENGTH.instantiate(_ctx(runtime=LIBSTDCXX)))
        msvc = _expr_pattern(STD_STRING_LENGTH.instantiate(_ctx(runtime=MSVC, platform="windows")))
        # libstdc++ matches +8, MSVC matches +16
        assert gcc.match(load8, MatchState(), MatchCtx()) is not None
        assert gcc.match(load16, MatchState(), MatchCtx()) is None
        assert msvc.match(load16, MatchState(), MatchCtx()) is not None
        assert msvc.match(load8, MatchState(), MatchCtx()) is None

        # applicability is on the template, keyed by context
        assert STD_STRING_LENGTH.applicable(_ctx(runtime=LIBSTDCXX))
        assert STD_STRING_LENGTH.applicable(_ctx(runtime=MSVC, platform="windows"))
        assert not STD_STRING_LENGTH.applicable(_ctx(runtime=None))  # not C++

    def test_cxx_runtime_detection(self):
        # the mingw PE is a C binary
        assert detect_cxx_runtime(angr.Project(CR_BIN, auto_load_libs=False)) is None
        # the g++ ELF is libstdc++
        assert detect_cxx_runtime(angr.Project(STL_BIN, auto_load_libs=False)) == LIBSTDCXX
        # a statically-linked, stripped MSVC binary has no msvcp dependency and no
        # mangled symbols; it is still recognized via RTTI type descriptors in data
        assert detect_cxx_runtime(angr.Project(STATIC_MSVC_BIN, auto_load_libs=False)) == MSVC

    def test_register_rejects_duplicate_call_name(self):
        dup = make_template("std::string::length", lambda ctx: None)
        with self.assertRaises(ValueError):
            register_pattern_template(dup)

    def test_pphi_and_pcondjump(self):
        v = VirtualVariable(None, 7, 64, VirtualVariableCategory.PARAMETER)
        phi = Phi(None, 64, [((0x400000, 0), v), ((0x400010, 0), None)])
        assert PPhi("p").match(phi, MatchState(), MatchCtx()) is not None
        # a non-phi expression does not match
        assert PPhi().match(v, MatchState(), MatchCtx()) is None

        cj = ConditionalJump(
            None, BinaryOp(None, BinaryOpKind.CmpEQ, [v, Const(None, 0, 64)]), Const(None, 1, 64), Const(None, 2, 64)
        )
        pat = PCondJump(PBinOp(BinaryOpKind.CmpEQ, (PVVar("c"), PConst(0))))
        st = pat.match(cj, MatchState(), MatchCtx())
        assert st is not None and st.bindings["c"].likes(v)
        # a non-conditional-jump statement does not match
        assert pat.match(Store(None, v, v, 8, "Iend_LE"), MatchState(), MatchCtx()) is None

    def test_vector_size_requires_same_base(self):
        v = VirtualVariable(None, 3, 64, VirtualVariableCategory.PARAMETER)
        other = VirtualVariable(None, 4, 64, VirtualVariableCategory.PARAMETER)

        def size_expr(base_hi, base_lo):
            return BinaryOp(
                None,
                BinaryOpKind.Sar,
                [
                    BinaryOp(
                        None,
                        BinaryOpKind.Sub,
                        [
                            Load(None, BinaryOp(None, BinaryOpKind.Add, [base_hi, Const(None, 8, 64)]), 8, "Iend_LE"),
                            Load(None, base_lo, 8, "Iend_LE"),
                        ],
                    ),
                    Const(None, 2, 8),
                ],
            )

        assert _VECSIZE.match(size_expr(v, v), MatchState(), MatchCtx()) is not None
        # unification: _M_finish and _M_start must be loaded off the same vvar
        assert _VECSIZE.match(size_expr(v, other), MatchState(), MatchCtx()) is None


class TestDefinitionChasing(TestCase):
    """Chasing a virtual variable to its definition, and stopping."""

    @staticmethod
    def _looping_byte():
        """The two definitions a byte carried round a loop in a stack slot gets.

        The one-byte slot holds the low byte of an eight-byte register, and the
        register is reloaded from the slot through the loop header, so the slot
        resolves to a Convert of the register and the register to a Convert of
        the slot. Both answers are right; following them in turn is what has to
        stop.
        """
        slot = VirtualVariable(None, 347, 8, VirtualVariableCategory.REGISTER)
        reg = VirtualVariable(None, 78, 64, VirtualVariableCategory.REGISTER)
        remote = {
            slot.varid: Convert(None, 64, 8, False, reg),
            reg.varid: Convert(None, 8, 64, False, slot),
        }
        return slot, MatchCtx(remote_chase_fn=remote.get)

    def test_a_definition_cycle_declines_rather_than_running_away(self):
        slot, ctx = self._looping_byte()
        pattern = PBinOp(BinaryOpKind.Add, (PVVar(), PVVar()))
        # before the chase kept a record of what it had already resolved this
        # raised RecursionError, which the decompiler caught and paid for by
        # redoing the whole function on the basic preset
        assert pattern.match(slot, MatchState(), ctx) is None

    def test_a_definition_that_does_not_loop_is_still_chased(self):
        a = VirtualVariable(None, 11, 64, VirtualVariableCategory.REGISTER)
        b = VirtualVariable(None, 12, 64, VirtualVariableCategory.REGISTER)
        use = VirtualVariable(None, 10, 64, VirtualVariableCategory.REGISTER)
        remote = {use.varid: BinaryOp(None, BinaryOpKind.Add, [a, b], False, bits=64)}
        ctx = MatchCtx(remote_chase_fn=remote.get)
        assert PBinOp(BinaryOpKind.Add, (PVVar(), PVVar())).match(use, MatchState(), ctx) is not None


class TestPCall(TestCase):
    """The call-matching DSL nodes (PCall / PCallResult / PCallStmt)."""

    OPDEL = frozenset({"_ZdlPv", "_ZdlPvm"})

    @staticmethod
    def _ctx_with(names_by_addr=None, def_by_varid=None):
        names_by_addr = names_by_addr or {}

        def target_fn(call):
            if isinstance(call.target, Symbol):
                return frozenset((call.target.name,))
            return names_by_addr.get(call.target.value, frozenset())

        return MatchCtx(
            call_target_fn=target_fn,
            def_fn=(def_by_varid or {}).get,
        )

    def test_pcall_matches_by_any_spelling(self):
        call = Call(None, Const(None, 0x1000, 64), args=[Const(None, 8, 64)], bits=64)
        ctx = self._ctx_with({0x1000: frozenset({"_ZdlPvm", "operator delete(void*, unsigned long)"})})
        assert PCall(self.OPDEL).match(call, MatchState(), ctx) is not None
        # the demangled spelling is equally usable
        assert PCall(frozenset({"operator delete(void*, unsigned long)"})).match(call, MatchState(), ctx) is not None
        assert PCall(frozenset({"_ZdaPv"})).match(call, MatchState(), ctx) is None

    def test_pcall_without_a_resolver_never_matches(self):
        call = Call(None, Const(None, 0x1000, 64), bits=64)
        assert PCall(self.OPDEL).match(call, MatchState(), MatchCtx()) is None

    def test_pcall_constrains_arguments(self):
        p = VirtualVariable(None, 3, 64, VirtualVariableCategory.REGISTER)
        call = Call(None, Const(None, 0x1000, 64), args=[p, Const(None, 72, 64)], bits=64)
        ctx = self._ctx_with({0x1000: frozenset({"_ZdlPvm"})})
        # arity must agree
        assert PCall(self.OPDEL, args=(PVVar("p"),)).match(call, MatchState(), ctx) is None
        # a None slot accepts anything, and captures bind
        state = PCall(self.OPDEL, args=(PVVar("p"), None)).match(call, MatchState(), ctx)
        assert state is not None and state.bindings["p"].likes(p)
        # a wrong constant rejects
        assert PCall(self.OPDEL, args=(None, PConst(8))).match(call, MatchState(), ctx) is None

    def test_pcallresult_reads_the_definition_without_consuming_it(self):
        tbl = VirtualVariable(None, 11, 64, VirtualVariableCategory.REGISTER)
        call = Call(None, Const(None, 0x2000, 64), bits=64)
        ctx = self._ctx_with({0x2000: frozenset({"__ctype_b_loc"})}, {11: call})
        state = PCallResult(frozenset({"__ctype_b_loc"})).match(tbl, MatchState(), ctx)
        assert state is not None
        # nothing is consumed: the call stays where the compiler put it
        assert not state.consumed_stmt_idxs
        assert not state.chased_defs
        assert PCallResult(frozenset({"__errno_location"})).match(tbl, MatchState(), ctx) is None

    def test_pcallresult_matches_an_inline_call(self):
        call = Call(None, Const(None, 0x2000, 64), bits=64)
        ctx = self._ctx_with({0x2000: frozenset({"__errno_location"})})
        assert PCallResult(frozenset({"__errno_location"})).match(call, MatchState(), ctx) is not None

    def test_pcallstmt_matches_both_statement_spellings(self):
        p = VirtualVariable(None, 3, 64, VirtualVariableCategory.REGISTER)
        dst = VirtualVariable(None, 4, 64, VirtualVariableCategory.REGISTER)
        call = Call(None, Const(None, 0x1000, 64), args=[p], bits=64)
        ctx = self._ctx_with({0x1000: frozenset({"_ZdlPv"})})
        pat = PCallStmt(PCall(self.OPDEL, args=(PVVar("p"),)))
        assert pat.match(SideEffectStatement(None, call), MatchState(), ctx) is not None
        assert pat.match(Assignment(None, dst, call), MatchState(), ctx) is not None
        # a dst constraint requires the assignment form
        pat_dst = PCallStmt(PCall(self.OPDEL), dst=PVVar("d"))
        assert pat_dst.match(SideEffectStatement(None, call), MatchState(), ctx) is None
        state = pat_dst.match(Assignment(None, dst, call), MatchState(), ctx)
        assert state is not None and state.bindings["d"].likes(dst)

    def test_pdefof_reads_a_definition_read_only(self):
        # `mov (%rdi),%rax; cmp %rdx,%rax`: the compare's operand is the register
        # rather than the load, and PDefOf is what bridges the two
        s_ = VirtualVariable(None, 1, 64, VirtualVariableCategory.PARAMETER)
        loaded = VirtualVariable(None, 9, 64, VirtualVariableCategory.REGISTER)
        load = Load(None, s_, 8, "Iend_LE")
        ctx = self._ctx_with(def_by_varid={9: load})
        pat = PDefOf(PLoad(PVVar("s"), size=8))
        # the load itself still matches, unchanged
        state = pat.match(load, MatchState(), ctx)
        assert state is not None and state.bindings["s"].likes(s_)
        # ...and so does the register it was put in
        state = pat.match(loaded, MatchState(), ctx)
        assert state is not None and state.bindings["s"].likes(s_)
        assert not state.consumed_stmt_idxs and not state.chased_defs
        # a variable defined by something else does not
        assert (
            PDefOf(PLoad(PVVar("s"), size=8)).match(
                VirtualVariable(None, 10, 64, VirtualVariableCategory.REGISTER), MatchState(), ctx
            )
            is None
        )

    def test_anchor_keys(self):
        assert pattern_anchor_key(PCall(self.OPDEL)) == ("Call", None)
        assert pattern_anchor_key(PCallStmt(PCall(self.OPDEL))) == ("Call", None)
        assert expr_anchor_key(Call(None, Const(None, 0x1000, 64), bits=64)) == ("Call", None)
        # PCallResult and PDefOf each match two different AIL kinds, so they
        # discriminate neither
        assert pattern_anchor_key(PCallResult(frozenset({"x"}))) is None
        assert pattern_anchor_key(PDefOf(PVVar("x"))) is None


class TestRecognizeKnownPatternsOption(TestCase):
    """The on/off switch, separate from the force-enable selection."""

    STL4_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl4")

    @staticmethod
    def _swaps(options):
        proj = angr.Project(TestRecognizeKnownPatternsOption.STL4_BIN, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
        func = cfg.functions.function(name="pair_swap")
        assert func is not None
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, options=options)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text.count("std::swap(")

    def test_option_is_declared_and_defaults_on(self):
        opt = PARAM_TO_OPTION["recognize_known_patterns"]
        assert opt.value_type is bool
        assert opt.default_value is True
        assert opt.category == "Patterns"
        # changing it changes the decompilation, so a cached result is not reusable
        assert opt.clears_cache

    def test_on_and_off(self):
        opt = PARAM_TO_OPTION["recognize_known_patterns"]
        assert self._swaps([(opt, True), ("known_patterns", [tmpl.name for tmpl in STD_SWAP_TEMPLATES])]) == 3
        assert self._swaps([(opt, False), ("known_patterns", [tmpl.name for tmpl in STD_SWAP_TEMPLATES])]) == 0
        # ...and off is what you get without saying anything because std::swap is not enabled by default
        assert self._swaps(None) == 0

    def test_off_beats_the_force_enable_selection(self):
        # the two options answer different questions ("run pattern matching at
        # all" and "also run the opt-in ones"), and off wins
        off = (PARAM_TO_OPTION["recognize_known_patterns"], False)
        force_all = (PARAM_TO_OPTION["known_patterns"], ["all"])
        assert self._swaps([force_all]) == 3
        assert self._swaps([off, force_all]) == 0


class TestAilIndicesAreReal(TestCase):
    """No AIL object this package builds may carry ``idx=None``.

    An object built with ``idx=None`` reads its index back as 0, and the
    decompiler's VariableMap is keyed by index, so every such object shares
    one entry and renders as whatever variable happens to live there. This
    happened: four PField-synthesized field addresses in one function all
    came out as the same ``&<None|const 12>``, and the fix was mistaken twice
    for something else (a missing propagation pass, then a rendering bug) before
    it was found. A source-level check keeps it fixed, because the symptom is
    invisible until something reaches codegen.
    """

    def test_no_ail_object_is_built_with_a_none_index(self):
        # every AIL class whose first positional parameter is the atom index
        ail_names = {
            n
            for mod in (ail_expr, ail_stmt)
            for n in dir(mod)
            if isinstance(getattr(mod, n), type) and not n.startswith("_")
        }
        pkg = Path(known_patterns_pkg.__file__).parent

        offenders = []
        for path in sorted(pkg.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                name = node.func.id if isinstance(node.func, ast.Name) else None
                if name not in ail_names:
                    continue
                first = node.args[0]
                if isinstance(first, ast.Constant) and first.value is None:
                    offenders.append(f"{path.name}:{node.lineno}: {name}(None, ...)")
        assert not offenders, "AIL objects built with idx=None:\n" + "\n".join(offenders)


class TestKnownPatternFinder(TestCase):
    def test_find_std_string_length(self):
        proj, _, func, dec = _decompile(STL_BIN, "get_len")
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=[STD_STRING_LENGTH])
        assert len(finder.matches) == 1
        m = finder.matches[0]
        assert m.pattern.name == "std_string_length"
        assert isinstance(m.captures["s"], VirtualVariable)
        assert isinstance(m.matched_expr, Load)

    def test_find_std_vector_size(self):
        proj, _, func, dec = _decompile(STL_BIN, "get_size", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=[STD_VECTOR_INT_SIZE]
        )
        assert len(finder.matches) == 1
        m = finder.matches[0]
        # the std::string::length sub-pattern also matches the _M_finish load;
        # the larger vector-size match must win
        assert m.pattern.name == "std_vector_int_size"
        assert isinstance(m.captures["v"], VirtualVariable)

    def test_find_std_vector_size_variants(self):
        for func_name, expected_pattern in (
            ("get_size_s", "std_vector_short_size"),
            ("get_size_ll", "std_vector_long_long_size"),
        ):
            with self.subTest(func=func_name):
                proj, _, func, dec = _decompile(STL_BIN, func_name, apply_patterns=False)
                finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
                    func, _graph(dec), patterns=[STD_VECTOR_SHORT_SIZE, STD_VECTOR_LONG_LONG_SIZE]
                )
                assert len(finder.matches) == 1
                assert finder.matches[0].pattern.name == expected_pattern

    def test_find_containing_record(self):
        proj, _, func, dec = _decompile(CR_BIN, "sum_list")
        # CONTAINING_RECORD is not enabled by default
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec))
        assert not any(m.pattern.name == "containing_record" for m in finder.matches)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=[CONTAINING_RECORD_PATTERN]
        )
        assert len(finder.matches) == 1
        m = finder.matches[0]
        off = m.captures["off"]
        assert isinstance(off, Const) and off.value == 8

    def test_containing_record_record_returnty(self):
        # the return type is specialized per call site from the matched offset:
        # a pointer to a record struct reserving the leading `off` bytes
        arch = archinfo.arch_from_id("AMD64")
        cr = CONTAINING_RECORD_PATTERN.instantiate(_AMD64_CTX)
        assert cr is not None
        proto = cr.prototype(arch, const_args={"off": 8})
        assert proto is not None
        assert isinstance(proto.returnty, SimTypePointer)
        record = proto.returnty.pts_to
        assert isinstance(record, SimStruct)
        assert record.name == "record_8"
        gap = record.fields["gap0"]
        assert isinstance(gap, SimTypeArray) and gap.length == 8

        # without the constant values, the declared void* fallback is used
        proto = cr.prototype(arch)
        assert proto is not None
        assert isinstance(proto.returnty, SimTypePointer) and not isinstance(proto.returnty.pts_to, SimStruct)


class TestKnownPatternOutlining(TestCase):
    def test_outline_std_string_length(self):
        proj, cfg, func, dec = _decompile(STL_BIN, "get_len")
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=[STD_STRING_LENGTH])
        result = finder.outline(finder.matches[0])

        # the callee interface is exactly the string pointer
        assert len(result.child_funcargs) == 1
        assert result.child_funcargs[0].varid == _vvar(finder.matches[0].captures["s"]).varid
        # the child graph contains the lifted load
        assert result.child_graph is not None
        child_stmts = [s for b in result.child_graph for s in b.statements]
        assert any(isinstance(getattr(s, "src", None), Load) for s in child_stmts)

        dec_outer = _redecompile(proj, cfg, func, dec, result.graph)
        text = _text(dec_outer)
        assert "std::string::length(" in text
        assert "+ 8" not in text
        # the type hint reached Typehoon: the argument is typed as std::string*
        assert "std::string *" in text

    def test_outline_std_vector_size(self):
        proj, cfg, func, dec = _decompile(STL_BIN, "get_size", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=[STD_VECTOR_INT_SIZE]
        )
        result = finder.outline(finder.matches[0])

        dec_outer = _redecompile(proj, cfg, func, dec, result.graph)
        text = _text(dec_outer)
        assert "std::vector<int>::size(" in text
        assert "std::vector<int> *" in text

    def test_outline_containing_record(self):
        proj, cfg, func, dec = _decompile(CR_BIN, "sum_list", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=[CONTAINING_RECORD_PATTERN]
        )
        result = finder.outline(finder.matches[0])

        dec_outer = _redecompile(proj, cfg, func, dec, result.graph)
        text = _text(dec_outer)
        assert "CONTAINING_RECORD(" in text
        # the field offset is rendered as the second argument
        assert "8)" in text or ", 8" in text

    def test_outline_at(self):
        proj, _, func, dec = _decompile(STL_BIN, "get_len", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=[STD_STRING_LENGTH])
        m = finder.matches[0]
        result = finder.outline_at(m.block_loc, m.pattern, _graph(dec))
        assert any(
            isinstance(getattr(s, "src", None), Call)
            and isinstance(s.src.target, Symbol)
            and s.src.target.name == "std::string::length"
            for b in result.graph
            for s in b.statements
        )


class TestKnownPatternStmtSeq(TestCase):
    def test_find_std_swap(self):
        proj, _, func, dec = _decompile(MB_BIN, "do_swap")
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=STD_SWAP_TEMPLATES)
        assert len(finder.matches) == 1
        m = finder.matches[0]
        assert m.pattern.name == "std_swap"
        assert m.stmt_span is not None and len(m.stmt_span) == 3
        assert m.matched_expr is None and m.expr_path == ()
        assert isinstance(m.captures["a"], VirtualVariable)
        assert isinstance(m.captures["b"], VirtualVariable)
        assert m.captures["a"].varid != m.captures["b"].varid

    def test_outline_std_swap(self):
        proj, cfg, func, dec = _decompile(MB_BIN, "do_swap")
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=STD_SWAP_TEMPLATES)
        result = finder.outline(finder.matches[0])

        # a void call: rendered as a bare statement, not an assignment
        assert isinstance(result.call_stmt, SideEffectStatement)
        # ...and no callee. A void statement span has no interface for one to
        # discover, and outlining it would split the block, which loses every
        # other idiom interleaved with it, as three consecutive field swaps are.
        assert result.child_func is None
        call = result.call_stmt.expr
        assert isinstance(call, Call) and len(call.args) == 2

        dec_outer = _redecompile(proj, cfg, func, dec, result.graph)
        text = _text(dec_outer)
        assert "std::swap(" in text
        assert "*(" not in text  # the loads/stores moved into the callee

    def test_automatic_pipeline_std_swap(self):
        _, _, _, dec = _decompile(MB_BIN, "do_swap", include_patterns=[tmpl.name for tmpl in STD_SWAP_TEMPLATES])
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "std::swap(" in text


def _route_graph_pattern():
    return KnownPattern(
        name="route_demo",
        display_name="route",
        call_name="route",
        pattern=PGraphPat(
            blocks={
                "head": PBlockPat(
                    "head", PStmtSeq((PCondJump(PBinOp(BinaryOpKind.CmpEQ, (PVVar("cond"), PConst(0)))),))
                ),
                "then": PBlockPat("then", PStmtSeq((PStore(PVVar("a"), PVVar("v")), PStore(PVVar("c"), PVVar("v"))))),
                "else": PBlockPat("else", PStmtSeq((PStore(PVVar("b"), PVVar("v")), PStore(PVVar("c"), PVVar("v"))))),
            },
            edges=[("head", "then"), ("head", "else"), ("then", "OUT"), ("else", "OUT")],
            entry="head",
        ),
        params=(
            PatternParam("cond"),
            PatternParam("a"),
            PatternParam("b"),
            PatternParam("c"),
            PatternParam("v"),
        ),
        returnty=None,
    )


class TestKnownPatternGraph(TestCase):
    def test_pgraphpat_validation(self):
        empty = PBlockPat("x", PStmtSeq(()))
        # entry not among blocks
        with self.assertRaises(ValueError):
            PGraphPat(blocks={"a": empty}, edges=[], entry="missing")
        # edge source is not an internal block
        with self.assertRaises(ValueError):
            PGraphPat(blocks={"a": empty}, edges=[("bogus", "a")], entry="a")
        # unreachable block
        with self.assertRaises(ValueError):
            PGraphPat(
                blocks={"a": empty, "b": PBlockPat("b", PStmtSeq(()))},
                edges=[("a", "OUT")],
                entry="a",
            )
        # external labels are reported
        gp = PGraphPat(blocks={"a": empty}, edges=[("a", "OUT")], entry="a")
        assert gp.external_labels == {"OUT"}

    def test_find_route_diamond(self):
        proj, _, func, dec = _decompile(MB_BIN, "route")
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=[_route_graph_pattern()]
        )
        assert len(finder.matches) == 1
        m = finder.matches[0]
        assert m.block_map is not None and set(m.block_map) == {"head", "then", "else"}
        assert m.frontier_locs is not None and len(m.frontier_locs) == 1
        # v (the stored value) unifies across both branches
        assert _vvar(m.captures["a"]).varid != _vvar(m.captures["b"]).varid
        assert isinstance(m.captures["v"], VirtualVariable)

    def test_outline_route_diamond(self):
        proj, cfg, func, dec = _decompile(MB_BIN, "route")
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=[_route_graph_pattern()]
        )
        result = finder.outline(finder.matches[0])

        # void call rendered as a bare statement
        assert isinstance(result.call_stmt, SideEffectStatement)
        # the region's three blocks moved into the callee
        assert result.child_graph is not None
        assert len(list(result.child_graph.nodes)) == 3
        # all five inputs became call arguments
        assert len(result.child_funcargs) == 5

        dec_outer = _redecompile(proj, cfg, func, dec, result.graph)
        text = _text(dec_outer)
        assert "route(" in text
        # the if/else diamond is gone from the caller
        assert "else" not in text


class TestStringDestructor(TestCase):
    """The inlined std::string destructor (std_string_dtor).

    Three shapes, three code paths through the outliner: a member string is a
    region with one exit and gets a real outlined callee; a local string is
    stack slots with no interface, so its region is collapsed in place; and a
    destructor whose arms both end the function has two exits and reaches the
    in-place path as a fallback.
    """

    def test_member_strings_are_outlined(self):
        # Doc has two std::string members: two triangles, the join of the first
        # being the entry of the second
        _, _, _, dec = _decompile(
            STL5_BIN, "doc_free", include_patterns=[tmpl.name for tmpl in ALL_STRING_DTOR_TEMPLATES]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        assert dec.codegen.text.count("std::string::~string(") == 2

    def test_local_string_is_named_in_place(self):
        _, _, _, dec = _decompile(
            STL5_BIN, "local_len", include_patterns=[tmpl.name for tmpl in ALL_STRING_DTOR_TEMPLATES]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert text.count("std::string::~string(") == 1
        # the argument is spelled the way the rest of the output spells a stack
        # address: &v rather than `stack_base + -56`
        assert re.search(r"std::string::~string\(&\w+\)", text), text
        assert "stack_base" not in text

    def test_two_locals(self):
        _, _, _, dec = _decompile(
            STL5_BIN, "two_locals", include_patterns=[tmpl.name for tmpl in ALL_STRING_DTOR_TEMPLATES]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        assert dec.codegen.text.count("std::string::~string(") == 2

    def test_by_pointer(self):
        # the arms rejoin: one region exit, the ordinary outlined path
        _, _, _, dec = _decompile(
            STL5_BIN, "ptr_free", include_patterns=[tmpl.name for tmpl in ALL_STRING_DTOR_TEMPLATES]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert text.count("std::string::~string(") == 1
        assert "operatordelete" not in text

    def test_by_pointer_with_duplicated_epilogues(self):
        # every arm ends the function, so gcc duplicates the `return 1` epilogue
        # and the region has two exits at two addresses. v1 outlining declines;
        # a void region needs no callee, so it is collapsed in place instead.
        _, _, _, dec = _decompile(
            STL5_BIN, "ptr_free_dup", include_patterns=[tmpl.name for tmpl in ALL_STRING_DTOR_TEMPLATES]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert text.count("std::string::~string(") == 1
        assert "operatordelete" not in text

    def test_vector_of_strings_frees_elements_in_a_loop(self):
        _, _, _, dec = _decompile(
            STL5_BIN, "vec_free", include_patterns=[tmpl.name for tmpl in ALL_STRING_DTOR_TEMPLATES]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "std::string::~string(" in dec.codegen.text

    def test_the_callee_is_what_guards_the_pattern(self):
        # it is the callee that makes this idiom identifiable rather than a plain
        # nullable-pointer test, so the call node has to name operator delete
        proj, _, func, dec = _decompile(STL5_BIN, "ptr_free", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=ALL_STRING_DTOR_TEMPLATES
        )
        assert any(m.pattern.name == "std_string_dtor" for m in finder.matches)

        dtor = STD_STRING_DTOR.instantiate(_AMD64_CTX)
        assert dtor is not None
        graph = dtor.pattern
        assert isinstance(graph, PGraphPat)
        free_stmts = graph.blocks["free"].stmts.stmts
        assert len(free_stmts) == 1
        free_stmt = free_stmts[0]
        assert isinstance(free_stmt, PCallStmt)
        call_pat = free_stmt.call
        # operator delete under every spelling the compilers emit
        assert "_ZdlPvm" in call_pat.names and "??3@YAXPEAX_K@Z" in call_pat.names
        assert call_pat.names == OPERATOR_DELETE


class TestStringInternals(TestCase):
    """std::string::_M_set_length, clear() and _M_is_local."""

    def test_set_length(self):
        # erase(n) ends with `_M_string_length = n; _M_p[n] = 0`; the same n in
        # both places is what makes the shape specific enough to be default-on
        _, _, _, dec = _decompile(STL5_BIN, "str_shrink", include_patterns=["std::string::_M_set_length"])
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "std::string::_M_set_length(" in dec.codegen.text

    def test_clear_is_opt_in_and_corroborated(self):
        # with n == 0 there is no second occurrence of n, so the shape is only
        # "zero a word at +8 and a byte through the pointer at +0"
        template = TEMPLATE_BY_CALL_NAME["std::string::clear"]
        assert not template.default_enabled
        assert template.gate is not None and template.gate.requires_evidence

        proj, _, func, dec = _decompile(STL5_BIN, "str_clear")
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec))
        assert not any(m.pattern.name == "std_string_clear" for m in finder.matches)

        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=["std::string::clear"]
        )
        assert any(m.pattern.name == "std_string_clear" for m in finder.matches)

    def test_the_destructor_is_a_string_witness(self):
        # the destructor is the most self-guarding string idiom there is, so it
        # is what opens the generic accessors on the same object
        assert "std::string::~string" in STRING_WITNESSED.witnesses


class TestVectorClaims(TestCase):
    """std::string::length yields to anything vector-shaped on the same base."""

    def _finder(self, func_name, **kw):
        proj, _, func, dec = _decompile(
            STL5_BIN,
            func_name,
            include_patterns=["std::string::length"] + [tmpl.name for tmpl in ALL_VECTOR_CLAIM_TEMPLATES],
        )
        return proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), **kw), dec

    def test_push_back_is_not_a_string(self):
        # push_back opens with _M_finish == _M_end_of_storage; the +8 word in
        # that comparison is not a string length, however much it reads like one
        finder, dec = self._finder("vec_push")
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "std::string::length" not in dec.codegen.text, dec.codegen.text
        assert not any(m.pattern.name == "std_string_length" for m in finder.matches)

    def test_byte_vector_size_is_not_a_string(self):
        # size() of a vector<char> is _M_finish - _M_start with nothing to key
        # a size() template on, so it is claimed rather than named
        finder, dec = self._finder("vec_bytes")
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "std::string::length" not in dec.codegen.text, dec.codegen.text
        assert not any(m.pattern.name == "std_string_length" for m in finder.matches)

    def test_claims_never_surface(self):
        # a claims-only pattern is evidence, not output: no call, no match
        finder, dec = self._finder("vec_push")
        assert dec.codegen is not None and dec.codegen.text is not None
        assert not any(m.pattern.claims_only for m in finder.matches)
        assert "(claim)" not in dec.codegen.text

    def test_a_real_string_still_has_a_length(self):
        # the suppression is keyed on the base: a load at +8 on an object
        # nothing claims as a vector is still a string length
        _, _, _, dec = _decompile(STL_BIN, "get_len", include_patterns=["std::string::length"])
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "std::string::length(" in dec.codegen.text, dec.codegen.text


class TestPhiSourcesAfterRewrites(TestCase):
    """Every phi source in the final graph names a block that still exists.

    A destructor collapsed in place deletes the arm that called operator
    delete; a region outlined into a callee deletes its interior. The join's
    phis kept naming the deleted blocks, and de-phi, which looks every phi
    source up by block, raised KeyError on 16 corpus functions.
    """

    def _stale_phi_sources(self, binary, func_name):

        _, _, _, dec = _decompile(binary, func_name, preset="full")
        keys = {(b.addr, b.idx) for b in _graph(dec)}
        stale = []
        for block in _graph(dec):
            for stmt in block.statements:
                if isinstance(stmt, Assignment) and isinstance(stmt.src, Phi):
                    stale += [src for src, _ in stmt.src.src_and_vvars if src not in keys]
        return stale

    def test_a_collapsed_destructor_arm_leaves_no_phi_source_behind(self):
        for func in ("ptr_free", "vec_free"):
            with self.subTest(func=func):
                assert self._stale_phi_sources(STL5_BIN, func) == []


class TestMatchingSkipsDefinitions(TestCase):
    def test_an_assignment_destination_is_never_a_match(self):
        # `v = Load(table + c*4)` was matched on v: PDefOf resolved v to the
        # very load it defines, and the rewrite turned the destination into a
        # call, `tolower(c) = Load(...)`, which no walker accepts. A
        # definition's destination is not a use.
        # lower_twice uses tolower()'s result twice, so the table load has a
        # definition of its own, the shape that produced the bogus match
        proj, _, func, dec = _decompile(CTYPE_BIN, "lower_twice", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec))
        raw = [m for block in _graph(dec) for m in finder._match_block(block)]  # pylint:disable=protected-access
        assert raw, "the fixture stopped matching anything"
        assert not any(m.expr_path and m.expr_path[0][0] == "dst" for m in raw)

        _, _, _, dec = _decompile(CTYPE_BIN, "lower_twice", apply_patterns=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "tolower(" in dec.codegen.text, dec.codegen.text


class TestCtypeMacros(TestCase):
    """The glibc <ctype.h> macros: a call, a table load, a mask."""

    def test_one_predicate(self):
        _, _, _, dec = _decompile(CTYPE_BIN, "one_space", preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "isspace(" in dec.codegen.text

    def test_the_whole_family_over_one_entry(self):
        # the table pointer is hoisted out of the loop and the entry is loaded
        # once per character, so every mask applies to a register rather than to
        # a Load, which is what PDefOf is for
        _, _, _, dec = _decompile(CTYPE_BIN, "classify", preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        for macro in ("isspace", "isdigit", "isalpha", "isupper", "isxdigit", "isalnum"):
            assert f"{macro}(" in text, f"{macro} not named:\n{text}"

    def test_case_maps(self):
        for func, macro in (("lower_all", "tolower"), ("upper_all", "toupper")):
            with self.subTest(func=func):
                _, _, _, dec = _decompile(CTYPE_BIN, func, preset="full")
                assert dec.codegen is not None and dec.codegen.text is not None
                assert f"{macro}(" in dec.codegen.text

    def test_the_hoisted_table_call_goes_with_the_macro(self):
        # the table pointer was hoisted out of the loop as `v = __ctype_tolower_loc()`,
        # and the case-map pattern read through that definition. Once tolower()
        # is named nothing uses v; the outliner removes the dead assignment, and
        # the pattern vouches for the callee being pure, so the bare call goes too
        proj, _, _, dec = _decompile(CTYPE_BIN, "lower_all", preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "tolower(" in text
        assert "__ctype_tolower_loc" not in text, text
        pattern = TEMPLATE_BY_CALL_NAME["tolower"].instantiate(PatternContext.from_project(proj))
        assert pattern is not None
        assert "__ctype_tolower_loc" in pattern.pure_calls

    def test_a_void_function_keeps_nothing_for_its_return(self):
        # classify() is void; main calls it and ignores rax. Without asking
        # main, CCA saw rax written last (by the hoisted table load) and made
        # that the return value, which kept the load, and with it the
        # __ctype_b_loc() that fed it, alive in every iteration
        _, _, _, dec = _decompile(CTYPE_BIN, "classify", preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert text.startswith("void classify("), text
        assert "__ctype_b_loc" not in text, text
        assert "(short *)" not in text, text

    def test_folded_masks_are_not_matched(self):
        # `isspace(c) || isalnum(c)` is one `& 0x2008` test by the time it
        # reaches us: gcc merged two predicates into one mask, and no
        # per-predicate pattern can honestly name that. Asserted so the gap is
        # recorded rather than discovered later.
        _, _, _, dec = _decompile(CTYPE_BIN, "space_or_alnum", preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "isspace(" not in text and "isalnum(" not in text
        assert "8200" in text  # 0x2008: _ISspace | _ISalnum

    def test_errno_is_rendered_as_a_name(self):
        # errno is not a KnownPattern: it expands to *(__errno_location()),
        # which puts it in a Store's *address* position where no value-producing
        # call can go. It is a codegen rule, and it has to follow the pointer
        # through the register the compiler kept it in.
        _, _, _, dec = _decompile(CTYPE_BIN, "errno_rw", preset="full")
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "errno = 22;" in text, text
        assert "return errno;" in text, text

    def test_the_callee_is_the_guard(self):
        # what makes a table load identifiable is the function that produced the
        # table; nothing else calls __ctype_b_loc
        assert len(CTYPE_PREDICATES) == 12
        masks = dict(CTYPE_PREDICATES)
        # glibc's _ISbit(n) = n < 8 ? (1 << n) << 8 : (1 << n) >> 8
        assert masks["isspace"] == 0x2000 and masks["isalnum"] == 0x0008
        template = TEMPLATE_BY_CALL_NAME["isspace"]
        assert template.default_enabled
        assert template.platforms == frozenset({"linux"})


class TestKnownPatternPipeline(TestCase):
    def test_automatic_pipeline(self):
        # with the "full" preset, patterns are outlined automatically in a
        # single decompilation and types flow into Typehoon in the same run
        _, _, _, dec = _decompile(STL_BIN, "get_len", include_patterns=["all"])
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "std::string::length(" in text
        assert "std::string *" in text

        _, _, _, dec = _decompile(STL_BIN, "get_size")
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "std::vector<int>::size(" in text
        assert "std::vector<int> *" in text

        _, _, _, dec = _decompile(STL_BIN, "get_size_ll")
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "std::vector<long long>::size(" in text
        assert "std::vector<long long> *" in text

    def test_automatic_pipeline_no_false_positives(self):
        # a plain C binary decompiled with the full preset must not grow any
        # known-pattern calls
        bin_path = os.path.join(bin_location, "tests", "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
        for func in cfg.functions.values():
            if func.is_simprocedure or func.is_plt or func.is_alignment:
                continue
            dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, preset="full")
            if dec.codegen is None or dec.codegen.text is None:
                continue
            assert "std::string::length(" not in dec.codegen.text
            assert "std::vector<int>::size(" not in dec.codegen.text
            assert "CONTAINING_RECORD(" not in dec.codegen.text


class TestLargestMatchWins(TestCase):
    # Two statement-set matches anchored at the same statement both sit at the
    # expression root, so len(expr_path) cannot separate them. The finder breaks
    # that tie by footprint size, so a superset pattern beats the subset it
    # contains regardless of the order the patterns were registered in.

    @staticmethod
    def _unlink_stmts():
        def field(cap, off):
            addr = PVVar(cap) if off == 0 else PBinOp(BinaryOpKind.Add, (PVVar(cap), PConst(off)))
            return PLoad(addr, size=8)

        def addr(cap, off):
            return PVVar(cap) if off == 0 else PBinOp(BinaryOpKind.Add, (PVVar(cap), PConst(off)))

        return (
            PAssign(PVVar("prev"), field("entry", 8)),
            PAssign(PVVar("next"), field("entry", 0)),
            PStore(addr("prev", 0), PVVar("next"), size=8),
            PStore(addr("next", 8), PVVar("prev"), size=8),
        ), addr

    @classmethod
    def _subset_and_superset(cls):
        """A 4-statement list unlink, and the 6-statement unlink+re-init that
        strictly contains it (the list_del_init shape)."""
        unlink, addr = cls._unlink_stmts()
        subset = KnownPattern(
            name="unlink_only",
            display_name="unlink_only",
            call_name="unlink_only",
            pattern=PStmtSeq(unlink, ordered=False),
            params=(PatternParam("entry"),),
        )
        superset = KnownPattern(
            name="unlink_and_init",
            display_name="unlink_and_init",
            call_name="unlink_and_init",
            pattern=PStmtSeq(
                (
                    *unlink,
                    PStore(addr("entry", 0), PVVar("entry"), size=8),
                    PStore(addr("entry", 8), PVVar("entry"), size=8),
                ),
                ordered=False,
            ),
            params=(PatternParam("entry"),),
        )
        return subset, superset

    def test_superset_wins_in_either_registration_order(self):
        bin_path = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_kernel_macros")
        subset, superset = self._subset_and_superset()
        for order_name, patterns in (
            ("subset first", [subset, superset]),
            ("superset first", [superset, subset]),
        ):
            with self.subTest(order=order_name):
                proj = angr.Project(bin_path, auto_load_libs=False)
                cfg = proj.analyses.CFGFast(normalize=True)
                proj.analyses.CompleteCallingConventions(cfg=cfg.model)
                func = cfg.functions.function(name="k_list_del_init")
                assert func is not None
                dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model)
                finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=patterns)
                assert [m.pattern.name for m in finder.matches] == ["unlink_and_init"], (
                    f"{order_name}: {[m.pattern.name for m in finder.matches]}"
                )


class TestSharedChasedDefinitions(TestCase):
    # A chased definition whose value the surrounding code still uses cannot be
    # moved into the outlined callee, and leaving it behind makes the region's
    # live-in the intermediate value instead of the captured pointer: the
    # callee interface then disagrees with the declared parameters and the match
    # is lost. Such definitions are copied into the region instead.

    def test_shared_chased_defs_are_duplicated(self):
        for func_name, n_dup in (("vec_size_shared_diff", 1), ("vec_size_shared_chain", 2)):
            with self.subTest(func=func_name):
                proj, cfg, func, dec = _decompile(STL3_BIN, func_name, apply_patterns=False)
                finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec))
                matches = [m for m in finder.matches if m.pattern.name == "std_vector_T12_size"]
                assert len(matches) == 1, [m.pattern.name for m in finder.matches]
                m = matches[0]
                # the chased definitions are shared, so none of them is consumed
                assert not m.consumed_stmt_idxs
                assert len(m.duplicated_stmt_idxs) == n_dup

                block = next(b for b in _graph(dec) if (b.addr, b.idx) == m.block_loc)
                originals = [block.statements[i] for i in sorted(m.duplicated_stmt_idxs)]
                original_varids = {s.dst.varid for s in originals}

                result = finder.outline(m)
                # the call takes the vector pointer, not the intermediate value
                assert [a.varid for a in result.child_funcargs] == [_vvar(m.captures["v"]).varid]
                # the originals stay in the caller for their other users
                caller_stmts = [s for b in result.graph for s in b.statements]
                for original in originals:
                    assert any(s is original for s in caller_stmts), f"{original} was moved out of the caller"
                # and the copies inside the callee define fresh vvars
                assert result.child_graph is not None
                child_defs = {
                    s.dst.varid
                    for b in result.child_graph
                    for s in b.statements
                    if isinstance(s, Assignment) and isinstance(s.dst, VirtualVariable)
                }
                assert len(child_defs & original_varids) == 0, "the duplicated definitions reused their vvar ids"

                dec_outer = _redecompile(proj, cfg, func, dec, result.graph)
                text = _text(dec_outer)
                assert "std::vector<T12>::size(" in text, text

    def test_reaching_match_beats_a_sub_pattern_in_its_chased_def(self):
        # std::string::length is a bare Load(s + 8), i.e. exactly the _M_finish
        # load a std::vector<T>::size() reads through; the vector match covers
        # more of the block and must be the one that is offered.
        proj, _, func, dec = _decompile(STL3_BIN, "vec_size_shared_chain", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(
            func, _graph(dec), patterns=[STD_STRING_LENGTH, TEMPLATE_BY_CALL_NAME["std::vector<T12>::size"]]
        )
        assert [m.pattern.name for m in finder.matches] == ["std_vector_T12_size"]


class TestRemoteChasedDefinitions(TestCase):
    # An idiom's intermediate value is routinely computed once and consumed from
    # several *other* blocks; the CSE'd `mode & S_IFMT` feeding an if-chain of
    # S_IS* tests is the canonical case, and on real code it accounts for about
    # half of all S_IS* misses. The same-block chase cannot see such a definition
    # at all, so no block contains the whole idiom and every arm of the chain is
    # lost. Because the computation is pure, the outlined region can recompute it.
    #
    # mv's strmode is the shape in miniature: one `mode & 0xf000` feeding six
    # S_IS* arms, so remote chasing takes the match count from 1 to 6.

    def test_cse_mask_feeding_an_if_chain_is_matched(self):
        proj, _, func, dec = _decompile(MV_BIN, "strmode", apply_patterns=False, scoped_addr=STRMODE_ADDR)
        with_remote = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec))
        without = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), chase_remote_defs=False)
        recomputed = [m for m in with_remote.matches if m.recomputed_defs]
        assert recomputed, "no match reached its operand through a definition in another block"
        assert len(with_remote.matches) > len(without.matches)
        assert all(m.pattern.name.startswith("s_is") for m in recomputed)

        # every recomputed definition is the shared mask itself, and it is left
        # where it is; nothing is consumed out of the anchor block
        for m in recomputed:
            assert not m.consumed_stmt_idxs and not m.duplicated_stmt_idxs
            for _varid, expr in m.recomputed_defs:
                assert isinstance(expr, BinaryOp) and expr.op == BinaryOpKind.And
                assert any(isinstance(o, Const) and o.value == 0o170000 for o in expr.operands)

    def test_recomputed_definition_is_outlined_into_the_callee(self):
        proj, _, func, dec = _decompile(MV_BIN, "strmode", apply_patterns=False, scoped_addr=STRMODE_ADDR)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec))
        m = next(m for m in finder.matches if m.recomputed_defs)
        block = next(b for b in _graph(dec) if (b.addr, b.idx) == m.block_loc)
        before = list(block.statements)

        result = finder.outline(m)
        # the call takes the mode, not the masked intermediate the block sees
        assert [a.varid for a in result.child_funcargs] == [_vvar(m.captures["mode"]).varid]
        # the mask is recomputed inside the callee, on a fresh vvar id
        assert result.child_graph is not None
        child_defs = [
            s
            for b in result.child_graph
            for s in b.statements
            if isinstance(s, Assignment) and isinstance(s.src, BinaryOp)
        ]
        assert any(
            isinstance(s.src, BinaryOp)
            and s.src.op == BinaryOpKind.And
            and any(isinstance(o, Const) and o.value == 0o170000 for o in s.src.operands)
            for s in child_defs
        )
        assert all(_vvar(s.dst).varid != varid for s in child_defs for varid, _ in m.recomputed_defs)
        # and the anchor block keeps every statement it had apart from the anchor
        kept = [s for b in result.graph for s in b.statements]
        for stmt in before[: m.anchor_stmt_idx]:
            assert any(s is stmt for s in kept), f"{stmt} was moved out of the caller"


class TestOutlinedResultIdentity(TestCase):
    # Two regressions in _rewrite_callsite / outline(), both reachable as soon as a
    # pattern's result is narrower than the return register, or a function contains
    # more than one outlined match. Uses ad-hoc absolute-address load patterns so the
    # test does not depend on any particular shipped pattern.

    KSUD_BIN = os.path.join(bin_location, "tests", "x86_64", "windows", "known_patterns_wdk_ksud.exe")

    @staticmethod
    def _abs_load_pattern(name: str, addr: int, size: int):
        """A nullary accessor: a fixed-size load from an absolute address."""
        return KnownPattern(
            name=name,
            display_name=name,
            call_name=name,
            pattern=PLoad(PConst(addr), size=size),
            params=(),
            returnty="unsigned int",
        )

    def _decompile_full(self, patterns, func_name):
        def _const_build(pat):
            return lambda ctx: pat

        templates = [make_template(p.call_name, _const_build(p), default_enabled=True) for p in patterns]
        saved, saved_map = list(ALL_KNOWN_PATTERN_TEMPLATES), dict(TEMPLATE_BY_CALL_NAME)
        ALL_KNOWN_PATTERN_TEMPLATES[:] = templates
        TEMPLATE_BY_CALL_NAME.clear()
        TEMPLATE_BY_CALL_NAME.update({t.call_name: t for t in templates})
        try:
            proj = angr.Project(self.KSUD_BIN, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(normalize=True)
            proj.analyses.CompleteCallingConventions(cfg=cfg.model)
            func = cfg.functions.function(name=func_name)
            assert func is not None
            dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, preset="full")
            assert dec.codegen is not None and dec.codegen.text is not None
            return dec.codegen.text
        finally:
            ALL_KNOWN_PATTERN_TEMPLATES[:] = saved
            TEMPLATE_BY_CALL_NAME.clear()
            TEMPLATE_BY_CALL_NAME.update(saved_map)

    def test_two_outlined_results_stay_distinct(self):
        # every AIL object built with idx=None lands at index 0, and the decompiler's
        # VariableMap is keyed by index, so two outlined results used to collide
        # there and render as the same C variable, silently changing the arithmetic.
        text = self._decompile_full(
            [
                self._abs_load_pattern("KsudMajor", 0x7FFE026C, 4),
                self._abs_load_pattern("KsudMinor", 0x7FFE0270, 4),
            ],
            "ksud_version_combined",
        )
        assert "KsudMajor(" in text and "KsudMinor(" in text, text
        major = re.search(r"(\w+) = KsudMajor\(\)", text)
        minor = re.search(r"(\w+) = KsudMinor\(\)", text)
        assert minor is not None, text
        if major is not None:
            assert major.group(1) != minor.group(1), f"both outlined results collapsed into one variable:\n{text}"
        else:
            # the result used by the very next statement is folded back into it
            assert re.search(rf"KsudMajor\(\) \* 100 \+ {minor.group(1)}\b", text), text

    def test_subword_result_widths(self):
        # 1- and 2-byte pattern results outline cleanly. (The width mismatch itself
        # is pinned by test_two_outlined_results_stay_distinct, which crashes in
        # variable recovery without the fix because it uses the result in
        # arithmetic; these two only need the result to survive codegen.)
        for func_name, addr, size in (
            ("ksud_image_number_low", 0x7FFE002C, 2),
            ("ksud_kd_debugger_enabled", 0x7FFE02D4, 1),
        ):
            with self.subTest(func=func_name):
                text = self._decompile_full([self._abs_load_pattern("KsudField", addr, size)], func_name)
                assert "KsudField(" in text, text


class TestPITE(TestCase):
    # ITERegionConverter (AFTER_GLOBAL_SIMPLIFICATION) folds a two-armed value
    # select into `x = c ? a : b` before the KnownPatternOutliner
    # (BEFORE_VARIABLE_RECOVERY) runs, so such idioms reach the matcher as an ITE
    # expression and a PGraphPat for them can never fire.

    STL2_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl2")

    def test_anchor_key_is_ite(self):
        assert pattern_anchor_key(PITE(PVVar("c"), PConst(1), PConst(2))) == ("ITE", None)

    def test_pchoice_keeps_a_shared_anchor_key(self):
        # a PChoice is usually a polarity alternation of one shape; when every
        # alternative discriminates the same way, pruning must be preserved
        same = PChoice(
            PBinOp(BinaryOpKind.CmpEQ, (PVVar("a"), PConst(0))),
            PBinOp(BinaryOpKind.CmpEQ, (PVVar("a"), PConst(1))),
        )
        assert pattern_anchor_key(same) == ("BinaryOp", BinaryOpKind.CmpEQ)
        mixed = PChoice(PBinOp(BinaryOpKind.CmpEQ, (PVVar("a"), PConst(0))), PLoad(PVVar("a")))
        assert pattern_anchor_key(mixed) is None

    def test_pite_matches_a_converted_select(self):
        # the libstdc++ SSO capacity select: _M_p == &_M_local_buf ? 15 : _M_allocated_capacity
        local_buf = PBinOp(BinaryOpKind.Add, (PVVar("s"), PConst(16)))
        pat = KnownPattern(
            name="sso_capacity",
            display_name="sso_capacity",
            call_name="sso_capacity",
            pattern=PITE(
                PBinOp(BinaryOpKind.CmpEQ, (PLoad(PVVar("s"), size=8), local_buf)),
                PConst(15),
                PLoad(local_buf, size=8),
            ),
            params=(PatternParam("s"),),
            returnty="unsigned long long",
        )
        proj = angr.Project(self.STL2_BIN, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
        func = cfg.functions.function(name="str_capacity")
        assert func is not None
        # matched by hand below, so the shipped outliner must not have got there first
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(func, cfg=cfg.model, disable_opts=[KnownPatternOutliner])
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=[pat])
        assert [m.pattern.name for m in finder.matches] == ["sso_capacity"]


class TestPatternSelection(TestCase):
    # Feature 1: the user-facing force-enable selection. Names resolve against the
    # registry by call name or short name; an unknown name is an error, never a
    # silent no-op.

    def test_all_selects_every_template(self):
        assert resolve_pattern_selection("all") == ALL_KNOWN_PATTERN_TEMPLATES
        assert resolve_pattern_selection(["ALL"]) == ALL_KNOWN_PATTERN_TEMPLATES

    def test_nothing_selects_nothing(self):
        assert not resolve_pattern_selection(None)
        assert not resolve_pattern_selection([])
        assert not resolve_pattern_selection("")

    def test_names_resolve_by_call_name_or_short_name(self):
        # std::string::front is registered under call name "std::string::front"
        # and short name "std_string_front"; both must select it
        by_call = resolve_pattern_selection(["std::string::front"])
        by_name = resolve_pattern_selection(["std_string_front"])
        assert by_call == by_name == [STD_STRING_FRONT]

    def test_comma_separated_string(self):
        selected = resolve_pattern_selection("IsListEmpty, std::string::front")
        assert [t.call_name for t in selected] == ["IsListEmpty", "std::string::front"]

    def test_duplicates_are_collapsed(self):
        assert resolve_pattern_selection(["std::string::front", "std_string_front"]) == [STD_STRING_FRONT]

    def test_unknown_name_raises(self):
        # hlist_empty was measured at 24 false positives in /bin/ls and never shipped
        with self.assertRaises(UnknownPatternError) as cm:
            resolve_pattern_selection(["std::string::front", "hlist_empty"])
        assert "hlist_empty" in str(cm.exception)

    def test_option_value_normalization(self):
        assert parse_known_patterns(None) is None
        assert parse_known_patterns("") is None
        assert parse_known_patterns("  all ") == "all"
        assert parse_known_patterns(["all"]) == "all"
        assert parse_known_patterns("a, b ,c") == ("a", "b", "c")
        assert parse_known_patterns(["a", "b"]) == ("a", "b")

    def test_decompiler_rejects_an_unknown_name(self):
        # the decompilation itself runs under _resilience() and retries with the
        # basic preset, so a bad name has to be rejected before that
        proj = angr.Project(STL_BIN, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        func = cfg.functions.function(name="str_index")
        assert func is not None
        with self.assertRaises(UnknownPatternError):
            proj.analyses[Decompiler].prep(fail_fast=True)(
                func, cfg=cfg.model, preset="full", options=[("known_patterns", ["no_such_pattern"])]
            )


class TestForceEnableDuringDecompilation(TestCase):
    # An opt-in pattern must stay off in a normal full-preset run and fire when
    # the user force-enables it through the known_patterns option.

    @classmethod
    def setUpClass(cls):
        cls.proj = angr.Project(STL_BIN, auto_load_libs=False)
        cls.cfg = cls.proj.analyses.CFGFast(normalize=True)
        cls.proj.analyses.CompleteCallingConventions(cfg=cls.cfg.model)

    def _text(self, func_name, options=None):
        func = self.cfg.functions.function(name=func_name)
        assert func is not None
        dec = self.proj.analyses[Decompiler].prep(fail_fast=True)(
            func, cfg=self.cfg.model, preset="full", options=options
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text

    def test_string_index_is_opt_in(self):
        assert "std::string::operator[](" not in self._text("str_index")

    def test_string_index_with_all_patterns(self):
        assert "std::string::operator[](" in self._text("str_index", [("known_patterns", "all")])

    def test_string_index_by_name(self):
        assert "std::string::operator[](" in self._text("str_index", [("known_patterns", ["std::string::operator[]"])])

    def test_selecting_another_pattern_does_not_enable_this_one(self):
        # the selection is exact: naming an unrelated opt-in pattern leaves
        # operator[] off
        assert "std::string::operator[](" not in self._text("str_index", [("known_patterns", ["IsListEmpty"])])


class TestBinaryEvidence(TestCase):
    # Feature 2, target evidence: the facts PatternContext derives about what kind
    # of program this is.

    def test_linux_kernel_module(self):
        proj = angr.Project(KMOD_BIN, auto_load_libs=False)
        ctx = PatternContext.from_project(proj)
        assert ctx.is_linux_kernel_object
        assert not ctx.is_windows_kernel_driver

    def test_windows_kernel_driver(self):
        proj = angr.Project(DRIVER_BIN, auto_load_libs=False)
        ctx = PatternContext.from_project(proj)
        assert ctx.is_windows_kernel_driver
        assert not ctx.is_linux_kernel_object

    def test_user_space_binaries_are_neither(self):
        # a user-space ELF that uses list_head, and a user-space PE that uses
        # LIST_ENTRY: the idioms are there, the kernel evidence is not
        for path in (LIST_BIN, WDK_EXE_BIN):
            with self.subTest(binary=os.path.basename(path)):
                ctx = PatternContext.from_project(angr.Project(path, auto_load_libs=False))
                assert not ctx.is_linux_kernel_object
                assert not ctx.is_windows_kernel_driver

    def _gate_opened(self, path):
        # gated templates are opt-in, so they are only candidates when handed in; the gate then decides
        proj = angr.Project(path, auto_load_libs=False)
        gctx = GateContext(ctx=PatternContext.from_project(proj), project=proj)
        gated = [t for t in ALL_KNOWN_PATTERN_TEMPLATES if t.gate is not None and not t.default_enabled]
        enabled, _ = partition_templates(gctx, templates=gated)
        return {t.call_name for t in enabled}

    def test_kernel_gate_opens_the_list_family(self):
        driver = self._gate_opened(DRIVER_BIN)
        module = self._gate_opened(KMOD_BIN)
        assert {"IsListEmpty", "InitializeListHead", "RemoveEntryList"} <= driver
        # the poisoned-unlink supersets and IS_ERR are Linux-only evidence
        assert "list_del" not in driver and "IS_ERR" not in driver
        assert {"list_del", "list_del_init", "hlist_del", "IS_ERR", "IS_ERR_OR_NULL"} <= module

    def test_gates_stay_shut_on_user_space_binaries(self):
        for path in (LIST_BIN, WDK_EXE_BIN, STL_BIN):
            with self.subTest(binary=os.path.basename(path)):
                assert self._gate_opened(path) == set()


class TestGateObjects(TestCase):
    # Feature 2, the gate primitives themselves.

    def test_corroboration_gate(self):
        gate = corroborated_by("std::string::length", "std::string::capacity")
        assert gate.requires_evidence
        ctx = GateContext(ctx=_AMD64_CTX)
        assert not gate(ctx)
        assert not gate(ctx.with_evidence({"std::vector<int>::size"}))
        assert gate(ctx.with_evidence({"std::string::length"}))

    def test_target_gate_needs_no_evidence(self):
        assert not LINUX_KERNEL.requires_evidence
        assert not KERNEL_TARGET.requires_evidence

    def test_combinators(self):
        yes = TargetGate("yes", lambda _: True)
        no = TargetGate("no", lambda _: False)
        ctx = GateContext(ctx=_AMD64_CTX)
        assert any_of(no, yes)(ctx)
        assert not any_of(no, no)(ctx)
        assert all_of(yes, yes)(ctx)
        assert not all_of(yes, no)(ctx)
        # a combinator needs evidence iff one of its members does
        assert any_of(no, corroborated_by("x")).requires_evidence
        assert not any_of(no, yes).requires_evidence

    def test_enabled_for_is_the_gate(self):
        # a template without a gate is enabled on any target; a gated one needs its gate open, and the string
        # accessors' gate wants a witness the bare target context cannot supply
        gctx = GateContext(ctx=_AMD64_CTX)
        assert STD_VECTOR_INT_SIZE.gate is None and STD_VECTOR_INT_SIZE.enabled_for(gctx)
        assert STD_STRING_LENGTH.gate is not None and not STD_STRING_LENGTH.enabled_for(gctx)
        assert not STD_STRING_FRONT.enabled_for(gctx)
        # an explicit selection puts a gated template among the candidates; the gate still holds it back until
        # there is evidence, so it lands in the deferred list rather than the enabled one
        enabled, deferred = partition_templates(gctx, templates=[STD_STRING_LENGTH, STD_VECTOR_INT_SIZE])
        assert STD_VECTOR_INT_SIZE in enabled and STD_STRING_LENGTH in deferred


class TestUnderscorePrefixedMangling(TestCase):
    # 32-bit PE and Mach-O prefix every symbol with an underscore, so an
    # Itanium-mangled name arrives as "__ZNSt...". Matching only "_Z" made
    # detect_cxx_runtime report "c" for an i386 mingw C++ binary, which silently
    # declined every languages=("cpp",) template, reading as a flat 0% recall
    # for all libstdc++ families on that arm rather than as a detection failure.

    def test_double_underscore_mangling_is_cpp(self):
        class _Sym:
            def __init__(self, name):
                self.name = name

        class _Obj:
            deps = []

            def __init__(self, names):
                self.symbols = [_Sym(n) for n in names]

        def fake_project(names) -> angr.Project:
            # a duck-typed stand-in: _mangled_symbol_prefixes only reads
            # project.loader.main_object.symbols
            return cast(angr.Project, type("P", (), {"loader": type("L", (), {"main_object": _Obj(names)})()})())

        assert "_Z" in _mangled_symbol_prefixes(fake_project(["__ZNSt6vectorIiE9push_backEi"]))
        assert "_Z" in _mangled_symbol_prefixes(fake_project(["_ZNSt6vectorIiE9push_backEi"]))
        assert LIBSTDCXX == "libstdcxx"

    def test_msvc_x86_binary_still_detects_msvc(self):
        bin_path = os.path.join(bin_location, "tests", "i386", "windows", "known_patterns_stl_msvc_17_x86.exe")
        assert detect_cxx_runtime(angr.Project(bin_path, auto_load_libs=False)) == MSVC


class TestMemberContainers(TestCase):
    # PField: a container that is a *field of another object* rather than the
    # thing a register points at. Templates that spell their fields as
    # `Load(PVVar("v") + off)` require the object to sit at offset 0, which over
    # the benchmark corpus is only 10-25% of the DWARF sites for a vector
    # accessor; `this->items.size()` lifts to `Load(this + 8)` /
    # `Load(this + 16)` and could not bind `v` at all.
    #
    # The two field displacements still constrain each other, so the pattern is
    # no less specific; the outliner materializes `tmp = this + K` ahead of the
    # region so the synthesized call keeps taking a variable, and `tmp` is what
    # carries the container's type.

    STL4_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl4")

    def test_pfield_binds_the_object_not_the_pointer(self):
        this = VirtualVariable(None, 7, 64, VirtualVariableCategory.REGISTER, oident=16)
        addr = BinaryOp(None, BinaryOpKind.Add, [this, Const(None, 16, 64)], False)

        # a field at +8 reached through `this + 16` means the object is at +8
        st = PField("v", 8).match(addr, MatchState(), MatchCtx())
        assert st is not None
        base = st.bindings["v"]
        assert isinstance(base, BinaryOp) and base.op == BinaryOpKind.Add
        assert base.operands[1].value == 8

        # the same address as the +16 field pins the object at offset 0
        st = PField("v", 16).match(addr, MatchState(), MatchCtx())
        assert st is not None and st.bindings["v"].likes(this)

        # two fields of one object must agree on where the object starts
        st = PField("v", 0).match(this, MatchState(), MatchCtx())
        assert st is not None
        assert PField("v", 8).match(addr, st, MatchCtx()) is None  # would put it at +8
        assert PField("v", 16).match(addr, st, MatchCtx()) is not None

    def test_pfield_rejects_a_negative_object_offset(self):
        # without this a bare `Load(p)` would satisfy a field at +8, and
        # std::string::length would match every one-word load in the binary
        p = VirtualVariable(None, 7, 64, VirtualVariableCategory.REGISTER, oident=16)
        assert PField("v", 8).match(p, MatchState(), MatchCtx()) is None

    def test_member_vector_size(self):
        _, _, _, dec = _decompile(self.STL4_BIN, "doc_item_count", preset="full")
        text = _text(dec)
        assert "std::vector<long long>::size(" in text
        # the object pointer is computed into a variable of its own, and that
        # variable, rather than the enclosing Doc *, carries the container type
        assert "std::vector<long long> *" in text

    def test_member_vector_empty(self):
        # empty() is gated on a size/capacity witness (see
        # TestStlContainerPatterns), and doc_items_empty contains nothing else,
        # so force it on to test the base shape, which is what this class is about
        proj, cfg, func, _ = _decompile(self.STL4_BIN, "doc_items_empty", preset="fast")
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(
            func,
            cfg=cfg.model,
            preset="full",
            options=[("known_patterns", ["std::vector<int>::empty"])],
        )
        assert "std::vector<int>::empty(" in _text(dec)

    def test_member_string_capacity(self):
        # the SSO select on a member string: _M_p at this+32 tested against the
        # local buffer at this+48
        _, _, _, dec = _decompile(
            self.STL4_BIN, "doc_name_capacity", preset="full", include_patterns=["std::string::capacity"]
        )
        text = _text(dec)
        assert "std::string::capacity(" in text
        assert "std::string *" in text

    def test_member_string_back(self):
        _, _, _, dec = _decompile(self.STL4_BIN, "doc_name_back", preset="full", include_patterns=["std::string::back"])
        assert "std::string::back(" in _text(dec)


class TestVectorElementSizes(TestCase):
    # size()/capacity()/operator[] carry sizeof(T) in their divisor or scale, so
    # each needs a template per element size. Three gaps, each measured against
    # the benchmark corpus:
    #   capacity() had only the 4-byte template, and the corpus contains no
    #     4-byte-element capacity sites, so it could not fire at all;
    #   operator[] likewise, against 78% of sites being 8-byte elements;
    #   size() covered powers of two only up to 8, so std::vector<std::string>
    #     (sizeof == 32), the corpus' most common element type, was missed.

    STL4_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl4")

    def test_capacity_is_generated_per_element_size(self):
        names = {t.call_name for t in STD_VECTOR_CAPACITY_TEMPLATES}
        assert "std::vector<int>::capacity" in names
        assert "std::vector<long long>::capacity" in names
        assert "std::vector<T32>::capacity" in names  # a power of two above 8
        assert "std::vector<T112>::capacity" in names  # exact-division magic

    def test_member_vector_capacity(self):
        # 8-byte elements: unrepresentable before, since only int existed
        _, _, _, dec = _decompile(self.STL4_BIN, "doc_items_capacity", preset="full")
        assert "std::vector<long long>::capacity(" in _text(dec)

    def test_power_of_two_element_above_eight(self):
        # sizeof(std::string) == 32 -> a bare `>> 5` with no named element type
        _, _, _, dec = _decompile(self.STL4_BIN, "names_count", preset="full")
        assert "std::vector<T32>::size(" in _text(dec)

    def test_index_with_an_eight_byte_element(self):
        proj, cfg, func, _ = _decompile(self.STL4_BIN, "items_at", preset="fast")
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(
            func,
            cfg=cfg.model,
            preset="full",
            options=[("known_patterns", ["std::vector<long long>::operator[]"])],
        )
        assert "std::vector<long long>::operator[](" in _text(dec)


class TestSwapWidthsAndInterleaving(TestCase):
    # std::swap fired zero times over the whole benchmark corpus, for two
    # independent reasons:
    #
    #   the template was word-sized only, and pointer-sized T is 8% of the
    #   DWARF records for std::swap<T> (int is 11%, the rest are 1-byte types,
    #   doubles and small structs);
    #
    #   the outliner refused any match with a memory-touching statement between
    #   its statements, and an instruction scheduler always interleaves the
    #   next field's load between this field's store and its writeback, so the
    #   idiom was found and then thrown away. The veto is now a disjointness
    #   test on (base, offset, size) intervals.

    STL4_BIN = os.path.join(bin_location, "tests", "x86_64", "decompiler", "known_patterns_stl4")

    def test_all_statement_orders_and_widths_are_generated(self):
        # Three statement orders, because all three occur: the value read inline,
        # and both loads hoisted with the stores either way round. Four widths,
        # affordable since the matcher prunes statement patterns by their first
        # statement's key, which for these is "an assignment whose source is a
        # load of exactly this width".
        names = {t.name for t in STD_SWAP_TEMPLATES}
        assert len(STD_SWAP_TEMPLATES) == 12
        for width in (1, 2, 4, 8):
            assert {f"std_swap_{width}", f"std_swap_{width}_scheduled", f"std_swap_{width}_scheduled_rev"} <= names

    @staticmethod
    def _decompile_pair_swap():
        """pair_swap, decompiled the way a real run does it."""
        proj = angr.Project(TestSwapWidthsAndInterleaving.STL4_BIN, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.CompleteCallingConventions(cfg=cfg.model)
        func = cfg.functions.function(name="pair_swap")
        assert func is not None
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(
            func, cfg=cfg.model, preset="full", options=[("known_patterns", [t.name for t in STD_SWAP_TEMPLATES])]
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        return proj, cfg, func, dec

    def test_the_swaps_are_void(self):
        # every swap in the fixture is void, and every one of them used to come
        # back with a return value because rax is written last: the clinic's own
        # calling-convention pass never asked the callers whether they read it
        proj, cfg, _, dec = self._decompile_pair_swap()
        assert _text(dec).startswith("void pair_swap("), _text(dec)
        for name in ("swap_ints", "swap_chars"):
            func = cfg.functions.function(name=name)
            assert func is not None
            text = _text(
                proj.analyses[Decompiler].prep(fail_fast=True)(
                    func,
                    cfg=cfg.model,
                    preset="full",
                    options=[("known_patterns", [t.name for t in STD_SWAP_TEMPLATES])],
                )
            )
            assert text.startswith(f"void {name}("), text

    def test_all_three_field_swaps_are_matched(self):
        # Pair's three fields are 8, 4 and 1 bytes and gcc interleaves the three
        # swaps -- the next field's load lands between this one's store and its
        # writeback. All three have to be found; asserting only that some
        # std::swap appeared passed while two of the three were still raw
        # load/store shuffles.
        proj, _, func, dec = _decompile(self.STL4_BIN, "pair_swap", apply_patterns=False)
        finder = proj.analyses[KnownPatternFinder].prep(fail_fast=True)(func, _graph(dec), patterns=STD_SWAP_TEMPLATES)
        swaps = [m for m in finder.matches if m.pattern.name == "std_swap"]
        assert len(swaps) == 3, [(m.pattern.name, sorted(m.stmt_span or ())) for m in finder.matches]
        # three different spans, one per field
        assert len({tuple(sorted(m.stmt_span or ())) for m in swaps}) == 3

    def test_interleaved_field_swap(self):
        _, _, _, dec = self._decompile_pair_swap()
        text = _text(dec)
        calls = [line.strip() for line in text.splitlines() if "std::swap(" in line]
        # all three, and three different swaps rather than one reported three times
        assert len(calls) == 3 and len(set(calls)) == 3, text
        # each takes its field addresses straight from the parameters, with no
        # helper variable per argument. Those were forced by the VariableMap's
        # index keying: PField synthesizes `root + K` with idx=None, everything
        # with no index lands at index 0, and four such addresses in one
        # function all rendered as the same `&<const>`.
        for call in calls:
            assert "a0" in call and "a1" in call, text

    def test_synthesized_arguments_get_distinct_indices(self):
        # the AIL side of the same thing: the VariableMap is keyed by index, so
        # two synthesized arguments sharing one is two arguments sharing a
        # variable
        _, _, _, dec = self._decompile_pair_swap()
        idxs = [
            arg.idx
            for b in _graph(dec).nodes()
            for st in b.statements
            for e in _iter_subexprs(st)
            if isinstance(e, Call) and isinstance(e.target, Symbol) and e.target.name == "std::swap"
            for arg in (e.args or ())
        ]
        assert len(idxs) == 6, idxs
        assert 0 not in idxs and len(set(idxs)) == 6, idxs

    def test_narrow_widths_are_matched_on_their_own(self):
        for func in ("swap_ints", "swap_chars"):
            with self.subTest(func=func):
                _, _, _, dec = _decompile(
                    self.STL4_BIN, func, preset="full", include_patterns=[t.name for t in STD_SWAP_TEMPLATES]
                )
                assert _text(dec).count("std::swap(") == 1, _text(dec)

    def test_disjointness_admits_a_nonaliasing_gap(self):
        # a read of `*(b + 8)` between a write of `*a` and a write of `*b`
        a = VirtualVariable(None, 1, 64, VirtualVariableCategory.PARAMETER)
        b = VirtualVariable(None, 2, 64, VirtualVariableCategory.PARAMETER)
        t = VirtualVariable(None, 3, 32, VirtualVariableCategory.REGISTER, oident=16)
        store_a = Store(None, a, VirtualVariable(None, 4, 64, VirtualVariableCategory.REGISTER, oident=8), 8, "Iend_LE")
        gap_far = Assignment(
            None, t, Load(None, BinaryOp(None, BinaryOpKind.Add, [b, Const(None, 8, 64)]), 4, "Iend_LE")
        )
        gap_near = Assignment(None, t, Load(None, b, 4, "Iend_LE"))

        # pylint:disable=protected-access
        region = [KnownPatternFinder._mem_accesses(store_a)]
        # [b+8, +4) does not overlap [a, +8) even if a and b are the same object
        assert KnownPatternFinder._commutes_with_region(gap_far, region)
        # [b, +4) does overlap it under that assumption, so the motion is refused
        assert not KnownPatternFinder._commutes_with_region(gap_near, region)


class TestStackFields(TestCase):
    # A stack container never reaches the matcher as an object: variable recovery
    # has already split it into one virtual variable per slot, so there is no
    # `Load(s)` and no `s + 16`. Measured over the benchmark corpus, that is
    # 40-54% of the std::string accessor sites and 15-35% of std::vector<T>::size.
    #
    # PStackField binds the object's stack offset, so two fields of one object
    # unify on it exactly as PField's two displacements do.

    @staticmethod
    def _slot(varid, off, bits=64):
        return VirtualVariable(None, varid, bits, VirtualVariableCategory.STACK, oident=off)

    def test_two_fields_unify_on_the_object_offset(self):
        # libstdc++ std::string at s-112: _M_p at +0, the local buffer at +16
        data = self._slot(1, -112)
        localbuf = self._slot(2, -96)

        st = PStackField("s", 0).match(data, MatchState(), MatchCtx())
        # the binding is the object's own address, which is also, directly, the
        # argument the synthesized call takes
        assert st is not None and _stack_base(st.bindings["s"]).offset == -112

        # `&_M_local_buf` lifts to a Reference, and it is the same object
        ref = UnaryOp(None, UnaryOpKind.Reference, localbuf)
        assert PStackField("s", 16, as_address=True).match(ref, st, MatchCtx()) is not None
        # ... at any other offset it is not
        assert PStackField("s", 8, as_address=True).match(ref, st, MatchCtx()) is None

    def test_value_and_address_forms_are_distinct(self):
        slot = self._slot(1, -96)
        ref = UnaryOp(None, UnaryOpKind.Reference, slot)
        # capacity() needs both: it compares the data pointer against the address
        # of the local buffer and returns the value of the same slot
        assert PStackField("s", 0).match(slot, MatchState(), MatchCtx()) is not None
        assert PStackField("s", 0).match(ref, MatchState(), MatchCtx()) is None
        assert PStackField("s", 0, as_address=True).match(ref, MatchState(), MatchCtx()) is not None
        assert PStackField("s", 0, as_address=True).match(slot, MatchState(), MatchCtx()) is None

    def test_register_slots_are_not_stack_fields(self):
        reg = VirtualVariable(None, 1, 64, VirtualVariableCategory.REGISTER, oident=16)
        assert PStackField("s", 0).match(reg, MatchState(), MatchCtx()) is None

    def test_the_base_has_pointer_width_whatever_the_slot_is(self):
        # The base is an address. Variable recovery sometimes keeps a whole
        # std::string as one 32-byte slot, 256 bits, which the StackBaseOffset
        # constructor's u8 width cannot even hold (25 corpus functions died of
        # it), and a byte-wide field must still unify with a word-wide one on
        # the same object, which slot-width bases never could.

        whole = self._slot(1, -112, bits=256)
        st = PStackField("s", 0).match(whole, MatchState(), MatchCtx(ptr_bits=64))
        assert st is not None and st.bindings["s"].bits == 64 and _stack_base(st.bindings["s"]).offset == -112
        st32 = PStackField("s", 0).match(self._slot(1, -40, bits=32), MatchState(), MatchCtx(ptr_bits=32))
        assert st32 is not None and st32.bindings["s"].bits == 32
        # a bare MatchCtx() assumes 64
        st_default = PStackField("s", 0).match(whole, MatchState(), MatchCtx())
        assert st_default is not None and st_default.bindings["s"].bits == 64

        # +8 as a word and +24 as a byte belong to one object at s-112
        st = PStackField("s", 8).match(self._slot(2, -104), MatchState(), MatchCtx(ptr_bits=64))
        assert st is not None
        assert PStackField("s", 24).match(self._slot(3, -88, bits=8), st, MatchCtx(ptr_bits=64)) is not None


class TestStackSlotResolution(TestCase):
    # A local container's fields are stack slots, but the compiler keeps one of
    # them in a register across the accessor, often behind a phi, one arm per
    # branch. The idiom then arrives half in slots and half in registers, and the
    # two halves do not look like one object until the copies are followed back.

    def test_pstackfield_needs_the_resolver_for_a_register_copy(self):
        slot = VirtualVariable(None, 1, 64, VirtualVariableCategory.STACK, oident=-56)
        reg = VirtualVariable(None, 2, 64, VirtualVariableCategory.REGISTER, oident=16)

        # without a resolver a register is simply not a slot
        assert PStackField("v", 0).match(reg, MatchState(), MatchCtx()) is None
        # with one, it resolves to the slot it was copied from and binds that object
        ctx = MatchCtx(stack_slot_fn=lambda varid: slot if varid == 2 else None)
        st = PStackField("v", 0).match(reg, MatchState(), ctx)
        assert st is not None and _stack_base(st.bindings["v"]).offset == -56
        # and the offsets still have to agree with the other field's
        assert PStackField("v", 8).match(slot, st, ctx) is None
        st2 = PStackField("v", 8).match(
            VirtualVariable(None, 3, 64, VirtualVariableCategory.STACK, oident=-48), st, ctx
        )
        assert st2 is not None


if __name__ == "__main__":
    unittest.main()
