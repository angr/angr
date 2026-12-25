#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,no-member,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest
from collections import Counter

from angr.analyses import Decompiler
from angr.analyses.decompiler.edits import rename_variable, set_variable_type
from angr.knowledge_plugins.variables.spilling_vardict import SpillingVariableInternalDict
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")

# a local variable declaration in a decompiled function body: "    <type> name;  // ..."
DECL_RE = re.compile(r"^\s{4}[A-Za-z_][\w *]*?\*?\s*(\w+);\s*//", re.MULTILINE)


class TestRepeatedDecompilation(unittest.TestCase):
    """Decompiling one function twice in the same process must give the same answer.

    Both directions used to fail: the first run stored its own inferred prototype on the function and
    its semantic variable names in ``kb.dec_variables``, and the second run read both back as if they
    were facts, which changed the output and handed a name out twice.
    """

    ADDR = 0x409B60

    def _project(self):
        binary = os.path.join(test_location, "x86_64", "gzip_gcc13.3.0_O2")
        proj, _ = load_project_with_scoped_cfg(
            binary, self.ADDR, project_kwargs={"auto_load_libs": False}, include_plt=True
        )
        return proj, proj.kb.functions[self.ADDR]

    def _decompile_twice(self) -> list[str]:
        proj, func = self._project()
        texts = []
        for _ in range(2):
            dec = proj.analyses.Decompiler(func, preset="full", use_cache=False, update_cache=False)
            assert dec.codegen is not None
            texts.append(dec.codegen.text)
        return texts

    def test_repeated_decompilation_is_stable(self):
        first, second = self._decompile_twice()
        assert first == second

    def test_repeated_decompilation_keeps_variable_names_unique(self):
        _, second = self._decompile_twice()
        duplicated = sorted(name for name, count in Counter(DECL_RE.findall(second)).items() if count > 1)
        assert duplicated == []

    def test_user_renames_survive_redecompilation(self):
        """Resetting the automatic names between runs must not touch a name the user picked."""
        proj, func = self._project()
        proj.analyses.Decompiler(func, preset="full")

        # pick a semantically named local: those are exactly the ones the automatic reset clears
        rename_variable(proj, func, "idx", "picked_by_user")

        dec = proj.analyses.Decompiler(func, preset="full", regen_clinic=True)
        assert dec.codegen is not None
        names = DECL_RE.findall(dec.codegen.text)
        assert names.count("picked_by_user") == 1
        assert "picked_by_user1" not in names
        assert sorted(n for n, c in Counter(names).items() if c > 1) == []


class TestDecompilationAfterAnotherPreset(unittest.TestCase):
    """Decompiling a function with the full preset after the fast one must print what the full preset prints alone.

    Variable recovery used to start from the variables the fast run recorded, which are keyed by statements of the
    fast run's graph, and took them for the full run's: the output gained a variable and the decompiler logged "More
    than one variable are available for atom".
    """

    BINARY = os.path.join(
        test_location, "i386", "windows", "0245fc3455f66354cef5b73de12318f881e89a7f2af19b5592349ce1d7de2017"
    )
    ADDR = 0x4104E5

    def _project(self):
        proj, _ = load_project_with_scoped_cfg(self.BINARY, self.ADDR, project_kwargs={"auto_load_libs": False})
        return proj, proj.kb.functions[self.ADDR]

    def test_full_preset_after_fast_preset(self):
        proj, func = self._project()
        dec = proj.analyses.Decompiler(func, preset="full")
        assert dec.codegen is not None
        alone = dec.codegen.text

        proj, func = self._project()
        proj.analyses.Decompiler(func, preset="fast")
        with self.assertNoLogs("angr.analyses.decompiler.clinic", level="ERROR"):
            dec = proj.analyses.Decompiler(func, preset="full", use_cache=False)
        assert dec.codegen is not None
        assert dec.codegen.text == alone


class TestGoRedecompilation(unittest.TestCase):
    """The names and types the Go decompilation gives variables itself are not user edits.

    A decompilation carries the user's renames and manual types over to the next one by variable ident. The decompiler
    also names and types some variables itself: the Go closure context is ``ctx``, and a stack region a pass proved to
    hold one value gets that value's type. Carried over as if the user had set them, they land on whichever variable of
    the next recovery has the same ident.

    Each test also runs with the function's variables spilled after the Go decompilation: kb.dec_variables stores the
    least recently used ones in their protobuf form, which AngrDB and a pickle of the knowledge base store too, and the
    record of what the decompiler named and typed itself must come back from it.
    """

    BINARY = os.path.join(test_location, "i386", "go", "go1.27.1", "recv")
    ADDR = 0x80BC6A0

    @staticmethod
    def _spill(proj):
        fm = proj.kb.dec_variables.function_managers
        assert isinstance(fm, SpillingVariableInternalDict)
        limit = fm.cache_limit
        fm._cache_limit = 0
        fm._evict_lru()
        fm._cache_limit = limit
        assert fm._spilled and not fm._cache

    def test_redecompilation_prints_the_same(self):
        for spill in (False, True):
            with self.subTest(spill=spill):
                proj, _ = load_project_with_scoped_cfg(self.BINARY, self.ADDR, call_tree_depth=1)
                func = proj.kb.functions[self.ADDR]
                assert func.name == "runtime.(*unwinder).next"
                dec = proj.analyses.Decompiler(func, flavor="go")
                assert dec.codegen is not None
                first = dec.codegen.text
                if spill:
                    self._spill(proj)

                # what angr management's F5 does: the stack region's type must not spread to the other variables at
                # that slot
                dec = proj.analyses.Decompiler(func, flavor="go", use_cache=True, regen_clinic=True)
                assert dec.codegen is not None
                assert dec.codegen.text == first

    def test_redecompilation_of_variables_saved_without_the_record(self):
        # variables saved before the record existed (an AngrDB file of an earlier angr) carry the Go stages' types as
        # manual ones. Put back as user edits, the stack region's type spread to `t`, and the first F5 after loading
        # printed `t := runtime.funcInfo(runtime.guintptr.ptr(u.g))` for `t := runtime.guintptr.ptr(u.g)`
        proj, _ = load_project_with_scoped_cfg(self.BINARY, self.ADDR, call_tree_depth=1)
        func = proj.kb.functions[self.ADDR]
        dec = proj.analyses.Decompiler(func, flavor="go")
        assert dec.codegen is not None
        first = dec.codegen.text
        varman = proj.kb.dec_variables[self.ADDR]
        assert varman.analysis_manual_types
        varman.analysis_names = {}
        varman.analysis_manual_types = {}

        dec = proj.analyses.Decompiler(func, flavor="go", use_cache=True, regen_clinic=True)
        assert dec.codegen is not None
        assert dec.codegen.text == first

    def test_pseudocode_after_go_prints_what_pseudocode_alone_prints(self):
        # on master, runtime.(*unwinder).next declares `string v28;  // [bp+0x0]` for a 1-byte slot and prints
        # `v21 = v28.len;` for `v21 = a0;`, and runtime.gcStart.func1 names the gs register `ctx`
        for addr, name in ((self.ADDR, "runtime.(*unwinder).next"), (0x80C9B20, "runtime.gcStart.func1")):
            for spill in (False, True):
                with self.subTest(name=name, spill=spill):
                    self._pseudocode_after_go(addr, name, spill)

    def _pseudocode_after_go(self, addr, name, spill):
        proj, _ = load_project_with_scoped_cfg(self.BINARY, addr, call_tree_depth=1)
        func = proj.kb.functions[addr]
        assert func.name == name
        proj.analyses.Decompiler(func, flavor="go")
        if spill:
            self._spill(proj)
        dec = proj.analyses.Decompiler(func, preset="full", use_cache=False)
        assert dec.codegen is not None
        after_go = dec.codegen.text

        del proj.kb.dec_variables[addr]
        dec = proj.analyses.Decompiler(func, preset="full", use_cache=False)
        assert dec.codegen is not None
        assert after_go == dec.codegen.text


class TestCancelledRedecompilation(unittest.TestCase):
    """A decompilation that stops before its variables are recovered must leave the user's edits where they were.

    angr management cancels a decompilation by raising from its progress callback. The cancelled run had already
    cleared the function's variables, so the next decompilation printed neither the user's name nor their type.
    """

    BINARY = os.path.join(test_location, "x86_64", "fauxware")
    ADDR = 0x400664

    class Cancelled(BaseException):
        pass

    def test_cancelled_redecompilation_keeps_user_edits(self):
        proj, _ = load_project_with_scoped_cfg(self.BINARY, self.ADDR, project_kwargs={"auto_load_libs": False})
        func = proj.kb.functions[self.ADDR]
        dec = proj.analyses.Decompiler(func)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "char v0[8];  // [bp-0x18]" in dec.codegen.text
        assert "unsigned int v2;  // [bp-0xc]" in dec.codegen.text
        rename_variable(proj, func, "v0", "picked_by_user")
        set_variable_type(proj, func, "v2", "char *")

        def cancel(percentage, text="", **kwargs):  # pylint:disable=unused-argument
            if text == "Making return sites":
                raise self.Cancelled

        with self.assertRaises(self.Cancelled):
            proj.analyses[Decompiler].prep(progress_callback=cancel)(func, use_cache=True, regen_clinic=True)

        dec = proj.analyses.Decompiler(func, use_cache=True, regen_clinic=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "char picked_by_user[8];  // [bp-0x18]" in dec.codegen.text
        assert "char *v2;  // [bp-0xc]" in dec.codegen.text


class TestVLARedecompilation(unittest.TestCase):
    """A user rename of a variable-length array survives a re-decompilation.

    The decompiler makes the array's variable after variable recovery. The user edits carried over to the recovered
    variables did not reach it, and angr management's F5 printed the array under its default name again.
    """

    BINARY = os.path.join(test_location, "x86_64", "decompiler", "ffs")
    ADDR = 0x4051D0
    VLA_RE = re.compile(r"uint8_t (\w+)\[.+\];\s*// alloca")

    def test_vla_rename_survives_redecompilation(self):
        proj, _ = load_project_with_scoped_cfg(self.BINARY, self.ADDR, project_kwargs={"auto_load_libs": False})
        func = proj.kb.functions[self.ADDR]
        dec = proj.analyses.Decompiler(func)
        assert dec.codegen is not None and dec.codegen.text is not None
        m = self.VLA_RE.search(dec.codegen.text)
        assert m is not None
        rename_variable(proj, func, m.group(1), "picked_by_user")

        with self.assertNoLogs("angr.analyses.decompiler.clinic", level="WARNING"):
            dec = proj.analyses.Decompiler(func, use_cache=True, regen_clinic=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert self.VLA_RE.findall(dec.codegen.text) == ["picked_by_user"]


if __name__ == "__main__":
    unittest.main()
