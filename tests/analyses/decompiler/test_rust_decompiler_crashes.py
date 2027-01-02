#!/usr/bin/env python3
"""Regression tests for Rust-flavor decompiler crashes on real crates (rustc 1.92/1.98, -O3)."""

from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import networkx

import angr
from angr.analyses import Decompiler
from tests.common import bin_location, recover_call_tree_cfg

RUST_BINARIES_BASE = os.path.join(bin_location, "tests", "x86_64", "rust")


def _decompile_rust(binary: str, func_addr: int, depth: int, rustc_version: str = "1.92.0"):
    proj = angr.Project(os.path.join(RUST_BINARIES_BASE, binary), auto_load_libs=False)
    recover_call_tree_cfg(proj, [func_addr], depth=depth)
    callees = networkx.descendants(proj.kb.functions.callgraph.to_networkx(), func_addr)
    proj.analyses.CompleteCallingConventions(prioritize_func_addrs={func_addr} | callees, skip_other_funcs=True)
    proj.rustc_version = rustc_version
    proj.analyses.RustSymbolRecovery()
    proj.analyses.TypeDBLoader()
    dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], flavor="rust", fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestRustDecompilerCrashes(unittest.TestCase):
    def test_format_macro_argument_from_phi(self):
        # <jql_parser::tokens::LensValue as core::fmt::Display>::fmt: the formatted value's stack slot is defined by a
        # phi; it used to become a write!() argument, leaving a Phi for codegen
        text = _decompile_rust("jql", 0x5087A0, depth=0)
        assert "Phi" not in text
        assert "core::fmt::write(" in text

    def test_rcc_phi_with_undefined_predecessor_value(self):
        # hexyl::run::{{closure}} calls hexyl::parse_byte_offset, whose ret2arg0 path crosses a phi that has no value
        # for one predecessor; RustCallingConvention used to fail with "expected an Expression"
        with self.assertNoLogs("angr.rust.analyses.rust_calling_convention.rust_calling_convention", level="ERROR"):
            _decompile_rust("hexyl", 0x464240, depth=1)

    def test_cleanup_call_alone_in_entry_block(self):
        # the entry block of this landing pad is a lone core::ptr::drop_in_place call; CleanupCodeRemover used to
        # remove the block, and the decompiler then failed looking the entry block up by its address
        text = _decompile_rust(os.path.join(os.pardir, "rust_hello_world"), 0x409914, depth=0)
        assert "drop_in_place" not in text
        assert "_Unwind_Resume(" in text

    def test_security_check_alone_in_entry_block(self):
        # the whole function is one panic_bounds_check call, which SecurityCheckRemover used to remove with the block
        text = _decompile_rust(os.path.join(os.pardir, "rust_hello_world"), 0x408209, depth=0)
        assert "core::panicking::panic_bounds_check(" in text

    def test_extra_def_reference_kept_by_stack_vvar_rewrite(self):
        # curve25519_dalek::edwards::EdwardsBasepointTable::basepoint_mul: FunctionPrototypeInference turns each
        # return-buffer call into an assignment to a new stack vvar and redirects the slot's uses to it. It also
        # redirected the memcpy destinations that redefine the slot (References tagged extra_def), so the statements'
        # extra_defs named vvars that were no longer defined and the next SSA pass failed with "extra_def tag was
        # dropped"
        proj = angr.Project(
            os.path.join(
                bin_location, "tests", "x86_64", "1cbbf108f44c8f4babde546d26425ca5340dccf878d306b90eb0fbec2f83ab51"
            ),
            auto_load_libs=False,
        )
        cfg = proj.analyses.CFGFast(normalize=True)
        proj.analyses.RustSymbolRecovery()
        proj.analyses.TypeDBLoader()
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(proj.kb.functions[0x40F3F0], cfg=cfg.model, flavor="rust")
        assert dec.codegen is not None and dec.codegen.text is not None
        # the rust passes ran: the point doubling's return buffer became its return value
        assert " = curve25519_dalek::backend::serial::curve_models::ProjectivePoint::double(&" in dec.codegen.text


if __name__ == "__main__":
    unittest.main()
