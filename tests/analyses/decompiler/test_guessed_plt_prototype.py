#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os.path
import re
import unittest

from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


class TestGuessedPLTPrototype(unittest.TestCase):
    def test_guessed_return_type_of_a_plt_stub_is_not_a_declaration(self):
        bin_path = os.path.join(test_location, "x86_64", "ALLSTAR_389-dsgw_csearch")
        # dsgw_ldap_dn2ufn returns the result of ldap_dn2ufn, or the result of calloc when the former is NULL
        func_addr = 0x40C990
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, func_addr, include_plt=True, run_ccc=False, project_kwargs={"auto_load_libs": False}
        )
        names = ("ldap_dn2ufn", "calloc")
        stubs = {f.name: f.addr for f in proj.kb.functions.values() if f.is_plt and f.name in names}
        targets = {f.name: f.addr for f in proj.kb.functions.values() if f.is_simprocedure and f.name in names}
        assert set(stubs) == set(targets) == set(names)
        proj.analyses.CompleteCallingConventions(
            cfg=cfg.model,
            prioritize_func_addrs=[*sorted(targets.values()), *sorted(stubs.values()), func_addr],
            skip_other_funcs=True,
        )
        # ldap_dn2ufn does not have a declaration in libc, so its prototype is a guess unless the definitions of another
        # library with a function of this name are loaded
        stub = proj.kb.functions[stubs["ldap_dn2ufn"]]
        assert stub.is_prototype_guessed == proj.kb.functions[targets["ldap_dn2ufn"]].is_prototype_guessed
        assert not proj.kb.functions[stubs["calloc"]].is_prototype_guessed

        dec = proj.analyses.Decompiler(proj.kb.functions[func_addr], cfg=cfg.model, update_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        # the guessed integer return type of ldap_dn2ufn does not override the pointer that calloc returns
        assert re.search(r"^[\w ]+\*\s*dsgw_ldap_dn2ufn\(", text, re.MULTILINE) is not None
        assert re.search(r"^(unsigned )?long long dsgw_ldap_dn2ufn\(", text, re.MULTILINE) is None


if __name__ == "__main__":
    unittest.main()
