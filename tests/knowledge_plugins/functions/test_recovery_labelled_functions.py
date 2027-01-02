#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest

import angr
from angr.codenode import BlockNode
from angr.knowledge_plugins.functions.recovery import RecoveryFunction, RecoveryFunctionManager
from tests.common import bin_location


def _properties(func: RecoveryFunction):
    return (
        func.name,
        func.is_default_name,
        func.binary_name,
        func.is_plt,
        func.is_syscall,
        func.is_simprocedure,
        func.returning,
        func.from_signature,
        func.calling_convention,
        func.prototype,
        sorted(func.block_addrs_set),
    )


class TestRecoveryLabelledFunctions(unittest.TestCase):
    """
    Test that the store of RecoveryFunctionManager and RecoveryFunction create the same functions with labels.
    """

    def test_store_creates_labelled_functions(self):
        proj = angr.Project(os.path.join(bin_location, "tests", "x86_64", "fauxware"), auto_load_libs=False)
        main = proj.loader.find_symbol("main")
        authenticate = proj.loader.find_symbol("authenticate")
        assert main is not None and authenticate is not None
        labelled = main.rebased_addr
        unlabelled = labelled + 1
        assert proj.kb.labels[labelled] == "main"
        assert unlabelled not in proj.kb.labels

        fm = RecoveryFunctionManager(proj.kb)
        # RecoveryFunction creates the first function of an object and fills the caches of the index
        fm.function(addr=authenticate.rebased_addr, create=True)
        views = len(fm._views)
        fm.add_node(labelled, BlockNode(labelled, 4))
        fm.add_node(unlabelled, BlockNode(unlabelled, 4))
        # The store creates both functions without views
        assert len(fm._views) == views
        assert fm.contains_addr(labelled)
        assert fm.function(name="main").addr == labelled

        ref = RecoveryFunctionManager(proj.kb)
        for addr in (labelled, unlabelled):
            ref.function(addr=addr, create=True)
            ref.add_node(addr, BlockNode(addr, 4))
        for addr in (labelled, unlabelled):
            assert _properties(fm.function(addr=addr)) == _properties(ref.function(addr=addr))
        assert fm.function(addr=labelled).name == "main"
        assert not fm.function(addr=labelled).is_default_name
        assert fm.function(addr=unlabelled).is_default_name


if __name__ == "__main__":
    unittest.main()
