#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.storage"  # pylint:disable=redefined-builtin

import unittest
from collections import defaultdict

import angr
from angr import claripy
from angr.analyses.propagator_emulated.propagator_emulated import PropagatorState as ConstantPropState
from angr.analyses.symbolizer.symbolizer import PropagatorState as SymbolizerState
from angr.analyses.vm_deobfuscation.vm_deobfuscation import AndingSimSolver
from angr.engines.vm_deobfuscation.context import vm_context
from angr.engines.vm_deobfuscation.fast_register_store import _chain_ok, _load_chain_ok
from angr.storage.memory_mixins import DefaultListPagesMemory, DefaultMemory, FastMemory

ADDR = 0x500000
SP = 0x7FFF0000
BASE_OPTIONS = {
    "REPLACEMENT_SOLVER",
    "DO_CCALLS",
    "SYMBOL_FILL_UNCONSTRAINED_REGISTERS",
    "SYMBOL_FILL_UNCONSTRAINED_MEMORY",
}


STACK_AND_PERMISSION_ATTRS = (
    "_red_pageno",
    "_remaining_stack",
    "_stack_perms",
    "_permissions_map",
    "_default_permissions",
)


def _project():
    proj = angr.load_shellcode(b"\x90" * 16, "amd64", load_address=0x1000)
    vm_context(proj).to_symbolize = defaultdict(dict)
    vm_context(proj).merger_top_dict_debug = {}
    return proj


def _add_solver(state):
    state.register_plugin(
        "partial_symbolic_constraint_solver", AndingSimSolver(claripy.SolverReplacement(auto_replace=False))
    )


def _vm_state(proj, symbolizer=True):
    kind = "SYMBOLIZER" if symbolizer else "CONSTANT_PROP"
    options = BASE_OPTIONS | {f"TOP_LIST_MEMORY_{kind}", f"TOP_LIST_REGISTERS_{kind}"}
    state = proj.factory.blank_state(addr=0x1000, mode="fastpath", add_options=options)
    _add_solver(state)
    state.globals["is_symbolizer"] = symbolizer
    state.globals["is_constant_propagation"] = not symbolizer
    state.globals["cur_block_id"] = "blk"
    state.globals["last_added_state_split_cond"] = None
    return state


def _merge(s0, s1, plugin="memory"):
    s0.globals["orig_state_copy"] = s0.copy()
    s1.globals["orig_state_copy"] = s1.copy()
    conditions = [claripy.BoolS("merge_cond_0"), claripy.BoolS("merge_cond_1")]
    return s0.get_plugin(plugin).merge([s1.get_plugin(plugin)], conditions)


def _is_top(value):
    return bool(value.variables) and all(name.startswith("TOP") for name in value.variables)


class TestTopListSelection(unittest.TestCase):
    """The `TOP_LIST_*` state options select the memory classes of VM deobfuscation and their TOP functions."""

    def _check(self, options, memory_top, registers_top):
        proj = _project()
        top_list_cls = angr.SimState._presets["default"].request_plugin("top_list_memory")
        assert top_list_cls.__name__ == "TopListPagesMemory"
        state = proj.factory.blank_state(addr=0x1000, mode="fastpath", add_options=options)

        memory = state.memory
        if memory_top is None:
            assert type(memory) is angr.SimState._presets["default"].request_plugin("sym_memory")
        else:
            assert type(memory) is top_list_cls
            assert memory._top_func is memory_top
            assert (memory.id, memory.category, memory.endness) == ("mem", "mem", "Iend_BE")
            # the image of the project backs the memory
            assert memory._clemory_backer is proj.loader.memory
            assert memory.load(0x1000, 2).concrete_value == 0x9090
            stock = proj.factory.blank_state(addr=0x1000, mode="fastpath").memory
            for attr in STACK_AND_PERMISSION_ATTRS:
                assert getattr(memory, attr) == getattr(stock, attr)

        registers = state.registers
        if registers_top is None:
            assert type(registers) is FastMemory
        else:
            assert type(registers) is top_list_cls
            assert registers._top_func is registers_top
            assert (registers.id, registers.category, registers.endness) == ("reg", "reg", "Iend_LE")

    def test_symbolizer_options(self):
        self._check(
            {"TOP_LIST_MEMORY_SYMBOLIZER", "TOP_LIST_REGISTERS_SYMBOLIZER"}, SymbolizerState.top, SymbolizerState.top
        )

    def test_constant_propagation_options(self):
        self._check(
            {"TOP_LIST_MEMORY_CONSTANT_PROP", "TOP_LIST_REGISTERS_CONSTANT_PROP"},
            ConstantPropState.top,
            ConstantPropState.top,
        )

    def test_single_options(self):
        self._check({"TOP_LIST_MEMORY_SYMBOLIZER"}, SymbolizerState.top, None)
        self._check({"TOP_LIST_REGISTERS_SYMBOLIZER"}, None, SymbolizerState.top)
        self._check({"TOP_LIST_MEMORY_CONSTANT_PROP"}, ConstantPropState.top, None)
        self._check({"TOP_LIST_REGISTERS_CONSTANT_PROP"}, None, ConstantPropState.top)

    def test_constant_propagation_wins(self):
        self._check(
            {
                "TOP_LIST_MEMORY_SYMBOLIZER",
                "TOP_LIST_MEMORY_CONSTANT_PROP",
                "TOP_LIST_REGISTERS_SYMBOLIZER",
                "TOP_LIST_REGISTERS_CONSTANT_PROP",
            },
            ConstantPropState.top,
            ConstantPropState.top,
        )

    def test_method_resolution(self):
        top_list_cls = angr.SimState._presets["default"].request_plugin("top_list_memory")
        names = [cls.__name__ for cls in top_list_cls.__mro__[1:]]
        # the paged memory of VM deobfuscation sits right before the class that it extends
        index = names.index("VMPagedMemoryMixin")
        assert names[index + 1] == "PagedMemoryMixin"
        del names[index]
        stock = [cls.__name__ for cls in DefaultListPagesMemory.__mro__[1:]]
        assert names == ["EvalTopMergerMixin" if name == "SymbolicMergerMixin" else name for name in stock]
        assert issubclass(top_list_cls.PAGE_TYPE, DefaultListPagesMemory.PAGE_TYPE)

    def test_register_shortcuts_apply(self):
        top_list_cls = angr.SimState._presets["default"].request_plugin("top_list_memory")
        assert _chain_ok(top_list_cls) and _load_chain_ok(top_list_cls)

    def test_top_functions(self):
        assert SymbolizerState.top is not ConstantPropState.top
        assert ConstantPropState.top(32).args[0] == "TOP"


class TestTopListMerge(unittest.TestCase):
    """The merge of two VM deobfuscation states concretizes single-valued objects and merges the rest to TOP."""

    def _merged(self, symbolizer):
        proj = _project()
        base = _vm_state(proj, symbolizer)
        s0, s1 = base.copy(), base.copy()
        for s in (s0, s1):
            _add_solver(s)

        x, y, z = claripy.BVS("x", 64), claripy.BVS("y", 64), claripy.BVS("z", 64)
        u0, u1 = claripy.BVS("u0", 64), claripy.BVS("u1", 64)
        sp = claripy.BVS("precon_sp", 64)
        s0.partial_symbolic_constraint_solver.add(x == 5, y == 7, sp == SP)
        s1.partial_symbolic_constraint_solver.add(z == 7, sp == SP)

        stores = (
            (0x00, claripy.BVV(1, 64), claripy.BVV(2, 64)),
            (0x10, x, claripy.BVV(5, 64)),
            (0x20, y, z),
            (0x30, u0, u1),
            (0x40, sp + 8, sp + 8),
            (0x50, claripy.BVV(9, 64), claripy.BVV(9, 64)),
            (0x60, x, claripy.BVV(6, 64)),
        )
        for off, v0, v1 in stores:
            s0.memory.store(ADDR + off, v0)
            s1.memory.store(ADDR + off, v1)
        s0.regs.rax, s1.regs.rax = 1, 2
        s0.regs.rbx, s1.regs.rbx = x, 5

        assert _merge(s0, s1) is True
        assert _merge(s0, s1, "registers") is True
        return proj, s0, s1, sp

    def _check(self, symbolizer):
        proj, s0, s1, sp = self._merged(symbolizer)
        load = lambda s, off: s.memory.load(ADDR + off, 8)

        assert _is_top(load(s0, 0x00))
        assert load(s0, 0x10).concrete_value == 5
        assert load(s0, 0x20).concrete_value == 7
        # the merge concretizes the single-valued objects of both sides in place
        assert load(s1, 0x20).concrete_value == 7
        assert _is_top(load(s0, 0x30))
        assert load(s1, 0x30).op == "BVS"
        assert load(s0, 0x40) is sp + 8
        assert load(s0, 0x50).concrete_value == 9
        assert _is_top(load(s0, 0x60))
        assert _is_top(s0.regs.rax)
        assert s0.regs.rbx.concrete_value == 5

        page = s0.memory._pages[ADDR >> 12]
        assert type(page) is s0.memory.PAGE_TYPE
        assert sorted(page.stored_offset) == sorted(o + i for o in range(0, 0x70, 0x10) for i in range(8))
        assert not page.content[0x10].object.symbolic

        # the merge only covers the bytes on which the sides differ
        rax = proj.arch.registers["rax"][0]
        assert vm_context(proj).to_symbolize == {
            "blk": {"mem": [(ADDR, 0x07, 1), (ADDR, 0x30, 8), (ADDR, 0x67, 1)], "reg": [(0, rax, 8)]}
        }
        # the TOP values of constant propagation share one name
        assert len(vm_context(proj).merger_top_dict_debug) == (4 if symbolizer else 1)

    def test_symbolizer_merge(self):
        self._check(True)

    def test_constant_propagation_merge(self):
        self._check(False)

    def test_changed_pages_with_pre_merge_states(self):
        proj = _project()
        s0, s1 = _vm_state(proj), _vm_state(proj)
        x, y = claripy.BVS("x", 64), claripy.BVS("y", 64)
        s0.partial_symbolic_constraint_solver.add(x == 5)
        s1.partial_symbolic_constraint_solver.add(y == 5)
        s0.memory.store(ADDR, x)
        s1.memory.store(ADDR, y)
        assert s0.memory.changed_pages(s1.memory).get(ADDR >> 12) == set(range(8))
        assert not s0.memory.changed_pages(s1.memory, [s0, s1]).get(ADDR >> 12)


class TestSymbolicAddresses(unittest.TestCase):
    """A fastpath state with a replacement solver resolves the symbolic addresses that have one value."""

    def test_round_trip(self):
        proj = _project()
        state = _vm_state(proj)
        a, b = claripy.BVS("a", 64), claripy.BVS("b", 64)
        state.solver._solver.add_replacement(a, claripy.BVV(ADDR, 64))
        state.partial_symbolic_constraint_solver.add(a == ADDR)

        state.memory.store(a, claripy.BVV(0x1122334455667788, 64))
        assert state.memory.load(ADDR, 8).concrete_value == 0x1122334455667788
        assert state.memory.load(a, 8).concrete_value == 0x1122334455667788

        # an address without a single value is not written, and its read is unconstrained
        state.memory.store(b, claripy.BVV(1, 64))
        assert state.memory.load(b, 8).symbolic


class TestStockMemory(unittest.TestCase):
    """The stock memory classes merge with If expressions, even with the globals of VM deobfuscation."""

    def _states(self, memory_cls):
        proj = _project()
        states = []
        for _ in range(2):
            state = proj.factory.blank_state(
                addr=0x1000, plugins={"memory": memory_cls(memory_id="mem")}, add_options={"REPLACEMENT_SOLVER"}
            )
            _add_solver(state)
            state.globals["is_symbolizer"] = True
            state.globals["is_constant_propagation"] = False
            states.append(state)
        return states

    def _check(self, memory_cls):
        s0, s1 = self._states(memory_cls)
        x = claripy.BVS("x", 64)
        s0.partial_symbolic_constraint_solver.add(x == 5)
        s0.memory.store(ADDR, x)
        s1.memory.store(ADDR, claripy.BVV(6, 64))
        assert _merge(s0, s1) is True
        merged = s0.memory.load(ADDR, 8)
        assert merged.op == "If"
        assert sorted(name[:2] for name in merged.variables) == ["me", "me", "x_"]

    def test_default_list_pages_memory(self):
        self._check(DefaultListPagesMemory)

    def test_default_memory(self):
        self._check(DefaultMemory)

    def test_flags_without_a_merge_kind(self):
        s0, s1 = self._states(DefaultListPagesMemory)
        s0.globals["is_symbolizer"] = False
        s0.memory.store(ADDR, claripy.BVV(5, 64))
        s1.memory.store(ADDR, claripy.BVV(6, 64))
        assert _merge(s0, s1) is True
        assert s0.memory.load(ADDR, 8).op == "If"


if __name__ == "__main__":
    unittest.main()
