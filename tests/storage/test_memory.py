#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

import time
import unittest

from archinfo import ArchAMD64

from angr import SIM_PROCEDURES, SimState, claripy
from angr import options as o
from angr.claripy.annotation import UninitializedAnnotation
from angr.errors import SimMemoryError
from angr.state_plugins import SimLightRegisters, SimSystemPosix
from angr.storage.file import SimFile
from angr.storage.memory_mixins import (
    AddressConcretizationMixin,
    DataNormalizationMixin,
    LabeledMemory,
    ListPagesMixin,
    MultiValuedMemory,
    MVListPagesMixin,
    PagedMemoryMixin,
    SizeNormalizationMixin,
    UltraPagesMixin,
)
from angr.storage.memory_mixins.paged_memory.pages.multi_values import MultiValues
from angr.storage.memory_mixins.paged_memory.pages.symbolic_bitmap import SymbolicBitmap
from tests.common import minimal_project


class UltraPageMemory(
    DataNormalizationMixin,
    SizeNormalizationMixin,
    AddressConcretizationMixin,
    UltraPagesMixin,
    PagedMemoryMixin,
):
    pass


class ListPageMemory(
    DataNormalizationMixin,
    SizeNormalizationMixin,
    AddressConcretizationMixin,
    ListPagesMixin,
    PagedMemoryMixin,
):
    pass


class MVPageMemory(
    SizeNormalizationMixin,
    AddressConcretizationMixin,
    MVListPagesMixin,
    PagedMemoryMixin,
):
    pass


class TestMemory(unittest.TestCase):
    def test_store_large_symbolic_concat(self):
        # a 4096-arg Concat across page boundary must decompose without recreating args per byte
        s = SimState(project=minimal_project("AMD64"), mode="symbolic")
        chunks = [claripy.BVS(f"b{i}", 8) for i in range(0x1000)]
        start = time.time()
        s.memory.store(0x800, claripy.Concat(*chunks))
        elapsed = time.time() - start
        assert elapsed < 0.5, f"A simple memory store takes too long: {elapsed} seconds"

        assert s.memory.load(0x800, 4) is claripy.Concat(*chunks[:4])
        assert s.memory.load(0x800 + 0xFFC, 4) is claripy.Concat(*chunks[0xFFC:])
        assert s.memory.load(0x800 + 0x7FE, 4) is claripy.Concat(*chunks[0x7FE:0x802])

    def test_store_concat_split_inside_operand(self):
        # The page boundary falls inside a single operand, not between Concat arguments.
        state = minimal_project("AMD64").factory.blank_state()
        payload = bytes(range(251)) * 37
        tag = claripy.BVS("tag", 16)
        value = claripy.Concat(claripy.BVV(payload), tag)
        for endness in ("Iend_BE", "Iend_LE"):
            with self.subTest(endness=endness):
                state.memory.store(0x1ED0, value, endness=endness)
                result = state.memory.load(0x1ED0, len(payload) + 2, endness=endness)
                assert result[15:0] is tag
                assert result.get_bytes(0, len(payload)).concrete_value == int.from_bytes(payload, "big")

    def test_store_concat_wraps_address_space(self):
        for arch in ("X86", "AMD64"):
            state = minimal_project(arch).factory.blank_state()
            addr = (1 << state.arch.bits) - 2
            tag = claripy.BVS("tag", 32)
            value = claripy.Concat(tag, claripy.BVV(b"abc"))
            for endness in ("Iend_BE", "Iend_LE"):
                with self.subTest(arch=arch, endness=endness):
                    state.memory.store(addr, value, endness=endness)
                    result = state.memory.load(addr, 7, endness=endness)
                    assert state.solver.is_true(result == value)

    def test_store_concat_label_offsets(self):
        state = minimal_project("AMD64").factory.blank_state()
        memory = LabeledMemory(memory_id="mem")
        memory.set_state(state)
        value = claripy.Concat(claripy.BVS("first", 32), claripy.BVS("second", 32))
        label = {"id": 1}
        memory.store(0x1FFE, value, size=8, label=label)
        result, labels = memory.load_with_labels(0x1FFE, 8)
        assert result is value
        assert labels == ((0, 0, 8, label),)
        _, labels = memory.load_with_labels(0x2001, 4)
        assert labels == ((0, 3, 4, label),)

    def test_partial_store_split_inside_symbolic_field(self):
        state = minimal_project("AMD64").factory.blank_state()
        tag = claripy.BVS("tag", 12)
        header = claripy.Concat(claripy.BVV(0xA, 4), tag)
        payload = claripy.BVV(b"xyz" * 200)
        for order, value in (
            ("Iend_BE", claripy.Concat(header, payload)),
            ("Iend_LE", claripy.Concat(payload, header)),
        ):
            with self.subTest(order=order):
                state.memory.store(0x1FFF, b".......")
                state.memory.store(0x1FFF, value, size=5, endness=order)
                result = state.memory.load(0x1FFF, 2, endness=order)
                assert state.solver.eval_one(result, extra_constraints=[tag == 0x123]) == 0xA123
                assert state.memory.load(0x2001, 3, endness=order).concrete_value == int.from_bytes(b"xyz", "big")
                assert state.memory.load(0x2004, 2).concrete_value == 0x2E2E

    def test_copy(self):
        s = SimState(project=minimal_project("AMD64"), mode="symbolic")
        s.memory.store(0x100, b"ABCDEFGHIJKLMNOP")
        s.memory.store(0x200, b"XXXXXXXXXXXXXXXX")
        x = claripy.BVS("size", s.arch.bits)
        s.add_constraints(claripy.ULT(x, 10))
        s.memory.copy_contents(0x200, 0x100, x)

        assert sorted(s.solver.eval_upto(x, 100)) == list(range(10))
        result = s.memory.load(0x200, 5)
        assert sorted(s.solver.eval_upto(result, 100, cast_to=bytes)) == [
            b"ABCDE",
            b"ABCDX",
            b"ABCXX",
            b"ABXXX",
            b"AXXXX",
            b"XXXXX",
        ]
        assert sorted(s.solver.eval_upto(result, 100, cast_to=bytes, extra_constraints=[x == 3])) == [b"ABCXX"]

        s = SimState(project=minimal_project("AMD64"), mode="symbolic")
        s.register_plugin(
            "posix", SimSystemPosix(stdin=SimFile(name="stdin", content=b"ABCDEFGHIJKLMNOP", has_end=True))
        )
        s.memory.store(0x200, b"XXXXXXXXXXXXXXXX")
        x = claripy.BVS("size", s.arch.bits)
        s.add_constraints(claripy.ULT(x, 10))

        s.posix.get_fd(0).read(0x200, x)
        assert sorted(s.solver.eval_upto(x, 100)) == list(range(10))
        result = s.memory.load(0x200, 5)
        assert sorted(s.solver.eval_upto(result, 100, cast_to=bytes)) == [
            b"ABCDE",
            b"ABCDX",
            b"ABCXX",
            b"ABXXX",
            b"AXXXX",
            b"XXXXX",
        ]
        assert sorted(s.solver.eval_upto(result, 100, cast_to=bytes, extra_constraints=[x == 3])) == [b"ABCXX"]

        s = SimState(project=minimal_project("AMD64"), mode="symbolic")
        s.register_plugin("posix", SimSystemPosix(stdin=SimFile(name="stdin", content=b"ABCDEFGHIJKLMNOP")))
        s.memory.store(0x200, b"XXXXXXXXXXXXXXXX")
        x = claripy.BVS("size", s.arch.bits)
        s.add_constraints(claripy.ULT(x, 10))

        read_proc = SIM_PROCEDURES["posix"]["read"]()
        ret_x = read_proc.execute(s, arguments=(0, 0x200, x)).ret_expr
        assert sorted(s.solver.eval_upto(x, 100)) == list(range(10))
        result = s.memory.load(0x200, 5)
        assert sorted(s.solver.eval_upto(result, 100, cast_to=bytes)) == [
            b"ABCDE",
            b"ABCDX",
            b"ABCXX",
            b"ABXXX",
            b"AXXXX",
            b"XXXXX",
        ]
        assert sorted(s.solver.eval_upto(result, 100, cast_to=bytes, extra_constraints=[x == 3])) == [b"ABCXX"]

        assert sorted(s.solver.eval_upto(ret_x, 100)) == list(range(10))
        assert sorted(s.solver.eval_upto(result, 100, cast_to=bytes, extra_constraints=[ret_x == 3])) == [b"ABCXX"]

    @staticmethod
    def _concrete_memory_tests(s):
        # Store a 4-byte variable to memory directly...
        s.memory.store(100, claripy.BVV(0x1337, 32))
        # ... then load it

        expr = s.memory.load(100, 4)
        assert expr is claripy.BVV(0x1337, 32)
        expr = s.memory.load(100, 2)
        assert expr.clear_annotations() is claripy.BVV(0, 16)
        expr = s.memory.load(102, 2)
        assert expr.clear_annotations() is claripy.BVV(0x1337, 16)

        # partially symbolic
        expr = s.memory.load(102, 4)
        assert expr.length == 32
        assert s.solver.min(expr) == 0x13370000
        assert s.solver.max(expr) == 0x1337FFFF

        # partial overwrite
        s.memory.store(101, claripy.BVV(0x1415, 16))
        expr = s.memory.load(101, 3)
        assert expr.clear_annotations() is claripy.BVV(0x141537, 24)
        expr = s.memory.load(100, 2)
        assert s.solver.min(expr) == 0x14
        expr = s.memory.load(102, 2)
        assert expr.clear_annotations() is claripy.BVV(0x1537, 16)
        expr = s.memory.load(102, 2, endness="Iend_LE")
        assert expr.clear_annotations() is claripy.BVV(0x3715, 16)

        s.memory.store(0x100, claripy.BVV(b"AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH"), endness="Iend_LE")
        expr = s.memory.load(0x104, 13)
        assert expr is claripy.BVV(b"GGGGFFFFEEEED")

        # branching
        s2 = s.copy()
        s2a = s2.copy()
        s2b = s2.copy()

        s2a.memory.store(0x100, claripy.BVV(b"A"))
        s2b.memory.store(0x100, claripy.BVV(b"B"))
        assert s2b.memory.load(0x100, 1) is claripy.BVV(b"B")
        assert s2a.memory.load(0x100, 1) is claripy.BVV(b"A")

    ## pylint: disable=R0904
    def test_memory(self):
        initial_memory = {0: b"A", 1: b"A", 2: b"A", 3: b"A", 10: b"B"}
        s = SimState(
            project=minimal_project("AMD64"),
            dict_memory_backer=initial_memory,
            add_options={o.REVERSE_MEMORY_NAME_MAP, o.REVERSE_MEMORY_HASH_MAP},
        )

        self._concrete_memory_tests(s)
        # concrete address and partially symbolic result
        expr = s.memory.load(2, 4)
        expr = s.memory.load(2, 4)
        expr = s.memory.load(2, 4)
        expr = s.memory.load(2, 4)
        assert s.solver.symbolic(expr)
        assert not s.solver.unique(expr)
        assert s.solver.eval(expr) >= 0x41410000
        assert s.solver.eval(expr) <= 0x41420000
        assert s.solver.min_int(expr) == 0x41410000
        assert s.solver.max_int(expr) == 0x4141FFFF

        # concrete address and concrete result
        expr = s.memory.load(0, 4)  # Returns: a z3 BVS representing 0x41414141
        assert not s.solver.symbolic(expr)
        assert s.solver.eval(expr) == 0x41414141

        c = claripy.BVS("condition", 8)
        expr = s.memory.load(10, 1, condition=c == 1, fallback=claripy.BVV(b"X"))
        assert s.solver.eval_upto(expr, 10, cast_to=bytes, extra_constraints=[c == 1]) == [b"B"]
        assert s.solver.eval_upto(expr, 10, cast_to=bytes, extra_constraints=[c != 1]) == [b"X"]

        x = claripy.BVS("ref_test", 16, explicit_name=True)
        s.memory.store(0x1000, x)
        s.memory.store(0x2000, x)
        assert set(s.memory.addrs_for_name("ref_test")) == {0x1000, 0x1001, 0x2000, 0x2001}
        assert set(s.memory.addrs_for_hash(x.hash())) == {0x1000, 0x1001, 0x2000, 0x2001}

        s2 = s.copy()
        y = claripy.BVS("ref_test2", 16, explicit_name=True)
        s2.memory.store(0x2000, y)
        assert s2.memory.load(0x2000, 2) is y
        assert s.memory.load(0x2000, 2) is x
        assert set(s.memory.addrs_for_name("ref_test")) == {0x1000, 0x1001, 0x2000, 0x2001}
        assert set(s.memory.addrs_for_hash(x.hash())) == {0x1000, 0x1001, 0x2000, 0x2001}
        assert set(s2.memory.addrs_for_name("ref_test")) == {0x1000, 0x1001}
        assert set(s2.memory.addrs_for_hash(x.hash())) == {0x1000, 0x1001}
        assert set(s2.memory.addrs_for_name("ref_test2")) == {0x2000, 0x2001}
        assert set(s2.memory.addrs_for_hash(y.hash())) == {0x2000, 0x2001}

        s.memory.store(0x3000, claripy.BVS("replace_old", 32, explicit_name=True))
        s.memory.store(0x3001, claripy.BVV(b"AB"))
        assert set(s.memory.addrs_for_name("replace_old")) == {0x3000, 0x3003}
        assert s.solver.eval_upto(s.memory.load(0x3001, 2), 10, cast_to=bytes) == [b"AB"]

        # n = claripy.BVS('replace_new', 32, explicit_name=True)
        # c = claripy.BVS('replace_cool', 32, explicit_name=True)

        # mo = s.memory.memory_objects_for_name('replace_old')
        # assert len(mo) == 1
        # s.memory.replace_memory_object(next(iter(mo)), n)
        # assert set(s.memory.addrs_for_name('replace_old')) == set()
        # assert set(s.memory.addrs_for_name('replace_new')) == {0x3000, 0x3003}
        # assert s.solver.eval_upto(s.memory.load(0x3001, 2), 10, cast_to=bytes) == [b"AB"]

        # s.memory.store(0x4000, claripy.If(n == 0, n+10, n+20))

        # assert set(s.memory.addrs_for_name('replace_new')) == {0x3000, 0x3003, 0x4000, 0x4001, 0x4002, 0x4003}
        # s.memory.replace_all(n, c)
        # assert set(s.memory.addrs_for_name('replace_old')) == set()
        # assert set(s.memory.addrs_for_name('replace_new')) == set()
        # assert set(s.memory.addrs_for_name('replace_cool')) == {0x3000, 0x3003, 0x4000, 0x4001, 0x4002, 0x4003}
        # assert s.solver.eval_upto(s.memory.load(0x3001, 2), 10, cast_to=bytes) == [b"AB"]

        # z = claripy.BVV(0, 32)
        # s.memory.replace_all(c, z)
        # assert set(s.memory.addrs_for_name('replace_old')) == set()
        # assert set(s.memory.addrs_for_name('replace_new')) == set()
        # assert set(s.memory.addrs_for_name('replace_cool')) == set()
        # assert s.solver.eval_upto(s.memory.load(0x3001, 2), 10, cast_to=bytes) == [b"AB"]
        # assert s.solver.eval_upto(s.memory.load(0x3000, 4), 10) == [0x00414200]
        # assert s.solver.eval_upto(s.memory.load(0x4000, 4), 10) == [0x0000000a]

        # symbolic length
        x = claripy.BVV(0x11223344, 32)
        y = claripy.BVV(0xAABBCCDD, 32)
        n = claripy.BVS("size", 32)
        s.add_constraints(n <= 4)
        s.memory.store(0x5000, x)
        s.memory.store(0x5000, y, size=n)
        assert set(s.solver.eval_upto(s.memory.load(0x5000, 4), 10)) == {
            0x11223344,
            0xAA223344,
            0xAABB3344,
            0xAABBCC44,
            0xAABBCCDD,
        }

        s1 = s.copy()
        s1.add_constraints(n == 1)
        assert set(s1.solver.eval_upto(s1.memory.load(0x5000, 4), 10)) == {0xAA223344}

        s4 = s.copy()
        s4.add_constraints(n == 4)
        assert set(s4.solver.eval_upto(s4.memory.load(0x5000, 4), 10)) == {0xAABBCCDD}

        # condition without fallback
        x = claripy.BVV(0x11223344, 32)
        y = claripy.BVV(0xAABBCCDD, 32)
        c = claripy.BVS("condition", 32)
        s.memory.store(0x6000, x)
        s.memory.store(0x6000, y, condition=c == 1)
        assert set(s.solver.eval_upto(s.memory.load(0x6000, 4), 10)) == {0x11223344, 0xAABBCCDD}

        s0 = s.copy()
        s0.add_constraints(c == 0)
        assert set(s0.solver.eval_upto(s0.memory.load(0x6000, 4), 10)) == {0x11223344}

        s1 = s.copy()
        s1.add_constraints(c == 1)
        assert set(s1.solver.eval_upto(s1.memory.load(0x6000, 4), 10)) == {0xAABBCCDD}

        # condition with symbolic size
        x = claripy.BVV(0x11223344, 32)
        y = claripy.BVV(0xAABBCCDD, 32)
        c = claripy.BVS("condition", 32)
        n = claripy.BVS("size", 32)
        s.add_constraints(n <= 4)
        s.memory.store(0x8000, x)
        s.memory.store(0x8000, y, condition=c == 1, size=n)

        s0 = s.copy()
        s0.add_constraints(c == 0)
        assert set(s0.solver.eval_upto(s0.memory.load(0x8000, 4), 10)) == {0x11223344}

        s1 = s.copy()
        s1.add_constraints(c == 1)
        assert set(s1.solver.eval_upto(s1.memory.load(0x8000, 4), 10)) == {
            0x11223344,
            0xAA223344,
            0xAABB3344,
            0xAABBCC44,
            0xAABBCCDD,
        }

    def test_abstract_memory(self):
        initial_memory = {0: b"A", 1: b"B", 2: b"C", 3: b"D"}

        s = SimState(
            mode="static",
            project=minimal_project("AMD64"),
            dict_memory_backer=initial_memory,
            add_options={o.ABSTRACT_SOLVER, o.ABSTRACT_MEMORY},
        )

        def to_vs(region, offset):
            return claripy.VS(s.arch.bits, region, 0, offset)

        # Load a single-byte constant from global region
        expr = s.memory.load(to_vs("global", 2), 1)
        assert s.solver.eval(expr) == 0x43
        assert s.solver.max_int(expr) == 0x43
        assert s.solver.min_int(expr) == 0x43

        # Store a single-byte constant to global region
        s.memory.store(to_vs("global", 1), claripy.BVV(b"D"), 1)
        expr = s.memory.load(to_vs("global", 1), 1)
        assert s.solver.eval(expr) == 0x44

        # Store a single-byte StridedInterval to global region
        si_0 = s.solver.BVS("unnamed", 8, 10, 20, 2)
        s.memory.store(to_vs("global", 4), si_0)

        # Load the single-byte StridedInterval from global region
        expr = s.memory.load(to_vs("global", 4), 1)
        assert s.solver.min_int(expr) == 10
        assert s.solver.max_int(expr) == 20
        assert s.solver.eval_upto(expr, 100) == [10, 12, 14, 16, 18, 20]

        # Store a two-byte StridedInterval object to global region
        si_1 = s.solver.BVS("unnamed", 16, 10, 20, 2)
        s.memory.store(to_vs("global", 5), si_1)

        # Load the two-byte StridedInterval object from global region
        expr = s.memory.load(to_vs("global", 5), 2)
        assert claripy.vsa.identical(expr, si_1)

        # Store a four-byte StridedInterval object to global region
        si_2 = s.solver.BVS("unnamed", 32, 8000, 9000, 2)
        s.memory.store(to_vs("global", 7), si_2)

        # Load the four-byte StridedInterval object from global region
        expr = s.memory.load(to_vs("global", 7), 4)
        assert claripy.vsa.identical(expr, s.solver.BVS("unnamed", 32, 8000, 9000, 2))

        # Test default values
        s.options.remove(o.SYMBOLIC_INITIAL_VALUES)
        expr = s.memory.load(to_vs("global", 100), 4)
        assert expr.identical(claripy.BVV(0, 32))

        # Test default values (symbolic)
        s.options.add(o.SYMBOLIC_INITIAL_VALUES)
        expr = s.memory.load(to_vs("global", 104), 4)
        assert expr.identical(claripy.BVS("unnamed", 32))

        #
        # Merging
        #

        # Merging two one-byte values
        s.memory.store(to_vs("function_merge", 0), claripy.BVV(0x10, 8))
        a = s.copy()
        a.memory.store(to_vs("function_merge", 0), claripy.BVV(0x20, 8))

        b = s.merge(a)[0]
        expr = b.memory.load(to_vs("function_merge", 0), 1)
        assert claripy.vsa.identical(expr, s.solver.BVS("unnamed", 8, 0x10, 0x20, 0x10))

        #  |  MO(value_0)  |
        #  |  MO(value_1)  |
        # 0x20          0x24
        # Merge one byte in value_0/1 means merging the entire MemoryObject
        a = s.copy()
        a.memory.store(
            to_vs("function_merge", 0x20), claripy.SI(bits=32, stride=0, lower_bound=0x100000, upper_bound=0x100000)
        )
        b = s.copy()
        b.memory.store(
            to_vs("function_merge", 0x20), claripy.SI(bits=32, stride=0, lower_bound=0x100001, upper_bound=0x100001)
        )
        c = a.merge(b)[0]
        expr = c.memory.load(to_vs("function_merge", 0x20), 4)
        assert claripy.vsa.identical(expr, claripy.SI(bits=32, stride=1, lower_bound=0x100000, upper_bound=0x100001))
        c_page = c.memory._regions["function_merge"]._pages[0]
        object_set = {
            c_page._get_object(0x20, 0),
            c_page._get_object(0x21, 0),
            c_page._get_object(0x22, 0),
            c_page._get_object(0x23, 0),
        }
        assert len(object_set) == 1

        a = s.copy()
        a.memory.store(
            to_vs("function_merge", 0x20),
            claripy.SI(bits=32, stride=0x100000, lower_bound=0x100000, upper_bound=0x200000),
        )
        b = s.copy()
        b.memory.store(
            to_vs("function_merge", 0x20), claripy.SI(bits=32, stride=0, lower_bound=0x300000, upper_bound=0x300000)
        )
        c = a.merge(b)[0]
        expr = c.memory.load(to_vs("function_merge", 0x20), 4)
        assert claripy.vsa.identical(
            expr, claripy.SI(bits=32, stride=0x100000, lower_bound=0x100000, upper_bound=0x300000)
        )
        object_set = {
            c_page._get_object(0x20, 0),
            c_page._get_object(0x21, 0),
            c_page._get_object(0x22, 0),
            c_page._get_object(0x23, 0),
        }
        assert len(object_set) == 1

        #
        # Widening
        #

        a = claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=2)
        b = claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=3)
        a = a.reversed
        b = b.reversed
        # widened = a.widen(b)
        # TODO: Added a proper test case
        # print widened.reversed

        # We are done!
        # Restore the old claripy standalone object
        # claripy.set_claripy(old_claripy_standalone)

    def test_abstract_memory_find(self):
        initial_memory = {1: b"A", 2: b"B", 3: b"\x00"}

        s = SimState(
            mode="static",
            project=minimal_project("AMD64"),
            dict_memory_backer=initial_memory,
            add_options={o.ABSTRACT_SOLVER, o.ABSTRACT_MEMORY},
        )

        s.memory.store(4, claripy.BVS("unnamed", 64))

        test_cases = [
            (1, claripy.BVV(b"A"), claripy.BVV(1, 64)),
            (1, claripy.BVV(b"B"), claripy.BVV(2, 64)),
            (1, claripy.BVV(b"\0"), claripy.BVV(3, 64)),
            (4, claripy.BVV("\0"), claripy.SI(bits=64, stride=1, lower_bound=4, upper_bound=11)),
        ]

        for offset, what, expected in test_cases:
            r, _, _ = s.memory.find(claripy.VS(s.arch.bits, "global", 0, offset), what, 8)
            r_annotation = r.get_annotation(claripy.annotation.RegionAnnotation)
            assert r_annotation.region_id == "global"
            assert claripy.vsa.identical(r.clear_annotation_type(claripy.annotation.RegionAnnotation), expected)

    def test_registers(self):
        s = SimState(project=minimal_project("AMD64"))
        expr = s.registers.load("rax")
        assert s.solver.symbolic(expr)

        s.registers.store("rax", 0x31)
        expr = s.registers.load("rax")
        assert not s.solver.symbolic(expr)
        assert s.solver.eval(expr) == 0x00000031

    def test_fullpage_write(self):
        s = SimState(project=minimal_project("AMD64"))
        a = claripy.BVV(b"A" * 0x2000)
        s.memory.store(0, a)
        # assert len(s.memory.mem._pages) == 2
        # assert len(s.memory.mem._pages[0].keys()) == 0
        # assert len(s.memory.mem._pages[1].keys()) == 0
        assert s.memory.load(0, 0x2000) is a
        assert a.variables != s.memory.load(0x2000, 1).variables

        s = SimState(project=minimal_project("AMD64"))
        a = claripy.BVV(b"A" * 2)
        s.memory.store(0x1000, a)
        s.memory.store(0x2000, a)
        assert a.variables == s.memory.load(0x2000, 1).variables
        assert a.variables == s.memory.load(0x2001, 1).variables
        assert a.variables != s.memory.load(0x2002, 1).variables

        s = SimState(project=minimal_project("AMD64"))
        x = claripy.BVV(b"X")
        a = claripy.BVV(b"A" * 0x1000)
        s.memory.store(1, x)
        s2 = s.copy()
        s2.memory.store(0, a)
        assert len(s.memory.changed_bytes(s2.memory)) == 0x1000

        s = SimState(project=minimal_project("AMD64"))
        s.memory._maximum_symbolic_size = 0x2000000
        a = claripy.BVS("A", 0x1000000 * 8)
        s.memory.store(0, a)
        b = s.memory.load(0, 0x1000000)
        assert b is a

    def test_symbolic_write(self):
        s = SimState(project=minimal_project("AMD64"), add_options={o.SYMBOLIC_WRITE_ADDRESSES})
        x = claripy.BVS("x", 64)
        y = claripy.BVS("y", 64)
        a = claripy.BVV(b"A" * 0x10)
        b = claripy.BVV(b"B")
        c = claripy.BVV(b"C")
        d = claripy.BVV(b"D")

        s.memory.store(0x10, a)
        s.add_constraints(x >= 0x10, x < 0x20)
        s.memory.store(x, b)

        for i in range(0x10, 0x20):
            assert len(s.solver.eval_upto(s.memory.load(i, 1), 10)) == 2

        s.memory.store(x, c)
        for i in range(0x10, 0x20):
            assert len(s.solver.eval_upto(s.memory.load(i, 1), 10)) == 2

        s2 = s.copy()
        s2.add_constraints(y >= 0x10, y < 0x20)
        s2.memory.store(y, d)
        for i in range(0x10, 0x20):
            assert len(s2.solver.eval_upto(s2.memory.load(i, 1), 10)) == 3

    def test_concrete_memset(self):
        def _individual_test(state, base, val, size):
            # time it
            start = time.time()
            memset = SIM_PROCEDURES["libc"]["memset"]().execute(state, arguments=[base, claripy.BVV(val, 8), size])
            elapsed = time.time() - start

            # should be done within 1 second
            assert elapsed <= 5
            # the result should be good
            byt_0 = memset.state.memory.load(base, 1)
            assert s.solver.eval_upto(byt_0, 10) == [val]
            byt_1 = memset.state.memory.load(base + 1, 1)
            assert s.solver.eval_upto(byt_1, 10) == [val]
            byt_2 = memset.state.memory.load(base + size - 1, 1)
            assert s.solver.eval_upto(byt_2, 10) == [val]

        BASE = 0x800000
        SIZE = 0x200000

        # Writes many zeros
        VAL = 0
        s = SimState(project=minimal_project("AMD64"))
        _individual_test(s, BASE, VAL, SIZE)

        # Writes many ones
        VAL = 1
        s = SimState(project=minimal_project("AMD64"))
        _individual_test(s, BASE, VAL, SIZE)

    def test_false_condition(self):
        s = SimState(project=minimal_project("AMD64"))

        asdf = claripy.BVV(b"asdf")
        fdsa = claripy.BVV(b"fdsa")
        s.memory.store(0x1000, asdf)
        s.memory.store(0x1000, fdsa, condition=claripy.false())
        s.memory.store(0, fdsa, condition=claripy.false())

        assert s.memory.load(0x1000, 4) is asdf
        assert 0 not in s.memory._pages

    def test_fast_memory(self):
        s = SimState(project=minimal_project("AMD64"), add_options={o.FAST_REGISTERS, o.FAST_MEMORY})

        s.regs.rax = 0x4142434445464748
        s.regs.rbx = 0x5555555544444444
        assert (s.regs.rax == 0x4142434445464748).is_true()
        assert (s.regs.rbx == 0x5555555544444444).is_true()

        self._concrete_memory_tests(s)

    def test_fast_memory_condition(self):
        # conditions are Bools; singlevalued must be defined on every AST sort, not just BV
        s = SimState(project=minimal_project("AMD64"), add_options={o.FAST_REGISTERS, o.FAST_MEMORY})

        s.registers.store("rax", claripy.BVV(0x4142434445464748, 64))
        s.registers.store("rax", claripy.BVV(0x1111111122222222, 64), condition=claripy.false())
        assert s.solver.eval_upto(s.registers.load("rax", size=8), 2) == [0x4142434445464748]
        s.registers.store("rax", claripy.BVV(0x1111111122222222, 64), condition=claripy.true())
        assert s.solver.eval_upto(s.registers.load("rax", size=8, condition=claripy.true()), 2) == [0x1111111122222222]

        s.memory.store(0x1000, claripy.BVV(b"asdf"), condition=claripy.true())
        s.memory.store(0x1000, claripy.BVV(b"fdsa"), condition=claripy.false())
        assert s.solver.eval_upto(s.memory.load(0x1000, 4, condition=claripy.true()), 2) == [0x61736466]

        with self.assertRaises(SimMemoryError):
            s.registers.store("rax", claripy.BVV(0, 64), condition=claripy.BoolS("cond"))
        with self.assertRaises(SimMemoryError):
            s.memory.load(0x1000, 4, condition=claripy.BoolS("cond"))

    def test_fast_memory_fp_derived_parameters(self):
        s = SimState(project=minimal_project("AMD64"), mode="fastpath")
        s.registers.store(16, claripy.BVV(0x41, 8))
        # concrete FP-derived parameters are single-valued
        addr = claripy.FPV(2.2e-44, claripy.FSORT_FLOAT).to_bv()
        assert s.solver.eval(s.registers.load(addr, 1)) == 0x41

        fp = claripy.FPS("fp", claripy.FSORT_FLOAT)
        fp_bits = fp.to_bv()

        with self.assertRaisesRegex(SimMemoryError, "address not supported"):
            s.registers.load(fp_bits, 1)
        with self.assertRaisesRegex(SimMemoryError, "size not supported"):
            s.registers.load(0, fp_bits)
        with self.assertRaisesRegex(SimMemoryError, "condition not supported"):
            s.registers.load(0, 1, condition=claripy.fpIsNaN(fp))

    def test_light_memory(self):
        s = SimState(project=minimal_project("AMD64"), plugins={"registers": SimLightRegisters()})
        assert type(s.registers) is SimLightRegisters

        assert s.regs.rax.symbolic
        s.regs.rax = 0x4142434445464748
        assert (s.regs.rax == 0x4142434445464748).is_true()

        assert s.regs.rbx.symbolic
        s.regs.rbx = 0x5555555544444444
        assert (s.regs.rbx == 0x5555555544444444).is_true()

        assert s.regs.rcx.symbolic

        s.regs.ah = 0
        assert (s.regs.rax == 0x4142434445460048).is_true()

        s.regs.cl = 0
        assert s.regs.rcx.symbolic

    def test_crosspage_store(self):
        for memcls in [
            UltraPageMemory,
            ListPageMemory,
        ]:
            state = SimState(project=minimal_project("x86"), mode="symbolic", plugins={"memory": memcls()})

            state.regs.sp = 0xBAAAFFFC
            state.memory.store(state.regs.sp, b"\x01\x02\x03\x04" + b"\x05\x06\x07\x08")
            assert state.solver.eval(state.memory.load(state.regs.sp, 8)) == 0x0102030405060708

            state.memory.store(state.regs.sp, b"\x01\x02\x03\x04" + b"\x05\x06\x07\x08", endness="Iend_LE")
            assert state.solver.eval(state.memory.load(state.regs.sp, 8)) == 0x0807060504030201

            symbol = claripy.BVS("symbol", 64)
            state.memory.store(state.regs.sp, symbol)
            assert state.memory.load(state.regs.sp, 8) is symbol

            state.memory.store(state.regs.sp, symbol, endness="Iend_LE")
            assert state.memory.load(state.regs.sp, 8) is symbol.reversed

    def test_mv_crosspage_store(self):
        for memcls in [
            MVPageMemory,
        ]:
            state = SimState(project=minimal_project("x86"), mode="symbolic", plugins={"memory": memcls()})

            mv = MultiValues({0: {claripy.BVV(1337, 32)}, 4: {claripy.BVV(13371337, 8 * 5)}})
            state.memory.store(4096 - 3, mv)

            first_three_bytes = state.memory.load(4096 - 3, size=3)
            assert state.solver.eval_one(first_three_bytes.one_value()) == 1337 >> 8

            next_one_byte = state.memory.load(4096, size=1)
            assert state.solver.eval_one(next_one_byte.one_value()) == 1337 & 0xFF

            first_four_bytes = state.memory.load(4096 - 3, size=4)
            assert state.solver.eval_one(first_four_bytes.one_value()) == 1337

            all_bytes = state.memory.load(4096 - 3, size=9)
            assert state.solver.eval_one(all_bytes.one_value()) == (1337 << 40) | 13371337

            data = {
                0: {claripy.BVS("TOP", 32), claripy.BVV(0x56495254, 32)},
                4: {claripy.BVV(47, 8), claripy.BVV(85, 8)},
                5: {claripy.BVS("TOP", 32), claripy.BVV(0x414C5F53, 32)},
                9: {claripy.BVV(69, 8), claripy.BVV(47, 8)},
                10: {
                    claripy.BVV(0x52564552, 32),
                    claripy.BVV(0x56495254, 32),
                    claripy.BVS("TOP", 32),
                    claripy.BVV(0x63757272, 32),
                },
                14: {claripy.BVV(101, 8), claripy.BVV(47, 8), claripy.BVV(46, 8), claripy.BVV(85, 8)},
                15: {
                    claripy.BVV(0x656E74, 24),
                    claripy.BVV(0x6E7400, 24),
                    claripy.BVV(0x414C5F, 24),
                    claripy.BVS("TOP", 24),
                },
                18: {claripy.BVV(114, 8), claripy.BVS("TOP", 8), claripy.BVV(83, 8), claripy.BVV(47, 8)},
                19: {
                    claripy.BVV(0x45525645, 32),
                    claripy.BVS("TOP", 32),
                    claripy.BVV(0x2E747278, 32),
                    claripy.BVV(0x795B2564, 32),
                },
                23: {claripy.BVV(46, 8), claripy.BVV(82, 8), claripy.BVV(0, 8), claripy.BVV(93, 8)},
                24: {claripy.BVV(0x74727800, 32), claripy.BVV(0x2E69705B, 32), claripy.BVV(0x2E656E74, 32)},
                28: {
                    claripy.BVV(0x72795B25645D2E69705B25645D2E636F75, 136),
                    claripy.BVV(0x25645D2E636F756E74203D2025643B0A00, 136),
                },
                45: {claripy.BVV(110, 8), claripy.BVV(47, 8)},
                46: {claripy.BVV(0x74203D20, 32), claripy.BVS("TOP", 32)},
                50: {claripy.BVV(37, 8), claripy.BVV(47, 8)},
                51: {
                    claripy.BVS("TOP", 32),
                    claripy.BVV(0x56495254, 32),
                    claripy.BVV(0x63757272, 32),
                    claripy.BVV(0x643B0A00, 32),
                },
                55: {claripy.BVV(101, 8), claripy.BVV(85, 8), claripy.BVV(47, 8)},
                56: {claripy.BVV(0x6E7400, 24), claripy.BVV(0x414C5F, 24), claripy.BVS("TOP", 24)},
                59: {claripy.BVS("TOP", 8)},
                60: {claripy.BVV(0x45525645, 32), claripy.BVS("TOP", 32), claripy.BVV(0x2E747278, 32)},
                64: {claripy.BVV(46, 8), claripy.BVV(82, 8), claripy.BVV(0, 8)},
                65: {claripy.BVV(0x74727800, 32), claripy.BVV(0x2E656E74, 32)},
                69: {claripy.BVV(0x72795B25645D2E69705B25645D2E636F756E74203D2025643B0A00, 216)},
                96: {claripy.BVV(47, 8)},
                97: {claripy.BVS("TOP", 32)},
                101: {claripy.BVV(0x2E74727800, 40)},
            }
            mv = MultiValues(data)
            state.memory.store(0x7FFEFF9C, mv)  # should not crash

    def test_mv_crosspage_store_large_elements(self):
        state = SimState(project=minimal_project("amd64"), mode="symbolic", plugins={"memory": MVPageMemory()})

        data = {
            0: {claripy.BVS("TOP", 4095 * 8)},
            4095: {claripy.BVV(47, 8), claripy.BVV(85, 8)},
            4096: {claripy.BVS("TOP", 4096 * 8)},
        }
        mv = MultiValues(data)
        state.memory.store(0x7FFEE1FF, mv)  # should not crash

    def test_crosspage_read(self):
        state = SimState(project=minimal_project("ARM"))
        state.regs.sp = 0x7FFF0008
        state.stack_push(0x44556677)
        state.stack_push(0x1)
        state.stack_push(0x2)
        state.stack_push(0x3)
        state.stack_push(0x4)
        state.stack_push(0x99887766)
        state.stack_push(0x5)
        state.stack_push(0x105C8)
        state.stack_push(0x11223344)

        r1 = state.memory.load(state.regs.sp, 36)
        assert bytes.fromhex("77665544") in state.solver.eval(r1, cast_to=bytes)

        state.stack_push(0x10564)

        r2 = state.memory.load(state.regs.sp, 40)
        assert bytes.fromhex("77665544") in state.solver.eval(r2, cast_to=bytes)
        # assert s.solver.eval(r, 2) == ( 0xffeeddccbbaa998877665544, )

    def test_address_wrap(self):
        for memcls in [UltraPageMemory, ListPageMemory]:
            state = SimState(project=minimal_project("x86"), mode="symbolic", plugins={"memory": memcls()})
            symbol = claripy.BVS("symbol", 64)

            state.memory.store(0xFFFFFFFF, symbol.get_byte(0))
            state.memory.store(0, b"\0" * 8)
            assert len(state.memory.load(0xFFFFFFFF, 8)) == 64

            state.memory.store(0xFFFFFFFF, b"ABCD")
            assert state.solver.eval(state.memory.load(0, 3)) == 0x424344

            state.memory.store(0xFFFFFFFF, symbol)
            assert state.memory.load(0, 1) is symbol[64 - 8 - 1 : 64 - 16]

    def test_allocate_stack_pages_stops_at_address_zero(self):
        state = SimState(project=minimal_project(ArchAMD64()), stack_end=0x1000)

        # only one page exists below the top of this stack, so two of them do not fit under it
        with self.assertRaises(SimMemoryError):
            state.memory.allocate_stack_pages(0xFFF, 0x2000)
        # in particular the second one is not handed out at the top of the address space
        with self.assertRaises(SimMemoryError):
            state.memory.permissions(0xFFFFFFFFFFFFF000)

        # the one page that does fit is still handed out
        assert len(state.memory.allocate_stack_pages(0xFFF, 0x1000)) == 1
        assert state.memory.permissions(0) is not None

    def test_underconstrained(self):
        state = SimState(project=minimal_project("AMD64"), add_options={o.UNDER_CONSTRAINED_SYMEXEC})

        # test that under-constrained load is constrained
        ptr1 = state.memory.load(0x4141414141414000, size=8, endness="Iend_LE")
        assert state.uc_manager.get_alloc_depth(ptr1) == 0
        assert ptr1.has_annotation_type(UninitializedAnnotation)
        state.memory.load(ptr1, size=1)
        # ptr1 should have been constrained
        assert state.solver.min_int(ptr1) == state.solver.max_int(ptr1)

        # test that under-constrained store is constrained
        ptr2 = state.memory.load(0x4141414141414008, size=8, endness="Iend_LE")
        assert state.uc_manager.get_alloc_depth(ptr2) == 0
        assert ptr2.has_annotation_type(UninitializedAnnotation)
        state.memory.store(ptr2, b"\x41", size=1)
        # ptr2 should have been constrained
        assert state.solver.min_int(ptr2) == state.solver.max_int(ptr2)

        # ptr1 and ptr2 should not point to the same region
        assert state.solver.eval(ptr1) != state.solver.eval(ptr2)

        # uninitialized load and stores w/o uc_alloc_depth should not crash
        ptr3 = claripy.Concat(
            state.memory.load(0x4141414141414010, size=4, endness="Iend_LE"),
            state.memory.load(0x4141414141414014, size=4, endness="Iend_LE"),
        )
        assert ptr3.has_annotation_type(UninitializedAnnotation)
        assert state.uc_manager.get_alloc_depth(ptr3) is None  # because uc_alloc_depth doesn't carry across Concat
        # we don't care what these do, as long as they don't crash
        state.memory.store(ptr3, b"\x41", size=1)
        state.memory.load(ptr3, size=1)

    def test_concrete_load_non_adjacent_pages(self):
        s = SimState(project=minimal_project("AMD64"), mode="symbolic", plugins={"memory": UltraPageMemory()})

        s.memory.store(0x100000, b"\x01" * 4096)
        s.memory.store(0x100000 + 4096, b"\x02" * 4096)
        mv = s.memory.concrete_load(0x100000 + 0xFFA, 400)
        assert len(mv) == 400, "Loading data across non-physically adjacent pages failed for ultra pages."
        assert mv == (b"\x01" * 6) + (b"\x02" * 394)

    def test_hex_dump(self):
        s = SimState(project=minimal_project("AMD64"))
        addr = s.heap.allocate(0x20)
        s.memory.store(addr, claripy.Concat(claripy.BVV("ABCDEFGH"), claripy.BVS("symbolic_part", 24 * s.arch.bits)))
        dump = s.memory.hex_dump(addr, 0x20)
        assert (
            dump == "c0000000: 41424344 45464748 ???????? ???????? ABCDEFGH????????\n"
            "c0000010: ???????? ???????? ???????? ???????? ????????????????\n"
        )

        dump = s.memory.hex_dump(
            addr,
            0x20,
            extra_constraints=(s.memory.load(addr + 0x10, 4) == 0xDEADBEEF,),
            solve=True,
            endianness="Iend_LE",
        )
        assert (
            dump == "c0000000: 44434241 48474645 ???????? ???????? ABCDEFGH????????\n"
            "c0000010: efbeadde ???????? ???????? ???????? ....????????????\n"
        )

    def test_concrete_load(self):
        # concrete_load's bitmap is packed: one bit per byte, least significant bit first
        def is_symbolic(bitmap, i):
            return bool(bitmap[i >> 3] >> (i & 7) & 1)

        def concrete_bytes(data, bitmap):
            return bytes(0 if is_symbolic(bitmap, i) else d for i, d in enumerate(data))

        for memcls in [UltraPageMemory, ListPageMemory]:
            state = SimState(project=minimal_project("AMD64"), mode="symbolic", plugins={"memory": memcls()})
            state.memory.store(0x20000, b"aaaabbbbccccdddd")

            data, bitmap = state.memory.concrete_load(0x20000, 4, with_bitmap=True)
            assert concrete_bytes(data, bitmap) == b"aaaa"
            assert bitmap.tobytes() == b"\x00"

            data, bitmap = state.memory.concrete_load(0x20004, 8, with_bitmap=True)
            assert concrete_bytes(data, bitmap) == b"bbbbcccc"
            assert bitmap.tobytes() == b"\x00"

            state.memory.store(0x20001, claripy.BVS("flag", 8))
            data, bitmap = state.memory.concrete_load(0x20000, 4, with_bitmap=True)
            assert concrete_bytes(data, bitmap) == b"a\x00aa"
            assert bitmap.tobytes() == b"\x02"

            expr = claripy.Concat(
                claripy.BVS("flag_0", 1),
                claripy.BVS("flag_1", 2),
                claripy.BVS("flag_2", 3),
                claripy.BVS("flag_3", 6),
                claripy.BVS("flag_4", 4),
            )
            state.memory.store(0x20001, expr)
            data, bitmap = state.memory.concrete_load(0x20000, 4, with_bitmap=True)
            assert concrete_bytes(data, bitmap) == b"a\x00\x00a"
            assert bitmap.tobytes() == b"\x06"

            expr = claripy.Concat(
                claripy.BVS("flag_0", 1),
                claripy.BVV(1, 2),
                claripy.BVV(3, 3),
                claripy.BVV(6, 6),
                claripy.BVS("flag_4", 4),
            )
            state.memory.store(0x20005, expr)
            data, bitmap = state.memory.concrete_load(0x20004, 4, with_bitmap=True)
            assert concrete_bytes(data, bitmap) == b"b\x00\x00b"
            assert bitmap.tobytes() == b"\x06"

            expr = claripy.Concat(
                claripy.BVV(7, 7),
                claripy.BVS("flag_0", 2),
                claripy.BVV(7, 7),
            )
            state.memory.store(0x20005, expr)
            data, bitmap = state.memory.concrete_load(0x20004, 4, with_bitmap=True)
            assert concrete_bytes(data, bitmap) == b"b\x00\x00b"
            assert bitmap.tobytes() == b"\x06"

            expr = claripy.Concat(
                claripy.BVV(1, 1),
                claripy.BVS("flag_0", 14),
                claripy.BVV(1, 1),
            )
            state.memory.store(0x20005, expr)
            data, bitmap = state.memory.concrete_load(0x20004, 4, with_bitmap=True)
            assert concrete_bytes(data, bitmap) == b"b\x00\x00b"
            assert bitmap.tobytes() == b"\x06"

    def test_multivalued_list_page(self):
        state = SimState(project=minimal_project("AMD64"), mode="symbolic", plugins={"memory": MultiValuedMemory()})

        # strong update
        state.memory.store(0x100, claripy.BVV(0x40, 64))
        state.memory.store(0x100, claripy.BVV(0x80818283, 64))
        a = state.memory.load(0x100, size=8).one_value()
        assert a is not None
        assert a is claripy.BVV(0x80818283, 64)

        # strong update with partial overwrites
        state.memory.store(0x100, claripy.BVV(0x0, 64))
        state.memory.store(0x104, claripy.BVV(0x1337, 32))
        a = state.memory.load(0x100, size=8).one_value()
        assert a is not None
        assert a is claripy.BVV(0x1337, 64)

    def test_conditional_concretization(self):
        class ZeroFillerMemory(UltraPageMemory):
            def _default_value(self, *args, size=None, **kwargs):  # pylint:disable=unused-argument
                return claripy.BVV(0, size)

        state = SimState(project=minimal_project("AMD64"), mode="symbolic", plugins={"memory": ZeroFillerMemory()})
        state.options.add(o.ZERO_FILL_UNCONSTRAINED_MEMORY)

        cond = claripy.BoolS("cond")
        addr = claripy.BVS("addr", 32)

        state.memory.store(addr, 0x12345678, size=4, condition=cond, endness=state.arch.memory_endness)
        val = state.memory.load(addr, size=4, condition=cond, endness=state.arch.memory_endness)
        assert set(state.solver.eval_upto(cond, 2)) == {True, False}
        assert (val == 0x12345678).is_true()


class TestSymbolicBitmap(unittest.TestCase):
    def test_view_is_packed(self):
        bm = SymbolicBitmap(64)
        bm.set_range(1, 3)
        bm.set(9, 1)
        assert bm.view(0, 64).tobytes() == b"\x06\x02" + bytes(6)

    def test_view_of_uniform_map(self):
        assert SymbolicBitmap(64, 0).view(0, 64).tobytes() == bytes(8)
        assert SymbolicBitmap(64, 1).view(0, 64).tobytes() == b"\xff" * 8

    def test_unaligned_view_is_shifted_and_readonly(self):
        bm = SymbolicBitmap(64)
        bm.set_range(5, 8)
        view = bm.view(4, 12)
        assert view.readonly
        # bytes 5..7 of the page are bits 1..3 of a view starting at byte 4
        assert view.tobytes() == b"\x0e"

    def test_aligned_view_aliases_the_map(self):
        bm = SymbolicBitmap(64)
        view = bm.view(0, 64)
        assert not view.readonly

        # writes through the view are visible to the map...
        view[0] = 0x05
        assert [bm.get(i) for i in range(4)] == [1, 0, 1, 0]

        # ...and writes to the map are visible through the view
        bm.set(3, 1)
        assert view[0] == 0x0D

    def test_whole_page_write_keeps_an_aliased_buffer(self):
        # native unicorn holds a pointer into the map of a page it direct-mapped, so a write covering the whole page
        # must fill the backing store in place rather than drop it for the uniform representation
        bm = SymbolicBitmap(64)
        view = bm.view(0, 64)

        bm.set_range(0, 64)
        assert view.tobytes() == b"\xff" * 8
        assert all(bm.get(i) for i in range(64))

        bm.clear_range(0, 64)
        assert view.tobytes() == bytes(8)
        assert not any(bm.get(i) for i in range(64))

    def test_copy_is_not_aliased(self):
        bm = SymbolicBitmap(64)
        view = bm.view(0, 64)
        other = bm.copy()

        other.set_range(0, 64)
        assert view.tobytes() == bytes(8)
        assert not any(bm.get(i) for i in range(64))


if __name__ == "__main__":
    unittest.main()
