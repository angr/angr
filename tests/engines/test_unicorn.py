#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

__package__ = __package__ or "tests.engines"  # pylint:disable=redefined-builtin

import gc
import os
import pickle
import re
import unittest
from unittest import mock

import angr
from angr import claripy
from angr import options as so
from angr.state_plugins import unicorn_engine
from tests.common import bin_location, minimal_project

test_location = os.path.join(bin_location, "tests")


def _remove_addr_from_trace_item(trace_item_str):
    m = re.match(r"(<\S+ \S+) from .*(:[\s\S]+)", trace_item_str)
    if m is None:
        return None
    return m.group(1) + m.group(2)


def _compare_trace(trace, expected):
    assert len(trace) == len(expected)

    for trace_item, expected_str in zip(trace, expected):
        trace_item_str = str(trace_item)
        if trace_item_str.startswith("<SimProcedure"):
            # we do not care if addresses of SimProcedures match, since they are not allocated in a deterministic way
            trace_item_str = _remove_addr_from_trace_item(trace_item_str)
            expected_str = _remove_addr_from_trace_item(expected_str)

        assert trace_item_str == expected_str


class TestUnicorn(unittest.TestCase):
    def test_stops(self):
        p = angr.Project(os.path.join(test_location, "i386", "uc_stop"), auto_load_libs=False)

        # test STOP_NORMAL, STOP_STOPPOINT
        s_normal = p.factory.entry_state(args=["a"], add_options=so.unicorn)
        s_normal.unicorn.max_steps = 100
        pg_normal = p.factory.simulation_manager(s_normal).run()
        p_normal = pg_normal.one_deadended
        _compare_trace(
            p_normal.history.descriptions,
            [
                "<Unicorn (STOP_STOPPOINT after 4 steps) from _start+0x0 in uc_stop (0x8048340): 1 sat>",
                "<SimProcedure __libc_start_main from 0x8100004 (__libc_start_main+0x0 in extern-address space (0x4)): 1 sat>",
                "<Unicorn (STOP_STOPPOINT after 14 steps) from __libc_csu_init+0x0 in uc_stop (0x8048650): 1 sat>",
                "<SimProcedure __libc_start_main from 0x820104c (__libc_start_main.after_init+0x0 in extern-address space (0x104c)): 1 sat>",
                "<Unicorn (STOP_NORMAL after 100 steps) from main+0x0 in uc_stop (0x80485b5): 1 sat>",
                "<Unicorn (STOP_STOPPOINT after 12 steps) from stop_normal+0x19 in uc_stop (0x804846f): 1 sat>",
                "<SimProcedure __libc_start_main from 0x8201050 (__libc_start_main.after_main+0x0 in extern-address space (0x1050)): 1 sat>",
            ],
        )

        s_normal_angr = p.factory.entry_state(args=["a"])
        pg_normal_angr = p.factory.simulation_manager(s_normal_angr).run()
        p_normal_angr = pg_normal_angr.one_deadended
        assert p_normal_angr.history.bbl_addrs.hardcopy == p_normal.history.bbl_addrs.hardcopy

        # test STOP_STOPPOINT on an address that is not a basic block start
        s_stoppoints = p.factory.call_state(
            p.loader.find_symbol("main").rebased_addr, 1, angr.PointerWrapper([]), add_options=so.unicorn
        )

        # this address is right before/after the bb for the stop_normal() function ends
        # we should not stop there, since that code is never hit
        stop_fake = [0x0804847C, 0x08048454]

        # this is an address inside main that is not the beginning of a basic block. we should stop here
        stop_in_bb = 0x08048638
        stop_bb = 0x08048633  # basic block of the above address
        pg_stoppoints = p.factory.simulation_manager(s_stoppoints).run(n=1, extra_stop_points=[*stop_fake, stop_in_bb])
        assert len(pg_stoppoints.active) == 1
        p_stoppoints = pg_stoppoints.one_active
        assert p_stoppoints.addr == stop_bb
        _compare_trace(
            p_stoppoints.history.descriptions,
            ["<Unicorn (STOP_STOPPOINT after 111 steps) from main+0x0 in uc_stop (0x80485b5): 1 sat>"],
        )

        # test STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED
        s_symbolic_read_tracking_disabled = p.factory.entry_state(
            args=["a", "a"],
            add_options=so.unicorn,
            remove_options={so.UNICORN_SYM_REGS_SUPPORT},
        )
        pg_symbolic_read_tracking_disabled = p.factory.simulation_manager(s_symbolic_read_tracking_disabled).run()
        p_symbolic_read_tracking_disabled = pg_symbolic_read_tracking_disabled.one_deadended
        _compare_trace(
            p_symbolic_read_tracking_disabled.history.descriptions,
            [
                "<Unicorn (STOP_STOPPOINT after 4 steps) from _start+0x0 in uc_stop (0x8048340): 1 sat>",
                "<SimProcedure __libc_start_main from 0x8100004 (__libc_start_main+0x0 in extern-address space (0x4)): 1 sat>",
                "<Unicorn (STOP_STOPPOINT after 14 steps) from __libc_csu_init+0x0 in uc_stop (0x8048650): 1 sat>",
                "<SimProcedure __libc_start_main from 0x820104c (__libc_start_main.after_init+0x0 in extern-address space (0x104c)): 1 sat>",
                "<Unicorn (STOP_SYMBOLIC_READ_SYMBOLIC_TRACKING_DISABLED after 7 steps) from main+0x0 in uc_stop (0x80485b5): 1 sat>",
                "<IRSB from stop_symbolic_read_symbolic_tracking_disabled+0xe in uc_stop (0x804848a): 1 sat 3 unsat>",
                "<Unicorn (STOP_STOPPOINT after 3 steps) from stop_symbolic_read_symbolic_tracking_disabled+0x3f in uc_stop (0x80484bb): 1 sat>",
                "<SimProcedure __libc_start_main from 0x8201050 (__libc_start_main.after_main+0x0 in extern-address space (0x1050)): 1 sat>",
            ],
        )

        s_symbolic_read_tracking_disabled_angr = p.factory.entry_state(args=["a", "a"])
        pg_symbolic_read_tracking_disabled_angr = p.factory.simulation_manager(
            s_symbolic_read_tracking_disabled_angr
        ).run()
        p_symbolic_read_tracking_disabled_angr = pg_symbolic_read_tracking_disabled_angr.one_deadended
        assert (
            p_symbolic_read_tracking_disabled_angr.history.bbl_addrs.hardcopy
            == p_symbolic_read_tracking_disabled.history.bbl_addrs.hardcopy
        )

        # test STOP_SEGFAULT
        s_segfault = p.factory.entry_state(
            args=["a", "a", "a", "a", "a", "a", "a"],
            add_options=so.unicorn | {so.STRICT_PAGE_ACCESS, so.ENABLE_NX},
        )
        pg_segfault = p.factory.simulation_manager(s_segfault).run()
        p_segfault = pg_segfault.errored[0].state
        # TODO: fix the permissions segfault to commit if it's a MEM_FETCH
        # this will extend the last simunicorn one more block
        _compare_trace(
            p_segfault.history.descriptions,
            [
                "<Unicorn (STOP_STOPPOINT after 4 steps) from _start+0x0 in uc_stop (0x8048340): 1 sat>",
                "<SimProcedure __libc_start_main from 0x8100004 (__libc_start_main+0x0 in extern-address space (0x4)): 1 sat>",
                "<Unicorn (STOP_STOPPOINT after 14 steps) from __libc_csu_init+0x0 in uc_stop (0x8048650): 1 sat>",
                "<SimProcedure __libc_start_main from 0x820104c (__libc_start_main.after_init+0x0 in extern-address space (0x104c)): 1 sat>",
                "<Unicorn (STOP_SEGFAULT after 7 steps) from main+0x0 in uc_stop (0x80485b5): 1 sat>",
                "<IRSB from stop_segfault+0xb in uc_stop (0x8048508): 1 sat>",
            ],
        )

        s_segfault_angr = p.factory.entry_state(
            args=["a", "a", "a", "a", "a", "a", "a"],
            add_options={so.STRICT_PAGE_ACCESS, so.ENABLE_NX},
        )
        pg_segfault_angr = p.factory.simulation_manager(s_segfault_angr).run()
        p_segfault_angr = pg_segfault_angr.errored[0].state
        assert p_segfault_angr.history.bbl_addrs.hardcopy == p_segfault.history.bbl_addrs.hardcopy
        assert pg_segfault_angr.errored[0].error.addr == pg_segfault.errored[0].error.addr

        # test STOP_SYMBOLIC_BLOCK_EXIT
        s_symbolic_exit = p.factory.entry_state(args=["a"] * 10, add_options=so.unicorn)
        pg_symbolic_exit = p.factory.simulation_manager(s_symbolic_exit).run()
        p_symbolic_exit = pg_symbolic_exit.one_deadended
        _compare_trace(
            p_symbolic_exit.history.descriptions,
            [
                "<Unicorn (STOP_STOPPOINT after 4 steps) from _start+0x0 in uc_stop (0x8048340): 1 sat>",
                "<SimProcedure __libc_start_main from 0x8100004 (__libc_start_main+0x0 in extern-address space (0x4)): 1 sat>",
                "<Unicorn (STOP_STOPPOINT after 14 steps) from __libc_csu_init+0x0 in uc_stop (0x8048650): 1 sat>",
                "<SimProcedure __libc_start_main from 0x820104c (__libc_start_main.after_init+0x0 in extern-address space (0x104c)): 1 sat>",
                "<Unicorn (STOP_SYMBOLIC_BLOCK_EXIT_CONDITION after 7 steps) from main+0x0 in uc_stop (0x80485b5): 1 sat>",
                "<IRSB from stop_symbolic_block_exit+0xe in uc_stop (0x804855d): 2 sat 1 unsat>",
                "<Unicorn (STOP_STOPPOINT after 4 steps) from stop_symbolic_block_exit+0x38 in uc_stop (0x8048587): 1 sat>",
                "<SimProcedure __libc_start_main from 0x8201050 (__libc_start_main.after_main+0x0 in extern-address space (0x1050)): 1 sat>",
            ],
        )

        s_symbolic_exit_angr = p.factory.entry_state(args=["a"] * 10)
        pg_symbolic_exit_angr = p.factory.simulation_manager(s_symbolic_exit_angr).run()
        p_symbolic_exit_angr = pg_symbolic_exit_angr.one_deadended
        assert p_symbolic_exit_angr.history.bbl_addrs.hardcopy == p_symbolic_exit.history.bbl_addrs.hardcopy

    @staticmethod
    def _run_longinit(arch):
        p = angr.Project(os.path.join(test_location, arch, "longinit"), auto_load_libs=False)
        s_unicorn = p.factory.entry_state(add_options=so.unicorn, remove_options={so.SHORT_READS})
        pg = p.factory.simulation_manager(s_unicorn, save_unconstrained=True, save_unsat=True)
        pg.explore()
        s = pg.deadended[0]
        (first, _), (second, _) = s.posix.stdin.content
        s.add_constraints(first == claripy.BVV(b"A" * 9))
        s.add_constraints(second == claripy.BVV(b"B" * 9))
        assert s.posix.dumps(1) == b"You entered AAAAAAAAA and BBBBBBBBB!\n"

    def test_longinit_i386(self):
        self._run_longinit("i386")

    def test_longinit_x86_64(self):
        self._run_longinit("x86_64")

    def test_fauxware_arm(self):
        self._run_fauxware_arm("armel")

    def test_fauxware_armhf(self):
        self._run_fauxware_arm("armhf")

    def _run_fauxware_arm(self, arch):
        p = angr.Project(os.path.join(test_location, arch, "fauxware"), auto_load_libs=False)
        s_unicorn = p.factory.entry_state(add_options=so.unicorn)  # unicorn
        pg = p.factory.simulation_manager(s_unicorn)
        pg.explore()
        assert all("Unicorn" in "".join(p.history.descriptions.hardcopy) for p in pg.deadended)
        assert sorted(pg.mp_deadended.posix.dumps(1).mp_items) == sorted(
            (
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
                b"Username: \nPassword: \nGo away!",
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
            )
        )

    def test_fauxware(self):
        p = angr.Project(os.path.join(test_location, "i386", "fauxware"), auto_load_libs=False)
        s_unicorn = p.factory.entry_state(add_options=so.unicorn)  # unicorn
        pg = p.factory.simulation_manager(s_unicorn)
        pg.explore()

        assert all("Unicorn" in "".join(p.history.descriptions.hardcopy) for p in pg.deadended)
        assert sorted(pg.mp_deadended.posix.dumps(1).mp_items) == sorted(
            (
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
                b"Username: \nPassword: \nGo away!",
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
            )
        )

    def test_fauxware_aggressive(self):
        p = angr.Project(os.path.join(test_location, "i386", "fauxware"), auto_load_libs=False)
        s_unicorn = p.factory.entry_state(
            add_options=so.unicorn | {so.UNICORN_AGGRESSIVE_CONCRETIZATION},
            remove_options={so.LAZY_SOLVES},
        )  # unicorn
        s_unicorn.unicorn.cooldown_symbolic_stop = 2
        s_unicorn.unicorn.cooldown_unsupported_stop = 2
        s_unicorn.unicorn.cooldown_nonunicorn_blocks = 0

        pg = p.factory.simulation_manager(s_unicorn)
        pg.explore()

        assert len(pg.deadended) == 1

    def test_partial_reads(self):
        """
        This test case if unicorn engine correctly handles case when symbolic taint is introduced by the second partial
        read performed by unicorn. Unicorn triggers memory read hook twice when reading value greater than 8 bytes on
        x86-64.
        """

        p = angr.Project(
            os.path.join(test_location, "x86_64", "test_partial_reads_handling_in_unicorn"),
            auto_load_libs=False,
        )
        # Do not treat as uninitialized memory as symbolic. Prevents introducing undesired symbolic taint
        init_state = p.factory.full_init_state(add_options=so.unicorn | {so.ZERO_FILL_UNCONSTRAINED_MEMORY})
        global_var_val = [
            claripy.BVV(0x41414141, 32),
            claripy.BVV(0x42424242, 32),
            claripy.BVS("symb_val_0", 32),
            claripy.BVS("symb_val_1", 32),
        ]
        global_var_symb = p.loader.find_symbol("global_var")
        # Store every byte separately so that entire variable is not treated as symbolic
        for count, val in enumerate(global_var_val):
            init_state.memory.store(
                global_var_symb.rebased_addr + count * 4, val, endness=init_state.arch.memory_endness
            )

        pg = p.factory.simulation_manager(init_state)
        pg.run()
        assert len(pg.deadended) == 1

    @staticmethod
    def _run_similarity(binpath, depth, prehook=None):
        b = angr.Project(os.path.join(test_location, binpath), auto_load_libs=False)
        cc = b.analyses.CongruencyCheck(throw=True)
        cc.set_state_options(
            left_add_options=so.unicorn,
            left_remove_options={
                so.LAZY_SOLVES,
                so.TRACK_MEMORY_MAPPING,
                so.COMPOSITE_SOLVER,
            },
            right_add_options={so.ZERO_FILL_UNCONSTRAINED_REGISTERS},
            right_remove_options={
                so.LAZY_SOLVES,
                so.TRACK_MEMORY_MAPPING,
                so.COMPOSITE_SOLVER,
            },
        )
        if prehook:
            cc.simgr = prehook(cc.simgr)
        cc.run(depth=depth)

    def test_similarity_fauxware(self):
        def cooldown(pg):
            # gotta skip the initializers because of cpuid and RDTSC
            pg.one_left.unicorn.countdown_nonunicorn_blocks = 39
            return pg

        self._run_similarity(os.path.join("i386", "fauxware"), 1000, prehook=cooldown)

    def test_fp(self):
        with open(os.path.join(bin_location, "tests_src", "manyfloatsum.c"), encoding="utf-8") as fp:
            type_cache = angr.sim_type.parse_defns(fp.read())
        p = angr.Project(os.path.join(test_location, "i386", "manyfloatsum"), auto_load_libs=False)

        for function in (
            "sum_floats",
            "sum_combo",
            "sum_segregated",
            "sum_doubles",
            "sum_combo_doubles",
            "sum_segregated_doubles",
        ):
            args = list(range(len(type_cache[function].args)))
            answer = float(sum(args))
            addr = p.loader.find_symbol(function).rebased_addr
            my_callable = p.factory.callable(addr, prototype=type_cache[function])
            my_callable.set_base_state(p.factory.blank_state(add_options=so.unicorn))
            result = my_callable(*args)
            assert not result.symbolic
            result_concrete = result.args[0]
            assert answer == result_concrete

    def test_unicorn_pickle(self):
        p = angr.Project(os.path.join(test_location, "i386", "fauxware"), auto_load_libs=False)

        def _uni_state():
            # try pickling out paths that went through unicorn
            s_unicorn = p.factory.entry_state(add_options=so.unicorn)
            s_unicorn.unicorn.countdown_nonunicorn_blocks = 0
            s_unicorn.unicorn.countdown_symbolic_stop = 0
            s_unicorn.unicorn.cooldown_nonunicorn_blocks = 0
            s_unicorn.unicorn.cooldown_symbolic_stop = 2
            return s_unicorn

        pg = p.factory.simulation_manager(_uni_state())
        pg.one_active.options.update(so.unicorn)
        pg.run(until=lambda lpg: "Unicorn" in lpg.one_active.history.recent_description)
        assert len(pg.active) > 0

        pgp = pickle.dumps(pg, -1)
        del pg
        gc.collect()
        pg2 = pickle.loads(pgp)
        pg2.explore()

        assert sorted(pg2.mp_deadended.posix.dumps(1).mp_items) == sorted(
            (
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
                b"Username: \nPassword: \nGo away!",
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
            )
        )

        # test the pickling of SimUnicorn itself
        p = angr.Project(os.path.join(test_location, "i386", "fauxware"), auto_load_libs=False)
        pg = p.factory.simulation_manager(_uni_state())
        pg.run(n=2)
        assert p.factory.successors(pg.one_active).sort == "Unicorn"

        pgp = pickle.dumps(pg, -1)
        del pg
        gc.collect()
        pg2 = pickle.loads(pgp)
        pg2.explore()

        assert sorted(pg2.mp_deadended.posix.dumps(1).mp_items) == sorted(
            (
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
                b"Username: \nPassword: \nGo away!",
                b"Username: \nPassword: \nWelcome to the admin console, trusted user!\n",
            )
        )

    def test_concrete_transmits(self):
        p = angr.Project(os.path.join(test_location, "cgc", "PIZZA_00001"), auto_load_libs=False)
        inp = bytes.fromhex("320a310a0100000005000000330a330a340a")

        s_unicorn = p.factory.entry_state(
            add_options=so.unicorn | {so.CGC_NO_SYMBOLIC_RECEIVE_LENGTH},
            stdin=inp,
            flag_page=b"\0" * 4096,
        )
        pg_unicorn = p.factory.simulation_manager(s_unicorn)
        pg_unicorn.run(n=10)

        assert pg_unicorn.one_active.posix.dumps(1) == (
            b"1) Add number to the array\n"
            b"2) Add random number to the array\n"
            b"3) Sum numbers\n"
            b"4) Exit\n"
            b"Randomness added\n"
            b"1) Add number to the array\n"
            b"2) Add random number to the array\n"
            b"3) Sum numbers\n"
            b"4) Exit\n"
            b"  Index: \n"
            b"1) Add number to the array\n"
            b"2) Add random number to the array\n"
            b"3) Sum numbers\n"
            b"4) Exit\n"
        )

    def test_inspect(self):
        p = angr.Project(os.path.join(test_location, "i386", "uc_stop"), auto_load_libs=False)

        def main_state(argc, add_options=None):
            add_options = add_options or so.unicorn
            main_addr = p.loader.find_symbol("main").rebased_addr
            return p.factory.call_state(main_addr, argc, angr.PointerWrapper([]), add_options=add_options)

        # test breaking on specific addresses
        s_break_addr = main_state(1)
        addr0 = 0x08048479  # at the beginning of a basic block, at end of stop_normal function
        addr1 = 0x080485D0  # this is at the beginning of main, in the middle of a basic block
        addr2 = 0x08048461  # another non-bb address, at the start of stop_normal
        addr3 = 0x0804847C  # address of a block that should not get hit (stop_symbolic function)
        addr4 = 0x08048632  # another address that shouldn't get hit, near end of main
        hits = {addr0: 0, addr1: 0, addr2: 0, addr3: 0, addr4: 0}

        def create_addr_action(addr):
            def action(_state):
                hits[addr] += 1

            return action

        for addr in [addr0, addr1, addr2]:
            s_break_addr.inspect.b("instruction", instruction=addr, action=create_addr_action(addr))

        pg_instruction = p.factory.simulation_manager(s_break_addr)
        pg_instruction.run()
        assert hits[addr0] == 1
        assert hits[addr1] == 1
        assert hits[addr2] == 1
        assert hits[addr3] == 0
        assert hits[addr4] == 0

        # test breaking on every instruction
        def collect_trace(options):
            s_break_every = main_state(1, add_options=options)
            trace = []

            def action_every(state):
                trace.append(state.addr)

            s_break_every.inspect.b("instruction", action=action_every)
            pg_break_every = p.factory.simulation_manager(s_break_every)
            pg_break_every.run()

        assert collect_trace(so.unicorn) == collect_trace(set())

    def test_explore(self):
        p = angr.Project(os.path.join(test_location, "i386", "uc_stop"), auto_load_libs=False)

        def main_state(argc, add_options=None):
            add_options = add_options or so.unicorn
            main_addr = p.loader.find_symbol("main").rebased_addr
            return p.factory.call_state(main_addr, argc, angr.PointerWrapper([]), add_options=add_options)

        addr = 0x08048479
        s_explore = main_state(1)
        pg_explore_find = p.factory.simulation_manager(s_explore)
        pg_explore_find.explore(find=addr)
        assert len(pg_explore_find.found) == 1
        assert pg_explore_find.found[0].addr == addr

        pg_explore_avoid = p.factory.simulation_manager(s_explore)
        pg_explore_avoid.explore(avoid=addr)
        assert len(pg_explore_avoid.avoid) == 1
        assert pg_explore_avoid.avoid[0].addr == addr

    def test_thumb_block_addrs(self):
        """
        Test if the addresses of THUMB blocks executed in unicorn engine have the THUMB bit set.
        """

        code = """
            movs r0, #5
            b next
        next:
            adds r0, #1
            b last
        last:
            adds r0, #1
        """
        p = angr.load_shellcode(code, "armel", load_address=0x10000, thumb=True)
        state = p.factory.blank_state(addr=0x10001, add_options=so.unicorn)
        state.unicorn.max_steps = 2
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        assert successors.successors[0].history.recent_bbl_addrs == [0x10001, 0x10005]

    def test_single_step(self):
        p = angr.Project(os.path.join(test_location, "i386", "uc_stop"), auto_load_libs=False)

        def main_state(argc, add_options=None):
            add_options = add_options or so.unicorn
            main_addr = p.loader.find_symbol("main").rebased_addr
            return p.factory.call_state(main_addr, argc, angr.PointerWrapper([]), add_options=add_options)

        s_main = main_state(1)

        step1 = s_main.block().instruction_addrs[1]
        successors1 = s_main.step(num_inst=1).successors
        assert len(successors1) == 1
        assert successors1[0].addr == step1

        step5 = s_main.block().instruction_addrs[5]
        successors2 = successors1[0].step(num_inst=4).successors
        assert len(successors2) == 1
        assert successors2[0].addr == step5

    def test_symbolic_flags_preserved_on_stop(self):
        """
        Test if symbolic flags are preserved when unicorn engine stops. This is needed for cases where compare is
        performed in one block and conditional jump in another.
        """

        p = angr.Project(os.path.join(test_location, "x86_64", "test_symbolic_flags_in_unicorn"))
        init_state = p.factory.full_init_state(add_options=angr.options.unicorn)
        simgr = p.factory.simgr(init_state)
        simgr.run()
        result = None
        for final_state in simgr.deadended:
            if b"Congrats" in final_state.posix.dumps(1):
                result = final_state.posix.dumps(0)
                break

        assert result == b"FLAG{l00ps_4r3_t00_34sy_r1gh7??}"

    def test_symbolic_condition_of_select(self):
        """
        Test if a value selected using a symbolic condition is symbolic even if the values to select from are concrete.
        """

        code = """
            mov rax, 1
            mov rbx, 2
            cmp rdi, 5
            cmove rax, rbx
            jmp next
        next:
            nop
        """
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        state = p.factory.blank_state(addr=0x400000, add_options=so.unicorn)
        state.regs.rdi = claripy.BVS("x", 64)
        state.unicorn.max_steps = 1
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        succ = successors.successors[0]
        assert succ.solver.eval_one(succ.regs.rax, extra_constraints=[succ.regs.rdi == 5]) == 2
        assert succ.solver.eval_one(succ.regs.rax, extra_constraints=[succ.regs.rdi == 6]) == 1

    def test_symbolic_flags_thunk_preserved_on_setup(self):
        """
        Test if the VEX flags thunk is kept whole when unicorn is set up on a state whose flags operand is symbolic and
        whose operation is concrete, as after a compare whose conditional jumps are in later blocks.
        """

        code = """
            push r12
            mov r12d, edi
            call model
            test rax, rax
            je none
            cmp r12d, 2
            je two
            jg big
            test r12d, r12d
            je zero
            mov eax, 1
            pop r12
            ret
        two:
            mov eax, 2
            pop r12
            ret
        big:
            mov eax, 3
            pop r12
            ret
        zero:
            mov eax, 0
            pop r12
            ret
        none:
            mov eax, 9
            pop r12
            ret
        model:
            mov eax, 0x1000
            ret
        """
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        x = claripy.BVS("x", 32)
        state = p.factory.call_state(0x400000, x.zero_extend(32), add_options=so.unicorn)
        simgr = p.factory.simulation_manager(state)
        simgr.run()

        expected = {
            -5: 1,
            0: 0,
            1: 1,
            2: 2,
            3: 3,
            100: 3,
        }
        for value, ret in expected.items():
            states = [s for s in simgr.deadended if s.solver.satisfiable(extra_constraints=[x == value])]
            assert [s.solver.eval_one(s.regs.eax, extra_constraints=[x == value]) for s in states] == [ret]

    def test_setup_flags_keeps_symbolic_flags(self):
        """
        Test if setting up unicorn's flags register keeps the flags of a VEX flags thunk whose operand is symbolic.
        """

        for arch in ("AMD64", "ARMEL"):
            state = minimal_project(arch).factory.blank_state(add_options=so.unicorn)
            state.regs.cc_op = 2
            state.regs.cc_dep1 = claripy.BVS("x", state.arch.bits)
            state.regs.cc_dep2 = 2
            state.regs.cc_ndep = 0
            before = state.copy()
            state.unicorn.setup_flags()
            assert not state.solver.satisfiable(extra_constraints=[state.regs.flags != before.regs.flags])

    def test_thumb_pc_synced_on_stop(self):
        """
        Test if the state is still in THUMB mode after unicorn engine stops.
        """

        code = """
            movs r0, #5
            b next
        next:
            adds r0, #1
        """
        p = angr.load_shellcode(code, "armel", load_address=0x10000, thumb=True)
        state = p.factory.blank_state(addr=0x10001, add_options=so.unicorn)
        state.unicorn.max_steps = 1
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        assert successors.successors[0].addr == 0x10005

    def test_sysenter_stops_as_syscall(self):
        """
        Unicorn must hand a 32-bit sysenter back as a system call. Without an instruction hook it enters ring 0 at
        the address in the SYSENTER MSR, and no system call is ever made.
        """
        # mov eax, 0x14; mov ebx, 7; sysenter; inc ebx; ret
        code = bytes.fromhex("b814000000 bb07000000 0f34 43 c3")
        p = angr.load_shellcode(code, "x86", load_address=0x400000)
        state = p.factory.blank_state(addr=0x400000, add_options=so.unicorn)
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        (successor,) = successors.successors
        assert successor.history.jumpkind == "Ijk_Sys_sysenter"
        # stopped behind the instruction, with nothing after it executed
        assert successor.addr == 0x40000C

        assert successor.solver.eval_one(successor.regs.eax) == 0x14
        assert successor.solver.eval_one(successor.regs.ebx) == 7

    def test_access_across_pages_with_first_page_mapped(self):
        # mov al, [0x800000]; mov ebx, [0x800ffe]; jmp next; next: nop; nop
        code = bytes.fromhex("a000008000 8b1dfe0f8000 eb00 90 90")
        p = angr.load_shellcode(code, "x86", load_address=0x400000)
        state = p.factory.blank_state(
            addr=0x400000,
            add_options={so.UNICORN, so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.memory.map_region(0x800000, 0x2000, 3)
        state.memory.store(0x800000, bytes(0x2000))
        state.memory.store(0x800FFE, bytes.fromhex("11223344"))
        state.unicorn.max_steps = 1
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        (successor,) = successors.successors
        assert successor.solver.eval_one(successor.regs.ebx) == 0x44332211

    def test_fs_and_gs_base_x86_64(self):
        # mov rax, fs:[0]; mov rbx, gs:[8]; jmp next; next: nop; nop
        code = bytes.fromhex("64488b042500000000 65488b1c2508000000 eb00 90 90")
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        state = p.factory.blank_state(
            addr=0x400000,
            add_options={so.UNICORN, so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.memory.map_region(0x800000, 0x2000, 3)
        state.memory.store(0x800000, bytes(0x2000))
        state.mem[0x800000].uint64_t = 0x1122334455667788
        state.mem[0x801008].uint64_t = 0x99AABBCCDDEEFF00
        state.regs.fs = 0x800000
        state.regs.gs = 0x801000
        state.unicorn.max_steps = 1
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        (successor,) = successors.successors
        assert successor.solver.eval_one(successor.regs.rax) == 0x1122334455667788
        assert successor.solver.eval_one(successor.regs.rbx) == 0x99AABBCCDDEEFF00

    def test_mxcsr_survives_a_new_unicorn_instance(self):
        # ldmxcsr [0x800000]; jmp next; next: cvtsd2si eax, xmm0; jmp last; last: nop; nop
        code = bytes.fromhex("0fae142500008000 eb00 f20f2dc0 eb00 90 90")
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        state = p.factory.blank_state(
            addr=0x400000,
            add_options={so.UNICORN, so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.memory.map_region(0x800000, 0x1000, 3)
        state.memory.store(0x800000, bytes(0x1000))
        # all exceptions masked, round toward zero
        state.mem[0x800000].uint32_t = 0x7F80
        state.regs.xmm0 = claripy.FPV(2.75, claripy.FSORT_DOUBLE).to_bv().zero_extend(64)
        # OSFXSR and OSXMMEXCPT
        state.regs.cr4 = 0x600
        state.unicorn.max_steps = 1
        with mock.patch.object(unicorn_engine, "_MAX_REGIONS_TO_UNMAP", 0):
            first = state.step()
            assert first.description.startswith("Unicorn")
            (state,) = first.successors
            second = state.step()
        assert second.description.startswith("Unicorn")
        (successor,) = second.successors
        assert successor.solver.eval_one(successor.regs.eax) == 2

    def test_hide_hypervisor(self):
        # mov eax, 1; cpuid; jmp next; next: nop; nop
        code = bytes.fromhex("b801000000 0fa2 eb00 9090")
        for arch in ("x86", "amd64"):
            p = angr.load_shellcode(code, arch, load_address=0x400000)
            ecx = {}
            for hide in (False, True):
                # Unicorn only executes `cpuid` itself when it does not track symbolic registers
                options = {so.UNICORN, so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS}
                state = p.factory.blank_state(addr=0x400000, add_options=options)
                state.unicorn.hide_hypervisor = hide
                state.unicorn.max_steps = 1
                successors = state.step()
                assert successors.description.startswith("Unicorn")
                ecx[hide] = successors.successors[0].solver.eval(successors.successors[0].regs.ecx)
            assert ecx[False] >> 31 == 1
            assert ecx[True] == ecx[False] & 0x7FFFFFFF

    def test_x87_registers_enter_unicorn(self):
        # fadd st0, st0; jmp next; next: nop; nop
        code = bytes.fromhex("d8c0 eb00 9090")
        for arch in ("x86", "amd64"):
            p = angr.load_shellcode(code, arch, load_address=0x400000)
            state = p.factory.blank_state(
                addr=0x400000,
                add_options={so.UNICORN, so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS},
            )
            # st0 is the x87 register that ftop selects; mark every register as in use
            state.regs.ftop = 7
            state.registers.store(state.arch.registers["fpu_tags"][0], 0x0101010101010101, size=8)
            fpu_reg = state.arch.registers["fpu_regs"][0] + 7 * 8
            state.registers.store(fpu_reg, claripy.FPV(2.5, claripy.FSORT_DOUBLE).to_bv(), size=8)
            state.unicorn.max_steps = 1
            successors = state.step()
            assert successors.description.startswith("Unicorn")
            (successor,) = successors.successors
            result = successor.registers.load(fpu_reg, size=8)
            assert successor.solver.eval_one(result.raw_to_fp()) == 5.0

    def test_registers_survive_an_untranslatable_first_block(self):
        # mov eax, 0x11223344; mov ecx, 0x88776655; ret
        # The second instruction starts in an executable page and ends in a page that is not executable.
        code = bytes.fromhex("b844332211 b955667788 c3")
        p = angr.load_shellcode(b"\x90", "x86", load_address=0x100000)
        state = p.factory.blank_state(
            addr=0x400FFB,
            add_options={so.UNICORN, so.ENABLE_NX, so.STRICT_PAGE_ACCESS, so.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        state.memory.map_region(0x400000, 0x2000, 7)
        state.memory.store(0x400FFB, code)
        state.memory.permissions(0x400000, 5)
        state.memory.permissions(0x401000, 3)
        state.memory.map_region(0x7FFD0000, 0x20000, 3)
        state.regs.esp = 0x7FFE0000
        state.mem[0x7FFE0000].uint32_t = 0x400000
        state.regs.ebx = 0x12345678
        state.regs.esi = 0xCAFE0001
        (successor,) = state.step().successors
        assert successor.solver.eval_one(successor.regs.eax) == 0x11223344
        assert successor.solver.eval_one(successor.regs.ebx) == 0x12345678
        assert successor.solver.eval_one(successor.regs.esi) == 0xCAFE0001

    def test_failed_write_keeps_read_only_page(self):
        # mov dword ptr [eax], 0x11223344; ret
        code = bytes.fromhex("c70044332211 c3")
        p = angr.load_shellcode(code, "x86", load_address=0x400000)
        state = p.factory.blank_state(
            addr=0x400000,
            add_options={
                so.UNICORN,
                so.STRICT_PAGE_ACCESS,
                so.ZERO_FILL_UNCONSTRAINED_MEMORY,
                so.ZERO_FILL_UNCONSTRAINED_REGISTERS,
            },
        )
        state.memory.map_region(0x800000, 0x1000, 3)
        state.memory.store(0x800000, b"read-only")
        state.memory.permissions(0x800000, 1)
        state.regs.eax = 0x800000
        with self.assertRaises(angr.errors.SimSegfaultException):
            state.step()
        assert state.solver.eval_one(state.memory.load(0x800000, 9), cast_to=bytes) == b"read-only"

    def test_symbolic_flags_after_a_symbolic_register_write(self):
        # mov ecx, edx; test edx, edx; jmp next; next: nop; nop
        code = bytes.fromhex("89d1 85d2 eb00 9090")
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        options = so.unicorn | {so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS}
        state = p.factory.blank_state(addr=0x400000, add_options=options)
        x = claripy.BVS("x", 32)
        state.regs.rdx = x.zero_extend(32)
        state.unicorn.max_steps = 1
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        (successor,) = successors.successors
        zf = successor.regs.eflags[6]
        assert successor.solver.satisfiable(extra_constraints=[x == 0, zf == 1])
        assert not successor.solver.satisfiable(extra_constraints=[x == 0, zf == 0])
        assert not successor.solver.satisfiable(extra_constraints=[x == 1, zf == 1])

    @staticmethod
    def _overwrite_symbolic_writes(code: bytes):
        """
        Run three blocks in Unicorn with a symbolic rdx and rbx = 0x800000, and return rdx and the last state.
        """
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        options = so.unicorn | {so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS}
        state = p.factory.blank_state(addr=0x400000, add_options=options)
        state.memory.map_region(0x800000, 0x1000, 3)
        state.memory.store(0x800000, bytes(0x1000))
        x = claripy.BVS("x", 64)
        state.regs.rdx = x
        state.regs.rbx = 0x800000
        state.unicorn.max_steps = 3
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        (successor,) = successors.successors
        return x, successor

    def test_concrete_write_over_two_symbolic_writes_to_one_byte(self):
        # mov [rbx], dl; mov [rbx], dh; mov [rbx+1], dl; mov rsi, rdx; mov [rbx+16], rdx; jmp b
        # b: mov word ptr [rbx], 0; jmp c
        # c: mov rcx, [rbx+16]; jmp d
        # d: nop; nop
        code = bytes.fromhex("8813 8833 885301 4889d6 48895310 eb00 66c7030000 eb00 488b4b10 eb00 9090")
        x, state = self._overwrite_symbolic_writes(code)
        assert state.solver.eval_one(state.memory.load(0x800000, 2)) == 0
        assert state.regs.rcx is x
        assert state.regs.rsi is x

    def test_concrete_write_over_many_symbolic_writes(self):
        # mov [rbx], dl (15 times); mov [rbx+1], dl; mov rsi, rdx; mov [rbx+16], rdx; jmp b
        # b: mov word ptr [rbx], 0; jmp c
        # c: mov rcx, [rbx+16]; jmp d
        # d: nop; nop
        code = bytes.fromhex("8813" * 15 + "885301 4889d6 48895310 eb00 66c7030000 eb00 488b4b10 eb00 9090")
        x, state = self._overwrite_symbolic_writes(code)
        assert state.solver.eval_one(state.memory.load(0x800000, 2)) == 0
        assert state.regs.rcx is x
        assert state.regs.rsi is x

    def test_symbolic_statement_reads_a_concrete_high_byte_register(self):
        # add dl, ah; jmp next; next: nop; nop
        code = bytes.fromhex("00e2 eb00 9090")
        for arch in ("x86", "amd64"):
            p = angr.load_shellcode(code, arch, load_address=0x400000)
            options = so.unicorn | {so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS}
            state = p.factory.blank_state(addr=0x400000, add_options=options)
            x = claripy.BVS("x", 8)
            state.regs.eax = 0x1200
            # ecx follows eax in the register file
            state.regs.ecx = 0xFF00
            state.regs.edx = x.zero_extend(24)
            state.unicorn.max_steps = 1
            successors = state.step()
            assert successors.description.startswith("Unicorn")
            (successor,) = successors.successors
            assert successor.solver.eval_one(successor.regs.dl, extra_constraints=[x == 1]) == 0x13

    def test_symbolic_statement_reads_the_ac_and_id_flags(self):
        # pushfq; or dword ptr [rsp], 0x240000; popfq; jmp b
        # b: test edx, edx; pushfq; pop rax; jmp c
        # c: nop; nop
        code = bytes.fromhex("9c 810c2400002400 9d eb00 85d2 9c 58 eb00 9090")
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        options = so.unicorn | {so.ZERO_FILL_UNCONSTRAINED_MEMORY, so.ZERO_FILL_UNCONSTRAINED_REGISTERS}
        state = p.factory.blank_state(addr=0x400000, add_options=options)
        state.memory.map_region(0x800000, 0x1000, 3)
        state.memory.store(0x800000, bytes(0x1000))
        x = claripy.BVS("x", 32)
        state.regs.rdx = x.zero_extend(32)
        state.regs.rsp = 0x800800
        state.unicorn.max_steps = 3
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        (successor,) = successors.successors
        # AC is bit 18 and ID is bit 21
        rflags = successor.solver.eval_one(successor.regs.rax, extra_constraints=[x == 0])
        assert rflags & 0x240000 == 0x240000

    def test_plugin_copy_and_merge_keep_settings(self):
        p = angr.load_shellcode(b"\x90", "amd64")
        state = p.factory.blank_state()
        state.unicorn.cooldown_stop_point = 0
        assert state.copy().unicorn.cooldown_stop_point == 0

        other = state.copy()
        state.unicorn.always_concretize.add("a")
        other.unicorn.always_concretize.add("b")
        other.unicorn.concretize_at.add(0x1000)
        state.unicorn._concretized_asts.update((1, 2))
        other.unicorn._concretized_asts.update((2, 3))
        state.unicorn.merge([other.unicorn], [claripy.true(), claripy.true()])
        assert state.unicorn.always_concretize == {"a", "b"}
        assert state.unicorn.concretize_at == {0x1000}
        assert state.unicorn._concretized_asts == {2}

    def test_symbolic_exit_keeps_memory_write_breakpoints(self):
        # test edx, edx; jz skip; nop; skip: nop; nop
        code = bytes.fromhex("85d2 7401 90 9090")
        p = angr.load_shellcode(code, "amd64", load_address=0x400000)
        options = so.unicorn | {
            so.UNICORN_HANDLE_SYMBOLIC_CONDITIONS,
            so.ZERO_FILL_UNCONSTRAINED_MEMORY,
            so.ZERO_FILL_UNCONSTRAINED_REGISTERS,
        }
        state = p.factory.blank_state(addr=0x400000, add_options=options)
        state.regs.rdx = claripy.BVS("x", 32).zero_extend(32)
        state.inspect.b("mem_read", when=angr.BP_BEFORE, action=lambda _: None)
        state.unicorn.max_steps = 2
        successors = state.step()
        assert successors.description.startswith("Unicorn")
        assert len(successors.successors) == 2
        for successor in successors.successors:
            assert len(successor.inspect._breakpoints["mem_read"]) == 1
            assert not successor.inspect._breakpoints["mem_write"]

    def test_map_page_by_copy(self):
        """
        A page whose symbolic bitmap is read-only cannot be mapped into unicorn directly; it is copied in, and what
        unicorn writes to it is synced back afterwards.
        """

        p = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        s = p.factory.full_init_state(add_options=so.unicorn, stdin=b"username\nSOSNEAKY\n")
        concrete_load = type(s.memory).concrete_load
        copied_pages = 0

        def readonly_load(memory, addr, size, writing=False, **kwargs):
            result = concrete_load(memory, addr, size, writing=writing, **kwargs)
            if not kwargs.get("with_bitmap"):
                return result
            nonlocal copied_pages
            copied_pages += 1
            data, bitmap = result
            return memoryview(bytes(data)), memoryview(bytes(bitmap))

        with mock.patch.object(type(s.memory), "concrete_load", readonly_load):
            simgr = p.factory.simulation_manager(s).run()

        assert copied_pages > 0
        assert any("Unicorn" in description for description in simgr.one_deadended.history.descriptions)
        assert b"Welcome to the admin console, trusted user!" in simgr.one_deadended.posix.dumps(1)

    def test_plugin_copy_and_merge_preserve_settings_and_subclass(self):
        class CustomUnicorn(unicorn_engine.Unicorn):
            pass

        state = minimal_project("AMD64").factory.blank_state(add_options=so.unicorn)
        state.register_plugin("unicorn", CustomUnicorn())
        state.unicorn.cooldown_stop_point = 0
        state.unicorn.min_steps_per_sec_threshold = 0

        copied = state.copy()
        assert isinstance(copied.unicorn, CustomUnicorn)
        assert copied.unicorn.cooldown_stop_point == 0
        assert copied.unicorn.min_steps_per_sec_threshold == 0

        other = state.copy()
        other.unicorn.cooldown_stop_point = 5
        other.unicorn.min_steps_per_sec_threshold = 25
        merged, _, _ = copied.merge(other)
        assert isinstance(merged.unicorn, CustomUnicorn)
        assert merged.unicorn.cooldown_stop_point == 5
        assert merged.unicorn.min_steps_per_sec_threshold == 25


if __name__ == "__main__":
    import logging

    logging.getLogger("angr.state_plugins.unicorn_engine").setLevel("DEBUG")
    logging.getLogger("angr.engines.unicorn_engine").setLevel("INFO")
    logging.getLogger("angr.factory").setLevel("DEBUG")
    logging.getLogger("angr.project").setLevel("DEBUG")

    unittest.main()
