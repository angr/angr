#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,line-too-long
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import unittest

import networkx

import angr
import angr.analyses.decompiler
from angr.ailment import Block, Manager
from angr.ailment.expression import Const
from angr.ailment.statement import Jump, Label
from angr.analyses import Decompiler
from angr.analyses.decompiler.decompilation_options import get_structurer_option
from angr.analyses.decompiler.optimization_passes import LoweredSwitchSimplifier
from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator
from angr.analyses.decompiler.structurer_nodes import IncompleteSwitchCaseNode, SequenceNode
from angr.analyses.decompiler.structuring import DreamStructurer, PhoenixStructurer
from angr.analyses.decompiler.structuring.structurer_base import StructurerBase
from tests.common import bin_location, load_project_with_scoped_cfg, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class DummyNode:
    def __init__(self, n):
        self.n = n

    def __hash__(self):
        return hash(self.n)

    def __eq__(self, other):
        return (isinstance(other, DummyNode) and self.n == other.n) or (isinstance(other, int) and self.n == other)

    @property
    def addr(self):
        return self.n

    def __repr__(self):
        return f"<Node {self.n}>"


class AlwaysFailingStructurer(StructurerBase):
    NAME = "always_failing"


def d(n):
    return DummyNode(n)


def D(*edge):
    return DummyNode(edge[0]), DummyNode(edge[1])


class TestStructurer(unittest.TestCase):
    def test_recursive_structurer_can_suppress_probe_failure_warning(self):
        project = angr.Project(os.path.join(test_location, "x86_64", "all"), auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        function = cfg.functions["main"]
        clinic = project.analyses.Clinic(function)
        region = project.analyses.RegionIdentifier(function, graph=clinic.graph).region
        logger = "angr.analyses.decompiler.structuring.recursive_structurer"

        with self.assertLogs(logger, level="WARNING") as captured:
            warned = project.analyses.RecursiveStructurer(
                region, ail_manager=clinic._ail_manager, structurer_cls=AlwaysFailingStructurer
            )
        with self.assertNoLogs(logger, level="WARNING"):
            quiet = project.analyses.RecursiveStructurer(
                region,
                ail_manager=clinic._ail_manager,
                structurer_cls=AlwaysFailingStructurer,
                warn_on_failure=False,
            )

        assert any("Structuring failed to complete" in message for message in captured.output)
        assert warned.result_incomplete and quiet.result_incomplete
        assert warned.structuring_failures == quiet.structuring_failures

    def test_region_identifier_0(self):
        g = networkx.DiGraph()

        #
        #       1
        #       |
        #       2
        #      / \
        #     3  4
        #     \  /
        #      5
        #      |
        #      6

        g.add_edges_from(
            [
                D(1, 2),
                D(2, 3),
                D(2, 4),
                D(3, 5),
                D(4, 5),
                D(5, 6),
            ]
        )

        ri = angr.analyses.decompiler.RegionIdentifier(None, graph=g)  # pyright: ignore[reportArgumentType]
        region = ri.region
        assert region is not None
        assert len(region.graph.nodes()) == 2  # pyright: ignore[reportOptionalMemberAccess]

    def test_region_identifier_1(self):
        g = networkx.DiGraph()

        #
        #        1
        #        |
        #        2
        #        | \
        #        | 3
        #        | /
        #        4
        #        |
        #        5
        #        | \
        #        | 6
        #        | /
        #        7
        #        |
        #        8

        g.add_edges_from(
            [
                D(1, 2),
                D(2, 3),
                D(3, 4),
                D(2, 4),
                D(4, 5),
                D(5, 6),
                D(6, 7),
                D(5, 7),
                D(7, 8),
            ]
        )

        ri = angr.analyses.decompiler.RegionIdentifier(None, graph=g)  # pyright: ignore[reportArgumentType]
        region = ri.region
        assert region is not None
        assert len(region.graph.nodes()) == 2  # pyright: ignore[reportOptionalMemberAccess]

    def test_smoketest(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "all"), auto_load_libs=False, load_debug_info=True)
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        main_func = cfg.kb.functions["main"]

        # convert function blocks to AIL blocks
        clinic = p.analyses.Clinic(main_func)

        # recover regions
        ri = p.analyses.RegionIdentifier(main_func, graph=clinic.graph)

        # structure it
        st = p.analyses[DreamStructurer].prep()(ri.region)

        # simplify it
        _ = p.analyses.RegionSimplifier(main_func, st.result, clinic._ail_manager)

    def test_smoketest_cm3_firmware(self):
        p = angr.Project(
            os.path.join(test_location, "armel", "i2c_master_read-nucleol152re.elf"),
            auto_load_libs=False,
            load_debug_info=True,
        )
        cfg = p.analyses.CFG(normalize=True, force_complete_scan=False)

        main_func = cfg.kb.functions["main"]

        # convert function blocks to AIL blocks
        clinic = p.analyses.Clinic(main_func)

        # recover regions
        ri = p.analyses.RegionIdentifier(main_func, graph=clinic.graph)

        # structure it
        p.analyses[DreamStructurer].prep()(ri.region)

    def test_simple(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "all"), auto_load_libs=False, load_debug_info=True)
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        main_func = cfg.kb.functions["main"]

        # convert function blocks to AIL blocks
        clinic = p.analyses.Clinic(main_func)

        # recover regions
        ri = p.analyses.RegionIdentifier(main_func, graph=clinic.graph)

        # structure it
        rs = p.analyses.RecursiveStructurer(ri.region, ail_manager=Manager())

        # simplify it
        s = p.analyses.RegionSimplifier(main_func, rs.result, clinic._ail_manager)

        codegen = p.analyses.CStructuredCodeGenerator(main_func, s.result, cfg=cfg, ail_graph=clinic.graph)
        print(codegen.text)

    def test_simple_loop(self):
        p = angr.Project(
            os.path.join(test_location, "x86_64", "cfg_loop_unrolling"), auto_load_libs=False, load_debug_info=True
        )
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        test_func = cfg.kb.functions["test_func"]

        # convert function blocks to AIL blocks
        clinic = p.analyses.Clinic(test_func)

        # recover regions
        ri = p.analyses.RegionIdentifier(test_func, graph=clinic.graph)

        # structure it
        rs = p.analyses.RecursiveStructurer(ri.region, ail_manager=Manager())

        # simplify it
        s = p.analyses.RegionSimplifier(test_func, rs.result, clinic._ail_manager)

        codegen = p.analyses.CStructuredCodeGenerator(test_func, s.result, cfg=cfg, ail_graph=clinic.graph)
        print(codegen.text)

        assert len(codegen.map_pos_to_node._posmap) > 1
        assert len(codegen.map_ast_to_pos) > 1

    def test_recursive_structuring(self):
        p = angr.Project(
            os.path.join(test_location, "x86_64", "cfg_loop_unrolling"), auto_load_libs=False, load_debug_info=True
        )
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        test_func = cfg.kb.functions["test_func"]

        # convert function blocks to AIL blocks
        clinic = p.analyses.Clinic(test_func)

        # recover regions
        ri = p.analyses.RegionIdentifier(test_func, graph=clinic.graph)

        # structure it
        rs = p.analyses.RecursiveStructurer(ri.region, ail_manager=Manager())

        # simplify it
        s = p.analyses.RegionSimplifier(test_func, rs.result, clinic._ail_manager)

        codegen = p.analyses.CStructuredCodeGenerator(test_func, s.result, cfg=cfg, ail_graph=clinic.graph)
        print(codegen.text)

    def test_while_true_break(self):
        p = angr.Project(
            os.path.join(test_location, "x86_64", "test_decompiler_loops_O0"),
            auto_load_libs=False,
            load_debug_info=True,
        )
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        test_func = cfg.kb.functions["_while_true_break"]

        # convert function blocks to AIL blocks
        clinic = p.analyses.Clinic(test_func)

        # recover regions
        ri = p.analyses.RegionIdentifier(test_func, graph=clinic.graph)

        # structure it
        rs = p.analyses.RecursiveStructurer(ri.region, ail_manager=Manager())

        # simplify it
        s = p.analyses.RegionSimplifier(test_func, rs.result, clinic._ail_manager)

        codegen = p.analyses.CStructuredCodeGenerator(test_func, s.result, cfg=cfg, ail_graph=clinic.graph)

        print(codegen.text)

    def test_while(self):
        p = angr.Project(
            os.path.join(test_location, "x86_64", "test_decompiler_loops_O0"),
            auto_load_libs=False,
            load_debug_info=True,
        )
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        test_func = cfg.kb.functions["_while"]

        # convert function blocks to AIL blocks
        clinic = p.analyses.Clinic(test_func)

        # recover regions
        ri = p.analyses.RegionIdentifier(test_func, graph=clinic.graph)

        # structure it
        rs = p.analyses.RecursiveStructurer(ri.region, ail_manager=Manager())

        # simplify it
        s = p.analyses.RegionSimplifier(test_func, rs.result, clinic._ail_manager)

        codegen = p.analyses.CStructuredCodeGenerator(test_func, s.result, cfg=cfg, ail_graph=clinic.graph)

        print(codegen.text)

    def test_partial_code_generation(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = p.analyses.CFG(data_references=True, normalize=True)
        f = cfg.kb.functions["main"]

        # do an entire round of decompilation and code generation to get a sequence and full function
        # to test against
        dec = p.analyses[Decompiler](f, cfg=cfg.model)
        top_sequence = dec.seq_node
        assert dec.codegen is not None
        full_text = dec.codegen.text.replace("\n", "")  # pyright: ignore[reportOptionalMemberAccess, reportAttributeAccessIssue]
        codegen = dec.codegen

        # full code, without the header and variable definitions
        # the outputted code will be missing corrected variable names, which can be corrected by passing
        # private properties from the original codegen object
        func_no_header = p.analyses.CStructuredCodeGenerator(f, top_sequence, cfg=cfg, omit_func_header=True).text  # pyright: ignore[reportOptionalMemberAccess]
        assert "int main(" not in func_no_header  # pyright: ignore[reportOptionalMemberAccess]

        # generate only code under and in the first if-stmt
        if_seq = top_sequence.nodes[1]  # pyright: ignore[reportOptionalMemberAccess]
        if_code = p.analyses.CStructuredCodeGenerator(f, if_seq, cfg=cfg, omit_func_header=True).text  # pyright: ignore[reportOptionalMemberAccess]
        assert "if" in if_code  # pyright: ignore[reportOptionalMemberAccess]
        assert "accepted()" in if_code  # pyright: ignore[reportOptionalMemberAccess]
        assert "read" not in if_code  # should only be found in the code above the if  # pyright: ignore[reportOptionalMemberAccess]

        # generate only code under first if-stmt with correct variables by modifying the original codegen object
        codegen._sequence = if_seq  # pyright: ignore[reportAttributeAccessIssue, reportOptionalMemberAccess]
        codegen._indent = 4  # pyright: ignore[reportAttributeAccessIssue, reportOptionalMemberAccess]
        codegen.omit_func_header = True  # pyright: ignore[reportAttributeAccessIssue, reportOptionalMemberAccess]
        codegen._analyze()  # pyright: ignore[reportAttributeAccessIssue, reportOptionalMemberAccess]
        if_code_corrected = codegen.text.replace("\n", "")  # pyright: ignore[reportOptionalMemberAccess, reportAttributeAccessIssue]
        assert "if" in if_code_corrected
        assert if_code_corrected in full_text
        assert if_code_corrected != full_text

    def test_infallable_switch_with_condition(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "cgc-linux64", "Simple_Stack_Machine"))
        p.analyses.CFGFast(normalize=True)
        dec = p.analyses[Decompiler]("main", options=[(get_structurer_option(), "Phoenix")])
        assert dec.codegen is not None and dec.codegen.text is not None
        print(dec.codegen.text)
        assert "switch (" in dec.codegen.text
        # while codegen generates this <= 7 check, it can be optimized away in the C code
        # WE SHOULD BE ABLE TO UNCOMMENT THIS
        # assert '<= 7' not in dec.codegen.text

    def test_complete_successor_causing_structuring_a_node_twice(self):
        bin_path = os.path.join(
            test_location, "x86_64", "windows", "1309c8993adeb587e629615eb6838a280f0a1faa6ac74fdb11b80d5bddc1c94f"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x140071D40, expand_call_tree=False, run_ccc=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x140071D40, cfg=cfg.model)
        # it should not raise any exceptions
        assert dec.codegen is not None and dec.codegen.text is not None

    def test_phoenix_switch_cases_address_loaded_from_memory_node_a_being_region_head(self):
        proj = angr.Project(
            os.path.join(
                test_location, "x86_64", "windows", "7995a0325b446c462bdb6ae10b692eee2ecadd8e888e9d7729befe4412007afb"
            )
        )
        cfg = proj.analyses.CFGFast(
            normalize=True,
            regions=[(0x1400326C0, 0x1400326C0 + 0x1000)],
            start_at_entry=False,
            eh_frame=True,
        )

        # let's test the CFG a bit and ensure we don't create incorrect functions using bogus information from the
        # exception unwind table
        assert not cfg.kb.functions.contains_addr(0x140032FD3)
        assert not cfg.kb.functions.contains_addr(0x140032D1B)

        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x1400326C0, cfg=cfg.model)
        # it should not raise any exceptions
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert dec.codegen.text.count("switch (") == 1

    def test_phoenix_incomplete_switch_case_mismatch(self):
        proj = angr.Project(
            os.path.join(
                test_location, "x86_64", "windows", "7995a0325b446c462bdb6ae10b692eee2ecadd8e888e9d7729befe4412007afb"
            ),
            auto_load_libs=False,
        )
        _ = proj.analyses.CFGFast(
            normalize=True,
            regions=[
                (0x140006170, 0x140006170 + 5000),
                (0x140015000, 0x140015840 + 5000),
                (0x140012330, 0x140012330 + 5000),
            ],
            start_at_entry=False,
            eh_frame=True,
        )
        proj.analyses.CompleteCallingConventions()

        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x140006170)
        # it should not raise any exceptions
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert dec.codegen.text.count("switch (") == 1

    def test_phoenix_loop_refinement_natural_loop_creation_logic(self):
        bin_path = os.path.join(
            test_location, "i386", "windows", "0c694dfa7ad465bded90c4faf63100c7008b5efc4bc49b38644a9770b42669b0"
        )
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x408060, expand_call_tree=False, run_ccc=False)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x408060, cfg=cfg.model)
        # it should not raise any exceptions
        assert dec.codegen is not None and dec.codegen.text is not None

        # piggybacking this testcase to assert we don't see _INSERT(_INSERT(
        assert "_INSERT(INSERT(" not in dec.codegen.text

    def test_phoenix_goto_inside_switch_case_becomes_break(self):
        # formatted_print_percent in morton: the break replacing a goto inside a case body must be inserted with the
        # case's label, otherwise insert_node fails with "Unsupported label value None"
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "morton")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x4055A5)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x4055A5, cfg=cfg.model, preset="full")
        # it should not raise any exceptions
        assert dec.codegen is not None and dec.codegen.text is not None

    def test_phoenix_goto_inside_incomplete_switch_case_in_loop(self):
        # the case of an incomplete switch-case construct inside a loop jumps to the successor of the loop
        bin_path = os.path.join(
            test_location, "i386", "windows", "50e5f670700243535f8ff558831dbbc314b215092f523355aa7a1c26205ece37"
        )
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x43A8F0, window=0x310, expand_call_tree=False, run_ccc=False
        )
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x43A8F0, cfg=cfg.model)
        # it should not raise any exceptions
        assert dec.codegen is not None and dec.codegen.text is not None

    def test_phoenix_loop_exit_falling_out_of_an_if_becomes_a_break(self):
        # filippo.io/age/plugin.(*Identity).Unwrap: in the stanza loop, both outcomes of the test after fmt.Errorf
        # (cbnz x0 at 0x100158634) leave the loop for the deferred return at 0x10015866c. The non-nil outcome leaves
        # through the end of "if (err == nil) { ...; break; }", so it needs a break of its own; without one it runs
        # into (*ClientUI).handle()
        bin_path = os.path.join(test_location, "aarch64", "go", "corpus", "age-v1.3.1-darwin-arm64")
        proj, cfg = load_project_with_scoped_cfg(
            bin_path, 0x100157F10, window=0xA60, expand_call_tree=False, run_ccc=False
        )
        # keep the comparison cascade an if-chain, which is the shape that loses the exit
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(
            0x100157F10, cfg=cfg.model, disable_opts=[LoweredSwitchSimplifier]
        )
        assert isinstance(dec.codegen, CStructuredCodeGenerator)
        text = dec.codegen.text
        assert text is not None
        print_decompilation_result(dec)
        lines = [line.rstrip() for line in text.splitlines()]
        # "if (!err) { ...mallocgc...; break; }" right after a fmt.Errorf call: the error value is built and the loop
        # is left. The line after it must leave the loop as well
        in_loop_exits = 0
        for idx, line in enumerate(lines):
            if "fmt.errorf(" not in line or not lines[idx + 1].lstrip().startswith("if (!"):
                continue
            indent = lines[idx + 1][: len(lines[idx + 1]) - len(lines[idx + 1].lstrip())]
            close = next(i for i in range(idx + 2, len(lines)) if lines[i] == indent + "}")
            body = lines[idx + 2 : close]
            if lines[close - 1].strip() == "break;" and any("mallocgcSmallScanNoHeaderSC2(" in b for b in body):
                in_loop_exits += 1
                assert lines[close + 1] == indent + "break;"
        assert in_loop_exits == 1

    def test_phoenix_loop_exit_after_a_noreturn_arm_gets_no_second_break(self):
        # strings.Map: in the rune loop, one arm of the last bounds check calls runtime.panicBounds, which never
        # returns, and the other leaves the loop. No path falls out of the end of that if, so no break may be appended
        # after it; one would print as a second break once the panicking arm becomes a guard
        bin_path = os.path.join(test_location, "aarch64", "go", "corpus", "age-v1.3.1-darwin-arm64")
        proj, cfg = load_project_with_scoped_cfg(bin_path, 0x100093820, call_tree_depth=2)
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(0x100093820, cfg=cfg.model)
        assert isinstance(dec.codegen, CStructuredCodeGenerator)
        text = dec.codegen.text
        assert text is not None
        print_decompilation_result(dec)
        lines = [line.rstrip() for line in text.splitlines()]
        # "if (...) runtime.panicBounds(...); ...; break;"
        guarded = [
            i
            for i, line in enumerate(lines)
            if "runtime.panicBounds(" in line
            and lines[i - 1].lstrip().startswith("if (")
            and any(after.strip() == "break;" for after in lines[i + 1 : i + 7])
        ]
        assert guarded
        for i in guarded:
            brk = next(j for j in range(i + 1, i + 7) if lines[j].strip() == "break;")
            assert lines[brk + 1] != lines[brk]
        assert not any(line.strip() == "break;" and nxt == line for line, nxt in zip(lines, lines[1:]))

    def test_loop_breaks_not_created_inside_incomplete_switch_cases(self):
        manager = Manager()
        goto = Jump(manager.next_atom(), Const(manager.next_atom(), 0x30, 32), ins_addr=0x21)
        case_block = Block(0x20, 2, statements=[Label(manager.next_atom(), "LABEL_20", ins_addr=0x20), goto])
        switch_node = IncompleteSwitchCaseNode(0x10, Block(0x10, 2, statements=[]), [case_block])
        loop_body = SequenceNode(0x10, nodes=[switch_node])

        PhoenixStructurer._rewrite_conditional_jumps_to_breaks(
            PhoenixStructurer.__new__(PhoenixStructurer), loop_body, [0x30]
        )

        # the goto stays because a break would leave the switch-case construct
        assert switch_node.cases == [case_block]
        assert case_block.statements[-1] is goto


if __name__ == "__main__":
    unittest.main()
