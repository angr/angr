#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import os
import re
import unittest

from angr.ailment import BinaryOpKind, Block, Manager
from angr.ailment.expression import (
    BinaryOp,
    Call,
    Const,
    Expression,
    Load,
    Phi,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, SideEffectStatement
from angr.analyses.decompiler.region_simplifiers.loop_rotation import RotatedLoopSimplifier
from angr.analyses.decompiler.structurer_nodes import ConditionNode, LoopNode, SequenceNode
from angr.analyses.decompiler.variable_map import variable_map_of
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests", "x86_64")


def _decompile(binary: str, addr: int, **kwargs) -> str:
    proj, cfg = load_project_with_scoped_cfg(os.path.join(test_location, binary), addr, **kwargs)
    dec = proj.analyses.Decompiler(cfg.functions[addr], cfg=cfg.model, fail_fast=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


HEAD, NODE, NEXT = 1, 2, 3


def _simplify_list_loop(guard_reads_link: bool, bottom_reads_link: bool, has_call: bool) -> SequenceNode:
    """
    Run RotatedLoopSimplifier on `if (..) { do { node = phi(head, next); next = *node; f(node); } while (..); }`.

    :param guard_reads_link:    True to test `*head` in the guard. False to test `head`.
    :param bottom_reads_link:   True to test `*node` at the bottom of the loop. False to test `next`.
    :param has_call:            True to keep the call to `f`.
    """
    m = Manager()

    def var(varid: int) -> VirtualVariable:
        return VirtualVariable(m.next_atom(), varid, 64, VirtualVariableCategory.REGISTER, oident=varid * 8)

    def link(varid: int) -> Load:
        return Load(m.next_atom(), var(varid), 8, "Iend_LE")

    def nonzero(expr: Expression) -> BinaryOp:
        return BinaryOp(m.next_atom(), BinaryOpKind.CmpNE, [expr, Const(m.next_atom(), 0, 64)], False, bits=1)

    phi = Phi(m.next_atom(), 64, [((0x100, 0), var(HEAD)), ((0x200, 0), var(NEXT))])
    stmts = [
        Assignment(m.next_atom(), var(NODE), phi, ins_addr=0x200),
        Assignment(m.next_atom(), var(NEXT), link(NODE), ins_addr=0x204),
    ]
    if has_call:
        call = Call(m.next_atom(), "f", args=[var(NODE)], bits=64)
        stmts.append(SideEffectStatement(m.next_atom(), call, ins_addr=0x208))
    body = SequenceNode(0x200, nodes=[Block(0x200, 0x10, statements=stmts, idx=0)])
    bottom = nonzero(link(NODE) if bottom_reads_link else var(NEXT))
    loop = LoopNode("do-while", bottom, body, addr=0x200)
    guard = nonzero(link(HEAD) if guard_reads_link else var(HEAD))
    region = SequenceNode(0x100, nodes=[ConditionNode(0x100, None, guard, loop)])
    RotatedLoopSimplifier(region, m, None, None, variable_map_of(m))
    return region


class TestRotatedLoopSimplifier(unittest.TestCase):
    def test_guarded_dowhile(self):
        # a string comparison of crontab (-O2): c = *a; if (c) { do { ..; c = *++a; } while (c); }
        text = _decompile("decbench_crontab_O2_noinline_stripped", 0x4081D0)
        assert "for (v1 = *a0; (unsigned char)v1; i += 1)" in text
        assert "} while (" not in text

    def test_stale_bottom_test_is_kept(self):
        # The bottom test reads the link of the node of this iteration after the call. The guard tests the first node
        for guard_reads_link in (True, False):
            (guard,) = _simplify_list_loop(guard_reads_link, bottom_reads_link=True, has_call=True).nodes
            assert isinstance(guard, ConditionNode)
            assert isinstance(guard.true_node, LoopNode) and guard.true_node.sort == "do-while"

        # `next` is the node of the next iteration, and `*node` equals `next` without the call
        for bottom_reads_link, has_call in ((False, True), (True, False)):
            (loop,) = _simplify_list_loop(False, bottom_reads_link, has_call).nodes
            assert isinstance(loop, LoopNode) and loop.sort == "while"

    def test_link_read_before_the_node_is_freed(self):
        # a function of crond (-O2) frees a list: for (e = u->crontab; e != NULL; e = ne) { ne = e->next; free_entry(e); }
        # The code reads the link before the call, so the exit test must not read the link of the freed node
        text = _decompile("decbench_cronie_crond_O2_noinline_stripped", 0x408050)
        assert re.search(
            r"for \((\w+) = ptr->field_28; \1; \1 = (\w+)\)\n\s+\{\n\s+\2 = \*\1;\n\s+sub_408e20\(\1\);\n\s+\}", text
        )
        assert "while (" not in text

    def test_guard_on_the_loaded_value(self):
        # a function of dash (-O2) frees a NULL-terminated array: p = *list; if (*list) { do { .. } while (p[1]); }
        text = _decompile("decbench_dash_O2_noinline_stripped", 0x40F580)
        assert "for (v2 = a0->field_8->field_0; v2; i = v3 + 1)" in text
        assert "} while (" not in text

    def test_counter_with_relational_guard(self):
        # a function of libedit (-O2) prints `n` blanks: i = 0; if (n > 0) { do { i++; .. } while (n != i); }
        text = _decompile(os.path.join("decbench", "libedit_O2_stripped.so"), 0x417430, call_tree_depth=3)
        assert re.search(r"\n    i = 0;\n    while \(i < a1\)\n", text)
        assert "} while (" not in text

    def test_counter_updated_in_two_arms(self):
        # a signal setup loop of sdiff (-O2) advances its two pointers in both arms of an if-else before the exit test
        text = _decompile(os.path.join("decbench", "diffutils_sdiff_O2_noinline_stripped"), 0x404660)
        assert "while (1)" in text
        assert re.search(r"if \(v8 == &g_40f5a8\)\n\s+return;", text)

    def test_exit_test_in_one_arm(self):
        # a format scanner of dir (coreutils, -O2): c = *p; if (!c) return 0; while (1) { .. } where only the paths
        # that load the next character test it before `return 0;`
        text = _decompile("decbench_coreutils_dir_O2_noinline_stripped", 0x405620, call_tree_depth=1)
        assert "    i = *iter;\n    while (i)\n" in text
        assert "while (1)" not in text and text.count("return 0;") == 1

    def test_nonzero_guard_of_an_unsigned_bound(self):
        # a function of libedit (-O2) frees `n` entries: if (n) { i = 0; do { ..; i++; } while (n > i); }, unsigned
        text = _decompile(os.path.join("decbench", "libedit_O2_stripped.so"), 0x424B60)
        assert "for (i = 0; a0->field_358 > i; i = v4)" in text
        assert "if (a0->field_358)" not in text

    def test_guard_with_another_condition(self):
        # sl_free in libbsd (-O2): if (all && sl->sl_cur) { i = 0; do { ..; i++; } while (sl->sl_cur > i); }
        text = _decompile(os.path.join("decbench", "libbsd_O2_stripped.so"), 0x40CB10)
        assert re.search(r"if \(a1 && ptr->field_10\)\n\s+\{\n\s+for \(i = 0; ptr->field_10 > i; i = v3\)", text)
        assert "} while (" not in text

    def test_initializer_of_a_variable_read_after_the_loop_is_kept(self):
        # a suffix scanner of ls (coreutils): if (i < n) { p = s; do { .. } while (i < n); } if (n == p) ..: moving
        # `p = s` out of the guard may change what the code after the loop reads
        text = _decompile(os.path.join("decompiler", "ls_ubuntu2204"), 0x40F4A0)
        assert re.search(
            r"if \((\w+ < \w+)\)\n\s+\{\n\s+(\w+) = \w+;\n\s+do\n.*\} while \(\1\);.*== \2\)", text, re.DOTALL
        )

    def test_exit_test_missing_in_one_arm(self):
        # next_prime in ls (coreutils): both arms of the loop body do `n += 2`, but only one of them tests
        # `if (n == -1) return 0;` afterwards
        text = _decompile(os.path.join("decompiler", "ls_ubuntu2204"), 0x40FD40)
        assert "while (1)" in text
        assert len(re.findall(r"if \(\w+ == 0xffffffffffffffff\)\n\s+return 0;", text)) == 2

    def test_nonzero_test_of_a_signed_bound(self):
        # a set lookup of tar (-O2): if (n <= 0) return -1; i = 0; while (1) { ..; i++; if (i == n) return -1; }:
        # `i != n` at the loop head would let a negative `n` in
        text = _decompile("decbench_tar_O2_noinline_stripped", 0x44E080)
        assert "if (a1->field_8 <= 0)" in text
        assert "while (1)" in text

    def test_store_between_the_guard_and_the_loop(self):
        # stifle_history in libedit (-O2): if (history_length <= max) return; history_base = ..; do { .. } while
        # (history_length > max);: the store may change the bound. The library calls its functions through the PLT.
        text = _decompile(
            os.path.join("decbench", "libedit_O2_stripped.so"),
            0x422110,
            extra_func_addrs=(0x41E3A0, 0x420960, 0x422010),
            include_plt=True,
            call_tree_depth=1,
        )
        assert re.search(r"history_base = history_length - \w+;\n\s+do\n", text)
        assert "} while (history_length > " in text


if __name__ == "__main__":
    unittest.main()
