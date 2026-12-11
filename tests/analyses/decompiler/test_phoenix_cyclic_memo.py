# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import os
import unittest

import networkx

import angr
from angr.ailment import Block
from angr.analyses.decompiler import Decompiler
from angr.analyses.decompiler.decompilation_options import PARAM_TO_OPTION
from angr.analyses.decompiler.structuring.phoenix import PhoenixStructurer
from tests.common import bin_location, load_project_with_scoped_cfg

test_location = os.path.join(bin_location, "tests")


class TestPhoenixCyclicMemo(unittest.TestCase):
    """
    PhoenixStructurer skips the cyclic schemas when every cyclic schema failed and the region graph was not updated
    since then. When `is_debug` is set, PhoenixStructurer runs the cyclic schemas every time and asserts that no
    cyclic schema matches on such a region graph, so we use the `is_debug` run as the reference.
    """

    @staticmethod
    def _decompile(proj: angr.Project, cfg, func, is_debug: bool) -> tuple[str, int]:
        """
        :return: The decompiled text and the number of times that the cyclic schemas ran.
        """
        dec = proj.analyses[Decompiler].prep(fail_fast=True)(
            func, cfg=cfg.model, options=[(PARAM_TO_OPTION["is_debug"], is_debug)], use_cache=False
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text, dec.perf_counters["phoenix_analyze_cyclic_attempts"]

    def test_memo_skips_attempts_and_keeps_output(self):
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "fmt")
        get_line_addr = 0x402700
        proj, cfg = load_project_with_scoped_cfg(bin_path, get_line_addr)
        func = cfg.functions[get_line_addr]

        text_memo, attempts_memo = self._decompile(proj, cfg, func, is_debug=False)
        text_full, attempts_full = self._decompile(proj, cfg, func, is_debug=True)

        assert text_memo == text_full
        assert attempts_memo < 0.7 * attempts_full, (attempts_memo, attempts_full)

    def test_loop_body_has_nodes_on_cycles_through_loop_head(self):
        nodes = {addr: Block(addr, 1) for addr in range(1, 7)}
        graph = networkx.DiGraph()
        # node 4 leaves the cycle and node 5 is a successor of the region
        graph.add_edges_from((nodes[src], nodes[dst]) for src, dst in [(1, 2), (2, 3), (3, 1), (2, 4)])
        fullgraph = networkx.DiGraph(graph)
        fullgraph.add_edges_from((nodes[src], nodes[dst]) for src, dst in [(4, 5), (3, 6), (6, 5)])

        loop_body = PhoenixStructurer._refine_cyclic_determine_loop_body(
            graph, fullgraph, nodes[1], {nodes[1]}, nodes[1]
        )
        # node 4 extends the loop body because the loop body has all predecessors of node 4
        assert loop_body == {nodes[1], nodes[2], nodes[3], nodes[4]}


if __name__ == "__main__":
    unittest.main()
