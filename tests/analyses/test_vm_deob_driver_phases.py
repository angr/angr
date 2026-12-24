#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import contextlib
import hashlib
import inspect
import os
import tempfile
import types
import unittest
from unittest import mock

import angr
from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation
from angr.engines.vm_deobfuscation.state_options import VM_RUN_STATE_OPTIONS
from angr.errors import AngrAnalysisError

# mov eax, 1; ret
CODE = bytes.fromhex("b801000000c3")

SIGNATURE = """
self vsp_reg prev_unroll_vm_addrs=None start_addr=None start_state=None cfg_fast_graph=None avoid_runs=None
vm_start_addr=None verification_state=None remove_insts=None constant_prop_func_replacements=None
semantic_verf_hooks=None decomp_start_end_node_str=None decomp_function_addresses=None
decomp_function_prototypes=None decomp_main_func_prototype=None keep_sp_changes_dae=False
start_deobfuscation_immediately=False deobfuscation_start_addr=None deobfuscation_end_addr=None
vm_function_extent=None vm_entry_sites=None vpc_loc=None vpc_mem_loc=None allow_global_dead_ass_elim=False
max_symbolizer_iterations=None allow_global_mem_simplifications=True constant_prop_level=0 use_vip_finder=False
skip_call_ret=False symbolizer_start_state=None nodes_to_prune=() themida_split_branches=False
remove_dead_simprocedures=False only_verification_test=False ail_propagator_init_values=None
unroll_same_vpc_loop=False byte_code_regions=None min_entropy_threshold=5.0 use_mem_vpc_finder=False
hook_other_functions=False remove_vmp_semantically_same_branch=False use_ctf_vpc_finder=False
enable_pre_decompilation_vex_simplifications=False artifacts_dir=None symbolize_loop_heads=False
clobber_volatile_regs=False * checkpoint_dir=None resume_symbolizer_checkpoint=False decompiler_fail_fast=False
check_dangling_tmps=False write_result_files=True semantically_same_branch_points=None
vip_candidate_exclusions=None virtualizer='other' run=True options=None
"""

# every method that the driver calls on itself between the setup and the end of the run
PASSES = """
CAS_to_mov_simplification _checkpoint_load _checkpoint_save _converged _eliminate_dead_assignments
_loop_head_targets _note_round_cap block_arithmetic_simplifications_using_dep_graph
convert_to_data_sensitive_irsb data_sensitive_graph draw_graph eliminate_dead_simprocedures inst_count
join_basic_blocks keep_only_one_graph log_timing_results merge_symbolic_expr_locations
new_model_without_terminator_graph perform_semantic_verification pickle_dump_load_cfg remove_call_to_next_addr
remove_push_ret remove_redundant_Get_Put remove_redundant_assignment remove_redundant_store_load
remove_segment_selector_vex_inst remove_useless_jump_instructions remove_vmp_semantic_same_branches
replace_jumpkinds run_pre_decompilation_vex_simplifications split_redundant_branch_obf
split_redundant_branch_themida symbolify_exprs symbolizer
testing_new_improved_whole_vm_RDA_deadassignment_elimination try_decompilation vmp_remove_bt_rdtsc_insts
"""

# the passes whose first path-like argument names an artifact
LABELLED = {"_checkpoint_load", "_checkpoint_save", "draw_graph", "pickle_dump_load_cfg"}


class _FakeGraph:
    def __init__(self, n, nodes):
        self.n = n
        self._nodes = nodes

    def nodes(self):
        return self._nodes

    def clear(self):
        pass


class _FakeCFG:
    def __init__(self, n, nodes):
        self.n = n
        self.graph = _FakeGraph(n, nodes)

    def nodes(self):
        return self.graph.nodes()


class _Trace:
    """
    Replaces the passes of the driver with stubs that record each call and the flow of the CFG between the calls.
    """

    def __init__(self, proj, named, node_counts=(), resume=False):
        self.proj = proj
        self.named = {id(v): k for k, v in named.items()}
        self.node_counts = list(node_counts)
        self.resume = resume
        self.calls = []
        self.details = []
        self._cfgs = 0

    def _new_cfg(self, like=None, count=None):
        self._cfgs += 1
        if count is not None:
            nodes = [types.SimpleNamespace() for _ in range(count)]
        else:
            nodes = like.nodes() if like is not None else []
        return _FakeCFG(self._cfgs, nodes)

    def _show(self, v):
        if id(v) in self.named:
            return self.named[id(v)]
        if isinstance(v, _FakeCFG):
            return f"cfg{v.n}"
        if isinstance(v, _FakeGraph):
            return f"graph{v.n}"
        if v is None or isinstance(v, (bool, int, str)):
            return repr(v)
        if isinstance(v, os.PathLike):
            return os.path.basename(v)
        if isinstance(v, (dict, list, tuple)) and "<" not in repr(v):
            return repr(v)
        return type(v).__name__

    def stub(self, name):
        def call(analysis, *args, **kwargs):
            label = name
            if name in LABELLED:
                label += ":" + next(os.path.basename(a) for a in args if isinstance(a, (str, os.PathLike)))
            self.calls.append(label)
            shown = [self._show(a) for a in args] + [f"{k}={self._show(v)}" for k, v in sorted(kwargs.items())]
            self.details.append(f"{name}({', '.join(shown)})")
            return self._result(name, args, kwargs)

        return call

    def _result(self, name, args, kwargs):
        like = next((a for a in args if isinstance(a, (_FakeCFG, _FakeGraph))), None)
        if name == "data_sensitive_graph":
            return self._new_cfg(), self.proj
        if name == "symbolify_exprs":
            if kwargs["exploration_memo"] is not None:
                kwargs["exploration_memo"].begin_pass()
            return self._new_cfg(count=self.node_counts.pop(0) if self.node_counts else 0), None
        if name == "symbolizer":
            return self._new_cfg(like), {}
        if name == "replace_jumpkinds":
            return self._new_cfg(like), {0x1000: 1}
        if name == "_checkpoint_load":
            return self._new_cfg() if self.resume and args[0] == "initial_full_cfg" else None
        if name in {"_checkpoint_save", "pickle_dump_load_cfg"}:
            return args[0] if args[0] is not None else self._new_cfg()
        if name == "_converged":
            return True
        if name == "_loop_head_targets":
            return [], set(), set()
        if name == "split_redundant_branch_themida":
            return []
        if like is None:
            return None
        return self._new_cfg(like)

    def digest(self):
        return hashlib.sha256("\n".join(self.details).encode()).hexdigest()[:16]


def _trace(run=True, **kwargs):
    """
    Construct the analysis on a shellcode project with every pass stubbed.

    :param run: False constructs the analysis with `run=False` and calls `run()` afterwards.
    :return:    The trace of the run and the analysis.
    """
    proj = angr.load_shellcode(CODE, "AMD64", load_address=0x1000, selfmodifying_code=True)
    named = {
        "proj": proj,
        "start_state": proj.factory.blank_state(addr=0x1000),
        "symbolizer_start_state": proj.factory.blank_state(addr=0x1000),
        "verification_state": proj.factory.blank_state(addr=0x1000),
        "cfg_fast_graph": object(),
        "remove_insts": [0x1001],
        "avoid_runs": [0x1002],
        "prev_unroll_vm_addrs": [(0x1000, [0x1005], "rsi")],
        "decomp_function_addresses": {0x1000: "f"},
        "decomp_function_prototypes": {"f": "int f()"},
        "ail_propagator_init_values": {"rax": 1},
        "semantic_verf_hooks": [object()],
    }
    node_counts = kwargs.pop("node_counts", ())
    trace = _Trace(proj, named, node_counts=node_counts, resume=kwargs.get("resume_symbolizer_checkpoint", False))
    args = {k: v for k, v in named.items() if k != "proj"}
    args.update(
        start_addr=0x1000,
        decomp_start_end_node_str=("a", "b"),
        decomp_main_func_prototype="int main()",
        constant_prop_level=1,
        keep_sp_changes_dae=True,
        skip_call_ret=True,
        unroll_same_vpc_loop=True,
        allow_global_dead_ass_elim=True,
    )
    args.update(kwargs)
    with contextlib.ExitStack() as stack:
        d = stack.enter_context(tempfile.TemporaryDirectory())
        for name in PASSES.split():
            stack.enter_context(mock.patch.object(VMDeobfuscation, name, trace.stub(name)))
        if run:
            analysis = proj.analyses.VMDeobfuscation("rsp", artifacts_dir=d, checkpoint_dir=d, **args)
        else:
            analysis = proj.analyses.VMDeobfuscation("rsp", artifacts_dir=d, checkpoint_dir=d, run=False, **args)
            trace.before_run = (list(trace.calls), os.listdir(d), dict(vars(analysis)))
            analysis.run()
        trace.files = sorted(os.listdir(d))
    return trace, analysis


EXPLORATION = """
_checkpoint_load:data_sens_cfg data_sensitive_graph _checkpoint_save:data_sens_cfg
new_model_without_terminator_graph keep_only_one_graph convert_to_data_sensitive_irsb
pickle_dump_load_cfg:data_sens_cfg new_model_without_terminator_graph keep_only_one_graph
convert_to_data_sensitive_irsb remove_vmp_semantic_same_branches
"""
SYMBOLIZER_PASS = """
draw_graph:{i}after_all_split.svg symbolizer merge_symbolic_expr_locations symbolify_exprs
new_model_without_terminator_graph keep_only_one_graph convert_to_data_sensitive_irsb
pickle_dump_load_cfg:{i}_symbolizer_cfg_pickle remove_vmp_semantic_same_branches draw_graph:{i}symb_result.svg
"""
FINISH_EXPLORATION = """
convert_to_data_sensitive_irsb draw_graph:after_all_symb_and_split.svg symbolizer _checkpoint_save:initial_full_cfg
pickle_dump_load_cfg:initial_full_cfg inst_count
"""
VEX_CLEANUP = """
vmp_remove_bt_rdtsc_insts remove_segment_selector_vex_inst draw_graph:full_cp_result.svg replace_jumpkinds
remove_push_ret draw_graph:remove_push_ret.svg remove_useless_jump_instructions draw_graph:remove_useless_jump.svg
pickle_dump_load_cfg:mid_way_cfg
"""
VEX_SIMPLIFICATION = """
_eliminate_dead_assignments keep_only_one_graph draw_graph:dae_0_result.svg remove_useless_jump_instructions
block_arithmetic_simplifications_using_dep_graph draw_graph:0block_arithmetic_simplifications.svg
join_basic_blocks _converged
testing_new_improved_whole_vm_RDA_deadassignment_elimination
draw_graph:0whole_cfg_deadassignment_elimination.svg _converged
draw_graph:mid_graph_result
_eliminate_dead_assignments draw_graph:dae_0_result.svg _converged
remove_redundant_store_load draw_graph:debug_2_result.svg
testing_new_improved_whole_vm_RDA_deadassignment_elimination
draw_graph:0whole_cfg_deadassignment_elimination.svg _converged
_eliminate_dead_assignments draw_graph:dae_0_result.svg _converged
draw_graph:debug_1_result.svg remove_redundant_assignment draw_graph:redun_store_load.svg
pickle_dump_load_cfg:before_get_put
testing_new_improved_whole_vm_RDA_deadassignment_elimination
draw_graph:0whole_cfg_deadassignment_elimination.svg _eliminate_dead_assignments
draw_graph:dae_cake_0_result.svg block_arithmetic_simplifications_using_dep_graph
draw_graph:0_block_arithmetic_simplifications.svg remove_redundant_Get_Put draw_graph:0remove_redun_get_put.svg
_converged
pickle_dump_load_cfg:after_get_put remove_redundant_assignment draw_graph:redun_store_load.svg
remove_redundant_Get_Put draw_graph:0remove_redun_get_put.svg
testing_new_improved_whole_vm_RDA_deadassignment_elimination
draw_graph:0whole_cfg_deadassignment_elimination.svg _eliminate_dead_assignments draw_graph:dae_0_result.svg
remove_useless_jump_instructions _converged
pickle_dump_load_cfg:pickled_final_cfg
"""
THEMIDA_CLEANUP = """
remove_call_to_next_addr remove_push_ret
testing_new_improved_whole_vm_RDA_deadassignment_elimination
draw_graph:0whole_cfg_deadassignment_elimination.svg _eliminate_dead_assignments
draw_graph:dae_cake_0_result.svg remove_redundant_store_load remove_redundant_assignment join_basic_blocks
remove_push_ret _converged
pickle_dump_load_cfg:pickled_beyond_final_cfg draw_graph:before_beyond.svg CAS_to_mov_simplification
block_arithmetic_simplifications_using_dep_graph remove_redundant_assignment _eliminate_dead_assignments
testing_new_improved_whole_vm_RDA_deadassignment_elimination remove_redundant_store_load
remove_redundant_Get_Put join_basic_blocks
draw_graph:0block_arithmetic_simplifications_using_dep_graph.svg _converged
pickle_dump_load_cfg:themida_simplification_cfg
"""
DECOMPILATION = "try_decompilation draw_graph:final_result_enc_addr.svg log_timing_results"

PHASES = """
_phase_setup _phase_prepare_start_state _phase_exploration _phase_finish_exploration _phase_vex_cleanup
_phase_vex_simplification _phase_themida_cleanup _phase_pre_decompilation_simplification _phase_decompilation
"""


def _sequence(*parts):
    return " ".join(parts).split()


class TestVMDeobfuscationDriverPhases(unittest.TestCase):
    def test_constructor_signature(self):
        shown = []
        kw_only = False
        for p in inspect.signature(VMDeobfuscation.__init__).parameters.values():
            if p.kind is p.KEYWORD_ONLY and not kw_only:
                kw_only = True
                shown.append("*")
            shown.append(p.name if p.default is p.empty else f"{p.name}={p.default!r}")
        assert shown == SIGNATURE.split()

    def test_result_attributes_before_the_first_pass(self):
        class Stop(Exception):
            pass

        seen = {}

        def stop(analysis, *args, **kwargs):
            seen.update(vars(analysis))
            raise Stop

        proj = angr.load_shellcode(CODE, "AMD64", load_address=0x1000, selfmodifying_code=True)
        with (
            tempfile.TemporaryDirectory() as d,
            mock.patch.object(VMDeobfuscation, "data_sensitive_graph", stop),
            self.assertRaises(Stop),
        ):
            proj.analyses.VMDeobfuscation(
                None, start_addr=0x1000, start_state=proj.factory.blank_state(addr=0x1000), artifacts_dir=d
            )
        for attr in ("function", "decompilation", "codegen", "decompiled_text", "final_state"):
            assert seen[attr] is None, attr
        assert seen["virtualizer"] == "other"

    def test_default_run(self):
        trace, analysis = _trace(node_counts=(3, 3))
        assert trace.calls == _sequence(
            EXPLORATION,
            SYMBOLIZER_PASS.format(i=0),
            SYMBOLIZER_PASS.format(i=1),
            FINISH_EXPLORATION,
            VEX_CLEANUP,
            VEX_SIMPLIFICATION,
            "remove_segment_selector_vex_inst",
            DECOMPILATION,
        )
        assert trace.digest() == "47bdd6096af337bc"
        assert "calls_as_rets" in trace.files
        assert analysis.function is None

    def test_verification_only_run(self):
        trace, _ = _trace(only_verification_test=True)
        assert trace.calls == ["pickle_dump_load_cfg:pickled_final_cfg", "perform_semantic_verification"]
        assert trace.digest() == "3f321a94fa8368f8"
        assert trace.files == []

    def test_themida_run(self):
        trace, _ = _trace(
            virtualizer="themida",
            themida_split_branches=True,
            remove_dead_simprocedures=True,
            enable_pre_decompilation_vex_simplifications=True,
            max_symbolizer_iterations=1,
        )
        split = "split_redundant_branch_themida split_redundant_branch_obf"
        assert trace.calls == _sequence(
            EXPLORATION,
            split,
            SYMBOLIZER_PASS.format(i=0),
            split,
            FINISH_EXPLORATION,
            VEX_CLEANUP.replace("remove_segment", "eliminate_dead_simprocedures remove_segment"),
            VEX_SIMPLIFICATION,
            THEMIDA_CLEANUP,
            "run_pre_decompilation_vex_simplifications",
            DECOMPILATION,
        )
        assert trace.digest() == "02a98bd3ec164666"

    def test_loop_head_run(self):
        trace, _ = _trace(symbolize_loop_heads=True)
        assert trace.calls == _sequence(
            EXPLORATION,
            "_loop_head_targets",
            SYMBOLIZER_PASS.format(i=0),
            "_loop_head_targets",
            FINISH_EXPLORATION,
            VEX_CLEANUP,
            VEX_SIMPLIFICATION,
            "remove_segment_selector_vex_inst",
            DECOMPILATION,
        )
        assert trace.digest() == "44b6ddf1a65e8bbd"

    def test_resumed_run(self):
        trace, _ = _trace(resume_symbolizer_checkpoint=True)
        assert trace.calls == _sequence(
            EXPLORATION,
            "_checkpoint_load:initial_full_cfg",
            FINISH_EXPLORATION.replace("symbolizer _checkpoint_save:initial_full_cfg", ""),
            VEX_CLEANUP,
            VEX_SIMPLIFICATION,
            "remove_segment_selector_vex_inst",
            DECOMPILATION,
        )
        assert trace.digest() == "d141041344cc5878"

    def _phases(self, **kwargs):
        calls = []

        def stub(name):
            def call(analysis, **kwargs):
                calls.append(name)
                return ("cfg", "proj", None) if name == "_phase_exploration" else "cfg"

            return call

        proj = angr.load_shellcode(CODE, "AMD64", load_address=0x1000, selfmodifying_code=True)
        names = [name for name in vars(VMDeobfuscation) if name.startswith("_phase_")]
        with contextlib.ExitStack() as stack:
            for name in names:
                stack.enter_context(mock.patch.object(VMDeobfuscation, name, stub(name)))
            analysis = proj.analyses.VMDeobfuscation(None, **kwargs)
        return calls, analysis, names

    def test_phase_order(self):
        calls, _, names = self._phases()
        assert calls == PHASES.split()
        # the verification is the only phase that the default run skips
        assert sorted(names) == sorted([*calls, "_phase_verification_only"])

    def test_phase_order_of_verification_only(self):
        calls, _, _ = self._phases(only_verification_test=True)
        assert calls == ["_phase_setup", "_phase_verification_only"]

    def test_class_docstring_lists_the_phases(self):
        doc = inspect.getdoc(VMDeobfuscation)
        listed = [line.split("`")[1] for line in doc.splitlines() if line.startswith("- `_phase_")]
        assert listed == ["_phase_setup", "_phase_verification_only", *PHASES.split()[1:]]

    def test_run_false_does_nothing(self):
        calls, analysis, _ = self._phases(run=False)
        assert calls == []
        for attr in ("function", "decompilation", "codegen", "decompiled_text", "final_state"):
            assert getattr(analysis, attr) is None, attr
        assert analysis.virtualizer == "other"

    def test_run_after_construction(self):
        trace, analysis = _trace(run=False, node_counts=(3, 3))
        calls, files, attrs = trace.before_run
        assert calls == []
        assert files == []
        assert "artifacts" not in attrs
        # the run is the run of the constructor
        assert trace.digest() == "47bdd6096af337bc"
        assert "calls_as_rets" in trace.files
        with self.assertRaisesRegex(AngrAnalysisError, "only be called once"):
            analysis.run()

    def test_run_after_failed_run(self):
        class Stop(Exception):
            pass

        def stop(analysis, *args, **kwargs):
            raise Stop

        proj = angr.load_shellcode(CODE, "AMD64", load_address=0x1000, selfmodifying_code=True)
        state = proj.factory.blank_state(addr=0x1000)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(VMDeobfuscation, "data_sensitive_graph", stop):
            analysis = proj.analyses.VMDeobfuscation(
                None, start_addr=0x1000, start_state=state, artifacts_dir=d, run=False
            )
            assert not any(option in state.options for option in VM_RUN_STATE_OPTIONS)
            with self.assertRaises(Stop):
                analysis.run()
            # the failed run removed the run options from the state of the caller
            assert not any(option in state.options for option in VM_RUN_STATE_OPTIONS)
            with self.assertRaises(AngrAnalysisError):
                analysis.run()


if __name__ == "__main__":
    unittest.main()
