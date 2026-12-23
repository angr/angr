#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import inspect
import unittest

import angr
from angr.analyses.analysis import AnalysesHub
from angr.analyses.cfg import cfg_vm_deobfuscation
from angr.analyses.cfg.cfg_vm_deobfuscation import CFGVMDeobfuscation
from angr.analyses.cfg.vm_cfg_model import VMCFGModel
from angr.errors import AngrCFGError
from angr.knowledge_plugins.cfg import CFGModel

CLASSES = ("CFGVMDeobfuscation", "CFGJob", "PendingJob")

MRO = {
    "CFGVMDeobfuscation": (
        "CFGVMDeobfuscation",
        "CFGEmulated",
        "ForwardAnalysis",
        "Generic",
        "CFGBase",
        "Analysis",
        "object",
    ),
    "CFGJob": ("CFGJob", "CFGJobBase", "object"),
    "PendingJob": ("PendingJob", "object"),
}

INIT_SIGNATURE = (
    "(self, context_sensitivity_level=3, data_sensitive=False, start=None, avoid_runs=None, "
    "enable_function_hints=False, call_depth=None, call_tracing_filter=None, initial_state=None, starts=None, "
    "keep_state=False, indirect_jump_target_limit=100000, resolve_indirect_jumps=True, "
    "enable_advanced_backward_slicing=False, enable_symbolic_back_traversal=False, indirect_jump_resolvers=None, "
    "additional_edges=None, no_construct=False, normalize=False, max_iterations=1, address_whitelist=None, "
    "base_graph=None, cfg_fast_graph=None, iropt_level=None, max_steps=None, state_add_options=None, "
    "state_remove_options=None, model=None, remove_insts=None, start_deobfuscation_immediately=False, "
    "deobfuscation_start_addr=None, deobfuscation_end_addr=None, vm_function_extent=None, vm_entry_sites=None, "
    "nodes_to_prune=(), unroll_same_vpc_loop=False, hook_other_functions=False, "
    "remove_vmp_semantically_same_branch=False, artifacts_dir=None, exploration_memo=None, *, "
    "fresh_vpc_block_addrs: 'Iterable[int] | None' = None)"
)

CLASS_ATTRIBUTES = {
    "tag": "CFGVMDeobfuscation",
    "addr_type": "block_id",
    "_VM_REGION_TAG_BASE": 0x7E00000000000000,
    "_BRANCH_ARM_VIP_WINDOW": 0x200,
    "_BRANCH_ARM_MAX_BLOCKS": 128,
}

# Maps a class of cfg_vm_deobfuscation.py to the methods that each class of its MRO provides. A name has the
# prefix "p:" for a property, "s:" for a static method and "c:" for a class method.
PROVIDERS = {
    "CFGVMDeobfuscation": {
        "CFGVMDeobfuscation": (
            "__getstate__",
            "__init__",
            "_apply_symbolizations",
            "_branch_arm_label",
            "_branch_arm_vip",
            "_call_by_ret_callee",
            "_create_cfgnode",
            "_create_initial_state",
            "_create_new_call_stack",
            "_ctf_fd_read_pos_finder_enabled_for_state",
            "_ctf_update_fd_read_pos_successors",
            "_entry_sp",
            "_entry_vip_mismatch",
            "_filter_insane_successors",
            "_get_block_size_hints",
            "_get_simsuccessors",
            "_get_successors",
            "_get_symbolic_function_initial_state",
            "_graph_get_node",
            "_handle_successor",
            "_hook_other_function",
            "_is_codeless_target",
            "_is_start_addr",
            "_job_queue_empty",
            "_job_superseded",
            "_join_instance_vpc",
            "_jumps_into_vm",
            "_memo_simsuccessors",
            "_merge_at_native_join",
            "_post_analysis",
            "_post_handle_job_debug",
            "_post_job_handling",
            "_pre_analysis",
            "_pre_job_handling",
            "_process_hints",
            "_record_block_entry_vip",
            "_record_entry_seeds",
            "_record_same_ip_split_guard",
            "_record_vpc_reg_for_merge_point",
            "_remove_non_return_edges",
            "_reset_state_mode",
            "_returns_to_caller",
            "_returns_to_code",
            "_seed_scan",
            "_stale_vip_switch",
            "_track_operand_regs",
            "_track_vip_reg",
            "_try_resolving_indirect_jumps",
            "_update_function_callsites",
            "_update_function_transition_graph",
            "_vm_mode_should_end",
            "_vm_region_tag_for",
            "_vm_state_split_var",
            "_vpc_escaped_byte_code",
            "c:_ctf_eval_state_one",
            "c:_ctf_state_fd_positions",
            "copy",
            "p:_nodes_by_addr",
            "s:_ctf_project_fd_read_pos_mode_enabled",
            "s:_ctf_unwrap_expr",
            "s:_differing_locations",
            "s:_eval_target_like_ip",
            "s:_generate_block_id",
            "s:_is_indirect_jump",
            "s:_on_vm_entry_frame",
            "s:_reset_vip_finder",
            "s:_single_value",
            "s:_state_cur_vm_reg",
            "s:_successor_addrs",
            "s:_vm_region_tag",
        ),
        "CFGEmulated": (
            "__setstate__",
            "_add_additional_edges",
            "_backward_slice_indirect",
            "_clean_pending_exits",
            "_detect_loops",
            "_get_callsites",
            "_get_nx_paths",
            "_get_one_pending_job",
            "_graph_add_edge",
            "_handle_actions",
            "_handle_job_without_successors",
            "_immediate_dominators",
            "_intra_analysis",
            "_is_address_executable",
            "_iteratively_clean_pending_exits",
            "_job_key",
            "_job_sorting_key",
            "_post_process_successors",
            "_pre_handle_successor_state",
            "_push_unresolvable_run",
            "_quasi_topological_sort",
            "_sanitize_parameters",
            "_sanitize_starts",
            "_search_for_function_hints",
            "_symbolically_back_traverse",
            "_update_thumb_addrs",
            "downsize",
            "force_unroll_loops",
            "get_function_subgraph",
            "get_subgraph",
            "get_topological_order",
            "immediate_dominators",
            "immediate_postdominators",
            "p:context_sensitivity_level",
            "p:deadends",
            "p:graph",
            "p:unresolvables",
            "remove_cycles",
            "remove_fakerets",
            "resume",
            "s:_block_id_addr",
            "s:_block_id_callstack_key",
            "s:_block_id_current_func_addr",
            "s:_block_id_repr",
            "s:_convert_indirect_jump_targets_to_states",
            "s:_is_call_jumpkind",
            "unroll_loops",
        ),
        "ForwardAnalysis": (
            "_add_input_state",
            "_analysis_core_baremetal",
            "_analysis_core_graph",
            "_analyze",
            "_compare_states",
            "_get_and_update_input_state",
            "_get_input_state",
            "_initial_abstract_state",
            "_insert_job",
            "_merge_jobs",
            "_merge_states",
            "_node_key",
            "_peek_job",
            "_process_input_state_for_successor",
            "_process_job_and_get_successors",
            "_remove_job",
            "_run_on_node",
            "_should_widen_jobs",
            "_widen_jobs",
            "abort",
            "has_job",
            "p:jobs",
            "p:should_abort",
        ),
        "CFGBase": (
            "__contains__",
            "_addr_hooked_or_syscall",
            "_addr_in_exec_memory_regions",
            "_addr_to_funcaddr",
            "_addrs_belong_to_same_section",
            "_addrs_belong_to_same_segment",
            "_alignment_verdicts",
            "_alignment_verdicts_from_graphs",
            "_analyze_function_features",
            "_arm_thumb_filter_jump_successors",
            "_cleanup_analysis_jobs",
            "_create_functions_of_builder",
            "_deregister_analysis_job",
            "_determine_function_returning",
            "_drop_padded_jump_targets",
            "_ends_with_delay_slot",
            "_ends_with_unresolvable_call",
            "_executable_memory_regions",
            "_fast_memory_load_bytes",
            "_fast_memory_load_pointer",
            "_function_add_x87_node",
            "_function_completed",
            "_function_records_of_builder",
            "_function_tail_end",
            "_functions_builder",
            "_get_finished_functions",
            "_goout_site_successors",
            "_graph_bfs_custom",
            "_graph_traversal_handler",
            "_ijr_stmt_block",
            "_indirect_jump_encountered",
            "_indirect_jump_resolved",
            "_indirect_jump_unresolved",
            "_initialize_cfg",
            "_inside_regions",
            "_is_likely_function_thunk",
            "_is_mips_jump_through_t9",
            "_is_region_extremely_sparse",
            "_is_single_jump_block",
            "_is_tail_call_optimization",
            "_iteratively_analyze_function_features",
            "_lift",
            "_load_func_addr_and_names_from_hints",
            "_load_func_addrs_from_eh_frame",
            "_load_func_addrs_from_symbols",
            "_make_completed_functions",
            "_make_functions_in_rust",
            "_mark_function_alignments_from_graphs",
            "_mark_function_alignments_in",
            "_merge_cfgnodes",
            "_move_indirect_jump_records",
            "_node_key_to_snippet",
            "_nodes_reached_by_startpoint",
            "_normalize_core",
            "_normalize_jump_tables",
            "_normalize_with_rust",
            "_object_has_executable_sections",
            "_object_has_executable_segments",
            "_padded_jump_blocks",
            "_process_irrational_function_starts",
            "_process_irrational_functions",
            "_process_jump_table_targeted_functions",
            "_process_one_indirect_jump",
            "_process_unresolved_indirect_jumps",
            "_prune_taken_jump_targets",
            "_register_analysis_job",
            "_remove_dummy_plt_stubs",
            "_remove_stub_and_empty_functions",
            "_remove_unresolvable_jump_edge",
            "_resolve_indirect_jump_timelessly",
            "_should_skip_region",
            "_store_functions_of_builder",
            "_timeless_precheck",
            "_to_snippet",
            "c:_get_nop_length",
            "generate_index",
            "get_loop_back_edges",
            "is_thumb_addr",
            "make_copy",
            "make_functions",
            "mark_function_alignments",
            "normalize",
            "output",
            "p:_nodes",
            "p:functions",
            "p:model",
            "p:normalized",
            "p:regions",
            "record_memory_data_addr",
            "remove_edge",
            "reset_memory_data_addrs",
            "s:_clear_function_x87_info",
            "s:_graph_backed",
            "s:_irrational_start_candidates",
            "s:_is_noop_block",
            "s:_is_noop_insn",
            "s:_is_noop_jump_block",
            "s:_last_decoded_ins_addr",
            "s:_one_fakeret_node_key",
        ),
        "Analysis": (
            "__repr__",
            "_finish_progress",
            "_initialize_progressbar",
            "_release_gil",
            "_resilience",
            "_update_progress",
            "p:ram_usage",
        ),
    },
    "CFGJob": {
        "CFGJob": (
            "__hash__",
            "__init__",
            "p:block_id",
            "p:is_syscall",
        ),
        "CFGJobBase": (
            "__repr__",
            "call_stack_copy",
            "get_call_stack_suffix",
            "p:call_stack",
            "p:current_stack_pointer",
            "p:func_addr",
        ),
    },
    "PendingJob": {
        "PendingJob": (
            "__eq__",
            "__hash__",
            "__init__",
            "__repr__",
        ),
    },
}


def providers(cls) -> dict[str, tuple[str, ...]]:
    """
    Get the methods and properties that resolve on `cls`, grouped by the class that provides them. We skip `object`
    and `Generic`.
    """
    result: dict[str, list[str]] = {}
    seen = set()
    for klass in cls.__mro__:
        if klass.__name__ in {"object", "Generic"}:
            continue
        for name, attr in vars(klass).items():
            if name in seen:
                continue
            seen.add(name)
            if isinstance(attr, property):
                name = "p:" + name
            elif isinstance(attr, staticmethod):
                name = "s:" + name
            elif isinstance(attr, classmethod):
                name = "c:" + name
            elif not inspect.isfunction(attr):
                continue
            result.setdefault(klass.__name__, []).append(name)
    return {klass: tuple(sorted(names)) for klass, names in result.items()}


class TestVMCFGClassLayout(unittest.TestCase):
    maxDiff = None

    def test_mro(self):
        for name, mro in MRO.items():
            cls = getattr(cfg_vm_deobfuscation, name)
            assert tuple(klass.__name__ for klass in cls.__mro__) == mro, name

    def test_providers(self):
        for name in CLASSES:
            self.assertEqual(providers(getattr(cfg_vm_deobfuscation, name)), PROVIDERS[name], name)

    def test_class_attributes(self):
        attrs = {
            name: value
            for name, value in vars(CFGVMDeobfuscation).items()
            if not name.startswith("__") and isinstance(value, (int, str, frozenset, tuple))
        }
        assert attrs == CLASS_ATTRIBUTES
        fresh_vpc_block_addrs = cfg_vm_deobfuscation._DEFAULT_FRESH_VPC_BLOCK_ADDRS
        assert fresh_vpc_block_addrs == frozenset({0x16B9BAB51A1})
        for name in CLASSES:
            assert "__slots__" not in vars(getattr(cfg_vm_deobfuscation, name)), name
        assert cfg_vm_deobfuscation.l.name == "angr.analyses.cfg.cfg_vm_deobfuscation"

    def test_init_signature(self):
        assert str(inspect.signature(CFGVMDeobfuscation.__init__)) == INIT_SIGNATURE

    def test_model_argument(self):
        proj = angr.load_shellcode(b"\xc3", "AMD64", selfmodifying_code=True)

        def build(**kwargs):
            return proj.analyses.CFGVMDeobfuscation(
                no_construct=True, initial_state=proj.factory.blank_state(), **kwargs
            )

        cfg = build()
        assert type(cfg.model) is VMCFGModel
        assert proj.kb.cfgs[cfg.model.ident] is cfg.model
        assert cfg._graph is cfg.model.graph
        assert cfg._graph_visitor is None

        # a given model is the model that the analysis writes to, as in CFGEmulated
        model = VMCFGModel("given", addr_type="block_id")
        cfg = build(model=model)
        assert cfg.model is model
        assert cfg._graph is model.graph
        assert cfg._graph_visitor is None

        with self.assertRaises(AngrCFGError):
            build(model=CFGModel("plain"))

    def test_registration(self):
        preset = AnalysesHub._presets["default"]
        assert preset.request_plugin("CFGVMDeobfuscation") is CFGVMDeobfuscation
        assert preset.request_plugin("CFGEmulated") is angr.analyses.CFGEmulated


if __name__ == "__main__":
    unittest.main()
