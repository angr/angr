"""
The tuning options of VM deobfuscation.

`VMDeobfuscationOptions` holds one field for each tuning option. The VM deobfuscation context of a project owns the
options of the project, and `vm_context(project).options` returns them.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any


@dataclass(slots=True)
class VMDeobfuscationOptions:
    """
    The tuning options of VM deobfuscation for one project.
    """

    # None means the smaller of `ctf_entropy_delta_threshold` and 0.10
    ctf_dynamic_entropy_delta_threshold: Any = None
    ctf_dynamic_region_size: int = 0x1000
    ctf_entropy_delta_threshold: float = 0.75
    ctf_vpc_allow_codeptr: bool = False
    ctf_vpc_allow_reg_ptr: bool = False
    ctf_vpc_allow_stack_store_raw_offset: bool = False
    ctf_vpc_allow_zero: bool = False
    ctf_vpc_allow_zero_reg_index: bool = True
    ctf_vpc_allow_zero_stack_raw_offset: bool = True
    ctf_vpc_cache_evals: bool = True
    ctf_vpc_current_source_bonus: int = 24
    ctf_vpc_debug: bool = False
    ctf_vpc_delta_threshold: int = 15
    ctf_vpc_eval_cache_size: int = 200000
    ctf_vpc_fd_read_pos_allow_initial: bool = False
    ctf_vpc_fd_read_pos_candidate: bool = False
    ctf_vpc_fd_read_pos_commit_unchanged_simprocedures: bool = False
    ctf_vpc_fd_read_pos_fast_path: bool = False
    ctf_vpc_fd_read_pos_fast_path_score: int = 80
    ctf_vpc_fd_read_pos_ignore_stores: bool = False
    ctf_vpc_fd_read_pos_initial_requires_namespace: bool = False
    ctf_vpc_fd_read_pos_mode: Any = None
    ctf_vpc_fd_read_pos_namespace_addrs: Any = None
    ctf_vpc_fd_read_pos_namespace_modulus: Any = None
    ctf_vpc_fd_read_pos_namespace_stride: int = 0
    ctf_vpc_fd_read_pos_preserve_block_entry_vpc: bool = False
    ctf_vpc_fd_read_pos_sticky: bool = False
    ctf_vpc_find_mid_block: bool = False
    ctf_vpc_locked_source_fast_path: bool = True
    ctf_vpc_locked_source_score: int = 64
    ctf_vpc_max_index: int = 0x100000
    ctf_vpc_pointer_source_bonus: int = 8
    ctf_vpc_prefer_stack_index_over_pointer: bool = True
    ctf_vpc_reg_source_switch_penalty: int = 24
    ctf_vpc_region_lock_min_hits: int = 2
    ctf_vpc_region_stride: int = 0x10000
    ctf_vpc_require_deobfuscation_start: bool = False
    ctf_vpc_require_reg_write_for_locked_reg_index: bool = True
    ctf_vpc_require_reg_write_for_reg_index_source_switch: bool = True
    ctf_vpc_require_reg_write_to_advance_reg_index: bool = True
    ctf_vpc_require_stack_index_use: bool = True
    ctf_vpc_require_stack_pointer_use: bool = True
    ctf_vpc_same_value_source_switch_penalty: int = 32
    ctf_vpc_score_threshold: int = 10
    ctf_vpc_skip_store_candidates_when_reg_index_locked: bool = True
    ctf_vpc_source_history_limit: int = 256
    ctf_vpc_source_switch_min_delta_hits: int = 2
    ctf_vpc_source_switch_min_missing_count: int = 2
    ctf_vpc_stack_raw_block_fast_path: bool = True
    ctf_vpc_stack_raw_cached_slot_score: int = 18
    ctf_vpc_stack_raw_cached_source_score: int = 16
    ctf_vpc_stack_raw_commit_on_store: bool = True
    ctf_vpc_stack_raw_compact_namespaces: bool = True
    ctf_vpc_stack_raw_current_slot_score: int = 36
    ctf_vpc_stack_raw_current_source_score: int = 32
    ctf_vpc_stack_raw_pending_base_score: int = 24
    ctf_vpc_stack_raw_preserve_block_entry_vpc: bool = True
    ctf_vpc_stack_raw_round_namespaces: bool = True
    ctf_vpc_stack_raw_skip_non_current_stores: bool = True
    ctf_vpc_stack_raw_slot_score: int = 28
    ctf_vpc_stack_raw_source_score: int = 40
    ctf_vpc_stack_raw_store_fast_path: bool = True
    ctf_vpc_stack_raw_use_passive_slot_candidates: bool = False
    ctf_vpc_stack_scan_size: int = 0x80
    ctf_vpc_stack_store_ptr_allow_unconfirmed_block_fast_path: bool = False
    ctf_vpc_stack_store_ptr_allow_unconfirmed_store: bool = False
    ctf_vpc_stack_store_ptr_allow_unconfirmed_store_only: bool = False
    ctf_vpc_stack_store_ptr_block_fast_path: bool = False
    ctf_vpc_stack_store_ptr_commit_on_store: bool = False
    ctf_vpc_stack_store_ptr_fast_path: bool = False
    ctf_vpc_stack_store_ptr_fast_path_score: int = 80
    ctf_vpc_stack_store_ptr_mode: Any = None
    ctf_vpc_stack_store_ptr_preserve_block_entry_vpc: bool = False
    ctf_vpc_stack_store_ptr_skip_non_current_stores: bool = True
    ctf_vpc_stack_store_ptr_store_only: bool = False
    ctf_vpc_sticky_pointer_source: bool = True
    ctf_vpc_sticky_stack_raw_source: bool = True
    ctf_vpc_sticky_stack_store_ptr_source: bool = True
    ctf_vpc_use_locked_regions: bool = True
    ctf_vpc_verify_eval_cache: bool = False
    enable_pre_decompilation_vex_simplifications: bool = False
    enable_rep_movsb_shortcut: bool = False
    symbolizer_cache_evals: bool = True
    symbolizer_eval_cache_size: int = 200000
    vip_candidate_min_use_score: int = 12
    vip_candidate_strong_use_score: int = 36
    vip_candidate_use_filter: bool = True
    vip_candidate_use_score_slack: int = 24
    vip_discarded_value_filter: bool = True
    vip_popped_value_filter: bool = True
    vm_deob_bas_block_fixpoint: bool = True
    vm_deob_block_memo: bool = True
    vm_deob_block_memo_passes: Any = None
    vm_deob_clobber_volatile: bool = False
    vm_deob_concretize_cache: bool = True
    vm_deob_converge_loops: bool = True
    vm_deob_copy_irsbs_on_model_rebuild: bool = False
    vm_deob_dae_block_fixpoint: bool = True
    vm_deob_dae_first_overwrite: bool = True
    vm_deob_dae_syntactic_prepass: bool = True
    vm_deob_draw_final_svg: bool = False
    vm_deob_draw_graphs: bool = True
    vm_deob_dump_cfg_pickles: bool = False
    vm_deob_dump_only: bool = False
    vm_deob_dump_path: Any = None
    vm_deob_entry_seeds: bool = True
    vm_deob_exploration_memo: bool = True
    vm_deob_exploration_memo_max_growth_gb: Any = None
    vm_deob_exploration_memo_max_records: Any = None
    vm_deob_exploration_memo_min_available_gb: Any = None
    vm_deob_exploration_memo_single_replay: bool = False
    vm_deob_fold_concrete_tmps: bool = True
    vm_deob_gc_freeze_passes: bool = True
    vm_deob_join_whole_chains: bool = True
    vm_deob_skip_unchanged_nodes: bool = True
    vm_deob_skip_unchanged_passes: bool = True
    vm_deob_store_load_block_fixpoint: bool = True
    vm_deob_symbolizer_skip_once_only_inputs: bool = True
    vm_deob_whole_dae_untracked_tmps: bool = True
    vm_deobf_post_local_memory_dae_iterations: int = 15
    vm_deobf_post_sp_cleanup_dae_iterations: int = 25
    vm_deobf_post_store_load_dae_iterations: int = 5

    def update(self, values: dict[str, Any]) -> None:
        """
        Set the tuning options in a dict of option names -> values.
        """
        for name, value in values.items():
            setattr(self, name, value)


OPTION_NAMES = frozenset(f.name for f in fields(VMDeobfuscationOptions))
DEFAULT_OPTIONS = VMDeobfuscationOptions()
