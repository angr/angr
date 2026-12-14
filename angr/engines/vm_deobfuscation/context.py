"""
The per-project state of VM deobfuscation.

`VMDeobfuscationContext` is a knowledge base plugin that holds the values that the CFG, the symbolizer, the engine
mixins and the decompilation stages of VM deobfuscation share. `vm_context` returns the context of a project.

The tuning options of VM deobfuscation are plain attributes that the caller sets on the project. `knob` reads a tuning
option, and `KNOB_DEFAULTS` holds the default of each tuning option.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field, fields
from typing import Any

from angr.knowledge_plugins.plugin import KnowledgeBasePlugin

PLUGIN_NAME = "vm_deobfuscation"


def _dict_of_dicts():
    return defaultdict(dict)


def _dict_of_lists():
    return defaultdict(list)


def _dict_of_sets():
    return defaultdict(set)


@dataclass(slots=True, eq=False, repr=False)
class VMDeobfuscationContext:
    """
    The values that the stages of VM deobfuscation share for one project.
    """

    _kb: Any = None

    # True while a VMDeobfuscation analysis runs on the project, and on a project that replays a dump of VM
    # deobfuscation. The engine mixins only change the execution when this flag is True.
    active: bool = False

    merger_top_dict_debug: dict = field(default_factory=dict)
    symbolizer_top_expr_values: dict = field(default_factory=dict)
    symbolizer_solve_times: list = field(default_factory=list)
    to_symbolize: dict = field(default_factory=_dict_of_dicts)
    load_addr_mba_to_jump_addr_mapping: dict = field(default_factory=dict)
    new_block_id_embed_dict: dict | None = None
    enc_stmt_addr_to_original: dict = field(default_factory=dict)
    simprocedures_to_remove: set = field(default_factory=set)
    byte_code_regions: Any = None
    # the override of the VIP candidate exclusions of `VMPointerTrackingMixin.find_vip`, or None for the built-in
    # exclusions
    vip_candidate_exclusions: frozenset | None = None
    min_entropy_threshold: float | None = None
    start_deobfuscation_immediately: bool | None = None
    global_counter: int = 0
    bt_ins_addrs: set = field(default_factory=set)
    rdtsc_ins_addrs: set = field(default_factory=set)
    unsolvable_expr_cache: dict = field(default_factory=dict)
    split_same_ips_block_addrs: dict = field(default_factory=_dict_of_lists)
    # A map from the block ID of a same-ip split to `(register offset, {successor VPC: register value})`.
    # See `CFGVMDeobfuscation._record_same_ip_split_guard`.
    same_ip_split_guards: dict = field(default_factory=dict)
    # a map from the address of a VM select load to `{(slot address - stack part of the load address, size)}`
    vm_select_load_deltas: dict = field(default_factory=_dict_of_sets)
    symbolic_reads: dict = field(default_factory=dict)
    loop_start_nodes: set = field(default_factory=set)
    vpc_reg_at_merge_points: dict = field(default_factory=dict)
    semantically_same_branch_points: set = field(default_factory=set)
    updated_block_id_map: dict = field(default_factory=dict)
    existing_vpc_values: set = field(default_factory=set)
    # VPC keys that are not bytecode addresses, such as sums of branch targets and loop unroll IDs
    composite_vpc_values: set = field(default_factory=set)
    # a map from a block ID to `(register offset, size, value)` of the VIP when the VM CFG entered the block
    vip_at_block_entry: dict = field(default_factory=dict)
    # A map from a block ID to the VM bookkeeping values that every arrival agreed on, or None. See `entry_seeds`.
    vm_entry_seeds: dict = field(default_factory=dict)
    # A map from a VM context base register offset to the `(first, end)` byte offsets of the context. See
    # `entry_seeds.seed_locations`.
    vm_seed_contexts: dict = field(default_factory=dict)
    # Maps between a pair of branch targets and its stand-in VPC. See `vpc_labels.composite_vpc`.
    composite_vpc_by_pair: dict = field(default_factory=dict)
    composite_vpc_owners: dict = field(default_factory=dict)
    rep_movsb_addr: set = field(default_factory=set)
    prev_symbolic_expr_locations: Any = None
    prev_symbolic_expr_locations_blockwise: Any = None
    # a map from an address to the IRSB of a block that was created and not lifted from the binary
    synthetic_irsbs: dict = field(default_factory=dict)

    # the sp that the VM CFG was traced with
    vm_sp_start_value: int | None = None
    # the image pages that the devirtualized function stores to
    vm_written_image_pages: list | None = None
    # the address of the extern byte `__ambiguous_successor`
    vm_ambiguous_successor_marker: int | None = None
    # `(recorded address, address in this project)` of `__ambiguous_successor` for a loaded dump
    _vm_marker_remap: tuple | None = None

    symbolizer_eval_cache: dict | None = None
    vip_block_use_scores_cache: dict | None = None
    vip_block_reg_writes_cache: dict | None = None
    ctf_text_entropy: float | None = None
    ctf_static_entropy_regions: list | None = None
    artifact_store: Any = None
    # value sets of the address expressions of bounded loads, by their variable-renamed form
    vm_bounded_load_memo: dict = field(default_factory=dict)
    vm_call_by_ret_callees: dict = field(default_factory=dict)
    # A dict of the block IDs of joined nodes -> the block IDs of the last blocks that joining appended to them
    joined_chain_tails: dict = field(default_factory=dict)
    vm_ambiguous_successor_blocks: list = field(default_factory=list)

    def set_kb(self, kb):
        self._kb = kb

    def copy(self):
        raise NotImplementedError

    def synthetic_irsb(self, addr):
        return self.synthetic_irsbs.get(addr, None)

    def adopt_project_attributes(self) -> None:
        """
        Move the attributes of the project that have the name of a field of this context into this context.
        A caller that assigns `project.byte_code_regions` keeps working this way.
        """
        attrs = getattr(self._kb._project, "__dict__", None)
        if not attrs:
            return
        for name in CONTEXT_FIELDS.intersection(attrs):
            setattr(self, name, attrs.pop(name))


CONTEXT_FIELDS = frozenset(f.name for f in fields(VMDeobfuscationContext) if f.name not in {"_kb", "active"})

KnowledgeBasePlugin.register_default(PLUGIN_NAME, VMDeobfuscationContext)


def vm_context(project) -> VMDeobfuscationContext:
    """
    Get the VM deobfuscation context of a project. We create the context on first use.
    """
    kb = project.kb
    if PLUGIN_NAME in kb._plugins:
        return kb._plugins[PLUGIN_NAME]
    ctx = kb.get_plugin(PLUGIN_NAME)
    ctx.adopt_project_attributes()
    # `project.factory.block` returns the synthetic IRSB of an address that has one
    factory = getattr(project, "factory", None)
    if factory is not None and getattr(factory, "block_vex_provider", None) is None:
        factory.block_vex_provider = ctx.synthetic_irsb
    return ctx


def existing_vm_context(project) -> VMDeobfuscationContext | None:
    """
    Get the VM deobfuscation context of a project, or None when VM deobfuscation never used the project.
    """
    return project.kb._plugins.get(PLUGIN_NAME)


def vm_entry_sp_alignment(project) -> tuple[int, int]:
    """
    Get `(modulus, residue)` of sp on entry to a devirtualized VM body.

    VM deobfuscation explores the VM body from a state whose sp is preconstrained to one value. The value is
    the `vm_sp_start_value` of the VM deobfuscation context, or `arch.initial_sp` of a blank state when it is not set.
    """
    ctx = existing_vm_context(project)
    start = None if ctx is None else ctx.vm_sp_start_value
    if start is None:
        start = project.arch.initial_sp
    return 1 << 16, start & 0xFFFF


# the default of each tuning option that `knob` reads
KNOB_DEFAULTS: dict[str, Any] = {
    # The reader of this tuning option passes its own default, which is derived from `ctf_entropy_delta_threshold`.
    "ctf_dynamic_entropy_delta_threshold": None,
    "ctf_dynamic_region_size": 0x1000,
    "ctf_entropy_delta_threshold": 0.75,
    "ctf_vpc_allow_codeptr": False,
    "ctf_vpc_allow_reg_ptr": False,
    "ctf_vpc_allow_stack_store_raw_offset": False,
    "ctf_vpc_allow_zero": False,
    "ctf_vpc_allow_zero_reg_index": True,
    "ctf_vpc_allow_zero_stack_raw_offset": True,
    "ctf_vpc_cache_evals": True,
    "ctf_vpc_current_source_bonus": 24,
    "ctf_vpc_debug": False,
    "ctf_vpc_delta_threshold": 15,
    "ctf_vpc_eval_cache_size": 200000,
    "ctf_vpc_fd_read_pos_commit_unchanged_simprocedures": False,
    "ctf_vpc_fd_read_pos_fast_path_score": 80,
    "ctf_vpc_fd_read_pos_initial_requires_namespace": False,
    "ctf_vpc_fd_read_pos_mode": None,
    "ctf_vpc_fd_read_pos_namespace_addrs": None,
    "ctf_vpc_fd_read_pos_namespace_modulus": None,
    "ctf_vpc_fd_read_pos_namespace_stride": 0,
    "ctf_vpc_fd_read_pos_preserve_block_entry_vpc": False,
    "ctf_vpc_find_mid_block": False,
    "ctf_vpc_locked_source_fast_path": True,
    "ctf_vpc_locked_source_score": 64,
    "ctf_vpc_max_index": 0x100000,
    "ctf_vpc_pointer_source_bonus": 8,
    "ctf_vpc_prefer_stack_index_over_pointer": True,
    "ctf_vpc_reg_source_switch_penalty": 24,
    "ctf_vpc_region_lock_min_hits": 2,
    "ctf_vpc_region_stride": 0x10000,
    "ctf_vpc_require_deobfuscation_start": False,
    "ctf_vpc_require_reg_write_for_locked_reg_index": True,
    "ctf_vpc_require_reg_write_for_reg_index_source_switch": True,
    "ctf_vpc_require_reg_write_to_advance_reg_index": True,
    "ctf_vpc_require_stack_index_use": True,
    "ctf_vpc_require_stack_pointer_use": True,
    "ctf_vpc_same_value_source_switch_penalty": 32,
    "ctf_vpc_score_threshold": 10,
    "ctf_vpc_skip_store_candidates_when_reg_index_locked": True,
    "ctf_vpc_source_history_limit": 256,
    "ctf_vpc_source_switch_min_delta_hits": 2,
    "ctf_vpc_source_switch_min_missing_count": 2,
    "ctf_vpc_stack_raw_block_fast_path": True,
    "ctf_vpc_stack_raw_cached_slot_score": 18,
    "ctf_vpc_stack_raw_cached_source_score": 16,
    "ctf_vpc_stack_raw_commit_on_store": True,
    "ctf_vpc_stack_raw_compact_namespaces": True,
    "ctf_vpc_stack_raw_current_slot_score": 36,
    "ctf_vpc_stack_raw_current_source_score": 32,
    "ctf_vpc_stack_raw_pending_base_score": 24,
    "ctf_vpc_stack_raw_preserve_block_entry_vpc": True,
    "ctf_vpc_stack_raw_round_namespaces": True,
    "ctf_vpc_stack_raw_skip_non_current_stores": True,
    "ctf_vpc_stack_raw_slot_score": 28,
    "ctf_vpc_stack_raw_source_score": 40,
    "ctf_vpc_stack_raw_store_fast_path": True,
    "ctf_vpc_stack_raw_use_passive_slot_candidates": False,
    "ctf_vpc_stack_scan_size": 0x80,
    "ctf_vpc_stack_store_ptr_fast_path_score": 80,
    "ctf_vpc_stack_store_ptr_mode": None,
    "ctf_vpc_stack_store_ptr_preserve_block_entry_vpc": False,
    "ctf_vpc_stack_store_ptr_skip_non_current_stores": True,
    "ctf_vpc_sticky_pointer_source": True,
    "ctf_vpc_sticky_stack_raw_source": True,
    "ctf_vpc_sticky_stack_store_ptr_source": True,
    "ctf_vpc_use_locked_regions": True,
    "ctf_vpc_verify_eval_cache": False,
    "enable_pre_decompilation_vex_simplifications": False,
    "enable_rep_movsb_shortcut": False,
    "symbolizer_cache_evals": True,
    "symbolizer_eval_cache_size": 200000,
    "vip_candidate_min_use_score": 12,
    "vip_candidate_strong_use_score": 36,
    "vip_candidate_use_filter": True,
    "vip_candidate_use_score_slack": 24,
    "vip_discarded_value_filter": True,
    "vip_popped_value_filter": True,
    "vm_deob_bas_block_fixpoint": True,
    "vm_deob_block_memo": True,
    "vm_deob_block_memo_passes": None,
    "vm_deob_clobber_volatile": False,
    "vm_deob_concretize_cache": True,
    "vm_deob_converge_loops": True,
    "vm_deob_copy_irsbs_on_model_rebuild": False,
    "vm_deob_dae_block_fixpoint": True,
    "vm_deob_dae_first_overwrite": True,
    "vm_deob_dae_syntactic_prepass": True,
    "vm_deob_draw_final_svg": False,
    "vm_deob_draw_graphs": True,
    "vm_deob_dump_cfg_pickles": False,
    "vm_deob_dump_only": False,
    "vm_deob_dump_path": None,
    "vm_deob_entry_seeds": True,
    "vm_deob_exploration_memo": True,
    "vm_deob_exploration_memo_max_growth_gb": None,
    "vm_deob_exploration_memo_max_records": None,
    "vm_deob_exploration_memo_min_available_gb": None,
    "vm_deob_exploration_memo_single_replay": False,
    "vm_deob_fold_concrete_tmps": True,
    "vm_deob_gc_freeze_passes": True,
    "vm_deob_join_whole_chains": True,
    "vm_deob_skip_unchanged_nodes": True,
    "vm_deob_skip_unchanged_passes": True,
    "vm_deob_store_load_block_fixpoint": True,
    "vm_deob_symbolizer_skip_once_only_inputs": True,
    "vm_deob_whole_dae_untracked_tmps": True,
    "vm_deobf_post_local_memory_dae_iterations": 15,
    "vm_deobf_post_sp_cleanup_dae_iterations": 25,
    "vm_deobf_post_store_load_dae_iterations": 5,
}


_DECLARED_DEFAULT = object()


def knob(project, name: str, default=_DECLARED_DEFAULT):
    """
    Get the value of a tuning option of VM deobfuscation, which is the attribute `name` of the project when the
    caller set this attribute, and the default of the tuning option otherwise.

    :param default: The default to use instead of the default in `KNOB_DEFAULTS`.
    """
    declared = KNOB_DEFAULTS[name]
    return getattr(project, name, declared if default is _DECLARED_DEFAULT else default)
