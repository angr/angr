"""
The per-project state of VM deobfuscation.

`VMDeobfuscationContext` is a knowledge base plugin that holds the values that the CFG, the symbolizer, the engine
mixins and the decompilation stages of VM deobfuscation share. `vm_context` returns the context of a project.

The context also owns the tuning options of VM deobfuscation, which are a `VMDeobfuscationOptions`. `knob` reads a
tuning option of a project.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field, fields
from typing import Any

from angr.knowledge_plugins.plugin import KnowledgeBasePlugin

from .options import DEFAULT_OPTIONS, OPTION_NAMES, VMDeobfuscationOptions

PLUGIN_NAME = "vm_deobfuscation"

l = logging.getLogger(name=__name__)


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

    options: VMDeobfuscationOptions = field(default_factory=VMDeobfuscationOptions)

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
        Move the attributes of the project that have the name of a field of this context or the name of a tuning
        option into this context. Setting these attributes on the project is deprecated.
        """
        attrs = getattr(self._kb._project, "__dict__", None)
        if not attrs:
            return
        for name in sorted(_ADOPTED_NAMES.intersection(attrs)):
            value = attrs.pop(name)
            if name in OPTION_NAMES:
                l.warning(
                    "Setting project.%s is deprecated. Set vm_context(project).options.%s instead.", name, name
                )
                setattr(self.options, name, value)
            else:
                l.warning("Setting project.%s is deprecated. Set vm_context(project).%s instead.", name, name)
                setattr(self, name, value)


CONTEXT_FIELDS = frozenset(f.name for f in fields(VMDeobfuscationContext) if f.name not in {"_kb", "active", "options"})
_ADOPTED_NAMES = CONTEXT_FIELDS | OPTION_NAMES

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


def knob(project, name: str):
    """
    Get the value of a tuning option of VM deobfuscation for a project. A project without a VM deobfuscation context
    has the default of every tuning option.
    """
    try:
        ctx = project.kb._plugins.get(PLUGIN_NAME)
    except AttributeError:
        ctx = None
    return getattr(DEFAULT_OPTIONS if ctx is None else ctx.options, name)
