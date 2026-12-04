#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.engines.vm_deobfuscation"  # pylint:disable=redefined-builtin

import ast
import pathlib
import pickle
import unittest
from collections import defaultdict

import pyvex

import angr
from angr.analyses.vm_deobfuscation.vm_deobfuscation import VMDeobfuscation, _knob_bool, _knob_int
from angr.engines.vm_deobfuscation.context import (
    CONTEXT_FIELDS,
    KNOB_DEFAULTS,
    PLUGIN_NAME,
    existing_vm_context,
    knob,
    vm_context,
)
from angr.engines.vm_deobfuscation.heavy import _vm_deobfuscation_active

# the values that `Project.__init__` gave these attributes before the context existed
_PROJECT_DEFAULTS = {
    "merger_top_dict_debug": {},
    "symbolizer_top_expr_values": {},
    "symbolizer_solve_times": [],
    "to_symbolize": defaultdict(dict),
    "load_addr_mba_to_jump_addr_mapping": {},
    "new_block_id_embed_dict": None,
    "enc_stmt_addr_to_original": {},
    "simprocedures_to_remove": set(),
    "byte_code_regions": None,
    "vip_candidate_exclusions": None,
    "min_entropy_threshold": None,
    "start_deobfuscation_immediately": None,
    "global_counter": 0,
    "bt_ins_addrs": set(),
    "rdtsc_ins_addrs": set(),
    "unsolvable_expr_cache": {},
    "split_same_ips_block_addrs": defaultdict(list),
    "same_ip_split_guards": {},
    "vm_select_load_deltas": defaultdict(set),
    "symbolic_reads": {},
    "loop_start_nodes": set(),
    "vpc_reg_at_merge_points": {},
    "semantically_same_branch_points": set(),
    "updated_block_id_map": {},
    "existing_vpc_values": set(),
    "composite_vpc_values": set(),
    "vip_at_block_entry": {},
    "vm_entry_seeds": {},
    "vm_seed_contexts": {},
    "composite_vpc_by_pair": {},
    "composite_vpc_owners": {},
    "rep_movsb_addr": set(),
    "prev_symbolic_expr_locations": None,
    "synthetic_irsbs": {},
}

# file -> the attributes that the file reads from the project with `getattr` and that are not tuning options
_NON_KNOB_PROJECT_READS = {
    # `vm_context` reaches the knowledge base through the factory of the project
    "engines/vm_deobfuscation/context.py": {"factory", "__dict__"},
    # the dump writer saves these attributes of the stock Project
    "analyses/vm_deobfuscation/deobf_writer.py": {"selfmodifying_code", "use_sim_procedures", "_sim_procedures"},
}


def _project():
    return angr.load_shellcode(b"\xc3", "amd64")


def _is_project(expr) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id in {"project", "proj", "_project"}
    if isinstance(expr, ast.Attribute):
        return expr.attr in {"project", "_project"}
    # getattr(x, "project", None)
    return (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "getattr"
        and len(expr.args) >= 2
        and isinstance(expr.args[1], ast.Constant)
        and expr.args[1].value == "project"
    )


def _project_getattr_reads():
    """
    Yield the file, the line and the attribute name of each `getattr(project, "name", ...)` call in the files of angr
    that mention VM deobfuscation.
    """
    root = pathlib.Path(angr.__file__).parent
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root).as_posix()
        source = path.read_text()
        if "vm_deob" not in relative and "symbolizer" not in relative and "vm_deob" not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and _is_project(node.args[0])
            ):
                yield relative, node.lineno, node.args[1].value


class TestVMDeobfuscationContext(unittest.TestCase):
    def test_defaults(self):
        ctx = vm_context(_project())
        for name, default in _PROJECT_DEFAULTS.items():
            value = getattr(ctx, name)
            assert type(value) is type(default), name
            assert value == default, name
            if isinstance(default, defaultdict):
                assert value.default_factory is default.default_factory, name
        assert KNOB_DEFAULTS["enable_rep_movsb_shortcut"] is False

    def test_project_has_no_context_before_the_first_use(self):
        proj = _project()
        assert existing_vm_context(proj) is None
        assert PLUGIN_NAME not in proj.kb
        assert proj.factory.block_vex_provider is None
        ctx = vm_context(proj)
        assert vm_context(proj) is ctx
        assert existing_vm_context(proj) is ctx

    def test_attributes_assigned_on_the_project_move_into_the_context(self):
        proj = _project()
        regions = [(0x1000, 0x2000)]
        proj.byte_code_regions = regions
        ctx = vm_context(proj)
        assert ctx.byte_code_regions is regions
        assert "byte_code_regions" not in vars(proj)

        addrs = {0x1234}
        proj.bt_ins_addrs = addrs
        ctx.adopt_project_attributes()
        assert ctx.bt_ins_addrs is addrs
        assert CONTEXT_FIELDS.isdisjoint(vars(proj))

    def test_projects_do_not_share_state(self):
        ctx_a, ctx_b = vm_context(_project()), vm_context(_project())
        ctx_a.composite_vpc_values.add(1)
        ctx_a.to_symbolize[1]["reg"] = []
        assert not ctx_b.composite_vpc_values
        assert not ctx_b.to_symbolize

    def test_pickled_project_keeps_the_context(self):
        proj = _project()
        ctx = vm_context(proj)
        irsb = pyvex.IRSB.empty_block(proj.arch, 0x7000_0000, jumpkind="Ijk_Ret")
        ctx.synthetic_irsbs[irsb.addr] = irsb
        ctx.vm_select_load_deltas[0x10].add((0, 8))
        ctx.global_counter = 3

        fresh = pickle.loads(pickle.dumps(proj))
        fresh_ctx = vm_context(fresh)
        assert fresh_ctx is not ctx
        assert fresh_ctx.global_counter == 3
        assert fresh_ctx.vm_select_load_deltas == {0x10: {(0, 8)}}
        assert fresh.factory.block(irsb.addr).vex is fresh_ctx.synthetic_irsbs[irsb.addr]

    def test_factory_returns_the_block_of_a_synthetic_irsb(self):
        proj = _project()
        irsb = pyvex.IRSB.empty_block(proj.arch, 0x7000_0000, jumpkind="Ijk_Ret")
        vm_context(proj).synthetic_irsbs[irsb.addr] = irsb
        assert proj.factory.block(irsb.addr).vex is irsb
        # explicit bytes win over the synthetic IRSB
        assert proj.factory.block(irsb.addr, byte_string=b"\xc3").vex is not irsb
        assert proj.factory.block(0).vex is not irsb

    def test_engine_mixins_read_the_active_flag_of_the_context(self):
        proj = _project()
        assert not _vm_deobfuscation_active(proj)
        assert existing_vm_context(proj) is None
        proj.vm_deobfuscation = True
        assert not _vm_deobfuscation_active(proj)
        vm_context(proj).active = True
        assert _vm_deobfuscation_active(proj)
        assert not hasattr(angr.Project, "vm_deobfuscation")

    def test_checkpoints_save_fields_of_the_context(self):
        assert set(VMDeobfuscation._CHECKPOINT_PROJECT_ATTRS) <= CONTEXT_FIELDS

    def test_knob_reads_the_project_attribute_or_the_default(self):
        proj = _project()
        assert knob(proj, "ctf_vpc_max_index") == 0x100000
        proj.ctf_vpc_max_index = 5
        assert knob(proj, "ctf_vpc_max_index") == 5
        assert CONTEXT_FIELDS.isdisjoint(KNOB_DEFAULTS)

    def test_every_knob_reads_the_project_attribute_or_the_default(self):
        proj = _project()
        assert len(KNOB_DEFAULTS) == 110
        for name, default in KNOB_DEFAULTS.items():
            assert not hasattr(proj, name), name
            assert knob(proj, name) is default, name
            value = object()
            setattr(proj, name, value)
            assert knob(proj, name) is value, name
            assert knob(proj, name, default=1) is value, name

    def test_knob_takes_the_default_of_the_caller(self):
        proj = _project()
        assert knob(proj, "ctf_dynamic_entropy_delta_threshold") is None
        assert knob(proj, "ctf_dynamic_entropy_delta_threshold", default=0.1) == 0.1
        with self.assertRaises(KeyError):
            knob(proj, "not_a_knob", default=0)

    def test_knob_coercions(self):
        proj = _project()
        assert _knob_bool(proj, "vm_deob_draw_graphs") is True
        assert _knob_bool(proj, "vm_deob_draw_final_svg") is False
        assert _knob_bool(None, "vm_deob_gc_freeze_passes") is True
        for value, expected in (("0", False), ("off", False), ("No", False), ("", False), ("1", True), (0, False)):
            proj.vm_deob_draw_graphs = value
            assert _knob_bool(proj, "vm_deob_draw_graphs") is expected, value
        assert _knob_int(proj, "vm_deobf_post_sp_cleanup_dae_iterations") == 25
        assert _knob_int(None, "vm_deobf_post_store_load_dae_iterations") == 5
        proj.vm_deobf_post_local_memory_dae_iterations = None
        assert _knob_int(proj, "vm_deobf_post_local_memory_dae_iterations") == 15
        proj.vm_deobf_post_local_memory_dae_iterations = "3"
        assert _knob_int(proj, "vm_deobf_post_local_memory_dae_iterations") == 3

    def test_project_attributes_are_read_as_declared_knobs(self):
        reads = list(_project_getattr_reads())
        undeclared = [
            f"{path}:{lineno}: {name}"
            for path, lineno, name in reads
            if name not in KNOB_DEFAULTS and name not in _NON_KNOB_PROJECT_READS.get(path, ())
        ]
        assert not undeclared, undeclared
        # every entry of the allow-list is still in use
        seen = {(path, name) for path, _, name in reads}
        for path, names in _NON_KNOB_PROJECT_READS.items():
            for name in names:
                assert (path, name) in seen, (path, name)


if __name__ == "__main__":
    unittest.main()
