#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

from angr.enums import Flavors

__package__ = __package__ or "tests.serialization"  # pylint:disable=redefined-builtin

import os
import shutil
import sqlite3
import tempfile
import unittest
from collections import Counter
from unittest import mock

import archinfo
import cle

import angr
from angr.analyses.decompiler.decompilation_cache import DecompilationCache
from angr.analyses.decompiler.structured_codegen import DummyStructuredCodeGenerator
from angr.analyses.decompiler.structured_codegen.c import CConstant
from angr.angrdb import AngrDB
from angr.calling_conventions import SimCCMicrosoftAMD64, SimCCSystemVAMD64
from angr.knowledge_plugins import structured_code as structured_code_mod
from angr.knowledge_plugins.callsite_prototypes import CallsitePrototypeKind
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.knowledge_plugins.structured_code import SpillingDecompilationDict
from angr.knowledge_plugins.variables.spilling_vardict import SpillingVariableInternalDict
from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
from angr.procedures.definitions import SIM_TYPE_COLLECTIONS, SimTypeCollection
from angr.sim_type import SimStruct, SimTypeChar, SimTypeFunction, SimTypeInt, SimTypePointer
from angr.sim_variable import SimMemoryVariable
from angr.utils.types import find_type_refs
from tests.common import bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestDb(unittest.TestCase):
    @staticmethod
    def _roundtrip_angrdb(proj, db_file):
        AngrDB(proj, nullpool=True).dump(db_file)
        return AngrDB(nullpool=True).load(db_file)

    @staticmethod
    def _assert_loader_state(proj, backend_cls, arch_name):
        assert isinstance(proj.loader.main_object, backend_cls)
        assert proj.arch.name == arch_name

    def test_angrdb_fauxware(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg: angr.analyses.CFGFast = proj.analyses.CFGFast(data_references=True, cross_references=True, normalize=True)
        proj.kb.comments[proj.entry] = "Entry point"

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")

        db = AngrDB(proj, nullpool=True)
        db.dump(db_file)

        db1 = AngrDB(nullpool=True)
        new_proj = db1.load(db_file)

        assert len(list(new_proj.kb.cfgs["CFGFast"].nodes())) == len(list(cfg.model.nodes()))
        assert len(new_proj.kb.functions) == len(proj.kb.functions)

        # compare each function
        for func in proj.kb.functions.values():
            new_func = new_proj.kb.functions[func.addr]

            assert func.addr == new_func.addr
            assert func.normalized == new_func.normalized

            assert len(func.transition_graph.nodes()) == len(new_func.transition_graph.nodes())
            assert {x.addr for x in func.transition_graph.nodes()} == {
                x.addr for x in new_func.transition_graph.nodes()
            }
            assert len(func.transition_graph.edges()) == len(new_func.transition_graph.edges())

            # new_func (which is just loaded out of angr db) should be marked as dirty so it can potentially be
            # saved to LMDB if it's evicted.
            assert new_func.dirty is True

        # compare call graph
        callgraph_nodes_old = set(proj.kb.callgraph.nodes)
        callgraph_nodes_new = set(new_proj.kb.callgraph.nodes)
        callgraph_edges_old = set(proj.kb.callgraph.edges)
        callgraph_edges_new = set(new_proj.kb.callgraph.edges)

        assert callgraph_nodes_old == callgraph_nodes_new
        assert callgraph_edges_old == callgraph_edges_new

        # compare CFG
        new_cfg = new_proj.kb.cfgs["CFGFast"]
        for node in cfg.model.nodes():
            new_node = new_cfg.get_any_node(node.addr)

            assert new_node.addr == node.addr
            assert new_node.size == node.size

        # compare memory data
        for addr, memory_data in cfg.model.memory_data.items():
            new_memory_data = new_cfg.memory_data[addr]

            assert memory_data.addr == new_memory_data.addr
            assert memory_data.size == new_memory_data.size
            assert memory_data.reference_size == new_memory_data.reference_size
            assert memory_data.sort == new_memory_data.sort
            assert memory_data.content == new_memory_data.content

        assert cfg.model.insn_addr_to_memory_data.keys() == new_cfg.insn_addr_to_memory_data.keys()

        # comments
        for addr, comment in proj.kb.comments.items():
            new_comment = new_proj.kb.comments.get(addr, None)

            assert comment == new_comment

    def test_angrdb_fast_load_spilled_functions(self):
        # When the database contains more functions than the function manager may keep in memory, the serialized
        # function bytes are moved directly into the LMDB backing store on load without being deserialized, and the
        # serialized callgraph is loaded directly instead of being rebuilt.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(data_references=True, cross_references=True, normalize=True)

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")

        AngrDB(proj, nullpool=True).dump(db_file)

        def _edge_multiset(callgraph):
            return Counter(
                (src, dst, key, tuple(sorted(data.items())))
                for src, dst, key, data in callgraph.edges(keys=True, data=True)
            )

        # force the fast path by using a tiny function cache limit
        with mock.patch.object(
            angr.knowledge_plugins.functions.function_manager.FunctionManager,
            "get_default_cache_limit",
            return_value=3,
        ):
            new_proj = AngrDB(nullpool=True).load(db_file)

        funcs = new_proj.kb.functions
        assert len(funcs) == len(proj.kb.functions)
        # functions were spilled rather than deserialized into memory
        assert funcs.spilled_function_count > 0

        # the callgraph must round-trip exactly, including edge multiplicity and edge data
        assert set(proj.kb.functions.callgraph.nodes) == set(funcs.callgraph.nodes)
        assert _edge_multiset(proj.kb.functions.callgraph) == _edge_multiset(funcs.callgraph)

        # on-demand access must fully deserialize each function
        for func in proj.kb.functions.values():
            new_func = funcs[func.addr]
            assert new_func.addr == func.addr
            assert new_func.name == func.name
            assert new_func.is_default_name == func.is_default_name
            assert new_func.returning == func.returning
            assert new_func.block_addrs_set == func.block_addrs_set
            assert len(new_func.transition_graph.edges()) == len(func.transition_graph.edges())

        # manager caches must be populated without deserializing functions
        assert funcs.function_addrs_set == proj.kb.functions.function_addrs_set
        assert dict(funcs._func_block_counts) == dict(proj.kb.functions._func_block_counts)

        # backward compatibility: a database without a stored callgraph (i.e., produced by an older version of angr)
        # must fall back to rebuilding the callgraph from function transition graphs
        conn = sqlite3.connect(db_file)
        conn.execute("DELETE FROM callgraphs")
        conn.commit()
        conn.close()

        old_format_proj = AngrDB(nullpool=True).load(db_file)
        assert set(old_format_proj.kb.functions.callgraph.nodes) == set(proj.kb.functions.callgraph.nodes)
        assert set(old_format_proj.kb.functions.callgraph.edges()) == set(proj.kb.functions.callgraph.edges())

    def test_angrdb_dump_byte_copies_clean_spilled_functions(self):
        # When dumping a function manager whose functions are spilled to LMDB and clean, the serialized bytes are
        # copied directly out of the LMDB backing store; only dirty functions are re-serialized.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(data_references=True, cross_references=True, normalize=True)

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")
        db_file2 = os.path.join(dtemp, "fauxware2.adb")

        AngrDB(proj, nullpool=True).dump(db_file)

        # force the load fast path so that all functions end up spilled and clean
        with mock.patch.object(
            angr.knowledge_plugins.functions.function_manager.FunctionManager,
            "get_default_cache_limit",
            return_value=3,
        ):
            loaded_proj = AngrDB(nullpool=True).load(db_file)

        funcs = loaded_proj.kb.functions
        num_funcs = len(funcs)

        # mixed state: mutate two functions so they become dirty and cached
        addrs = sorted(funcs)
        rename_addr = addrs[0]
        returning_addr = addrs[1]
        funcs[rename_addr].name = "renamed_for_dump_test"
        funcs[returning_addr].returning = funcs[returning_addr].returning is False

        # count byte-copied vs re-serialized functions during the dump
        spilling_dict_cls = angr.knowledge_plugins.functions.function_manager.SpillingFunctionDict
        orig_export = spilling_dict_cls.export_serialized
        stats = {}

        def counting_export(self):
            result = orig_export(self)
            stats["copied"] = sum(1 for _, _, copied in result if copied)
            stats["serialized"] = sum(1 for _, _, copied in result if not copied)
            return result

        with mock.patch.object(spilling_dict_cls, "export_serialized", counting_export):
            AngrDB(loaded_proj, nullpool=True).dump(db_file2)

        assert stats["copied"] + stats["serialized"] == num_funcs
        # the two mutated functions are re-serialized; everything else must have been byte-copied
        assert stats["serialized"] >= 2
        assert stats["copied"] >= num_funcs - 5

        # the dumped database must round-trip both the mutations and the byte-copied functions
        reloaded_proj = AngrDB(nullpool=True).load(db_file2)
        new_funcs = reloaded_proj.kb.functions
        assert len(new_funcs) == num_funcs
        assert new_funcs[rename_addr].name == "renamed_for_dump_test"
        assert new_funcs[returning_addr].returning == funcs[returning_addr].returning
        for func in proj.kb.functions.values():
            new_func = new_funcs[func.addr]
            if func.addr not in (rename_addr, returning_addr):
                assert new_func.name == func.name
                assert new_func.returning == func.returning
            assert new_func.block_addrs_set == func.block_addrs_set
            assert len(new_func.transition_graph.edges()) == len(func.transition_graph.edges())

    def test_angrdb_fast_load_spilled_cfg_nodes(self):
        # When the database contains more CFG nodes than the CFG node cache may keep in memory, the serialized node
        # bytes are moved directly into the LMDB backing store on load without being deserialized, and the graph
        # structure is built without materializing CFGNode objects.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(data_references=True, cross_references=True, normalize=True)

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")

        AngrDB(proj, nullpool=True).dump(db_file)

        # force the fast path by using tiny CFG node/edge cache limits
        with (
            mock.patch.object(angr.Project, "get_cfg_node_cache_limit", return_value=5),
        ):
            new_proj = AngrDB(nullpool=True).load(db_file)

        new_cfg = new_proj.kb.cfgs["CFGFast"]
        assert new_cfg.graph.cached_count == 0
        assert new_cfg.graph.spilled_count == cfg.model.graph.number_of_nodes()

        assert new_cfg.graph.number_of_nodes() == cfg.model.graph.number_of_nodes()
        assert new_cfg.graph.number_of_edges() == cfg.model.graph.number_of_edges()

        # on-demand access must fully deserialize each node, and node content must round-trip
        def _node_rec(n):
            return (
                n.addr,
                n.size,
                n.block_id,
                n.name,
                n.function_address,
                n.no_ret,
                n.thumb,
                n.is_syscall,
                n.simprocedure_name,
                n.byte_string,
                tuple(n.instruction_addrs),
            )

        assert sorted(_node_rec(n) for n in new_cfg.graph.nodes()) == sorted(
            _node_rec(n) for n in cfg.model.graph.nodes()
        )

        # edge content (including edge data) must round-trip
        def _edge_recs(model):
            return sorted(
                (src.addr, src.size, dst.addr, dst.size, data.get("jumpkind"), data.get("ins_addr"))
                for src, dst, data in model.graph.edges(data=True)
            )

        assert _edge_recs(new_cfg) == _edge_recs(cfg.model)

        # get_any_node must work and return nodes with the correct function addresses
        for func in proj.kb.functions.values():
            for block_addr in func.block_addrs_set:
                node = new_cfg.get_any_node(block_addr)
                old_node = cfg.model.get_any_node(block_addr)
                if old_node is not None:
                    assert node is not None
                    assert node.function_address == old_node.function_address

    def test_angrdb_restore_missing_cfg_function_addresses(self):
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        main = proj.kb.functions["main"]
        other = next(addr for addr in main.block_addrs_set if addr != main.addr)
        # Simulate an older record without an owner alongside an explicit override.
        entry = cfg.model.get_any_node(main.addr)
        block = cfg.model.get_any_node(other)
        assert entry is not None and block is not None
        entry.function_address = None
        block.function_address = 0

        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "incomplete.adb")
            AngrDB(proj, nullpool=True).dump(path)
            for limit in (5, None):
                with (
                    self.subTest(limit=limit),
                    mock.patch.object(angr.Project, "get_cfg_node_cache_limit", return_value=limit),
                ):
                    model = AngrDB(nullpool=True).load(path).kb.cfgs["CFGFast"]
                    restored = model.get_any_node(main.addr)
                    preserved = model.get_any_node(other)
                    assert restored is not None and restored.function_address == main.addr
                    assert preserved is not None and preserved.function_address == 0

    def test_angrdb_dump_byte_copies_clean_spilled_cfg_nodes(self):
        # When dumping a spilling CFG whose nodes are spilled to LMDB and clean, the serialized node bytes are
        # copied directly out of the LMDB backing store; only dirty cached nodes are re-serialized.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(data_references=True, cross_references=True, normalize=True)

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")
        db_file2 = os.path.join(dtemp, "fauxware2.adb")

        AngrDB(proj, nullpool=True).dump(db_file)

        # force the load fast path so that all nodes end up spilled and clean
        with (
            mock.patch.object(angr.Project, "get_cfg_node_cache_limit", return_value=5),
        ):
            loaded_proj = AngrDB(nullpool=True).load(db_file)

        loaded_cfg = loaded_proj.kb.cfgs["CFGFast"]
        num_nodes = loaded_cfg.graph.number_of_nodes()

        # mutate a handful of nodes so they become cached and dirty. We toggle ``no_ret`` (rather than e.g.
        # ``function_address``, which the load-time CFGNode.function_address fill legitimately restores on the
        # non-fast load path this tiny binary takes).
        addrs = sorted(n.addr for n in loaded_cfg.graph.nodes())
        mutated = {}
        for addr in addrs[:4]:
            node = loaded_cfg.get_any_node(addr)
            node.no_ret = not bool(node.no_ret)
            node.dirty = True
            mutated[addr] = node.no_ret

        # count byte-copied vs re-serialized nodes during the dump
        spilling_cfg_cls = angr.knowledge_plugins.cfg.spilling_cfg.SpillingCFG
        orig_export = spilling_cfg_cls.export_serialized_nodes
        stats = {}

        def counting_export(self):
            result = orig_export(self)
            stats["copied"] = sum(1 for _, _, copied in result if copied)
            stats["serialized"] = sum(1 for _, _, copied in result if not copied)
            return result

        with mock.patch.object(spilling_cfg_cls, "export_serialized_nodes", counting_export):
            AngrDB(loaded_proj, nullpool=True).dump(db_file2)

        assert stats["copied"] + stats["serialized"] == num_nodes
        # the mutated nodes are re-serialized; everything else must have been byte-copied
        assert stats["serialized"] >= len(mutated)
        assert stats["copied"] >= num_nodes - len(mutated) - 2

        # the dumped database must round-trip both the mutations and the byte-copied nodes
        reloaded_proj = AngrDB(nullpool=True).load(db_file2)
        reloaded_cfg = reloaded_proj.kb.cfgs["CFGFast"]
        assert reloaded_cfg.graph.number_of_nodes() == num_nodes
        assert reloaded_cfg.graph.number_of_edges() == loaded_cfg.graph.number_of_edges()
        for addr, no_ret in mutated.items():
            assert bool(reloaded_cfg.get_any_node(addr).no_ret) == bool(no_ret)

        def _node_rec(n):
            return (n.addr, n.size, n.block_id, n.name, n.function_address, n.thumb, n.is_syscall, n.byte_string)

        for node in cfg.model.graph.nodes():
            if node.addr not in mutated:
                new_node = reloaded_cfg.get_any_node(node.addr)
                assert new_node is not None
                assert _node_rec(new_node) == _node_rec(node)

    def test_angrdb_variables_empty_managers_not_serialized(self):
        # Empty variable managers are not serialized into the database, and empty rows in databases created by
        # older versions of angr are ignored on load. Non-empty variable managers round-trip with their content.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        proj.analyses.CFGFast(normalize=True)
        # populate the disassembly-level variable manager (kb.variables), which is what the ``variables`` angrdb
        # table serializes; decompilation variables live separately in kb.dec_variables
        main = proj.kb.functions.function(name="main")
        proj.analyses.VariableRecoveryFast(main)

        vm = proj.kb.variables
        # force-create empty variable managers for two functions that have none
        empty_addrs = [addr for addr in sorted(proj.kb.functions) if addr not in vm.function_managers][:2]
        assert len(empty_addrs) == 2
        for addr in empty_addrs:
            vm.get_function_manager(addr)
            assert not vm.function_managers[addr].serialize()

        nonempty_addrs = {addr for addr, internal in vm.function_managers.items() if internal.serialize()}
        assert nonempty_addrs, "variable recovery should have produced at least one non-empty variable manager"

        def content(internal):
            return (
                sorted(v.ident for v in internal._variables),
                sorted(v.ident for v in internal._unified_variables),
                sorted(v.ident for v in internal._phi_variables),
            )

        pre_content = {addr: content(vm.function_managers[addr]) for addr in nonempty_addrs}

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")
        AngrDB(proj, nullpool=True).dump(db_file)

        # no empty rows are written
        conn = sqlite3.connect(db_file)
        rows = conn.execute("SELECT func_addr, length(blob) FROM variables").fetchall()
        conn.close()
        assert all(blob_len > 0 for _, blob_len in rows)
        assert {func_addr for func_addr, _ in rows if func_addr != -1} == nonempty_addrs

        # only non-empty managers are present after loading, with identical content
        new_proj = AngrDB(nullpool=True).load(db_file)
        new_vm = new_proj.kb.variables
        assert set(new_vm.function_managers) == nonempty_addrs
        for addr in nonempty_addrs:
            assert content(new_vm.function_managers[addr]) == pre_content[addr]

        # empty rows in old-format databases are ignored on load
        conn = sqlite3.connect(db_file)
        conn.execute("INSERT INTO variables (kb_id, func_addr, blob) VALUES (1, ?, ?)", (empty_addrs[0], b""))
        conn.commit()
        conn.close()
        old_format_proj = AngrDB(nullpool=True).load(db_file)
        assert set(old_format_proj.kb.variables.function_managers) == nonempty_addrs

    def test_angrdb_dec_variables_roundtrip(self):
        # Decompilation variables (kb.dec_variables) are serialized into their own ``dec_variables`` table, isolated
        # from the disassembly-level kb.variables, and round-trip through angrdb with their content intact.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        main = proj.kb.functions.function(name="main")
        dec = proj.analyses.Decompiler(main, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None

        dvm = proj.kb.dec_variables
        nonempty_addrs = {addr for addr, internal in dvm.function_managers.items() if internal.serialize()}
        assert nonempty_addrs, "decompilation should have produced at least one non-empty dec-variable manager"
        # decompilation must not have populated the disassembly-level manager
        assert not {addr for addr, internal in proj.kb.variables.function_managers.items() if internal.serialize()}

        def content(internal):
            return (
                sorted(v.ident for v in internal._variables),
                sorted(v.ident for v in internal._unified_variables),
                sorted(v.ident for v in internal._phi_variables),
            )

        pre_content = {addr: content(dvm.function_managers[addr]) for addr in nonempty_addrs}

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")
        AngrDB(proj, nullpool=True).dump(db_file)

        # dec_variables rows land in their own table, not in variables
        conn = sqlite3.connect(db_file)
        dvar_rows = conn.execute("SELECT func_addr FROM dec_variables WHERE func_addr != -1").fetchall()
        var_rows = conn.execute("SELECT func_addr FROM variables WHERE func_addr != -1").fetchall()
        conn.close()
        assert {func_addr for (func_addr,) in dvar_rows} == nonempty_addrs
        assert not var_rows

        # dec_variables round-trip with identical content
        new_proj = AngrDB(nullpool=True).load(db_file)
        new_dvm = new_proj.kb.dec_variables
        assert set(new_dvm.function_managers) == nonempty_addrs
        for addr in nonempty_addrs:
            assert content(new_dvm.function_managers[addr]) == pre_content[addr]

    def test_angrdb_flavored_global_managers_roundtrip(self):
        # every flavor's global manager is stored (func_addr -1) and restored under its flavor key
        proj = angr.Project(os.path.join(test_location, "x86_64", "fauxware"), auto_load_libs=False)
        dvm = proj.kb.dec_variables
        for flavor, ident in (("pseudocode", "gv_c"), ("rust", "gv_rust")):
            manager = dvm.get_global_manager(flavor)
            manager.add_variable("global", 0x601000, SimMemoryVariable(0x601000, 8, ident=ident))

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")
        AngrDB(proj, nullpool=True).dump(db_file)
        conn = sqlite3.connect(db_file)
        global_rows = conn.execute("SELECT func_addr FROM dec_variables WHERE func_addr = -1").fetchall()
        conn.close()
        assert len(global_rows) == 2

        new_dvm = AngrDB(nullpool=True).load(db_file).kb.dec_variables
        assert set(new_dvm.global_managers) == {"pseudocode", "rust"}
        for flavor, ident in (("pseudocode", "gv_c"), ("rust", "gv_rust")):
            manager = new_dvm.global_managers[flavor]
            assert manager.flavor == flavor
            assert [v.ident for v in manager.get_variables()] == [ident]
        shutil.rmtree(dtemp)

    def test_angrdb_dump_with_spilled_dec_variables(self):
        # Dumping to angrdb while dec_variables entries are spilled to the RuntimeDb LMDB store faults them back in
        # through the spilling dict's snapshot-safe iteration, and their content round-trips.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        for name in ("main", "authenticate"):
            dec = proj.analyses.Decompiler(name, cfg=cfg.model)
            assert dec.codegen is not None and dec.codegen.text is not None

        dvm = proj.kb.dec_variables
        fm = dvm.function_managers

        def content(internal):
            return sorted(v.ident for v in internal._variables)

        pre_content = {addr: content(fm[addr]) for addr in list(fm)}
        assert len(pre_content) >= 2

        # spill every entry, then dump while nothing is in memory
        fm._cache_limit = 0
        fm._evict_lru()
        assert not fm._cache and set(fm._spilled) == set(pre_content)

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")
        AngrDB(proj, nullpool=True).dump(db_file)

        new_proj = AngrDB(nullpool=True).load(db_file)
        new_fm = new_proj.kb.dec_variables.function_managers
        assert set(new_fm) == set(pre_content)
        for addr, expected in pre_content.items():
            assert content(new_fm[addr]) == expected

    def test_angrdb_load_dec_variables_lazily(self):
        # Per-function dec_variables blobs are imported straight into the spilling dict's LMDB store on load and parsed
        # only on first access, so loading a database never materializes every manager at once.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        for name in ("main", "authenticate"):
            proj.analyses.Decompiler(name, cfg=cfg.model)
        fm = proj.kb.dec_variables.function_managers

        def content(internal):
            return sorted(v.ident for v in internal._variables), sorted(v.ident for v in internal._unified_variables)

        pre_content = {addr: content(fm[addr]) for addr in list(fm)}
        assert len(pre_content) >= 2

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")
        AngrDB(proj, nullpool=True).dump(db_file)

        # decompilation caches beyond the cache limit are bulk-imported without parsing, as in a large database;
        # only global variable managers may then be parsed eagerly
        with (
            mock.patch.object(structured_code_mod, "DECOMPILATION_CACHE_LIMIT", 0),
            mock.patch.object(VariableManagerInternal, "parse", wraps=VariableManagerInternal.parse) as parse,
        ):
            new_proj = AngrDB(nullpool=True).load(db_file)
        assert all(call.kwargs.get("func_addr") is None for call in parse.call_args_list)
        new_fm = new_proj.kb.dec_variables.function_managers
        assert isinstance(new_fm, SpillingVariableInternalDict)
        assert not new_fm._cache and set(new_fm._spilled) == set(pre_content)

        for addr, expected in pre_content.items():
            internal = new_fm[addr]
            assert internal.manager is new_proj.kb.dec_variables
            assert content(internal) == expected
        assert set(new_fm._cache) == set(pre_content) and not new_fm._spilled
        shutil.rmtree(dtemp)

    def test_angrdb_open_multiple_times(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        _: angr.analyses.CFGFast = proj.analyses.CFGFast(data_references=True, cross_references=True, normalize=True)
        proj.kb.comments[proj.entry] = "Entry point"

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")

        db = AngrDB(proj, nullpool=True)
        db.dump(db_file)

        # attempt 0
        db0 = AngrDB(nullpool=True)
        proj0 = db0.load(db_file)

        # attempt 1
        db1 = AngrDB(nullpool=True)
        proj1 = db1.load(db_file)

        # attempt 2
        db2 = AngrDB(nullpool=True)
        proj2 = db2.load(db_file)

        # attempt 3
        db3 = AngrDB(nullpool=True)
        proj3 = db3.load(db_file)

        # compare functions
        for func in proj.kb.functions.values():
            for p in [proj0, proj1, proj2, proj3]:
                new_func = p.kb.functions[func.addr]

                assert func.addr == new_func.addr
                assert func.normalized == new_func.normalized

                assert len(func.transition_graph.nodes()) == len(new_func.transition_graph.nodes())
                assert {x.addr for x in func.transition_graph.nodes()} == {
                    x.addr for x in new_func.transition_graph.nodes()
                }
                assert len(func.transition_graph.edges()) == len(new_func.transition_graph.edges())

    def test_angrdb_save_multiple_times(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        proj = angr.Project(bin_path, auto_load_libs=False)
        _: angr.analyses.CFGFast = proj.analyses.CFGFast(data_references=True, cross_references=True, normalize=True)
        proj.kb.comments[proj.entry] = "Entry point"

        dtemp = tempfile.mkdtemp()
        db_file = os.path.join(dtemp, "fauxware.adb")

        # attempt 0
        db = AngrDB(proj, nullpool=True)
        db.dump(db_file)

        # attempt 1
        proj0 = AngrDB(nullpool=True).load(db_file)
        assert proj0.kb.comments[proj.entry] == "Entry point"
        proj0.kb.comments[proj.entry] = "Comment 0"
        AngrDB(proj0).dump(db_file)

        # attempt 2
        proj1 = AngrDB(nullpool=True).load(db_file)
        assert proj1.kb.comments[proj.entry] == "Comment 0"
        proj1.kb.comments[proj.entry] = "Comment 1"
        AngrDB(proj1).dump(db_file)

        # attempt 3
        proj1 = AngrDB(nullpool=True).load(db_file)
        assert proj1.kb.comments[proj.entry] == "Comment 1"
        proj1.kb.comments[proj.entry] = "Comment 22222222222222222222222"
        AngrDB(proj1).dump(db_file)

        # attempt 4
        proj1 = AngrDB(nullpool=True).load(db_file)
        assert proj1.kb.comments[proj.entry] == "Comment 22222222222222222222222"

    def test_angrdb_save_without_binary_existence(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "proj.adb")

            with tempfile.TemporaryDirectory() as td0:
                tmp_path = os.path.join(td0, os.path.basename(bin_path))
                shutil.copy(bin_path, tmp_path)
                proj = angr.Project(tmp_path, auto_load_libs=False)

                AngrDB(proj, nullpool=True).dump(db_file)

                del proj
                os.remove(tmp_path)

            # now that the binary file no longer exists, we should be able to open the angr DB and save it without
            # raising exceptions.
            proj = AngrDB(nullpool=True).load(db_file)
            os.remove(db_file)

            db_file_new = os.path.join(td, "proj_new.adb")
            AngrDB(proj, nullpool=True).dump(db_file_new)

            # we should be able to load it back!
            proj_new = AngrDB(nullpool=True).load(db_file_new)
            assert os.path.basename(proj_new.loader.main_object.binary) == "fauxware"

    def test_angrdb_cart_file(self):
        bin_path = os.path.join(test_location, "x86_64", "1after909.cart")

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "proj.adb")

            with tempfile.TemporaryDirectory() as td0:
                tmp_path = os.path.join(td0, os.path.basename(bin_path))
                shutil.copy(bin_path, tmp_path)
                proj = angr.Project(
                    tmp_path,
                    auto_load_libs=False,
                    main_opts={"arc4_key": b"\x02\xf53asdf\x00\x00\x00\x00\x00\x00\x00\x00\x00"},
                )
                assert proj.loader._main_binary_path.endswith("1after909.cart")

                # let's build a CFG and then save it as well
                assert len(proj.kb.functions) == 0
                proj.analyses.CFG(normalize=True)
                func_count = len(proj.kb.functions)
                assert func_count > 0

                assert isinstance(proj.loader.all_objects[0], cle.backends.CARTFile)
                assert "arc4_key" in proj.loader.all_objects[0].load_args
                assert proj.loader._main_binary_path.endswith("1after909.cart")
                assert proj.loader.main_object.binary is None

                AngrDB(proj, nullpool=True).dump(db_file)

                del proj
                os.remove(tmp_path)

            # now that the binary file no longer exists, we should be able to open the angr DB and save it without
            # raising exceptions.
            proj = AngrDB(nullpool=True).load(db_file)
            assert proj.loader._main_binary_path.endswith("1after909.cart")
            assert proj.loader.main_object.binary is None
            assert len(proj.kb.functions) == func_count
            os.remove(db_file)

            db_file_new = os.path.join(td, "proj_new.adb")
            AngrDB(proj, nullpool=True).dump(db_file_new)

            # we should be able to load it back!
            proj_new = AngrDB(nullpool=True).load(db_file_new)
            assert proj.loader._main_binary_path.endswith("1after909.cart")
            assert proj_new.loader.main_object.binary is None
            assert len(proj.kb.functions) == func_count

    def test_angrdb_decompilation_display_format(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "proj.adb")

            with tempfile.TemporaryDirectory() as td0:
                tmp_path = os.path.join(td0, os.path.basename(bin_path))
                shutil.copy(bin_path, tmp_path)
                proj = angr.Project(tmp_path, auto_load_libs=False)
                proj.analyses.CFG(normalize=True)
                proj.analyses.CompleteCallingConventions()

                # decompile the main function
                main_func = proj.kb.functions["main"]
                dec = proj.analyses.Decompiler(main_func)
                assert dec.codegen is not None and dec.codegen.text is not None
                print_decompilation_result(dec)
                assert dec.codegen.text.count("0x8") == 0

                # find the CConstant whose value is 8
                target_consts = []
                for elem in dec.codegen.map_pos_to_node.values():
                    if isinstance(elem.obj, CConstant) and elem.obj.value == 8:
                        target_consts.append(elem.obj)

                assert len(target_consts) == 2
                assert target_consts[0]._ident < target_consts[1]._ident

                # change the display format of the first one to hex
                target_consts[0].fmt_hex = True

                # now if we decompile it again, we should see the change reflected
                dec_1 = proj.analyses.Decompiler(main_func)
                assert dec_1.codegen is not None and dec_1.codegen.text is not None
                print_decompilation_result(dec_1)
                assert dec_1.codegen.text.count("0x8") == 1

                # it should be part of the structured code cache
                assert proj.kb.decompilations

                AngrDB(proj, nullpool=True).dump(db_file)

                del proj
                os.remove(tmp_path)

            # now that the binary file no longer exists, we should be able to open the angr DB and save it without
            # raising exceptions.

            proj = AngrDB(nullpool=True).load(db_file)
            os.remove(db_file)

            db_file_new = os.path.join(td, "proj_new.adb")
            AngrDB(proj, nullpool=True).dump(db_file_new)

            # we should be able to load it back!
            proj_new = AngrDB(nullpool=True).load(db_file_new)
            assert os.path.basename(proj_new.loader.main_object.binary) == "fauxware"

            # decompile the function again
            dec_2 = proj_new.analyses.Decompiler(proj_new.kb.functions["main"])
            assert dec_2.codegen is not None and dec_2.codegen.text is not None
            print_decompilation_result(dec_2)
            assert dec_2.codegen.text.count("0x8") == 1

    def test_angrdb_full_decompilation_cache_roundtrip(self):
        # DecompilationCache objects in the structured code manager are fully serialized into the database and come
        # back with real codegen (not DummyStructuredCodeGenerator) and their version and timestamp intact.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "proj.adb")

            proj = angr.Project(bin_path, auto_load_libs=False)
            proj.analyses.CFGFast(normalize=True)
            func = proj.kb.functions.function(name="authenticate")
            dec = proj.analyses.Decompiler(func)
            assert dec.codegen is not None and dec.codegen.text is not None

            cache = proj.kb.decompilations[(func.addr, "pseudocode")]
            assert cache.version == angr.__version__
            assert cache.timestamp > 0

            # add an unserializable cache; it must round-trip through the legacy structured_code table
            dummy_cache = DecompilationCache(0xDEAD)
            dummy_cache.codegen = DummyStructuredCodeGenerator("pseudocode", stmt_comments={0x1000: "hi"})
            proj.kb.decompilations[(0xDEAD, "pseudocode")] = dummy_cache

            new_proj = self._roundtrip_angrdb(proj, db_file)

            new_cache = new_proj.kb.decompilations[(func.addr, "pseudocode")]
            assert not isinstance(new_cache.codegen, DummyStructuredCodeGenerator)
            assert new_cache.codegen.text == dec.codegen.text
            assert new_cache.version == cache.version
            assert new_cache.timestamp == cache.timestamp

            new_dummy = new_proj.kb.decompilations[(0xDEAD, "pseudocode")]
            assert isinstance(new_dummy.codegen, DummyStructuredCodeGenerator)
            assert new_dummy.codegen.stmt_comments == {0x1000: "hi"}

    def test_angrdb_redecompile_after_argument_location_change(self):
        # copy_fd's second argument is defined by a phi statement, which makes its argument variable its own phi
        # variable in kb.dec_variables. After the round trip, a re-decompilation under a prototype/calling convention
        # that moves the argument must supersede the stored one (including its phi entry); a stale one would get
        # unified a second time and leave assign_unified_variable_names() without a name for it.
        bin_path = os.path.join(test_location, "x86_64", "decompiler", "head.o")

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
        func = proj.kb.functions["copy_fd"]
        proj.analyses.Decompiler(func, cfg=cfg.model, fail_fast=True, update_cache=True)
        nargs = len(func.prototype.args)
        assert nargs == 2

        with tempfile.TemporaryDirectory() as td:
            new_proj = self._roundtrip_angrdb(proj, os.path.join(td, "proj.adb"))

        new_func = new_proj.kb.functions["copy_fd"]
        new_func.calling_convention = SimCCMicrosoftAMD64(new_proj.arch)
        new_func.prototype = SimTypeFunction([SimTypeInt(), SimTypeInt()], SimTypeInt()).with_arch(new_proj.arch)
        new_func.prototype_source = PrototypeSource.USER
        dec = new_proj.analyses.Decompiler(
            new_func, cfg=new_proj.kb.cfgs.get_most_accurate(), fail_fast=True, use_cache=False
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "copy_fd(int a0, int a1)" in dec.codegen.text

        var_manager = new_proj.kb.dec_variables[new_func.addr]
        arg_vars = sorted(
            (v for v in var_manager._unified_variables if v.ident is not None and v.ident.startswith("arg_")),
            key=lambda v: v.ident,
        )
        assert [(v.ident, v.name) for v in arg_vars] == [("arg_0", "a0"), ("arg_1", "a1")]

    def test_angrdb_fast_load_spilled_decompilation_caches(self):
        # When the database contains more decompilation caches than the manager may keep in memory, the serialized
        # bytes are moved directly into the LMDB backing store on load without being deserialized.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "proj.adb")

            proj = angr.Project(bin_path, auto_load_libs=False)
            proj.analyses.CFGFast(normalize=True)
            auth_func = proj.kb.functions.function(name="authenticate")
            main_func = proj.kb.functions.function(name="main")
            auth_dec = proj.analyses.Decompiler(auth_func)
            main_dec = proj.analyses.Decompiler(main_func)
            assert auth_dec.codegen is not None and main_dec.codegen is not None

            AngrDB(proj, nullpool=True).dump(db_file)

            with mock.patch("angr.knowledge_plugins.structured_code.DECOMPILATION_CACHE_LIMIT", 1):
                new_proj = AngrDB(nullpool=True).load(db_file)
                backing = new_proj.kb.decompilations.cached
                assert isinstance(backing, SpillingDecompilationDict)
                # both caches were imported as bytes and registered as spilled, not deserialized
                assert backing._spilled == {(auth_func.addr, "pseudocode"), (main_func.addr, "pseudocode")}
                assert len(backing._cache) == 0

                # accessing a spilled cache deserializes it lazily
                new_cache = new_proj.kb.decompilations[(auth_func.addr, "pseudocode")]
                assert new_cache.codegen.text == auth_dec.codegen.text

    def test_angrdb_decompilation_load_variables(self):
        # https://github.com/angr/angr/issues/5990

        bin_path = os.path.join(test_location, "x86_64", "fauxware")

        with tempfile.TemporaryDirectory() as td:
            out_db = os.path.join(td, "out.sqlite")

            proj = angr.Project(bin_path, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(
                normalize=True,
                resolve_indirect_jumps=True,
                detect_tail_calls=True,
            )
            dec = proj.analyses.Decompiler("main", cfg=cfg.model, regen_clinic=False)
            assert dec.codegen is not None and dec.codegen.text is not None

            adb = AngrDB(proj, nullpool=True)
            adb.dump(out_db, extra_info={"binary_path": bin_path})

            _proj = AngrDB(nullpool=True).load(out_db)

    def test_angrdb_reloaded_decompilation_rerenders_identically(self):
        # Full workflow: load a binary, decompile a function (populating kb.dec_variables), spill the decompilation
        # and dec_variables into angrdb, reload, then re-render the cached codegen. The re-rendered output must be
        # byte-identical to the original — variable declarations (types) and string constants included.
        bin_path = os.path.join(test_location, "x86_64", "1after909")

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "1after909.adb")

            proj = angr.Project(bin_path, auto_load_libs=False)
            cfg = proj.analyses.CFGFast(normalize=True)
            proj.analyses.CompleteCallingConventions(recover_variables=False)
            func = proj.kb.functions.function(name="doit")
            dec = proj.analyses.Decompiler(func, cfg=cfg.model)
            assert dec.codegen is not None and dec.codegen.text is not None
            original_text = dec.codegen.text
            # sanity: the original has variable declarations and rendered strings
            assert "int node;" in original_text
            assert 'puts("1 AFTER 909:' in original_text or "1 AFTER 909" in original_text

            AngrDB(proj, nullpool=True).dump(db_file)
            reloaded = AngrDB(nullpool=True).load(db_file)
            func2 = reloaded.kb.functions.function(name="doit")

            # dec_variables (with types) round-tripped
            assert func2.addr in reloaded.kb.dec_variables
            assert reloaded.kb.dec_variables[func2.addr].variable_to_types

            # the cached codegen re-renders identically (what angr-management does on display/edit)
            cached = reloaded.kb.decompilations[(func2.addr, "pseudocode")]
            assert cached.codegen is not None
            assert cached.codegen.text == original_text  # stored text
            cached.codegen.regenerate_text()
            assert cached.codegen.text == original_text  # re-rendered text

            # and going through the Decompiler again yields the same, re-renderable, result
            dec2 = reloaded.analyses.Decompiler(func2, cfg=reloaded.kb.cfgs.get_most_accurate())
            assert dec2.codegen is not None
            dec2.codegen.regenerate_text()
            assert dec2.codegen.text == original_text

    def test_angrdb_blob_loader_options_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            blob_path = os.path.join(td, "sample.bin")
            db_file = os.path.join(td, "sample.adb")

            with open(blob_path, "wb") as f:
                f.write(b"\x01\x02\x03\x04")

            proj = angr.Project(
                blob_path,
                auto_load_libs=False,
                main_opts={"backend": "blob", "arch": "ARMHF"},
            )

            loaded = self._roundtrip_angrdb(proj, db_file)
            self._assert_loader_state(loaded, cle.backends.Blob, "ARMHF")

    def test_angrdb_blob_loader_options_roundtrip_with_arch_object(self):
        with tempfile.TemporaryDirectory() as td:
            blob_path = os.path.join(td, "sample.bin")
            db_file = os.path.join(td, "sample.adb")
            db_file_2 = os.path.join(td, "sample_2.adb")

            with open(blob_path, "wb") as f:
                f.write(b"\x01\x02\x03\x04")

            proj = angr.Project(
                blob_path,
                auto_load_libs=False,
                main_opts={"backend": "blob", "arch": archinfo.arch_from_id("ARMHF")},
            )

            loaded = self._roundtrip_angrdb(proj, db_file)
            self._assert_loader_state(loaded, cle.backends.Blob, "ARMHF")

            loaded_2 = self._roundtrip_angrdb(loaded, db_file_2)
            self._assert_loader_state(loaded_2, cle.backends.Blob, "ARMHF")

    def test_angrdb_ihex_loader_options_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            hex_path = os.path.join(td, "sample.ihex")
            db_file = os.path.join(td, "sample.adb")

            with open(hex_path, "wb") as f:
                f.write(b":0400000001020304F2\n:00000001FF\n")

            proj = angr.Project(
                hex_path,
                auto_load_libs=False,
                main_opts={"backend": "hex", "arch": "ARMHF"},
            )

            loaded = self._roundtrip_angrdb(proj, db_file)
            self._assert_loader_state(loaded, cle.backends.Hex, "ARMHF")

    def test_angrdb_ihex_loader_options_roundtrip_with_arch_object(self):
        with tempfile.TemporaryDirectory() as td:
            hex_path = os.path.join(td, "sample.ihex")
            db_file = os.path.join(td, "sample.adb")
            db_file_2 = os.path.join(td, "sample_2.adb")

            with open(hex_path, "wb") as f:
                f.write(b":0400000001020304F2\n:00000001FF\n")

            proj = angr.Project(
                hex_path,
                auto_load_libs=False,
                main_opts={"backend": "hex", "arch": archinfo.arch_from_id("ARMHF")},
            )

            loaded = self._roundtrip_angrdb(proj, db_file)
            self._assert_loader_state(loaded, cle.backends.Hex, "ARMHF")

            loaded_2 = self._roundtrip_angrdb(loaded, db_file_2)
            self._assert_loader_state(loaded_2, cle.backends.Hex, "ARMHF")

    def test_angrdb_loader_multi_object(self):
        """Verify that a Loader with multiple objects can be dumped and loaded correctly."""
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        lib_path = os.path.join(test_location, "x86_64", "libc.so.6")
        proj = angr.Project(bin_path, preload_libs=[lib_path], auto_load_libs=False)

        objects = proj.loader.all_elf_objects

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "test.adb")
            AngrDB(proj, nullpool=True).dump(db_file)
            proj2 = AngrDB(nullpool=True).load(db_file)

        objects2 = proj2.loader.all_elf_objects

        assert len(objects) == len(objects2), f"number of objects mismatch: {len(objects)} vs {len(objects2)}"

        for o1, o2 in zip(objects, objects2):
            name1 = os.path.basename(o1.binary) if o1.binary else None
            name2 = os.path.basename(o2.binary) if o2.binary else None
            assert name1 == name2, f"object binary name mismatch: {name1} vs {name2}"
            assert o1.min_addr == o2.min_addr
            assert o1.max_addr == o2.max_addr

    def test_angrdb_non_default_kb_roundtrip(self):
        # Regression test: Project.get_kb() passed the name into KnowledgeBase.__init__'s
        # deprecated `obj` parameter, so the knowledge base was named kb_<n> instead. AngrDB
        # stores each knowledge base under kb.name, so a non-default knowledge base went into
        # the database under the generated name and AngrDB.load() returned nothing for the
        # name it was asked for, losing the whole knowledge base without an error.
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        other = proj.get_kb("other")

        proj.analyses.CFGFast()
        proj.analyses.CFGFast(kb=other)
        assert len(other.functions) > 0

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "two-kbs.adb")
            AngrDB(proj, nullpool=True).dump(db_file, kbs=[proj.kb, other])

            restored_kbs = {}
            AngrDB(nullpool=True).load(db_file, kb_names=["global", "other"], other_kbs=restored_kbs)

        assert set(restored_kbs) == {"other"}
        assert set(restored_kbs["other"].functions) == set(other.functions)

    def test_angrdb_decompiled_prototypes_roundtrip(self):
        # Regression test for GitHub issue #7156: named structs in function prototypes are stored as SimTypeRefs, and
        # after loading they were never dereferenced, so re-decompiling on the reloaded project lost struct field
        # accesses (e.g., idx->DriverStartIo degraded to idx->MajorFunction[0]).
        bin_path = os.path.join(test_location, "x86_64", "windows", "cancel.sys")
        func_addr = 0x140001020

        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(func_addr, cfg=cfg.model, use_cache=False)
        assert dec.codegen is not None
        text = dec.codegen.text
        assert "DriverStartIo" in text
        assert "->MajorFunction[" not in text

        with tempfile.TemporaryDirectory() as td:
            new_proj = self._roundtrip_angrdb(proj, os.path.join(td, "cancel.adb"))

        # every prototype is dereferenced lazily on first read
        for func in new_proj.kb.functions.values():
            if func.prototype is not None:
                assert not find_type_refs(func.prototype), f"{func.name}: {func.prototype!r}"
        callee = new_proj.kb.functions["IoAcquireRemoveLockEx"]
        assert callee.prototype_libname is not None
        assert callee.prototype is not None
        arg0 = callee.prototype.args[0]
        assert isinstance(arg0, SimTypePointer)
        assert isinstance(arg0.pts_to, SimStruct)
        assert arg0.pts_to.name == "IO_REMOVE_LOCK"

        # the cached decompilation and a fresh decompilation on the reloaded project both match the original
        cached = new_proj.kb.decompilations[(func_addr, "pseudocode")]
        assert cached.codegen is not None
        assert cached.codegen.text == text

        with self.assertNoLogs("angr.analyses.typehoon.translator", level="ERROR"):
            new_dec = new_proj.analyses.Decompiler(func_addr, cfg=new_proj.kb.cfgs.get_most_accurate(), use_cache=False)
        assert new_dec.codegen is not None
        assert new_dec.codegen.text == text

    def test_angrdb_type_collections_roundtrip(self):
        # the names of loaded type collections are stored in the database; a missing collection is reported on load
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        proj.analyses.CFGFast()

        dummy = SimTypeCollection()
        dummy.set_names("angrdb_test_dummy_typelib")
        try:
            with tempfile.TemporaryDirectory() as td:
                db_file = os.path.join(td, "fauxware.adb")
                AngrDB(proj, nullpool=True).dump(db_file)
                del SIM_TYPE_COLLECTIONS["angrdb_test_dummy_typelib"]
                with self.assertLogs("angr.angrdb.db", level="WARNING") as cm:
                    new_proj = AngrDB(nullpool=True).load(db_file)
            assert any("angrdb_test_dummy_typelib" in msg for msg in cm.output)
            assert len(new_proj.kb.functions) == len(proj.kb.functions)
        finally:
            SIM_TYPE_COLLECTIONS.pop("angrdb_test_dummy_typelib", None)

    def test_angrdb_callsite_prototypes_roundtrip(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)
        proj.analyses.CFGFast()

        cc = SimCCSystemVAMD64(proj.arch)
        proto_a = SimTypeFunction(
            [SimTypePointer(SimTypeChar()), SimTypeInt(signed=False)],
            SimTypePointer(SimTypeInt()),
            arg_names=["buf", "len"],
        ).with_arch(proj.arch)
        proto_b = SimTypeFunction([SimTypeInt()], None, variadic=True).with_arch(proj.arch)
        cp = proj.kb.callsite_prototypes
        cp.set_prototype(0x400600, cc, proto_a)
        cp.set_prototype(0x400600, cc, proto_b, manual=True)
        cp.set_prototype(0x400700, cc, proto_b, propagated=True)

        with tempfile.TemporaryDirectory() as td:
            db_file = os.path.join(td, "fauxware.adb")
            new_proj = self._roundtrip_angrdb(proj, db_file)
            new_cp = new_proj.kb.callsite_prototypes
            assert len(new_cp) == 3
            for addr, kind, _, prototype in cp.items():
                assert new_cp.has_prototype(addr, kind=kind)
                new_proto = new_cp.get_prototype(addr, kind=kind)
                assert new_proto is not None
                assert new_proto == prototype
                assert new_proto.arg_names == prototype.arg_names
                assert new_proto.variadic == prototype.variadic
                assert new_proto._arch is not None
                assert type(new_cp.get_cc(addr, kind=kind)) is SimCCSystemVAMD64
            assert new_cp.is_prototype_manual(0x400600) is True
            assert new_cp.is_prototype_manual(0x400700) is False
            assert new_cp.is_prototype_certain(0x400700) is True
            assert new_cp.has_prototype(0x400700, kind=CallsitePrototypeKind.PROPAGATED)
            assert not new_cp.has_prototype(0x400700)

            # a database written before the table existed loads with an empty plugin
            with sqlite3.connect(db_file) as conn:
                conn.execute("DROP TABLE callsite_prototypes")
            old_proj = AngrDB(nullpool=True).load(db_file)
            assert len(old_proj.kb.callsite_prototypes) == 0
            assert len(old_proj.kb.functions) == len(proj.kb.functions)

    def test_angrdb_flavored_callsite_prototypes_roundtrip(self):
        bin_path = os.path.join(test_location, "x86_64", "fauxware")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cc = SimCCSystemVAMD64(proj.arch)
        c_proto = SimTypeFunction([SimTypeInt()], SimTypeInt()).with_arch(proj.arch)
        rust_proto = SimTypeFunction([SimTypeInt(), SimTypeInt()], None).with_arch(proj.arch)
        cp = proj.kb.callsite_prototypes
        cp.set_prototype(0x400600, cc, c_proto)
        cp.set_prototype(0x400600, cc, rust_proto, flavor=Flavors.RUST_FLAVOR)
        cp.set_prototype(0x400700, cc, rust_proto, manual=True, flavor=Flavors.RUST_FLAVOR)

        with tempfile.TemporaryDirectory() as td:
            new_cp = self._roundtrip_angrdb(proj, os.path.join(td, "fauxware.adb")).kb.callsite_prototypes
            assert len(new_cp) == 3
            assert sorted(new_cp.flavors) == sorted(["pseudocode", Flavors.RUST_FLAVOR])
            for flavor in ("pseudocode", Flavors.RUST_FLAVOR):
                old = sorted((a, k.value, str(p)) for a, k, _, p in cp.items(flavor))
                new = sorted((a, k.value, str(p)) for a, k, _, p in new_cp.items(flavor))
                assert new == old
            assert new_cp.get_prototype(0x400600) == c_proto
            assert new_cp.get_prototype(0x400600, flavor=Flavors.RUST_FLAVOR) == rust_proto
            assert new_cp.is_prototype_manual(0x400700, flavor=Flavors.RUST_FLAVOR) is True
            assert new_cp.is_prototype_manual(0x400700) is None


if __name__ == "__main__":
    unittest.main()
