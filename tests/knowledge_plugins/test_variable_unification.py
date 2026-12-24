"""Tests for variable unification with interference checking."""

from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins"  # pylint:disable=redefined-builtin

import random
import unittest
from collections import defaultdict

import networkx

import angr
from angr.sim_variable import SimRegisterVariable, SimStackVariable


def _make_vm(func_addr=0x400000):
    """Create a minimal VariableManagerInternal for testing."""
    proj = angr.load_shellcode(b"\xc3", "amd64")
    return proj.kb.variables.get_function_manager(func_addr)


def _add_stack_var(vm, offset, size, ident, vvar_id):
    """Add a stack variable to the manager and map it to a VVar ID."""
    var = SimStackVariable(offset, size, ident=ident, region=vm.func_addr, base="bp")
    vm._variables.add(var)
    vm._variable_to_vvarids[var] = {vvar_id}


def _unify_and_check(vm, interference):
    """Run unification and return {ident: unified_ident} mapping."""
    vm.unify_variables(interference)
    result = {}
    for var in vm._variables:
        if isinstance(var, SimStackVariable):
            unified = vm.unified_variable(var)
            result[var.ident] = unified.ident if unified else None
    return result


def _reference_classes(vm, interference):
    """The pairwise algorithm that `unify_variables()` used before class-level interference sets."""
    classes = {v: {v} for v in list(vm._variables) + list(vm._phi_variables)}

    def unify(v1, v2):
        c1, c2 = classes[v1], classes[v2]
        if c1 is not c2:
            c1.update(c2)
            for v in c2:
                classes[v] = c1

    def interfere(c1, c2):
        return any(
            interference.has_edge(a, b)
            for m1 in c1
            for m2 in c2
            for a in vm._variable_to_vvarids.get(m1, ())
            for b in vm._variable_to_vvarids.get(m2, ())
        )

    for v, subvs in vm._phi_variables.items():
        for subv in sorted(subvs, key=lambda s: (s.offset, s.ident)):
            if interfere(classes[v], classes[subv]):
                continue
            unify(subv, v)
    by_offset = defaultdict(set)
    for v in sorted(classes, key=lambda v: v.ident or ""):
        by_offset[v.offset].add(v)
    for vs in by_offset.values():
        for v1 in sorted(vs, key=lambda v: v.ident or ""):
            for v2 in sorted(vs - classes[v1], key=lambda v: v.ident or ""):
                c1, c2 = classes[v1], classes[v2]
                if c1 is not c2 and interfere(c1, c2):
                    continue
                unify(v1, v2)
    return {frozenset(c) for c in map(frozenset, classes.values())}


def _classes(vm):
    groups = defaultdict(set)
    for var in list(vm._variables) + list(vm._phi_variables):
        groups[id(vm.unified_variable(var))].add(var)
    return {frozenset(g) for g in groups.values()}


class TestVariableUnification(unittest.TestCase):
    """Tests for unify_variables interference-aware congruence classes."""

    @staticmethod
    def _register_phi(vm):
        phi = SimRegisterVariable(16, 8, ident="phi_0", region=vm.func_addr)
        sub = SimRegisterVariable(16, 8, ident="ir_0", region=vm.func_addr)
        vm._variables.add(sub)
        vm._phi_variables[phi] = {sub}
        vm._variable_to_vvarids[phi] = {20}
        vm._variable_to_vvarids[sub] = {21}
        return phi, sub

    def test_interfering_register_phi_source_not_unified(self):
        vm = _make_vm()
        phi, sub = self._register_phi(vm)
        assert vm.same_offset_stack_vvarids() == {20, 21}

        interference = networkx.Graph()
        interference.add_edge(20, 21)
        vm.unify_variables(interference)
        assert vm.unified_variable(phi) is not vm.unified_variable(sub)

    def test_phi_source_of_the_same_dephication_class_unified(self):
        vm = _make_vm()
        phi, sub = self._register_phi(vm)

        interference = networkx.Graph()
        interference.add_edge(20, 21)
        vm.unify_variables(interference, vvar_classes={20: 20, 21: 20})
        assert vm.unified_variable(phi) is vm.unified_variable(sub)

    def test_non_interfering_register_phi_source_unified(self):
        vm = _make_vm()
        phi, sub = self._register_phi(vm)

        interference = networkx.Graph()
        interference.add_nodes_from([20, 21])
        vm.unify_variables(interference)
        assert vm.unified_variable(phi) is vm.unified_variable(sub)

    def test_non_interfering_same_offset_unified(self):
        """Two non-interfering variables at the same offset should be unified."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)

        interference = networkx.Graph()
        interference.add_nodes_from([10, 11])

        result = _unify_and_check(vm, interference)
        assert result["is_0"] == result["is_1"], f"Should be unified: {result}"

    def test_interfering_same_offset_not_unified(self):
        """Two interfering variables at the same offset should NOT be unified."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)

        interference = networkx.Graph()
        interference.add_edge(10, 11)

        result = _unify_and_check(vm, interference)
        assert result["is_0"] != result["is_1"], f"Should NOT be unified: {result}"

    def test_transitive_merge_blocked_by_interference(self):
        """a<->b interfere, but both non-interfering with c.
        a and b must NOT end up in the same class via c."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
        _add_stack_var(vm, -8, 8, "is_2", vvar_id=12)

        interference = networkx.Graph()
        interference.add_nodes_from([10, 11, 12])
        interference.add_edge(10, 11)  # a <-> b

        result = _unify_and_check(vm, interference)
        assert result["is_0"] != result["is_1"], f"a and b interfere -- must not share a class: {result}"
        # c should be unified with one of them (whichever it merged with first)
        assert result["is_2"] == result["is_0"] or result["is_2"] == result["is_1"], (
            f"c should be unified with either a or b: {result}"
        )

    def test_diamond_interference(self):
        """a<->b and c<->d, all other pairs non-interfering.
        Should produce two classes, never merge interfering pairs."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
        _add_stack_var(vm, -8, 8, "is_2", vvar_id=12)
        _add_stack_var(vm, -8, 8, "is_3", vvar_id=13)

        interference = networkx.Graph()
        interference.add_nodes_from([10, 11, 12, 13])
        interference.add_edge(10, 11)  # a <-> b
        interference.add_edge(12, 13)  # c <-> d

        result = _unify_and_check(vm, interference)
        assert result["is_0"] != result["is_1"], f"a<->b must differ: {result}"
        assert result["is_2"] != result["is_3"], f"c<->d must differ: {result}"

    def test_chain_no_interference(self):
        """a, b, c all non-interfering -- should all unify."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
        _add_stack_var(vm, -8, 8, "is_2", vvar_id=12)

        interference = networkx.Graph()
        interference.add_nodes_from([10, 11, 12])

        result = _unify_and_check(vm, interference)
        assert result["is_0"] == result["is_1"] == result["is_2"], f"All should be unified: {result}"

    def test_different_offsets_not_unified(self):
        """Variables at different stack offsets should never be unified."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -16, 8, "is_1", vvar_id=11)

        interference = networkx.Graph()
        interference.add_nodes_from([10, 11])

        result = _unify_and_check(vm, interference)
        assert result["is_0"] != result["is_1"], f"Different offsets must differ: {result}"

    def test_full_clique_all_interfering(self):
        """Three mutually interfering variables -- none should be unified."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
        _add_stack_var(vm, -8, 8, "is_2", vvar_id=12)

        interference = networkx.Graph()
        interference.add_edge(10, 11)
        interference.add_edge(11, 12)
        interference.add_edge(10, 12)

        result = _unify_and_check(vm, interference)
        assert len(set(result.values())) == 3, f"All should be separate: {result}"

    def test_merged_class_keeps_interference_of_members(self):
        """a and b unify first. c interferes with b only, so c must stay out of the class that d later joins."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
        _add_stack_var(vm, -8, 8, "is_2", vvar_id=12)
        _add_stack_var(vm, -8, 8, "is_3", vvar_id=13)

        interference = networkx.Graph()
        interference.add_nodes_from([10, 11, 12, 13])
        interference.add_edge(11, 12)  # b <-> c

        result = _unify_and_check(vm, interference)
        assert result["is_0"] == result["is_1"] == result["is_3"], f"a, b and d should be unified: {result}"
        assert result["is_2"] != result["is_0"], f"c interferes with the class of b: {result}"

    def test_interference_through_phi_class(self):
        """a and its phi variable p share a class. b interferes with p only, so b must not unify with a."""
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
        var_a = next(v for v in vm._variables if v.ident == "is_0")
        phi = SimStackVariable(-8, 8, ident="is_2", region=vm.func_addr, base="bp")
        vm._phi_variables[phi] = {var_a}
        vm._variable_to_vvarids[phi] = {12}

        interference = networkx.Graph()
        interference.add_nodes_from([10, 11, 12])
        interference.add_edge(11, 12)  # b <-> p

        vm.unify_variables(interference)
        assert vm.unified_variable(var_a) is vm.unified_variable(phi)
        var_b = next(v for v in vm._variables if v.ident == "is_1")
        assert vm.unified_variable(var_b) is not vm.unified_variable(var_a)

    def test_stack_phi_does_not_merge_interfering_variables(self):
        """A phi over a stack offset may merge the variable of another slot, which is a vvar coalesced into the phi
        class of another slot. Variables that are live at the same time stay apart."""
        vm = _make_vm()
        _add_stack_var(vm, -0x1C8, 4, "is_4", vvar_id=5245)
        _add_stack_var(vm, -0x1D0, 4, "is_6", vvar_id=5411)
        phi = SimStackVariable(-0x1D0, 4, ident="is_8", region=vm.func_addr, base="bp")
        is_4, is_6 = sorted((v for v in vm._variables if isinstance(v, SimStackVariable)), key=lambda v: v.ident)
        vm._phi_variables[phi] = {is_4, is_6}

        interference = networkx.Graph()
        interference.add_edge(5245, 5411)

        result = _unify_and_check(vm, interference)
        assert result["is_4"] != result["is_6"], result

        vm = _make_vm()
        _add_stack_var(vm, -0x1C8, 4, "is_4", vvar_id=5245)
        _add_stack_var(vm, -0x1D0, 4, "is_6", vvar_id=5411)
        is_4, is_6 = sorted((v for v in vm._variables if isinstance(v, SimStackVariable)), key=lambda v: v.ident)
        vm._phi_variables[SimStackVariable(-0x1D0, 4, ident="is_8", region=vm.func_addr, base="bp")] = {is_4, is_6}
        assert {5245, 5411} <= vm.same_offset_stack_vvarids()
        interference = networkx.Graph()
        interference.add_nodes_from([5245, 5411])
        result = _unify_and_check(vm, interference)
        assert result["is_4"] == result["is_6"], result

    def test_phi_sources_merge_in_a_fixed_order(self):
        """
        When two phi sources interfere with each other, the source that joins the phi does not depend on set order.
        """

        class Descending(set):
            def __iter__(self):
                return iter(sorted(set.__iter__(self), key=lambda v: v.ident, reverse=True))

        for cls in (set, Descending):
            vm = _make_vm()
            _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
            _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
            phi = SimStackVariable(-8, 8, ident="is_2", region=vm.func_addr, base="bp")
            vm._phi_variables[phi] = cls(vm._variables)
            vm._variable_to_vvarids[phi] = {12}
            interference = networkx.Graph()
            interference.add_node(12)
            interference.add_edge(10, 11)
            result = _unify_and_check(vm, interference)
            unified = vm.unified_variable(phi)
            assert unified is not None
            assert result["is_0"] == unified.ident != result["is_1"], result

    def test_slot_bound_variables_of_one_slot_are_unified(self):
        # both variables hold a vvar that is read as the memory of the slot, so interference does not keep them apart
        vm = _make_vm()
        _add_stack_var(vm, -8, 8, "is_0", vvar_id=10)
        _add_stack_var(vm, -8, 8, "is_1", vvar_id=11)
        _add_stack_var(vm, -8, 8, "is_2", vvar_id=12)
        interference = networkx.Graph()
        interference.add_edges_from([(10, 11), (11, 12)])
        vm.unify_variables(interference, slot_vvars={10, 11})
        unified = {v.ident: vm.unified_variable(v) for v in vm._variables}
        assert unified["is_0"] is unified["is_1"]
        assert unified["is_2"] is not unified["is_1"]

    def test_matches_pairwise_reference(self):
        """Random offsets, multi-vvar variables, phi variables and duplicate idents give the pairwise result."""
        for seed in range(30):
            rng = random.Random(seed)
            vm = _make_vm()
            n = rng.randint(5, 60)
            variables = []
            for i in range(n):
                ident = f"is_{rng.randrange(n // 2) if seed % 3 == 0 else i}"
                var = SimStackVariable(-8 * rng.randint(1, 3), 8, ident=ident, region=vm.func_addr, base="bp")
                vm._variables.add(var)
                vm._variable_to_vvarids[var] = {rng.randrange(3 * n) for _ in range(rng.randint(0, 3))}
                variables.append(var)
            for j in range(rng.randint(0, 4)):
                phi = SimStackVariable(-8 * rng.randint(1, 3), 8, ident=f"phi_{j}", region=vm.func_addr, base="bp")
                vm._phi_variables[phi] = {v for v in rng.sample(variables, 2) if v.offset == phi.offset}
            interference = networkx.Graph()
            interference.add_nodes_from(range(3 * n))
            for _ in range(rng.randint(0, 4 * n)):
                interference.add_edge(rng.randrange(3 * n), rng.randrange(3 * n))
            expected = _reference_classes(vm, interference)
            vm.unify_variables(interference)
            assert _classes(vm) == expected, f"seed {seed}"


if __name__ == "__main__":
    unittest.main()
