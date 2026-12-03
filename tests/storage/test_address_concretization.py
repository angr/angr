from __future__ import annotations

import archinfo

import angr
from angr import claripy
from tests.common import minimal_project


class _StatefulStrategy(angr.concretization_strategies.SimConcretizationStrategy):
    def __init__(self, values=None):
        super().__init__()
        self.values = [] if values is None else values

    def _concretize(self, memory, addr, **kwargs):
        return None

    def copy(self):
        return _StatefulStrategy(list(self.values))


def test_stateful_concretization_strategies_are_copied_with_memory():
    state = angr.SimState(project=minimal_project(archinfo.ArchAMD64()))
    strategy = _StatefulStrategy([1])
    state.memory.read_strategies = [strategy, strategy]
    state.memory.write_strategies = [strategy]

    fork = state.copy()
    assert fork.memory.read_strategies is not None
    assert fork.memory.write_strategies is not None
    fork_strategy = fork.memory.read_strategies[0]

    assert fork_strategy is not strategy
    assert fork.memory.read_strategies[1] is fork_strategy
    assert fork.memory.write_strategies[0] is fork_strategy

    fork_strategy.values.append(2)
    assert strategy.values == [1]
    assert fork_strategy.values == [1, 2]


def _avoid_multivalued_state(*extra_options):
    options = {angr.options.AVOID_MULTIVALUED_READS, angr.options.AVOID_MULTIVALUED_WRITES, *extra_options}
    state = angr.SimState(project=minimal_project(archinfo.ArchAMD64()), mode="symbolic", add_options=options)
    state.memory.store(0x1000, claripy.BVV(0x11223344, 32))
    return state


def test_avoid_multivalued_reads_and_writes_without_replacement_solver():
    state = _avoid_multivalued_state()
    addr = claripy.BVS("addr", 64)
    state.solver.add(addr == 0x1000)

    value = state.memory.load(addr, 4)
    assert value.symbolic
    assert next(iter(value.variables)).startswith("symbolic_read_unconstrained")

    state.memory.store(addr, claripy.BVV(0x55667788, 32))
    assert state.memory.load(0x1000, 4).concrete_value == 0x11223344


def test_avoid_multivalued_writes_with_replacement_solver():
    state = _avoid_multivalued_state(angr.options.REPLACEMENT_SOLVER)
    addr = claripy.BVS("addr", 64)
    other = claripy.BVS("other", 64)
    state.solver._solver.add_replacement(addr, claripy.BVV(0x1000, 64))

    # the replacements make the address concrete, so the write is stored
    state.memory.store(addr, claripy.BVV(0x55667788, 32))
    assert state.memory.load(0x1000, 4).concrete_value == 0x55667788

    # the address is still symbolic after the replacements, so the write is dropped
    state.memory.store(other, claripy.BVV(0x99AABBCC, 32))
    assert state.memory.load(0x1000, 4).concrete_value == 0x55667788


def test_avoid_multivalued_reads_with_replacement_solver():
    state = _avoid_multivalued_state(angr.options.REPLACEMENT_SOLVER)
    addr = claripy.BVS("addr", 64)

    # the state has no `partial_symbolic_constraint_solver` plugin
    value = state.memory.load(addr, 4)
    assert next(iter(value.variables)).startswith("symbolic_read_unconstrained")

    partial = angr.state_plugins.SimSolver(claripy.SolverReplacement(auto_replace=False))
    state.register_plugin("partial_symbolic_constraint_solver", partial)
    partial.add(addr == 0x1000)
    assert state.memory.load(addr, 4).concrete_value == 0x11223344

    # an address with several solutions under the plugin reads an unconstrained value
    other = claripy.BVS("other", 64)
    value = state.memory.load(other, 4)
    assert next(iter(value.variables)).startswith("symbolic_read_unconstrained")
