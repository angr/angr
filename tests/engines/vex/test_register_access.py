from __future__ import annotations

import pytest

import angr
from angr import claripy
from angr.engines.vex.heavy.heavy import SimStateStorageMixin
from tests.common import minimal_project


@pytest.mark.parametrize(("arch", "register"), [("AMD64", "eax"), ("MIPS32", "v0")])
def test_direct_register_access(arch, register):
    project = minimal_project(arch)
    engine = SimStateStorageMixin(project)
    state = project.factory.blank_state(add_options={angr.options.MEMORY_SYMBOLIC_BYTES_MAP})
    engine.state = state
    index, size = state.arch.registers[register]
    offset = claripy.BVV(index, 32)
    word = claripy.BVS("word", 32)
    engine._perform_vex_stmt_Put(offset, word)
    assert engine._perform_vex_expr_Get(offset, "Ity_I32") is word
    addresses = set(range(index, index + size))
    assert addresses <= state.registers.get_symbolic_addrs()

    original = state.copy()
    engine._perform_vex_stmt_Put(offset, claripy.BVV(0x11223344, 32))
    assert engine._perform_vex_expr_Get(offset, "Ity_I32").concrete_value == 0x11223344
    assert not state.registers.get_symbolic_addrs() & addresses
    assert original.registers.load(register) is word
    assert addresses <= original.registers.get_symbolic_addrs()

    engine._perform_vex_stmt_Put(offset, claripy.BVV(0x55, 8))
    expected = 0x11223355 if state.registers.endness == "Iend_LE" else 0x55223344
    assert engine._perform_vex_expr_Get(offset, "Ity_I32").concrete_value == expected
    assert state.registers.load(register).concrete_value == expected

    annotated = claripy.BVV(7, 32).annotate(claripy.RegionAnnotation("data", 1))
    engine._perform_vex_stmt_Put(offset, annotated)
    assert engine._perform_vex_expr_Get(offset, "Ity_I32").annotations == annotated.annotations


def test_direct_register_inspection():
    project = minimal_project()
    engine = SimStateStorageMixin(project)
    state = project.factory.blank_state()
    engine.state = state
    offset = claripy.BVV(state.arch.registers["rax"][0], 32)
    events = []

    def write(s):
        events.append("write")
        s.inspect.attrs.reg_write_expr = claripy.BVV(2, 64)

    def read(s):
        events.append("read")
        s.inspect.attrs.reg_read_expr = claripy.BVV(3, 64)

    state.inspect.b("reg_write", when=angr.BP_BEFORE, action=write)
    state.inspect.b("reg_read", when=angr.BP_BEFORE, action=read)
    engine._perform_vex_stmt_Put(offset, claripy.BVV(1, 64))
    assert engine._perform_vex_expr_Get(offset, "Ity_I64").concrete_value == 3
    assert engine._perform_vex_expr_Get(offset, "Ity_I64", inspect=False).concrete_value == 2
    engine._perform_vex_stmt_Put(offset, claripy.BVV(4, 64), inspect=False)
    assert engine._perform_vex_expr_Get(offset, "Ity_I64", inspect=False).concrete_value == 4
    assert events == ["write", "read"]


def test_direct_register_actions():
    project = minimal_project()
    engine = SimStateStorageMixin(project)
    state = project.factory.blank_state()
    engine.state = state
    offset = claripy.BVV(state.arch.registers["rax"][0], 32)
    state.options.add(angr.options.AUTO_REFS)
    state.options.add(angr.options.AST_DEPS)
    engine._perform_vex_stmt_Put(offset, claripy.BVV(9, 64))
    value = engine._perform_vex_expr_Get(offset, "Ity_I64")
    assert value.ast.concrete_value == 9
    assert value.reg_deps == frozenset([offset])
    assert [a.action for a in state.history.recent_actions[-2:]] == ["write", "read"]
