#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses"  # pylint:disable=redefined-builtin

import os
import random
import re
import unittest
from collections import OrderedDict
from typing import cast

import archinfo
import networkx
from sortedcontainers import SortedDict

import angr
from angr.analyses.decompiler.clinic import Clinic
from angr.analyses.typehoon.dfa import DFAConstraintSolver
from angr.analyses.typehoon.simple_solver import (
    FORGOTTEN,
    ConstraintGraphNode,
    ConstraintGraphTag,
    SimpleSolver,
    Sketch,
    SketchNode,
    _is_pointee_label_prefix,
    _is_pointee_label_suffix,
    map_offsets_to_bases,
)
from angr.analyses.typehoon.translator import TypeTranslator
from angr.analyses.typehoon.typeconsts import (
    Array,
    BottomType,
    Float32,
    Float64,
    Int1,
    Int8,
    Int32,
    Int64,
    IntVar,
    Pointer32,
    Pointer64,
    SInt8,
    SInt16,
    SInt32,
    SInt64,
    Struct,
    UInt8,
    UInt16,
    UInt32,
)
from angr.analyses.typehoon.typehoon import Typehoon
from angr.analyses.typehoon.typevars import (
    AddN,
    ConvertTo,
    DerivedTypeVariable,
    Equivalence,
    FuncIn,
    FuncOut,
    HasField,
    Load,
    Store,
    SubN,
    Subtype,
    TypeConstraint,
    TypeVariable,
)
from angr.analyses.typehoon.variance import Variance
from angr.enums import Flavors
from angr.knowledge_plugins.functions.function import PrototypeSource
from angr.sim_type import (
    SimStruct,
    SimTypeArray,
    SimTypeBottom,
    SimTypeChar,
    SimTypeDouble,
    SimTypeFloat,
    SimTypeFunction,
    SimTypeInt,
    SimTypeLongLong,
    SimTypeNum,
    SimTypePointer,
    SimTypeShort,
)
from angr.sim_variable import SimRegisterVariable, SimStackVariable
from angr.utils.constants import MAX_POINTSTO_BITS, MAX_TYPE_NESTING
from tests.common import bin_location, print_decompilation_result

test_location = os.path.join(bin_location, "tests")


class TestTypehoon(unittest.TestCase):
    def test_smoketest(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "linked_list"), auto_load_libs=False)
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        main_func = cfg.kb.functions["sum"]

        vr = p.analyses.VariableRecoveryFast(main_func)
        p.analyses.CompleteCallingConventions()

        # import pprint
        tcons = vr.type_constraints
        # pprint.pprint(vr._outstates[0x4005b2].typevars._typevars)
        # pprint.pprint(tcons)

        _ = p.analyses.Typehoon(tcons, vr.func_typevar, var_mapping=vr.var_to_typevars)
        # pprint.pprint(t.simtypes_solution)

        # convert function blocks to AIL blocks
        # clinic = p.analyses.Clinic(main_func)

        # t = p.analyses.Typehoon(main_func) #, clinic)
        # print(t)

    @staticmethod
    def _load_linked_list_sum():
        # sum() walks a list whose nodes have an int at offset 0 and a pointer to the next node at offset 8
        proj = angr.Project(os.path.join(test_location, "x86_64", "linked_list"), auto_load_libs=False)
        cfg = proj.analyses.CFGFast(normalize=True, regions=[(0x40057D, 0x4005E9)])
        return proj, cfg, cfg.functions[0x40057D]

    @staticmethod
    def _decompile_again(proj, cfg, func) -> str:
        dec = proj.analyses.Decompiler(func, cfg=cfg.model, use_cache=False, regen_clinic=True)
        assert dec.codegen is not None and dec.codegen.text is not None
        return dec.codegen.text

    def test_struct_of_an_earlier_decompilation_is_replaced(self):
        proj, cfg, func = self._load_linked_list_sum()
        # The variable manager already has a struct with the same name and other fields
        manager = proj.kb.dec_variables[func.addr]
        manager.flavor = Flavors.DEFAULT_FLAVOR
        old = SimStruct(OrderedDict({"field_0": SimTypeLongLong(), "field_8": SimTypeInt()}), name="st_40057d_0")
        old.fields["field_c"] = SimTypeInt()
        manager.set_variable_type(
            SimStackVariable(-0x100, 8, ident="old"), SimTypePointer(old.with_arch(proj.arch)).with_arch(proj.arch)
        )

        text = self._decompile_again(proj, cfg, func)
        assert "field_c" not in text
        assert "->field_8" in text

    def test_edited_field_type_survives_decompilation(self):
        proj, cfg, func = self._load_linked_list_sum()
        manager = proj.kb.dec_variables[func.addr]
        manager.flavor = Flavors.DEFAULT_FLAVOR
        old = SimStruct(OrderedDict({"field_0": SimTypeLongLong(), "field_8": SimTypeInt()}), name="st_40057d_0")
        old.fields["field_c"] = SimTypeInt()
        manager.set_variable_type(
            SimStackVariable(-0x100, 8, ident="old"), SimTypePointer(old.with_arch(proj.arch)).with_arch(proj.arch)
        )
        struct = manager.types.get_own("st_40057d_0").type
        assert isinstance(struct, SimStruct)
        struct.fields["field_c"] = SimTypeInt(signed=False).with_arch(proj.arch)

        self._decompile_again(proj, cfg, func)
        assert manager.types.get_own("st_40057d_0").type is struct

    def test_store_struct_with_field_of_unknown_size(self):
        proj, _, func = self._load_linked_list_sum()
        manager = proj.kb.dec_variables[func.addr]
        struct = SimStruct(OrderedDict({"id": SimTypeInt(), "opaque": SimTypeBottom()}), name="opaque_struct")
        manager.set_variable_type(
            SimStackVariable(-0x100, 8, ident="var"), SimTypePointer(struct.with_arch(proj.arch)).with_arch(proj.arch)
        )
        assert "opaque_struct" in manager.types

    def test_edited_struct_survives_decompilation(self):
        proj, cfg, func = self._load_linked_list_sum()
        assert "->field_8" in self._decompile_again(proj, cfg, func)

        # The edit splits the padding at offset 4, so the field offsets change
        struct = proj.kb.dec_variables[func.addr].types.get_own("st_40057d_0").type
        assert isinstance(struct, SimStruct)
        fields = [
            ("value", SimTypeInt()),
            ("kind", SimTypeShort()),
            ("flags", SimTypeShort()),
            ("next", struct.fields["field_8"]),
        ]
        struct.fields = OrderedDict((name, ty.with_arch(proj.arch)) for name, ty in fields)

        for _ in range(2):
            text = self._decompile_again(proj, cfg, func)
            assert "short kind;" in text
            assert "->value" in text and "->next" in text

    def test_type_inference_byte_pointer_cast(self):
        proj = angr.Project(os.path.join(test_location, "i386", "type_inference_1"), auto_load_libs=False)
        cfg = proj.analyses.CFG(data_references=True, normalize=True)
        main_func = cfg.kb.functions["main"]
        proj.analyses.VariableRecoveryFast(main_func)
        proj.analyses.CompleteCallingConventions()

        dec = proj.analyses.Decompiler(main_func)
        assert dec.codegen is not None and dec.codegen.text is not None
        assert "->field_0 = 10;" in dec.codegen.text
        assert "->field_4 = 20;" in dec.codegen.text
        assert "->field_8 = 0x30303030;" in dec.codegen.text
        assert "->field_c = 0;" in dec.codegen.text

    def test_function_call_argument_type_propagation(self):
        # ensure that UNICODE_STRING is propagated to stack variables from calls to RtlInitUnicodeString
        proj = angr.Project(os.path.join(test_location, "x86_64", "windows", "sioctl.sys"), auto_load_libs=False)
        cfg = proj.analyses.CFG(normalize=True)
        main_func = cfg.kb.functions[0x140006000]
        proj.analyses.VariableRecoveryFast(main_func)
        proj.analyses.CompleteCallingConventions()

        dec = proj.analyses.Decompiler(main_func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print_decompilation_result(dec)
        assert dec.codegen.text.count("UNICODE_STRING v") == 2

    def test_type_inference_auto_update_and_back_propagation(self):
        bin_path = os.path.join(test_location, "x86_64", "bomb")
        proj = angr.Project(bin_path)
        cfg = proj.analyses.CFG(normalize=True)

        func_phase2 = cfg.kb.functions["phase_2"]
        assert func_phase2.prototype_source == PrototypeSource.NONE

        proj.analyses.CompleteCallingConventions()

        # let's decompile phase_2 first
        func_phase2 = cfg.kb.functions["phase_2"]
        print(func_phase2.prototype)
        print(func_phase2.prototype_source)
        assert func_phase2.prototype_source == PrototypeSource.CCA_LOW
        func_read6numbers = cfg.kb.functions["read_six_numbers"]
        assert func_read6numbers.prototype_source == PrototypeSource.CCA_LOW
        dec_phase2 = proj.analyses.Decompiler(
            func_phase2, fail_fast=True, options=[("constrain_callee_prototypes", True)]
        )
        print_decompilation_result(dec_phase2)
        assert dec_phase2.codegen is not None and dec_phase2.codegen.text is not None
        assert func_phase2.prototype_source == PrototypeSource.CCA_DECOMPILER

        # (char*, char*) -> ?
        assert func_read6numbers.prototype_source == PrototypeSource.CALLSITE_DECOMPILER
        assert isinstance(func_read6numbers.prototype, SimTypeFunction)
        assert len(func_read6numbers.prototype.args) == 2
        print(func_read6numbers.prototype)
        assert isinstance(func_read6numbers.prototype.args[0], SimTypePointer) and isinstance(
            func_read6numbers.prototype.args[0].pts_to, SimTypeChar
        )
        assert isinstance(func_read6numbers.prototype.args[1], SimTypePointer) and isinstance(
            func_read6numbers.prototype.args[1].pts_to, SimTypeChar
        )

        # decompile read_six_numbers, and its prototype should be updated to (char*, uint32_t*)
        dec_read6numbers = proj.analyses.Decompiler(
            func_read6numbers, fail_fast=True, options=[("constrain_callee_prototypes", True)]
        )
        assert dec_read6numbers.codegen is not None and dec_read6numbers.codegen.text is not None
        print_decompilation_result(dec_read6numbers)
        assert func_read6numbers.prototype_source == PrototypeSource.CCA_DECOMPILER
        assert isinstance(func_read6numbers.prototype, SimTypeFunction)
        assert len(func_read6numbers.prototype.args) == 2
        assert isinstance(func_read6numbers.prototype.args[0], SimTypePointer) and isinstance(
            func_read6numbers.prototype.args[0].pts_to, SimTypeChar
        )
        assert (
            isinstance(func_read6numbers.prototype.args[1], SimTypePointer)
            and isinstance(func_read6numbers.prototype.args[1].pts_to, SimTypeInt)
            and func_read6numbers.prototype.args[1].pts_to.signed is True
        )

        # decompile phase_2 again, and we should see an unsigned int [6] on the stack. regen_clinic=True forces a
        # fresh run so the newly-inferred read_six_numbers prototype back-propagates instead of reusing the cache.
        dec_phase2 = proj.analyses.Decompiler(
            func_phase2, fail_fast=True, options=[("constrain_callee_prototypes", True)], regen_clinic=True
        )
        assert dec_phase2.codegen is not None and dec_phase2.codegen.text is not None
        print_decompilation_result(dec_phase2)
        assert re.search(r"  int v\d+\[6];", dec_phase2.codegen.text) is not None

    def test_type_inference_basic_case_0(self):
        func_f = TypeVariable(name="F")
        v0 = TypeVariable(name="v0")
        type_constraints = {func_f: {Subtype(v0, Int32())}}
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        typehoon = proj.analyses.Typehoon(
            type_constraints,
            func_f,
        )

        assert isinstance(typehoon.solution[v0], Int32)

    def test_equivalence_propagation_order(self):
        # Aliases are copied in one pass, including through a chain, without replacing existing solutions.
        func = TypeVariable(name="F")
        solver = SimpleSolver(64, {func: set()}, {func: set()})
        a, b, c, d, e, f, g = (TypeVariable(name=name) for name in "abcdefg")
        solver._equivalence.update({a: b, b: c, d: f, e: b, f: d, g: e})
        solution = {c: Int32(), f: Int8()}
        solver.determine({}, [], {}, solution)
        assert list(solution) == [c, f, b, d, e, g]
        assert solution[b] is solution[e] is solution[g] is solution[c]
        assert solution[d] is solution[f]

        solution = {b: UInt16(), f: Int8(), c: Int32()}
        solver.determine({}, [], {}, solution)
        assert list(solution) == [b, f, c, a, d, e, g]
        assert solution[a] is solution[g] is solution[b]
        assert solution[b] is not solution[c]

        # Constraint degradation can discover new aliases after the first query.
        x, y = TypeVariable(name="x"), TypeVariable(name="y")
        solver._degrade_constraint_set({Subtype(x, y), Subtype(y, x)})
        representative = x if y in solver._equivalence else y
        solution = {representative: Int8()}
        solver.determine({}, [], {}, solution)
        assert solution[x] is solution[y]

    def test_signed_and_unsigned_uses_meet_at_the_plain_integer(self):
        # a value compared both as signed and as unsigned is an integer of that width, not a contradiction
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        v = TypeVariable(name="v")
        type_constraints = {func_f: {Subtype(v, SInt32()), Subtype(v, UInt32())}}
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {v}})

        assert type(typehoon.solution[v]) is Int32, typehoon.solution[v]

    def test_pointer_equal_to_an_offset_of_itself_keeps_its_fields(self):
        # reduced from sub_40d760 in 064e1d62...: the versions of a loop pointer are unified, so preprocessing derives
        # p == p.+8 and q == q.-5. rebinding those offset terms made p a byte pointer instead of a struct pointer.
        proj = angr.load_shellcode(b"\x90\x90", "X86")
        func_f = TypeVariable(name="F")
        q, p, r, s = (TypeVariable(name=n) for n in ("tv_539", "tv_584", "tv_1382", "tv_569"))
        type_constraints = {
            func_f: {
                Subtype(q, DerivedTypeVariable(p, None, labels=[AddN(8)])),
                Equivalence(DerivedTypeVariable(q, None, labels=[SubN(5)]), r),
                Subtype(DerivedTypeVariable(q, None, labels=[Load(), HasField(32, 20)]), SInt32()),
                Subtype(DerivedTypeVariable(p, None, labels=[Load(), HasField(32, 8)]), s),
            }
        }
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {q, p, r, s}})

        sol = typehoon.solution[p]
        assert isinstance(sol, Pointer32) and isinstance(sol.basetype, Struct), sol

    def test_pointer_whose_pointee_equals_a_type_constant_stays_a_pointer(self):
        # *p < 0.5: the equivalence replaces p.load with float64, and p must still be dereferenced afterwards
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        p = TypeVariable(name="p")
        pointee = DerivedTypeVariable(p, None, labels=[Load(), HasField(64, 0)])
        type_constraints = {func_f: {Equivalence(pointee, Float64()), Subtype(Float64(), pointee), Subtype(p, Int64())}}
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {p}})

        sol = typehoon.solution[p]
        assert isinstance(sol, Pointer64) and isinstance(sol.basetype, Float64), sol

    def test_pointee_does_not_take_a_type_constant_of_another_width(self):
        # the byte at p and a 32-bit integer are both compared with the same constant
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        p = TypeVariable(name="p")
        constant = TypeVariable(name="c")
        pointee = DerivedTypeVariable(p, None, labels=[Load(), HasField(8, 0)])
        type_constraints = {func_f: {Equivalence(pointee, constant), Equivalence(Int32(), constant)}}
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {p}})

        sol = typehoon.solution[p]
        assert isinstance(sol, Pointer64) and isinstance(sol.basetype, Int8), sol

    def test_narrow_integer_plus_constant_is_not_a_pointer_offset(self):
        # node->len + 1 with a 16-bit len, stored where pointers are also stored (a Rust enum returned in rax, issue
        # #7729): the sum shares a class with pointers, but len cannot be a pointer, so its class must not get the
        # pointee's fields mirrored at odd offsets
        func, p, r, w = (TypeVariable(name=n) for n in ("F", "p", "r", "w"))
        length = DerivedTypeVariable(p, None, labels=[Load(), HasField(16, 272)])
        widened = DerivedTypeVariable(p, None, labels=[Load(), HasField(16, 272), ConvertTo(64)])
        plus_one = DerivedTypeVariable(p, None, labels=[Load(), HasField(16, 272), ConvertTo(64), AddN(1)])
        constraints: set[TypeConstraint] = {
            Subtype(length, UInt16()),
            Subtype(widened, Int64()),
            Subtype(plus_one, r),
            Subtype(DerivedTypeVariable(r, None, labels=[Store(), HasField(64, 0)]), w),
            Subtype(DerivedTypeVariable(r, None, labels=[Store(), HasField(64, 8)]), w),
            Subtype(w, Int64()),
        }
        solver = SimpleSolver(64, {func: constraints}, {func: {p, r, w, widened, plus_one}})
        assert not isinstance(solver.solution.get(widened), Pointer64), solver.solution.get(widened)
        assert isinstance(solver.solution[r], Pointer64), solver.solution[r]

    def test_extracting_a_field_of_an_aggregate_is_not_its_truncation(self):
        # issue #7729: every 64-bit field read out of a 240-byte stack object was typed as the object's low 64 bits, so
        # a counter and a pointer stored in different fields shared one type. here the upper half of a 16-byte copy
        # goes to *rdx and the lower half to *r8; only the lower half is the truncation of the copy.
        asm = """
            sub rsp, 0x38
            movups xmm0, xmmword ptr [rcx]
            movups xmmword ptr [rsp+0x10], xmm0
            mov rax, qword ptr [rsp+0x18]
            mov qword ptr [rdx], rax
            mov rax, qword ptr [rsp+0x10]
            mov qword ptr [r8], rax
            add rsp, 0x38
            ret
        """
        proj = angr.load_shellcode(asm, "AMD64")
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(proj.kb.functions[0], cfg=cfg.model)
        assert dec.clinic is not None and dec.clinic.typehoon is not None

        stores_of_truncation = [
            c
            for constraints in dec.clinic.typehoon._constraints.values()
            for c in constraints
            if isinstance(c, Subtype)
            and isinstance(c.sub_type, DerivedTypeVariable)
            and isinstance(c.sub_type.labels[0], Store)
            and isinstance(c.super_type, DerivedTypeVariable)
            and isinstance(c.super_type.labels[-1], ConvertTo)
        ]
        assert len(stores_of_truncation) == 1, stores_of_truncation

    def test_offset_mirroring_skips_fields_the_base_already_has(self):
        # q = p.+8 and q->field_0 is p->field_8. once the quotient graph has p->field_8 in the same class, mirroring it
        # again only restates the fact under another representative and kept the mirroring rounds going (#7729)
        func = TypeVariable(name="F")
        p, q, x = TypeVariable(name="p"), TypeVariable(name="q"), TypeVariable(name="x")
        q_field = DerivedTypeVariable(q, None, labels=[Load(), HasField(64, 0)])
        p_field = DerivedTypeVariable(p, None, labels=[Load(), HasField(64, 8)])
        base: set[TypeConstraint] = {Subtype(q, DerivedTypeVariable(p, None, labels=[AddN(8)])), Subtype(q_field, x)}
        solver = SimpleSolver(64, {func: set(base)}, {func: {p, q, x}})

        _, quotient_graph = solver.compute_quotient_graph(base | {Subtype(p_field, x)}, {p, q, x})
        assert SimpleSolver._offset_mirror_constraints(quotient_graph) == set()
        _, quotient_graph = solver.compute_quotient_graph(set(base), {p, q, x})
        assert len(SimpleSolver._offset_mirror_constraints(quotient_graph)) == 2

    def test_constant_bounds_of_one_type_variable_skip_the_dfa(self):
        # each integer literal gets a type variable bounded only by a constant (tv <: int64); its subset needs no
        # constraint graph or DFA (#7729: 203 of 215 subsets in one function)
        func = TypeVariable(name="F")
        lit, other, p = TypeVariable(name="lit"), TypeVariable(name="other"), TypeVariable(name="p")
        bounds: set[TypeConstraint] = {Subtype(lit, Int64()), Subtype(lit, SInt64())}
        assert SimpleSolver._constant_bounds_as_primitive_constraints(bounds, lit) == bounds
        assert SimpleSolver._constant_bounds_as_primitive_constraints(bounds | {Subtype(lit, other)}, lit) is None
        field = DerivedTypeVariable(p, None, labels=[Load(), HasField(64, 0)])
        assert SimpleSolver._constant_bounds_as_primitive_constraints({Subtype(field, Int64())}, p) is None

        solver = SimpleSolver(64, {func: set(bounds)}, {func: {lit}})
        assert solver.solution[lit] == SInt64(), solver.solution[lit]

    def test_pointee_binding_stops_at_the_next_interior_pointer(self):
        # list nodes inside one struct (#7729): q = p.+32 and r = p.+40 point at consecutive sub-objects. q is bound to
        # the field it points at, not to every later field of p; a pointer with no field before the next interior
        # pointer (p.+36) is bound to the nearest field after it
        func = TypeVariable(name="F")
        p = TypeVariable(name="p")
        fields = [(32, TypeVariable(name="x32")), (40, TypeVariable(name="x40")), (48, TypeVariable(name="x48"))]
        field_constraints: set[TypeConstraint] = {
            Subtype(DerivedTypeVariable(p, None, labels=[Load(), HasField(64, off)]), x) for off, x in fields
        }

        def bound_offsets(pointer_offset: int) -> set[int]:
            q, r = TypeVariable(name="q"), TypeVariable(name="r")
            constraints = field_constraints | {
                Subtype(q, DerivedTypeVariable(p, None, labels=[AddN(pointer_offset)])),
                Subtype(r, DerivedTypeVariable(p, None, labels=[AddN(40)])),
            }
            typevars = {p, q, r, *(x for _, x in fields)}
            solver = SimpleSolver(64, {func: set(constraints)}, {func: set(typevars)})
            classes, quotient_graph = solver.compute_quotient_graph(constraints, typevars)
            q_class = classes.get(q, q)
            pointees = SimpleSolver._offset_pointee_constraints(
                quotient_graph, {classes.get(tv, tv) for tv in typevars}
            )
            return {
                label.offset
                for c in pointees
                if isinstance(c, Subtype)
                for t in (c.sub_type, c.super_type)
                if isinstance(t, DerivedTypeVariable) and t.type_var == q_class
                for label in t.labels[1:2]
                if isinstance(label, HasField)
            }

        assert bound_offsets(32) == {0}
        assert bound_offsets(36) == {4}

    def test_offset_mirroring_stays_out_of_primitive_solving(self):
        # reduced from sub_180048860 in issue #7729: p->node[i].field_38 = &p->node[i]. as two-way subtyping, the
        # mirrored fields of the interior pointers made the constraint graph cyclic, and generating primitive constraints
        # from it took seconds here and forever on the whole function. the idx values keep the original solving order.
        addr = 0x180048860
        func_f = TypeVariable(idx=(addr, 0))
        p, v = TypeVariable(idx=(addr, 3)), TypeVariable(idx=(addr, 374))

        def field(access, offset: int, idx: int) -> DerivedTypeVariable:
            return DerivedTypeVariable(p, None, labels=[access, HasField(64, offset)], idx=(addr, idx))

        def node(offset: int, idx: int) -> DerivedTypeVariable:
            return DerivedTypeVariable(p, None, labels=[AddN(offset)], idx=(-1, idx))

        # (node offset, node idx, offset of the field that points to it, field idx)
        nodes = [
            (16496, 3, 16552, 41),
            (16528, 16, 16584, 44),
            (16560, 18, 16616, 47),
            (16592, 20, 16648, 50),
            (16624, 22, 16680, 53),
            (16656, 24, 16712, 56),
            (16688, 26, 16744, 58),
            (16720, 8, 16752, 60),
        ]
        constraints = {
            Subtype(field(Load(), 24, 371), SInt64()),
            Subtype(field(Store(), 16, 376), v),
            *(
                Subtype(field(Store(), field_off, field_idx), node(off, idx))
                for off, idx, field_off, field_idx in nodes
            ),
        }
        typevars = {
            p,
            v,
            node(28, 143),
            field(Load(), 16760, 406),
            *(node(off, idx) for off, idx, _, _ in nodes[1:]),
        }
        solver = SimpleSolver(64, {func_f: set(constraints)}, {func_f: set(typevars)})

        _, _, solving_constraints = solver.infer_shapes(set(typevars), set(constraints))
        assert solving_constraints == constraints
        # the mirrored fields are still typed: node 1's field_38 points to node 1
        sol = solver.solution[p]
        assert isinstance(sol, Pointer64) and isinstance(sol.basetype, Struct), sol
        assert isinstance(sol.basetype.fields.get(16584), Pointer64), sol.basetype.fields

    def test_loop_carried_cursor_into_a_struct(self):
        # cur = buf + 20; do { cur -= 1; *cur = c; } while (...); with *(int *)buf also read. the phi makes cur its own
        # offset term (cur == cur.-1); it must stay a byte pointer and its store must become a field of buf at 20.
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        buf, cur = TypeVariable(name="tv_buf"), TypeVariable(name="tv_cur")
        type_constraints = {
            func_f: {
                Equivalence(cur, DerivedTypeVariable(buf, None, labels=[AddN(20)])),
                Equivalence(cur, DerivedTypeVariable(cur, None, labels=[SubN(1)])),
                Subtype(Int8(), DerivedTypeVariable(cur, None, labels=[SubN(1), Store(), HasField(8, 0)])),
                Subtype(DerivedTypeVariable(buf, None, labels=[Load(), HasField(32, 0)]), Int32()),
            }
        }
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {buf, cur}})

        cur_sol, buf_sol = typehoon.solution[cur], typehoon.solution[buf]
        assert isinstance(cur_sol, Pointer64) and isinstance(cur_sol.basetype, Int8), cur_sol
        assert isinstance(buf_sol, Pointer64) and isinstance(buf_sol.basetype, Struct), buf_sol
        assert isinstance(buf_sol.basetype.fields.get(20), Int8), buf_sol

    def test_struct_cursor_stepping_by_its_element_size(self):
        # p = p + 16 over an array of {pointer, int64}: the stride is the element size, not a field of the element
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        ptr = TypeVariable(name="tv_p")
        type_constraints = {
            func_f: {
                Subtype(
                    DerivedTypeVariable(ptr, None, labels=[Load(), HasField(64, 0), Load(), HasField(64, 24)]), Int64()
                ),
                Subtype(DerivedTypeVariable(ptr, None, labels=[Load(), HasField(64, 8)]), Int64()),
                Subtype(DerivedTypeVariable(ptr, None, labels=[AddN(16)]), ptr),
            }
        }
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {ptr}})

        sol = typehoon.solution[ptr]
        assert isinstance(sol, Pointer64) and isinstance(sol.basetype, Struct), sol
        assert set(sol.basetype.fields) == {0, 8}, sol

    def test_buffer_passed_as_signed_and_unsigned_char_pointers(self):
        # a stack buffer handed to one callee as char * (uint8) and to memset as sint8: the two array bounds meet
        # element-wise at int8[N] instead of contradicting each other
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        buf, p1, p2 = TypeVariable(name="tv_buf"), TypeVariable(name="tv_p1"), TypeVariable(name="tv_p2")
        type_constraints = {
            func_f: {
                Subtype(buf, DerivedTypeVariable(p1, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])),
                Subtype(buf, DerivedTypeVariable(p2, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])),
                Subtype(p1, Pointer64(UInt8())),
                Subtype(p2, Pointer64(SInt8())),
            }
        }
        typehoon = proj.analyses.Typehoon(
            type_constraints, func_f, var_mapping={None: {buf}}, stackvar_max_sizes={buf: 1036}
        )

        sol = typehoon.solution[buf]
        assert isinstance(sol, Array) and isinstance(sol.element, Int8) and sol.count == 1036, sol

    def test_buffer_seen_as_dwords_and_qwords_keeps_its_array(self):
        # a 160-byte stack buffer is written through a uint32 pointer and passed as a sint64 pointer
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        buf, p1, p2 = TypeVariable(name="tv_buf"), TypeVariable(name="tv_p1"), TypeVariable(name="tv_p2")
        type_constraints = {
            func_f: {
                Subtype(buf, DerivedTypeVariable(p1, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])),
                Subtype(buf, DerivedTypeVariable(p2, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])),
                Subtype(p1, Pointer64(UInt32())),
                Subtype(p2, Pointer64(SInt64())),
            }
        }
        typehoon = proj.analyses.Typehoon(
            type_constraints, func_f, var_mapping={None: {buf}}, stackvar_max_sizes={buf: 160}
        )

        sol = typehoon.solution[buf]
        assert isinstance(sol, Array) and sol.element.size == 8 and sol.count == 20, sol

    def test_whole_object_takes_the_layout_of_its_pointer(self):
        # int len; char buf[64]; on the stack: the object is the entire pointee of p, and p + 4 is passed as a char *.
        # the char at offset 4 of the pointee types the object as a char array of its slot size
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        buf, p = TypeVariable(name="tv_buf"), TypeVariable(name="tv_p")
        type_constraints = {
            func_f: {
                Subtype(buf, DerivedTypeVariable(p, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])),
                Subtype(DerivedTypeVariable(p, None, labels=[AddN(4)]), Pointer64(SInt8())),
            }
        }
        typehoon = proj.analyses.Typehoon(
            type_constraints, func_f, var_mapping={None: {buf}}, stackvar_max_sizes={buf: 68}
        )

        sol = typehoon.solution[buf]
        assert isinstance(sol, Array) and isinstance(sol.element, Int8) and sol.count == 68, sol

    def test_equivalent_stack_buffers_end_at_their_own_slots(self):
        # reduced from print_long_double in od.o: two stack buffers are the pointees of equivalent pointers. The
        # second buffer has 56 free bytes, but the first buffer ends after 16 bytes, where the second one begins.
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        buf1, buf2 = TypeVariable(name="tv_buf1"), TypeVariable(name="tv_buf2")
        p1, p2, p3, it = (TypeVariable(name=n) for n in ("tv_p1", "tv_p2", "tv_p3", "tv_it"))
        whole = [Load(), HasField(MAX_POINTSTO_BITS, 0)]
        type_constraints = {
            func_f: {
                Subtype(buf1, DerivedTypeVariable(p1, None, labels=whole)),
                Subtype(p1, it),
                Subtype(buf2, DerivedTypeVariable(p2, None, labels=whole)),
                Equivalence(p2, it),
                Subtype(buf2, DerivedTypeVariable(p3, None, labels=whole)),
                Subtype(p3, Pointer64(SInt8())),
            }
        }
        typehoon = proj.analyses.Typehoon(
            type_constraints, func_f, var_mapping={None: {buf1, buf2}}, stackvar_max_sizes={buf1: 16, buf2: 56}
        )

        # the buffers share one type variable class, and the class is sized by the slot of its representative
        sol1, sol2 = typehoon.solution[buf1], typehoon.solution[buf2]
        assert isinstance(sol1, Array) and isinstance(sol1.element, Int8) and sol1.count == 16, sol1
        assert isinstance(sol2, Array) and isinstance(sol2.element, Int8) and sol2.count in {16, 56}, sol2

    def _stack_object_through(self, pointee, max_size=24):
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        obj, p = TypeVariable(name="tv_obj"), TypeVariable(name="tv_p")
        type_constraints = {
            func_f: {
                Subtype(obj, DerivedTypeVariable(p, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])),
                Subtype(p, Pointer64(pointee)),
            }
        }
        typehoon = proj.analyses.Typehoon(
            type_constraints, func_f, var_mapping={None: {obj}}, stackvar_max_sizes={obj: max_size}
        )
        return typehoon.solution[obj]

    def test_pointer_to_one_object_keeps_its_extent(self):
        # x has 24 free bytes after it in `scanf("%d", &x)`. A pointer to one int is a pointer to `int[1]` by
        # C11 6.5.6p7, so we do not stretch x into `int[6]`.
        sol = self._stack_object_through(Array(SInt32(), count=1))
        assert isinstance(sol, Array) and sol.count == 1 and isinstance(sol.element, (Int32, SInt32)), sol
        # a pointer to a scalar still sizes the pointee by its stack slot
        sol = self._stack_object_through(SInt32())
        assert isinstance(sol, Array) and sol.count == 6, sol

    def test_unrolled_byte_cursor_is_a_byte_pointer(self):
        # p[0..7] read directly, then p = p + 8 (an unrolled copy loop): consecutive same-sized fields stepped over by
        # the pointer are an array, not a struct of eight chars
        proj = angr.load_shellcode(b"\x90\x90", "X86")
        func_f = TypeVariable(name="F")
        ptr = TypeVariable(name="tv_p")
        type_constraints = {
            func_f: {
                *(Subtype(DerivedTypeVariable(ptr, None, labels=[Load(), HasField(8, k)]), Int8()) for k in range(8)),
                Subtype(DerivedTypeVariable(ptr, None, labels=[AddN(8)]), ptr),
            }
        }
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {ptr}})

        sol = typehoon.solution[ptr]
        assert isinstance(sol, Pointer32) and isinstance(sol.basetype, Int8), sol

    def test_backward_byte_cursor_with_a_signedness_clue(self):
        # *p is a signed char and *(p - 1) a char: a cursor walking back over an array, not a pointer to BOT
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        ptr = TypeVariable(name="tv_p")
        type_constraints = {
            func_f: {
                Subtype(DerivedTypeVariable(ptr, None, labels=[Load(), HasField(8, 0)]), SInt8()),
                Subtype(DerivedTypeVariable(ptr, None, labels=[Load(), HasField(8, -1)]), Int8()),
                Subtype(DerivedTypeVariable(ptr, None, labels=[SubN(1)]), ptr),
            }
        }
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {ptr}})

        sol = typehoon.solution[ptr]
        assert isinstance(sol, Pointer64) and isinstance(sol.basetype, SInt8), sol

    def test_stack_variable_without_type_variable_takes_the_type_of_its_offset(self):
        # two versions of one stack variable, and only one of them has a type variable. Both take the type of the
        # stack offset, so the declaration and the uses of the variable agree.
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func = proj.kb.functions.function(addr=0, name="f", create=True)
        assert func is not None
        manager = proj.kb.variables[func.addr]
        typed = SimStackVariable(-0x34, 44, ident="is_0", region=func.addr)
        untyped = SimStackVariable(-0x34, 40, ident="is_1", region=func.addr)
        # a variable that is only an address does not have a version with a type variable
        address = SimStackVariable(-0x60, 1, ident="is_2", region=func.addr)
        for var in (typed, untyped, address):
            manager.add_variable("stack", var.offset, var)
        func_f = TypeVariable(name="F")
        tv_typed, tv_slot, tv_addr = (TypeVariable(name=n) for n in ("tv_typed", "tv_slot", "tv_addr"))
        type_constraints = {func_f: {Subtype(tv_slot, Float64()), Subtype(tv_addr, Float64())}}
        var_mapping = {typed: {tv_typed}}
        slots = {-0x34: tv_slot, -0x60: tv_addr}
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping=var_mapping, stack_offset_tvs=slots)
        typehoon.update_variable_types(func.addr, var_mapping, slots)

        assert isinstance(manager.get_variable_type(typed), SimTypeDouble)
        assert isinstance(manager.get_variable_type(untyped), SimTypeDouble)
        assert address not in manager.variable_to_types

    def test_field_survives_equivalence_with_a_plain_type_variable(self):
        # ptr.load.<8 bits>@72 == byte: whichever of the two names sorts first becomes the representative of the
        # equivalence class. the field of ptr must survive either way.
        proj = angr.load_shellcode(b"\x00\xbf", "ARMCortexM")
        for ptr_name, byte_name in (("tv_0", "tv_9"), ("tv_9", "tv_0")):
            func_f = TypeVariable(name="F")
            ptr = TypeVariable(name=ptr_name)
            byte = TypeVariable(name=byte_name)
            field = DerivedTypeVariable(ptr, None, labels=[Load(), HasField(8, 72)])
            type_constraints = {func_f: {Subtype(ptr, Pointer32()), Equivalence(field, byte), Subtype(byte, Int8())}}
            typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={None: {ptr, byte}})

            sol = typehoon.solution[ptr]
            assert isinstance(sol, Pointer32) and isinstance(sol.basetype, Struct), (ptr_name, sol)
            assert isinstance(sol.basetype.fields.get(72), Int8), (ptr_name, sol)

    def test_float_lower_bound_survives_reference_of_unknown_size(self):
        # a stack slot written with a double whose address is taken: float64 <: v <: ref.load.<MAX_POINTSTO_BITS>@0
        func_f = TypeVariable(name="F")
        v = TypeVariable(name="v")
        ref = TypeVariable(name="ref")
        ref_load = DerivedTypeVariable(ref, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])
        type_constraints = {func_f: {Subtype(Float64(), v), Subtype(v, ref_load)}}
        proj = angr.load_shellcode(b"\x90\x90", "X86")
        typehoon = proj.analyses.Typehoon(type_constraints, func_f)

        assert isinstance(typehoon.solution[v], Float64)

    def test_type_inference_basic_case_1(self):
        func_f = TypeVariable(name="F")
        func_close = TypeVariable(name="close")
        t0 = TypeVariable(name="t0")
        t1 = TypeVariable(name="t1")
        t2 = TypeVariable(name="t2")
        type_constraints = {
            func_f: {
                Subtype(DerivedTypeVariable(func_f, FuncIn(0)), t2),
                Subtype(t1, t0),
                Subtype(t2, t0),
                Subtype(DerivedTypeVariable(t0, None, labels=[Load(), HasField(32, 0)]), t1),
                Subtype(DerivedTypeVariable(t0, None, labels=[Load(), HasField(32, 4)]), Int32()),
                Subtype(Int32(), DerivedTypeVariable(func_f, FuncOut(0))),
            },
            func_close: set(),
        }
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        typehoon = proj.analyses.Typehoon(type_constraints, func_f)

        # print(typehoon.simtypes_solution)
        # print(typehoon.structs)
        t0_solution = typehoon.solution[t0]
        assert isinstance(t0_solution, Pointer64)
        assert isinstance(t0_solution.basetype, Struct)
        assert 0 in t0_solution.basetype.fields
        assert 4 in t0_solution.basetype.fields
        assert isinstance(t0_solution.basetype.fields[0], Pointer64)
        assert t0_solution.basetype.fields[0].basetype is t0_solution.basetype
        assert isinstance(t0_solution.basetype.fields[4], Int32)

    def test_type_inference_transitive(self):
        # a <: b <: c ==> a <: c
        func_f = TypeVariable(name="F")
        t0 = TypeVariable(name="T0")
        t1 = TypeVariable(name="T1")
        t2 = DerivedTypeVariable(t1, None, labels=[Store(), HasField(64, 0)])

        type_constraints = {
            func_f: {
                Subtype(Float64(), t0),
                Subtype(t0, t2),
            },
        }
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        typehoon = proj.analyses.Typehoon(type_constraints, func_f)
        soln = typehoon.solution

        assert isinstance(soln[t0], Float64)
        assert isinstance(soln[t1], Pointer64)
        assert isinstance(soln[t1].basetype, Float64)
        assert isinstance(soln[t2], Float64)

    def test_struct_with_multiple_same_typed_members(self):
        func_f = TypeVariable(name="F")
        t0 = TypeVariable(name="T0")
        type_constraints = {
            func_f: {
                Subtype(DerivedTypeVariable(t0, None, labels=[Store(), HasField(64, 0)]), t0),
                Subtype(DerivedTypeVariable(t0, None, labels=[Store(), HasField(64, 8)]), t0),
            },
        }
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        typehoon = proj.analyses.Typehoon(type_constraints, func_f)

        sol = typehoon.solution[t0]
        assert isinstance(sol, Pointer64)
        assert isinstance(sol.basetype, Struct)
        assert len(sol.basetype.fields) == 2
        assert 0 in sol.basetype.fields
        assert 8 in sol.basetype.fields
        assert isinstance(sol.basetype.fields[0], Pointer64)
        assert sol.basetype.fields[0].basetype == sol.basetype
        assert isinstance(sol.basetype.fields[8], Pointer64)
        assert sol.basetype.fields[8].basetype == sol.basetype

    def test_wrapped_negative_field_offset_does_not_become_a_giant_struct(self):
        # an offset that wrapped around into the unsigned range is a negative offset in disguise; taking it at face
        # value builds a struct spanning almost 2 ** 64 bytes, whose field offsets no longer fit in an int64
        func_f = TypeVariable(name="F")
        t0 = TypeVariable(name="T0")
        type_constraints = {
            func_f: {
                Subtype(DerivedTypeVariable(t0, None, labels=[Store(), HasField(64, 0)]), t0),
                Subtype(DerivedTypeVariable(t0, None, labels=[Store(), HasField(64, 8)]), t0),
                Subtype(DerivedTypeVariable(t0, None, labels=[Load(), HasField(8, 0xFFFF_FFFF_FFFF_FFE8)]), Int32()),
            },
        }
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        typehoon = proj.analyses.Typehoon(type_constraints, func_f)

        sol = typehoon.solution[t0]
        assert isinstance(sol, Pointer64)
        assert isinstance(sol.basetype, BottomType)

    def test_huge_field_offset_does_not_become_a_giant_struct(self):
        # "rcl byte ptr [rax+0x1ce95fe0], 0xe4; ret", lifted verbatim from junk code that an opaque predicate
        # guards in a stripped PE: the displacement is a leftover constant, not a struct field offset
        proj = angr.load_shellcode(b"\xc0\x90\xe0\x5f\xe9\x1c\xe4\xc3", "AMD64", load_address=0x400000)
        cfg = proj.analyses.CFGFast(normalize=True)
        dec = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg.model, fail_fast=True)

        assert dec.codegen is not None and dec.codegen.text is not None
        assert "typedef struct" not in dec.codegen.text

    @staticmethod
    def _dereference_chain_constraints(length: int):
        """A type variable loaded through ``length`` chained ``*p`` dereferences, with a second field at
        offset 4 so that each link of the chain is a struct rather than a scalar."""
        func = TypeVariable(name="F")
        t0 = TypeVariable(name="T0")
        labels = []
        for _ in range(length):
            labels += [Load(), HasField(32, 0)]
        return (
            func,
            t0,
            {
                func: {
                    Subtype(DerivedTypeVariable(t0, None, labels=labels), Int32()),
                    Subtype(DerivedTypeVariable(t0, None, labels=[Load(), HasField(32, 4)]), Int32()),
                }
            },
        )

    def test_long_dereference_chain_is_not_inlined_without_bound(self):
        # the solver inlines each dereferenced type variable's solution into the field of the struct the
        # previous one points to, so without a bound the finished type is as deep as the chain is long --
        # 2 * length + 1 levels, measured. Every traversal a type constant defines recurses once or more
        # per level, so a long chain is a type nothing downstream can hash or print.
        func, t0, constraints = self._dereference_chain_constraints(MAX_TYPE_NESTING * 2)
        solver = SimpleSolver(32, constraints, {func: {t0}})

        sol = solver.solution[t0]
        assert isinstance(sol, Pointer32)
        assert not SimpleSolver._nests_deeper_than(sol, MAX_TYPE_NESTING + 2)
        # and what the bound is for: the finished type can be hashed and printed
        assert isinstance(hash(sol), int)
        assert repr(sol)

    def test_dereference_chain_past_the_recursion_limit_still_solves(self):
        # 256 links is 513 levels unbounded, and the solver does not get that far: it hashes a solution it
        # is assembling, which costs four Python frames per level, and dies of RecursionError inside
        # SimpleSolver itself. Clinic then drops every variable type in the function.
        func, t0, constraints = self._dereference_chain_constraints(256)
        solver = SimpleSolver(32, constraints, {func: {t0}})

        sol = solver.solution[t0]
        assert isinstance(sol, Pointer32)
        assert not SimpleSolver._nests_deeper_than(sol, MAX_TYPE_NESTING + 2)

    @staticmethod
    def _field_graph_constraints(edges: list[tuple[int, int]], count: int):
        """q_k.load.<32>@(4j) <: q_j for every (k, j) in edges: a quotient graph of pointer classes and their fields."""
        func = TypeVariable(name="F")
        qs = [TypeVariable(name=f"q{i}") for i in range(count)]
        constraints = {
            Subtype(DerivedTypeVariable(qs[k], None, labels=[Load(), HasField(32, 4 * j)]), qs[j]) for k, j in edges
        }
        constraints.add(Subtype(DerivedTypeVariable(qs[-1], None, labels=[Load(), HasField(32, 0)]), Int32()))
        return func, qs, constraints

    def test_sketch_of_a_struct_pointing_into_its_later_fields_is_not_unrolled_per_path(self):
        # reduced from sub_60845b88 in decbench u-boot O2-noinline: every pointer class has a field pointing to every
        # later one, so the number of simple paths, and of nodes in a tree-shaped sketch, is exponential (2^19 here)
        count = 20
        func, qs, constraints = self._field_graph_constraints(
            [(k, j) for k in range(count) for j in range(k + 1, count)], count
        )
        solver = SimpleSolver(32, {func: set(constraints)}, {func: set(qs)})

        _, sketches, _ = solver.infer_shapes(set(qs), constraints)
        assert sketches[qs[0]].graph.number_of_nodes() <= 4 * count
        assert all(
            sketch.graph.number_of_nodes() <= 2 * SimpleSolver.SKETCH_UNROLL_LIMIT for sketch in sketches.values()
        )

        sol = solver.solution[qs[0]]
        assert isinstance(sol, Pointer32) and isinstance(sol.basetype, Struct), sol
        assert sorted(sol.basetype.fields) == [4 * j for j in range(1, count)]

    def test_unrolled_sketch_size_matches_unrolling(self):
        # the memoized count must agree with _get_all_paths on graphs with cycles entered at different nodes
        rng = random.Random(7)
        count = 7
        for _ in range(20):
            edges = [(k, j) for k in range(count) for j in range(count) if k != j and rng.random() < 0.35]
            func, qs, constraints = self._field_graph_constraints(edges, count)
            solver = SimpleSolver(32, {func: set()}, {func: set()})
            eq_classes, graph = solver.compute_quotient_graph(constraints, set(qs))
            scc_ids = {node: i for i, scc in enumerate(networkx.strongly_connected_components(graph)) for node in scc}
            for q in qs:
                root = eq_classes.get(q, q)
                if root not in graph:
                    continue
                sketch = Sketch(solver, root)
                root_node = sketch.lookup(root)
                assert isinstance(root_node, SketchNode)
                solver._get_all_paths(graph, sketch, root, {root: root_node}, {})
                unrolled = sum(1 for node in sketch.graph if isinstance(node, SketchNode)) - 1
                assert solver._unrolled_sketch_size(graph, root, scc_ids, {}) == min(
                    unrolled, SimpleSolver.SKETCH_UNROLL_LIMIT + 1
                )

    def test_solving_cascading_type_constraints(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "decompiler", "tiny_aes_test.elf"), auto_load_libs=False)
        cfg = p.analyses.CFG(data_references=True, normalize=True)

        func = cfg.kb.functions["Cipher"]
        p.analyses.CompleteCallingConventions()
        dec = p.analyses.Decompiler(func, cfg=cfg.model)
        assert dec.codegen is not None and dec.codegen.text is not None
        print(dec.codegen.text)

        # no masking should exist in the decompilation; all redundant variable type casts are removed
        assert "& 0x" not in dec.codegen.text

        assert dec.clinic is not None and dec.clinic.typehoon is not None
        assert 0 < max(dec.clinic.typehoon.eqclass_constraints_count) < 350

    def test_equivalence_class_computation_budgit_cgc_insert(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "decompiler", "BudgIT"), auto_load_libs=False)
        cfg = p.analyses.CFG(data_references=True, normalize=True)
        p.analyses.CompleteCallingConventions()
        func = cfg.kb.functions[0x403140]
        dec = p.analyses.Decompiler(func, cfg=cfg.model)
        assert (
            dec.codegen is not None
            and dec.codegen.text is not None
            and dec.clinic is not None
            and dec.clinic.typehoon is not None
        )

        # it has exactly one struct class that looks like the following:
        # struct struct_0 {
        #     struct struct_0 *field_0;
        #     struct struct_0 *field_8;
        # };
        sols = dec.clinic.typehoon.simtypes_solution
        tvs = [
            tv
            for tv in sols
            if not isinstance(tv, DerivedTypeVariable) and tv.name is None and isinstance(sols[tv], SimTypePointer)
        ]
        # cgc_insert returns nothing: what sits in rax at its ret is the base register of the last store, and every
        # caller overwrites rax right away, so the calling-convention analysis makes the prototype void and there is
        # no return-value type variable to count
        assert "void cgc_insert(" in dec.codegen.text
        assert len(tvs) == 2
        assert sols is not None
        assert sols[tvs[0]] == sols[tvs[1]]
        sol = sols[tvs[0]]
        assert isinstance(sol, SimTypePointer)
        assert isinstance(sol.pts_to, SimStruct)
        assert len(sol.pts_to.fields) == 2
        assert "field_0" in sol.pts_to.fields and "field_8" in sol.pts_to.fields
        field_0 = sol.pts_to.fields["field_0"]
        assert isinstance(field_0, SimTypePointer)
        assert isinstance(field_0.pts_to, SimStruct)
        assert field_0.pts_to == sol.pts_to
        field_8 = sol.pts_to.fields["field_8"]
        assert isinstance(field_8, SimTypePointer)
        assert isinstance(field_8.pts_to, SimStruct)
        assert field_8.pts_to == sol.pts_to

    def test_equivalence_class_computation_budgit_cgc_remove(self):
        p = angr.Project(os.path.join(test_location, "x86_64", "decompiler", "BudgIT"), auto_load_libs=False)
        cfg = p.analyses.CFG(data_references=True, normalize=True)
        p.analyses.CompleteCallingConventions()
        func = cfg.kb.functions[0x4030F0]
        dec = p.analyses.Decompiler(func, cfg=cfg.model)
        assert (
            dec.codegen is not None
            and dec.codegen.text is not None
            and dec.clinic is not None
            and dec.clinic.typehoon is not None
        )
        print_decompilation_result(dec)
        assert "->field_0 = NULL;\n" in dec.codegen.text
        assert "->field_8 = NULL;\n" in dec.codegen.text

        # it has five struct classes (I would love to have one, but we don't have enough information to force that):
        #
        # typedef struct struct_2 {
        #     struct struct_0 *field_0;
        #     struct struct_1 *field_8;
        # } struct_2;
        #
        # typedef struct struct_3 {
        #     char padding_0[8];
        #     struct struct_4 *field_8;
        # } struct_3;
        #
        # typedef struct struct_0 {
        #     char padding_0[8];
        #     struct struct_1 *field_8;
        # } struct_0;
        #
        # typedef struct struct_1 {
        #     struct struct_0 *field_0;
        # } struct_1;
        #
        # typedef struct struct_4 {
        #     struct struct_3 *field_0;
        # } struct_4;
        sols = dec.clinic.typehoon.simtypes_solution
        tvs = sorted(
            [
                tv
                for tv in sols
                if not isinstance(tv, DerivedTypeVariable) and tv.name is None and isinstance(sols[tv], SimTypePointer)
            ],
            key=lambda x: x.idx,
        )
        # cgc_remove returns nothing either (see the note in the insert test above)
        assert "void cgc_remove(" in dec.codegen.text
        assert len(tvs) == 3  # the last two tvs are for the NULL pointers
        assert sols is not None
        sol = sols[tvs[0]]
        assert isinstance(sol, SimTypePointer)
        assert isinstance(sol.pts_to, SimStruct)
        assert len(sol.pts_to.fields) == 2
        assert "field_0" in sol.pts_to.fields and "field_8" in sol.pts_to.fields
        field_0 = sol.pts_to.fields["field_0"]
        assert isinstance(field_0, SimTypePointer)
        assert isinstance(field_0.pts_to, SimStruct)
        assert len(field_0.pts_to.fields) == 2
        assert "field_8" in field_0.pts_to.fields
        field_0_field_8 = field_0.pts_to.fields["field_8"]
        assert isinstance(field_0_field_8, SimTypePointer)
        assert isinstance(field_0_field_8.pts_to, SimStruct)
        field_8 = sol.pts_to.fields["field_8"]
        assert isinstance(field_8, SimTypePointer)
        assert isinstance(field_8.pts_to, SimStruct)
        assert len(field_8.pts_to.fields) == 1
        assert "field_0" in field_8.pts_to.fields
        field_8_field_0 = field_8.pts_to.fields["field_0"]
        assert isinstance(field_8_field_0, SimTypePointer)
        assert isinstance(field_8_field_0.pts_to, SimStruct)
        assert field_0.pts_to == field_8_field_0.pts_to
        assert field_8.pts_to == field_0_field_8.pts_to

    def test_global_variable_type(self):
        bin_path = os.path.join(test_location, "x86_64", "g_game.o")
        proj = angr.Project(bin_path, auto_load_libs=False)
        cfg = proj.analyses.CFG(data_references=True, normalize=True)
        proj.analyses.CompleteCallingConventions()

        # Test bodyqueslot from G_CheckSpot
        func = cfg.kb.functions["G_CheckSpot"]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        bodyqueslot_addr = proj.loader.find_symbol("bodyqueslot").rebased_addr
        cexterns = {cvar.variable.addr: cvar.variable_type for cvar in dec.codegen.cexterns}
        assert isinstance(cexterns[bodyqueslot_addr], SimTypeInt)

        # Test displayplayer from G_Responder
        func = cfg.kb.functions["G_Responder"]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        displayplayer_addr = proj.loader.find_symbol("displayplayer").rebased_addr
        cexterns = {cvar.variable.addr: cvar.variable_type for cvar in dec.codegen.cexterns}
        assert isinstance(cexterns[displayplayer_addr], SimTypeInt)

        # Test joyxmove, mousex, and gametic from G_DoLoadLevel
        func = cfg.kb.functions["G_DoLoadLevel"]
        dec = proj.analyses.Decompiler(func, cfg=cfg.model)
        joyxmove_addr = proj.loader.find_symbol("joyxmove").rebased_addr
        mousex_addr = proj.loader.find_symbol("mousex").rebased_addr
        gametic_addr = proj.loader.find_symbol("gametic").rebased_addr
        cexterns = {cvar.variable.addr: cvar.variable_type for cvar in dec.codegen.cexterns}
        assert isinstance(cexterns[joyxmove_addr], SimTypeInt)
        assert isinstance(cexterns[mousex_addr], SimTypeInt)
        assert isinstance(cexterns[gametic_addr], SimTypeInt)

    def test_type_inference_with_custom_label(self):
        bin_path = os.path.join(test_location, "x86_64", "windows", "ipnathlp.dll")
        proj = angr.Project(bin_path, auto_load_libs=False)

        cfg = proj.analyses.CFGFast(fail_fast=True, normalize=True)

        func = cfg.functions[0x18003CA70]
        assert func is not None
        dec = proj.analyses.Decompiler(func, cfg=cfg)
        assert (
            dec.codegen is not None
            and dec.codegen.text is not None
            and dec.clinic is not None
            and dec.clinic.typehoon is not None
        )
        # print(dec.codegen.text)
        sols = dec.clinic.typehoon.simtypes_solution
        all_sols = {v.label for v in sols.values()}
        assert "HKEY" in all_sols
        assert "PWSTR" in all_sols
        assert "HANDLE" in all_sols


class TestSimpleSolverPointerPropagation(unittest.TestCase):
    """Unit tests for pointer type propagation through the SimpleSolver.

    These test the specific solver behaviors that allow pointer types to be
    inferred from Add constraints, Equivalence chains, and DTV unification.
    """

    def _solve(self, constraints):
        """Run typehoon on a constraint set and return the solution."""
        func_f = TypeVariable(name="F")
        proj = angr.load_shellcode(b"\x90\x90", "x86")
        typehoon = proj.analyses.Typehoon({func_f: constraints}, func_f)
        return typehoon.solution

    def test_pointer_from_load(self):
        """tv_0.load.<32>@0 with int32 subtype -> tv_0 is a pointer."""
        from angr.analyses.typehoon.typeconsts import Pointer32

        tv_0 = TypeVariable(name="tv_0")
        dtv_load = DerivedTypeVariable(tv_0, None, labels=[Load(), HasField(32, 0)])
        constraints = {
            Subtype(Int32(), dtv_load),
            Subtype(dtv_load, Int32()),
        }
        sol = self._solve(constraints)
        assert isinstance(sol[tv_0], Pointer32), f"Expected Pointer32, got {sol[tv_0]}"

    def test_pointer_propagation_through_add(self):
        """tv_r == tv_0 + int, tv_r.load -> tv_0 should be a pointer."""
        from angr.analyses.typehoon.typeconsts import Pointer32
        from angr.analyses.typehoon.typevars import Add

        tv_0 = TypeVariable(name="tv_0")
        tv_r = TypeVariable(name="tv_r")
        dtv_load = DerivedTypeVariable(tv_r, None, labels=[Load(), HasField(32, 0)])
        constraints = {
            Add(tv_0, Int32(), tv_r),
            Subtype(Int32(), dtv_load),
            Subtype(dtv_load, Int32()),
        }
        sol = self._solve(constraints)
        assert isinstance(sol[tv_0], Pointer32), f"Expected Pointer32, got {sol[tv_0]}"

    def test_pointer_propagation_through_add_with_float_pointee(self):
        """tv_r == tv_0 + int, float64 <: tv_r.load -> tv_0 should be ptr(float64)."""
        from angr.analyses.typehoon.typeconsts import Pointer32
        from angr.analyses.typehoon.typevars import Add

        tv_0 = TypeVariable(name="tv_0")
        tv_r = TypeVariable(name="tv_r")
        dtv_load = DerivedTypeVariable(tv_r, None, labels=[Load(), HasField(64, 0)])
        constraints = {
            Add(tv_0, Int32(), tv_r),
            Subtype(Float64(), dtv_load),
            Subtype(dtv_load, Float64()),
        }
        sol = self._solve(constraints)
        assert isinstance(sol[tv_0], Pointer32), f"Expected Pointer32, got {sol[tv_0]}"
        assert isinstance(sol[tv_0].basetype, Float64), f"Expected Float64 pointee, got {sol[tv_0].basetype}"

    def test_pointer_not_inferred_without_load(self):
        """tv_0 + int == tv_r without load -> tv_0 should NOT be a pointer."""
        from angr.analyses.typehoon.typeconsts import Pointer32
        from angr.analyses.typehoon.typevars import Add

        tv_0 = TypeVariable(name="tv_0")
        tv_r = TypeVariable(name="tv_r")
        constraints = {
            Add(tv_0, Int32(), tv_r),
            Subtype(tv_r, Int32()),
        }
        sol = self._solve(constraints)
        # tv_0 may resolve to Int32 or TOP, but must NOT be a pointer
        tv_0_type = sol.get(tv_0)
        assert not isinstance(tv_0_type, Pointer32), f"Should not be a pointer, got {tv_0_type}"

    def test_pointer_equivalence_preserves_dtv_structure(self):
        """When tv_X == tv_Y and tv_X.load.@0 == tv_Z, unification should
        produce tv_Y.load.@0 constraints, not lose the load field."""
        from angr.analyses.typehoon.typeconsts import Pointer32
        from angr.analyses.typehoon.typevars import Equivalence

        tv_x = TypeVariable(name="tv_X")
        tv_y = TypeVariable(name="tv_Y")
        tv_z = TypeVariable(name="tv_Z")
        dtv_load = DerivedTypeVariable(tv_x, None, labels=[Load(), HasField(32, 0)])
        constraints = {
            Equivalence(tv_x, tv_y),
            Equivalence(dtv_load, tv_z),
            Subtype(Float32(), tv_z),
        }
        sol = self._solve(constraints)
        # Both tv_x and tv_y should be pointers since they're equivalent
        # and tv_x has a load field
        for tv in (tv_x, tv_y):
            if tv in sol:
                assert isinstance(sol[tv], Pointer32), f"Expected Pointer32 for {tv}, got {sol[tv]}"

    def test_spurious_float_constraint_removed_for_pointer(self):
        """ptr_tv <: float64 should be removed when ptr_tv is a known pointer."""
        from angr.analyses.typehoon.typeconsts import Pointer32
        from angr.analyses.typehoon.typevars import Add

        tv_0 = TypeVariable(name="tv_0")
        tv_r = TypeVariable(name="tv_r")
        dtv_load = DerivedTypeVariable(tv_r, None, labels=[Load(), HasField(64, 0)])
        constraints = {
            Add(tv_0, Int32(), tv_r),
            Subtype(Float64(), dtv_load),
            Subtype(dtv_load, Float64()),
            # Spurious constraint from FP address computation
            Subtype(tv_0, Float64()),
        }
        sol = self._solve(constraints)
        # tv_0 should still be a pointer despite the spurious float constraint
        assert isinstance(sol[tv_0], Pointer32), f"Expected Pointer32, got {sol[tv_0]}"

    def test_fp_variable_survives_degradation_merge(self):
        """Degrading a large constraint set merges a double-holding variable into a pointer it flows into; the
        variable's only own bound is float64, so it stays a double."""
        func_f = TypeVariable(name="F")
        x = TypeVariable(name="x")
        y = TypeVariable(name="y")
        constraints = {Subtype(Float64(), x), Subtype(x, y)}
        for off in range(0, 24, 4):
            constraints.add(Subtype(DerivedTypeVariable(y, None, labels=[Load(), HasField(32, off)]), Int32()))
        proj = angr.load_shellcode(b"\x90\x90", "x86")
        typehoon = proj.analyses.Typehoon({func_f: constraints}, func_f, constraint_set_degradation_threshold=1)
        assert isinstance(typehoon.solution[x], Float64), typehoon.solution[x]


class TestTypeTranslator(unittest.TestCase):
    def test_tc2simtype(self):
        tx = TypeTranslator(archinfo.arch_from_id("x86"))
        tc = Float32()
        st, _ = tx.tc2simtype(tc)
        assert isinstance(st, SimTypeFloat)

    def test_simtype2tc(self):
        tx = TypeTranslator(archinfo.arch_from_id("x86"))
        st = SimTypeFloat()
        tc = tx.simtype2tc(st)
        assert isinstance(tc, Float32)

    def test_simtypenum_struct_round_trip(self):
        arch = archinfo.arch_from_id("amd64")
        st = SimTypePointer(
            SimStruct(
                OrderedDict(
                    {
                        "ut_addr_v6": SimTypeArray(SimTypeNum(32, signed=True, label="int32_t"), 4),
                        "tv_usec": SimTypeNum(64, signed=True, label="int64_t"),
                    }
                ),
                name="utmp",
            )
        ).with_arch(arch)
        tx = TypeTranslator(arch)

        tc = tx.simtype2tc(st)
        assert isinstance(tc, Pointer64)
        assert isinstance(tc.basetype, Struct)
        assert isinstance(tc.basetype.fields[0], Array)
        assert isinstance(tc.basetype.fields[0].element, SInt32)
        assert tc.basetype.fields[0].element.name == "int32_t"
        assert isinstance(tc.basetype.fields[16], SInt64)
        assert tc.basetype.fields[16].name == "int64_t"

        restored, has_nonexistent_ref = tx.tc2simtype(tc)
        assert not has_nonexistent_ref
        assert isinstance(restored, SimTypePointer)
        assert isinstance(restored.pts_to, SimStruct)
        assert restored.pts_to.offsets == {"ut_addr_v6": 0, "tv_usec": 16}
        assert restored.pts_to.size == 192
        restored_array = restored.pts_to.fields["ut_addr_v6"]
        assert isinstance(restored_array, SimTypeArray)
        assert restored_array.size == 128
        assert restored_array.elem_type.size == 32
        assert restored_array.elem_type.signed is True

    def test_unsupported_width_simtypenum(self):
        arch = archinfo.arch_from_id("amd64")
        tx = TypeTranslator(arch)

        for bits in (1, 9, 24, 128):
            for signed in (False, True):
                with self.subTest(bits=bits, signed=signed):
                    tc = tx.simtype2tc(SimTypeNum(bits, signed=signed, label=f"int{bits}_t").with_arch(arch))
                    assert isinstance(tc, BottomType)

        # Int1 and IntVar cannot be converted to equally-sized SimTypes: their sizes use incompatible units. They must
        # remain unsupported rather than creating zero-alignment or incorrectly laid-out fields in a SimStruct.
        struct = Struct(fields={0: Int1(), 1: IntVar(9), 2: Int8()})
        restored, has_nonexistent_ref = tx.tc2simtype(struct)
        assert not has_nonexistent_ref
        assert isinstance(restored, SimStruct)
        assert restored.offsets == {"field_0": 0, "field_1": 1, "field_2": 2}

    def test_specialize_shared_and_recursive_pointers(self):
        typehoon = Typehoon.__new__(Typehoon)
        typehoon._must_struct = None
        typehoon._var_mapping = None
        shared = Pointer64(Pointer64(Struct(fields={0: Int32(), 4: Int32()})))
        recursive = Pointer64(None)
        recursive.basetype = recursive
        a, b, c = (TypeVariable(name=name) for name in "abc")
        typehoon.solution = {a: shared, b: shared, c: recursive}
        typehoon._specialize()
        for tv in (a, b):
            assert typehoon.solution[tv] == Pointer64(Pointer64(Array(Int32(), count=2)))
        assert typehoon.solution[c] is recursive

    def test_compare_struct_identity_before_layout(self):
        first = Struct(fields={0: Int32()})
        second = Struct(fields={0: Int32()})
        assert first != second
        assert first._cached_hash is None
        assert second._cached_hash is None
        assert first == Struct(fields={0: Int32()}, idx=first.idx)
        assert first != Struct(fields={0: Int8()}, idx=first.idx)

    def test_zero_sized_homogeneous_struct_is_not_specialized(self):
        typehoon = Typehoon.__new__(Typehoon)

        empty_cpp_struct = Struct(fields={}, name="Empty", is_cppclass=True)
        for field in (empty_cpp_struct, Array(Int8(), count=0)):
            with self.subTest(field=field):
                struct = Struct(fields={0: field, 4: field})
                assert typehoon._specialize_struct(struct) is None

    def test_standard_width_simtypenum_round_trip(self):
        arch = archinfo.arch_from_id("amd64")
        tx = TypeTranslator(arch)

        for bits in (8, 16, 32, 64):
            for signed in (False, True):
                with self.subTest(bits=bits, signed=signed):
                    label = f"{'u' if not signed else ''}int{bits}_t"
                    tc = tx.simtype2tc(SimTypeNum(bits, signed=signed, label=label).with_arch(arch))
                    assert not isinstance(tc, IntVar)
                    assert tc.size * arch.byte_width == bits
                    assert tc.name == label

                    restored, has_nonexistent_ref = tx.tc2simtype(tc)
                    assert not has_nonexistent_ref
                    assert restored.size == bits
                    assert restored.signed is signed
                    assert restored.label == label

    def test_lift_recursive_struct(self):
        arch = archinfo.arch_from_id("amd64")
        fields = OrderedDict({"ptr": SimTypePointer(SimTypeBottom())})
        st = SimStruct(fields, name="test_struct")
        assert isinstance(st.fields["ptr"], SimTypePointer)
        st.fields["ptr"].pts_to = st
        st = st.with_arch(arch)
        tx = TypeTranslator(arch)
        tc = tx.simtype2tc(st)
        assert isinstance(tc, Struct)
        assert 0 in tc.fields
        assert isinstance(tc.fields[0], Pointer64)
        assert 0 in tc.field_names
        assert tc.field_names[0] == "ptr"
        # the recursive reference points back at the struct being lifted instead of degrading into BOT
        assert tc.fields[0].basetype is tc

    @staticmethod
    def _mutually_recursive_structs(arch):
        """
        struct Alpha { struct Beta *beta; int x; }; struct Beta { struct Alpha *alpha; int y; };
        The shape ``dereference_simtype`` produces for library types such as DRIVER_OBJECT/DEVICE_OBJECT.
        """
        alpha = cast(SimStruct, SimStruct({}, name="Alpha").with_arch(arch))
        beta = cast(SimStruct, SimStruct({}, name="Beta").with_arch(arch))
        alpha.fields = OrderedDict({"beta": SimTypePointer(beta).with_arch(arch), "x": SimTypeInt().with_arch(arch)})
        beta.fields = OrderedDict({"alpha": SimTypePointer(alpha).with_arch(arch), "y": SimTypeInt().with_arch(arch)})
        return alpha, beta

    def test_mutually_recursive_structs_keep_their_references(self):
        arch = archinfo.arch_from_id("amd64")
        alpha, _ = self._mutually_recursive_structs(arch)
        tx = TypeTranslator(arch)

        tc = tx.simtype2tc(alpha)
        assert isinstance(tc, Struct)
        beta_tc = tc.fields[0].basetype
        assert isinstance(beta_tc, Struct)
        assert beta_tc.name == "Beta"
        # ... and Beta points back at the same Alpha
        assert beta_tc.fields[0].basetype is tc

    def test_known_struct_fields_are_not_re_inferred(self):
        arch = archinfo.arch_from_id("amd64")
        alpha, beta = self._mutually_recursive_structs(arch)
        tx = TypeTranslator(arch)

        # translating back returns the known definition itself, whichever type is lifted first
        for lifted in (alpha, beta):
            restored, _ = tx.tc2simtype(tx.simtype2tc(lifted))
            assert restored is lifted

        # reaching Beta through Alpha yields the same Beta, not a re-derived copy
        restored_alpha, _ = tx.tc2simtype(tx.simtype2tc(alpha))
        assert restored_alpha.fields["beta"].pts_to is beta


class TestMapOffsetsToBases(unittest.TestCase):
    """Tests for simple_solver.map_offsets_to_bases, which resolves overlapping field accesses to their bases."""

    @staticmethod
    def _naive(candidate_bases: SortedDict) -> dict[int, int]:
        # the original implementation: expand every field one byte at a time
        offset_to_base = {}
        for start_offset, sizes in candidate_bases.items():
            for size in sizes:
                for i in range(size):
                    if start_offset + i not in offset_to_base:
                        offset_to_base[start_offset + i] = start_offset
        return {offset: offset_to_base[offset] for offset in candidate_bases}

    def test_matches_byte_by_byte_expansion(self):
        rand = random.Random(0x1337)
        for _ in range(200):
            candidate_bases = SortedDict()
            for _ in range(rand.randint(1, 12)):
                offset = rand.randrange(0, 64)
                if offset not in candidate_bases:
                    candidate_bases[offset] = set()
                candidate_bases[offset].add(rand.choice([1, 2, 4, 8, 16]))
            assert dict(map_offsets_to_bases(candidate_bases)) == self._naive(candidate_bases), candidate_bases

    def test_overlapping_fields(self):
        # 0 covers [0, 8), so the access at 4 belongs to it; 4 covers [4, 12), so the access at 8 belongs to 4
        candidate_bases = SortedDict({0: {8}, 4: {8}, 8: {1}, 100: {4}})
        assert dict(map_offsets_to_bases(candidate_bases)) == {0: 0, 4: 0, 8: 4, 100: 100}

    def test_huge_field_is_not_expanded(self):
        # a bogus field size must not cost time or memory proportional to its size
        candidate_bases = SortedDict({0: {536821538}, 8: {8}, 0x1000_0000: {4}, 0x2000_0000: {4}})
        assert dict(map_offsets_to_bases(candidate_bases)) == {0: 0, 8: 0, 0x1000_0000: 0, 0x2000_0000: 0x2000_0000}


class TestSimpleSolverLatticeOps(unittest.TestCase):
    """Tests for the SimType-level lattice operations SimpleSolver.join_simtypes / meet_simtypes."""

    arch = archinfo.arch_from_id("amd64")

    def test_join_signed_unsigned_int(self):
        # join(signed int, unsigned int) -> int (their common Int32 supertype)
        joined = SimpleSolver.join_simtypes(
            SimTypeInt(signed=True).with_arch(self.arch),
            SimTypeInt(signed=False).with_arch(self.arch),
            self.arch,
        )
        assert isinstance(joined, SimTypeInt)

    def test_join_same_pointer(self):
        # join(char *, char *) -> char *
        joined = SimpleSolver.join_simtypes(
            SimTypePointer(SimTypeChar()).with_arch(self.arch),
            SimTypePointer(SimTypeChar()).with_arch(self.arch),
            self.arch,
        )
        assert isinstance(joined, SimTypePointer)
        assert isinstance(joined.pts_to, SimTypeChar)

    def test_join_same_struct_pointer_preserves_struct(self):
        # join(struct A *, struct A *) -> struct A *
        s = SimStruct({"a": SimTypeInt()}, name="A").with_arch(self.arch)
        joined = SimpleSolver.join_simtypes(
            SimTypePointer(s).with_arch(self.arch),
            SimTypePointer(s).with_arch(self.arch),
            self.arch,
        )
        assert isinstance(joined, SimTypePointer)
        assert isinstance(joined.pts_to, SimStruct)
        assert joined.pts_to.name == "A"

    def test_join_distinct_struct_pointers_to_void(self):
        # join(struct A *, struct B *) -> void * (no common struct supertype)
        sa = SimStruct({"a": SimTypeInt()}, name="A").with_arch(self.arch)
        sb = SimStruct({"b": SimTypeInt()}, name="B").with_arch(self.arch)
        joined = SimpleSolver.join_simtypes(
            SimTypePointer(sa).with_arch(self.arch),
            SimTypePointer(sb).with_arch(self.arch),
            self.arch,
        )
        assert isinstance(joined, SimTypePointer)
        assert isinstance(joined.pts_to, SimTypeBottom)

    def test_join_incompatible_scalars_is_bottom(self):
        # join(char, int): the only common supertype is the generic Int, which has no precise SimType -> bottom
        joined = SimpleSolver.join_simtypes(
            SimTypeChar().with_arch(self.arch),
            SimTypeInt().with_arch(self.arch),
            self.arch,
        )
        assert isinstance(joined, SimTypeBottom)

    def test_meet_identical_type(self):
        # meet(char, char) -> char
        met = SimpleSolver.meet_simtypes(
            SimTypeChar(signed=True).with_arch(self.arch),
            SimTypeChar(signed=True).with_arch(self.arch),
            self.arch,
        )
        assert isinstance(met, SimTypeChar)

    def test_meet_incompatible_is_bottom(self):
        # meet(signed int, unsigned int): no common subtype on the lattice -> bottom
        met = SimpleSolver.meet_simtypes(
            SimTypeInt(signed=True).with_arch(self.arch),
            SimTypeInt(signed=False).with_arch(self.arch),
            self.arch,
        )
        assert isinstance(met, SimTypeBottom)


class TestFunctionArgTypeNormalization(unittest.TestCase):
    """Tests for Clinic._flatten_pointer_to_array, the call-site argument type normalization filter."""

    arch = archinfo.arch_from_id("amd64")

    def test_pointer_to_array_becomes_pointer(self):
        # type[N] * -> type *
        ty = SimTypePointer(SimTypeArray(SimTypeInt(), 4)).with_arch(self.arch)
        flattened = Clinic._flatten_pointer_to_array(ty)
        assert isinstance(flattened, SimTypePointer)
        assert isinstance(flattened.pts_to, SimTypeInt)

    def test_plain_pointer_unchanged(self):
        ty = SimTypePointer(SimTypeChar()).with_arch(self.arch)
        flattened = Clinic._flatten_pointer_to_array(ty)
        assert flattened is ty

    def test_non_pointer_unchanged(self):
        ty = SimTypeInt().with_arch(self.arch)
        flattened = Clinic._flatten_pointer_to_array(ty)
        assert flattened is ty

    def test_array_pointers_of_different_lengths_join_after_filter(self):
        # int[4] * and int[8] * normalize to int *, which then join to int *
        t1 = Clinic._flatten_pointer_to_array(SimTypePointer(SimTypeArray(SimTypeInt(), 4)).with_arch(self.arch))
        t2 = Clinic._flatten_pointer_to_array(SimTypePointer(SimTypeArray(SimTypeInt(), 8)).with_arch(self.arch))
        joined = SimpleSolver.join_simtypes(t1, t2, self.arch)
        assert isinstance(joined, SimTypePointer)
        assert isinstance(joined.pts_to, SimTypeInt)


class TestLocalVariableTypeFlattening(unittest.TestCase):
    """
    Tests for Typehoon._flatten_pointer_to_array, which flattens pointer-to-array solutions for function-scope
    variables. A local variable (register or pointer-sized stack slot) holds a pointer value; keeping the
    pointer-to-array type would make the C backend declare it as an array (``SimTypePointer.c_repr`` drops
    the pointer level when the pointee is an array), and any later assignment to it would be illegal C
    ("assignment to expression with array type").
    """

    arch = archinfo.arch_from_id("amd64")

    def test_pointer_to_array_flattens_to_element_pointer(self):
        # int[8] * -> int *
        ty = SimTypePointer(SimTypeArray(SimTypeInt(), 8)).with_arch(self.arch)
        flattened = Typehoon._flatten_pointer_to_array(ty, self.arch)
        assert isinstance(flattened, SimTypePointer)
        assert isinstance(flattened.pts_to, SimTypeInt)
        # the resulting declaration must be a pointer, not an array
        assert flattened.c_repr(name="v").endswith("*v")

    def test_pointer_to_nested_array_flattens_fully(self):
        # int[4][8] * -> int *; single-level flattening would still be declared as an array
        ty = SimTypePointer(SimTypeArray(SimTypeArray(SimTypeInt(), 4), 8)).with_arch(self.arch)
        flattened = Typehoon._flatten_pointer_to_array(ty, self.arch)
        assert isinstance(flattened, SimTypePointer)
        assert isinstance(flattened.pts_to, SimTypeInt)

    def test_plain_array_unchanged(self):
        # a genuine in-place local array (char v[22]) is typed as a plain array and must keep its type
        ty = SimTypeArray(SimTypeChar(), 22).with_arch(self.arch)
        flattened = Typehoon._flatten_pointer_to_array(ty, self.arch)
        assert flattened is ty

    def test_plain_pointer_unchanged(self):
        ty = SimTypePointer(SimTypeChar()).with_arch(self.arch)
        flattened = Typehoon._flatten_pointer_to_array(ty, self.arch)
        assert flattened is ty


class TestVariableSizedTypes(unittest.TestCase):
    """
    Test `Typehoon._at_least_variable_sized`.
    A 4-byte variable gets a char as its solution when only its low byte takes part in a typed operation.
    The variable is still read and written as 4 bytes, so it cannot be declared as a char.
    """

    arch = archinfo.arch_from_id("amd64")

    def test_narrower_integer_is_widened_to_the_variable(self):
        var = SimRegisterVariable(16, 4)
        ty = Typehoon._at_least_variable_sized(var, SimTypeChar(signed=False).with_arch(self.arch), self.arch)
        assert isinstance(ty, SimTypeInt) and ty.size == 32 and not ty.signed
        short = SimTypeShort(signed=True).with_arch(self.arch)
        ty = Typehoon._at_least_variable_sized(var, short, self.arch)
        assert isinstance(ty, SimTypeInt) and ty.size == 32 and ty.signed
        assert Typehoon._at_least_variable_sized(SimRegisterVariable(16, 2), short, self.arch) is short

    def test_fitting_and_non_integer_types_are_kept(self):
        var = SimRegisterVariable(16, 4)
        for ty in (SimTypeInt().with_arch(self.arch), SimTypePointer(SimTypeChar()).with_arch(self.arch)):
            assert Typehoon._at_least_variable_sized(var, ty, self.arch) is ty
        # an int in a 64-bit register stays an int
        int_ty = SimTypeInt().with_arch(self.arch)
        assert Typehoon._at_least_variable_sized(SimRegisterVariable(16, 8), int_ty, self.arch) is int_ty
        char = SimTypeChar().with_arch(self.arch)
        assert Typehoon._at_least_variable_sized(SimRegisterVariable(16, 1), char, self.arch) is char


class TestOneObjectTypes(unittest.TestCase):
    """
    Test the type of a variable whose solution is an array of length one, like the `x` of `scanf("%u", &x)`.
    """

    @staticmethod
    def _variable_type(var_size: int, pointee):
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        obj, p = TypeVariable(name="tv_obj"), TypeVariable(name="tv_p")
        type_constraints = {
            func_f: {
                Subtype(obj, DerivedTypeVariable(p, None, labels=[Load(), HasField(MAX_POINTSTO_BITS, 0)])),
                Subtype(p, Pointer64(pointee)),
            }
        }
        var = SimStackVariable(-0x20, var_size, ident="is_0")
        typehoon = proj.analyses.Typehoon(type_constraints, func_f, var_mapping={var: {obj}})
        typehoon.update_variable_types(0, {var: {obj}})
        return proj.kb.variables[0].get_variable_type(var)

    def test_object_of_the_size_of_the_variable(self):
        ty = self._variable_type(4, Array(UInt32(), count=1))
        assert isinstance(ty, SimTypeInt) and ty.size == 32 and not ty.signed

    def test_object_narrower_than_the_variable(self):
        # The code also accesses the 8 bytes of the variable, so the variable is not one unsigned int
        ty = self._variable_type(8, Array(UInt32(), count=1))
        assert ty.size == 64 and not ty.signed

    def test_char_object_is_widened_to_the_variable(self):
        ty = self._variable_type(4, Array(UInt8(), count=1))
        assert isinstance(ty, SimTypeInt) and ty.size == 32 and not ty.signed

    def test_variable_as_wide_as_the_array_at_its_stack_offset_is_the_array(self):
        # reduced from sub_4047fa in fmt_O0: a call fills the `short[2]` at a stack offset through its address, and
        # the function reads the 4 bytes as an int
        proj = angr.load_shellcode(b"\x90\x90", "AMD64")
        func_f = TypeVariable(name="F")
        value, obj = TypeVariable(name="tv_value"), TypeVariable(name="tv_obj")
        type_constraints = {func_f: {Subtype(value, SInt32()), Subtype(obj, Array(SInt16(), count=2))}}
        var = SimStackVariable(-0x20, 4, ident="is_0")
        offset_tvs = {-0x20: obj}
        typehoon = proj.analyses.Typehoon(
            type_constraints, func_f, var_mapping={var: {value}}, stack_offset_tvs=offset_tvs
        )
        assert isinstance(typehoon.simtypes_solution[value], SimTypeInt)
        typehoon.update_variable_types(0, {var: {value}}, offset_tvs)
        ty = proj.kb.variables[0].get_variable_type(var)
        assert isinstance(ty, SimTypeArray) and ty.length == 2 and ty.elem_type.size == 16
        # a wider scalar is not replaced
        wide = SimStackVariable(-0x20, 8, ident="is_1")
        type_constraints = {func_f: {Subtype(value, SInt64()), Subtype(obj, Array(SInt16(), count=2))}}
        typehoon = proj.analyses.Typehoon(
            type_constraints, func_f, var_mapping={wide: {value}}, stack_offset_tvs=offset_tvs
        )
        typehoon.update_variable_types(0, {wide: {value}}, offset_tvs)
        assert proj.kb.variables[0].get_variable_type(wide).size == 64


class TestDFAConstraintSolver(unittest.TestCase):
    @staticmethod
    def _reference_constraints(dfa_graph, start, finals) -> set:
        # one constraint per simple path, as the solver used to enumerate them
        constraints = set()
        for final in finals:
            for path in networkx.all_simple_edge_paths(dfa_graph, start, final):
                labels = [dfa_graph.edges[edge]["label"] for edge in path]
                recalls = [lbl for lbl, kind in labels[1:-1] if kind == "recall"]
                forgets = [lbl for lbl, kind in labels[1:-1] if kind == "forget"]
                lhs = labels[0].recall_many(recalls)
                rhs = labels[-1].recall_many(forgets[::-1])
                if (
                    lhs.variance == Variance.COVARIANT
                    and rhs.variance == Variance.COVARIANT
                    and lhs.typevar != rhs.typevar
                ):
                    constraints.add(Subtype(lhs.typevar, rhs.typevar))
        return constraints

    def test_constraints_from_simple_paths_match_path_enumeration(self):
        rng = random.Random(7)
        tvs = [TypeVariable(idx=(0, i)) for i in range(4)]
        variances = [Variance.COVARIANT, Variance.CONTRAVARIANT]
        mid_labels = [Load(), Store(), HasField(32, 0), HasField(64, 8)]
        for _ in range(150):
            # 0 is the start state, 1 the only final state
            n = rng.randint(3, 9)
            g = networkx.MultiDiGraph()
            g.add_nodes_from(range(n))
            for _ in range(rng.randint(1, 3)):
                node = ConstraintGraphNode(
                    rng.choice(tvs), rng.choice(variances), ConstraintGraphTag.LEFT, FORGOTTEN.PRE_FORGOTTEN
                )
                g.add_edge(0, rng.randint(1, n - 1), label=node)
            for _ in range(rng.randint(n, 3 * n)):
                src, dst = rng.randint(2, n - 1), rng.randint(2, n - 1)
                g.add_edge(src, dst, label=(rng.choice(mid_labels), rng.choice(["recall", "forget"])))
            for _ in range(rng.randint(1, n)):
                node = ConstraintGraphNode(
                    rng.choice(tvs), rng.choice(variances), ConstraintGraphTag.RIGHT, FORGOTTEN.PRE_FORGOTTEN
                )
                g.add_edge(rng.randint(2, n - 1), 1, label=node)
            expected = self._reference_constraints(g, 0, {1})
            assert DFAConstraintSolver._constraints_from_simple_paths(g, 0, {1}) == expected

    def test_constraints_from_simple_paths_with_label_filters(self):
        # the filters drop exactly the constraints whose recalled (lhs) or forgotten (rhs) labels they reject
        rng = random.Random(11)
        tvs = [TypeVariable(idx=(0, i)) for i in range(4)]
        variances = [Variance.COVARIANT, Variance.CONTRAVARIANT]
        whole = HasField(MAX_POINTSTO_BITS, 0)
        mid_labels = [Load(), Store(), whole, HasField(32, 0)]
        for _ in range(150):
            n = rng.randint(3, 9)
            g = networkx.MultiDiGraph()
            g.add_nodes_from(range(n))
            for _ in range(rng.randint(1, 3)):
                node = ConstraintGraphNode(
                    rng.choice(tvs), rng.choice(variances), ConstraintGraphTag.LEFT, FORGOTTEN.PRE_FORGOTTEN
                )
                g.add_edge(0, rng.randint(1, n - 1), label=node)
            for _ in range(rng.randint(n, 3 * n)):
                src, dst = rng.randint(2, n - 1), rng.randint(2, n - 1)
                g.add_edge(src, dst, label=(rng.choice(mid_labels), rng.choice(["recall", "forget"])))
            for _ in range(rng.randint(1, n)):
                node = ConstraintGraphNode(
                    rng.choice(tvs), rng.choice(variances), ConstraintGraphTag.RIGHT, FORGOTTEN.PRE_FORGOTTEN
                )
                g.add_edge(rng.randint(2, n - 1), 1, label=node)
            reference = self._reference_constraints(g, 0, {1})

            def labels_of(tv):
                return tuple(tv.labels) if isinstance(tv, DerivedTypeVariable) else ()

            lhs_filtered = DFAConstraintSolver._constraints_from_simple_paths(
                g, 0, {1}, lhs_labels_ok=_is_pointee_label_prefix
            )
            assert lhs_filtered == {c for c in reference if _is_pointee_label_prefix(labels_of(c.sub_type))}
            rhs_filtered = DFAConstraintSolver._constraints_from_simple_paths(
                g, 0, {1}, rhs_labels_ok=_is_pointee_label_suffix
            )
            assert rhs_filtered == {c for c in reference if _is_pointee_label_suffix(labels_of(c.super_type))}

    def test_rhs_label_filter_bounds_enumeration_through_a_dense_forget_cycle(self):
        # reduced from issue #7729: forget edges between every pair of k states give ~k! simple paths, all of which
        # end in a primitive with a label chain that Sketch.add_constraint ignores
        k = 13
        tv = TypeVariable(idx=(0, 0))
        g = networkx.MultiDiGraph()
        g.add_edge(
            0, 2, label=ConstraintGraphNode(tv, Variance.COVARIANT, ConstraintGraphTag.LEFT, FORGOTTEN.PRE_FORGOTTEN)
        )
        int_node = ConstraintGraphNode(Int32(), Variance.COVARIANT, ConstraintGraphTag.RIGHT, FORGOTTEN.PRE_FORGOTTEN)
        for i in range(2, k + 2):
            g.add_edge(i, 1, label=int_node)
            for j in range(2, k + 2):
                if i != j:
                    g.add_edge(i, j, label=(HasField(32, 4 * j), "forget"))
        constraints = DFAConstraintSolver._constraints_from_simple_paths(
            g, 0, {1}, rhs_labels_ok=_is_pointee_label_suffix
        )
        assert constraints == {Subtype(tv, Int32())}


if __name__ == "__main__":
    unittest.main()
