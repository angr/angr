#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest

import networkx

import angr
from angr.ailment.block import Block
from angr.ailment.block_walker import AILBlockViewer
from angr.ailment.expression import (
    BinaryOp,
    Call,
    Const,
    Extract,
    Phi,
    UnaryOp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.manager import Manager
from angr.ailment.statement import Assignment, ConditionalJump, Return
from angr.analyses.decompiler.clinic import Clinic


def _stack(varid: int, offset: int, bits: int = 64) -> VirtualVariable:
    return VirtualVariable(varid, varid, bits, VirtualVariableCategory.STACK, oident=offset)


def _ref(vvar: VirtualVariable) -> UnaryOp:
    return UnaryOp(None, "Reference", vvar, bits=64)


def _clinic() -> Clinic:
    # the out-of-SSA preparation steps of Clinic for devirtualized VM code, which we run on a hand-made graph
    clinic = object.__new__(Clinic)
    clinic.project = angr.load_shellcode(b"\xc3", "AMD64", load_address=0x400000)
    clinic.function = type("F", (), {"info": {}})()
    clinic._ail_manager = Manager()
    clinic.vvar_id_start = 100
    clinic._memory_vvars = None
    clinic.entry_node_addr = (0x400000, None)
    return clinic


def _vvars(stmt) -> list[VirtualVariable]:
    found = []

    class _V(AILBlockViewer):
        def _handle_VirtualVariable(self, expr_idx, expr, stmt_idx, stmt, block):
            found.append(expr)

    _V().walk_statement(stmt, None, 0)
    return found


class TestVMSlotVersions(unittest.TestCase):
    def test_a_version_defined_by_a_call_in_the_jump_condition_is_loaded_before_the_jump(self):
        # `if (f(&x) < 0) ...` and x is read afterwards, so the call defines the next version of x
        call = Call(1, Const(2, 0x500000, 64), args=[_ref(_stack(1, -32))], bits=32)
        a = Block(
            0x400000,
            4,
            statements=[
                ConditionalJump(
                    3,
                    BinaryOp(4, "CmpLT", [call, Const(5, 0, 32)], signed=True, bits=1),
                    Const(6, 0x400010, 64),
                    Const(7, 0x400020, 64),
                    ins_addr=0x400000,
                    clobber_stack_defs=[2, -32, 64],
                )
            ],
        )
        b = Block(0x400010, 4, statements=[Return(8, [_stack(2, -32)], ins_addr=0x400010)])
        c = Block(0x400020, 4, statements=[Return(9, [_stack(2, -32)], ins_addr=0x400020)])
        graph = networkx.DiGraph([(a, b), (a, c)])
        _clinic()._materialize_store_defined_versions(graph)

        stmts = a.statements
        assert isinstance(stmts[-1], ConditionalJump), stmts
        load = next(i for i, s in enumerate(stmts) if s.tags.get("store_defined_version"))
        assert stmts[load].dst.varid == 2
        # the call runs first, then the load of the slot, and then the jump on the result of the call
        assert isinstance(stmts[load - 1], Assignment) and isinstance(stmts[load - 1].src, Call), stmts
        assert stmts[load - 1].dst.varid in {v.varid for v in _vvars(stmts[-1])}, stmts


if __name__ == "__main__":
    unittest.main()
