#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import itertools
import struct
import unittest
from unittest import mock

import networkx

import angr
from angr import claripy
from angr.ailment import Manager
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Load,
    Phi,
    StackBaseOffset,
    Tmp,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label, Return, SideEffectStatement, Store
from angr.analyses.decompiler.dead_global_stores import find_dead_global_stores
from angr.analyses.decompiler.vm_context_globals import (
    NarrowScalarArgs,
    VMContext,
    VMContextLayout,
    VMContextStoreForwarder,
    analyze_vm_context,
    find_vm_context_layout,
    forward_vm_context_stores,
    promote_vm_context_slots,
    spin_lock_words,
)

from .ail_equivalence import to_claripy

# the protector section, the VM context in the section, the lock word of the context, and a program global outside
SECTION = (0x500000, 0x510000)
CTX = 0x508000
LOCK = 0x508040
PROG = 0x401000
LAYOUT = VMContextLayout([SECTION], [(CTX, CTX + 0x80)])
_ids = itertools.count(1000)


def _c(value: int, bits: int = 64) -> Const:
    return Const(next(_ids), value, bits)


def _vvar(varid: int, bits: int = 64) -> VirtualVariable:
    return VirtualVariable(next(_ids), varid, bits, VirtualVariableCategory.REGISTER, oident=16)


def _store(addr, data, size: int = 8) -> Store:
    return Store(next(_ids), _c(addr) if isinstance(addr, int) else addr, data, size, "Iend_LE", ins_addr=1)


def _load(addr, size: int = 8) -> Load:
    return Load(next(_ids), _c(addr) if isinstance(addr, int) else addr, size, "Iend_LE")


def _def(varid: int, src) -> Assignment:
    return Assignment(next(_ids), _vvar(varid, src.bits), src, ins_addr=1)


def _call(target, *args) -> SideEffectStatement:
    target = _c(target) if isinstance(target, int) else target
    return SideEffectStatement(next(_ids), Call(next(_ids), target, args=list(args), bits=64), ins_addr=1)


def _acquire() -> SideEffectStatement:
    return _call("InterlockedCompareExchange", _c(LOCK), _c(1, 32), _c(0, 32))


def _ret(*exprs) -> Return:
    return Return(next(_ids), list(exprs), ins_addr=1)


def _graph(*blocks, edges=()) -> networkx.DiGraph:
    graph = networkx.DiGraph()
    graph.add_nodes_from(blocks)
    graph.add_edges_from(edges)
    return graph


def _forward(graph, layout=LAYOUT) -> int:
    return forward_vm_context_stores(graph, layout, Manager(), entry_addr=0x1000)


def _src(block: Block, idx: int):
    return block.statements[idx].src


class TestForwarding(unittest.TestCase):
    def test_load_in_the_arguments_of_a_converted_call_result(self):
        # ctx[0:4] = v1; ctx[4:8] = 0; v2 = (int)f(*(long *)ctx)
        # The argument is read before the call runs.
        call = Call(next(_ids), "f", args=[_load(CTX)], bits=64)
        stmts = [
            _store(CTX, _vvar(1, 32), 4),
            _store(CTX + 4, _c(0, 32), 4),
            _def(2, Convert(next(_ids), 64, 32, False, call)),
        ]
        block = Block(0x1000, 1, statements=[*stmts, _ret()])
        assert _forward(_graph(block)) == 1
        assert not isinstance(_src(block, 2).operand.args[0], Load)

    def test_store_reaches_load(self):
        block = Block(0x1000, 1, statements=[_store(CTX, _vvar(1)), _def(2, _load(CTX)), _ret(_vvar(2))])
        assert _forward(_graph(block)) == 1
        assert isinstance(_src(block, 1), VirtualVariable) and _src(block, 1).varid == 1

    def test_narrow_and_composed_loads(self):
        block = Block(
            0x1000,
            1,
            statements=[
                _store(CTX, _vvar(1)),
                _def(2, _load(CTX, 4)),
                _store(CTX + 8, _vvar(3, 32), 4),
                _store(CTX + 12, _c(0, 32), 4),
                _def(4, _load(CTX + 8)),
                _ret(),
            ],
        )
        assert _forward(_graph(block)) == 2
        assert not isinstance(_src(block, 1), Load) and _src(block, 1).bits == 32
        assert not isinstance(_src(block, 4), Load) and _src(block, 4).bits == 64

    def test_program_global_is_untouched(self):
        block = Block(0x1000, 1, statements=[_store(PROG, _vvar(1)), _def(2, _load(PROG)), _ret(_vvar(2))])
        assert _forward(_graph(block)) == 0
        assert isinstance(_src(block, 1), Load)

    def test_merge_of_equal_and_different_values(self):
        def run(value_a, value_b):
            head = Block(0x1000, 1, statements=[ConditionalJump(next(_ids), _vvar(9, 1), _c(0x1010), _c(0x1020))])
            left = Block(0x1010, 1, statements=[_store(CTX, value_a)])
            right = Block(0x1020, 1, statements=[_store(CTX, value_b)])
            tail = Block(0x1030, 1, statements=[_def(2, _load(CTX)), _ret(_vvar(2))])
            graph = _graph(head, left, right, tail, edges=[(head, left), (head, right), (left, tail), (right, tail)])
            return _forward(graph), tail

        count, tail = run(_vvar(1), _vvar(1))
        assert count == 1 and isinstance(_src(tail, 0), VirtualVariable)
        count, tail = run(_vvar(1), _vvar(3))
        assert count == 0 and isinstance(_src(tail, 0), Load)

    def test_loop_carried_value_is_not_forwarded(self):
        entry = Block(0x1000, 1, statements=[_store(CTX, _vvar(1))])
        head = Block(0x1010, 1, statements=[_def(2, _load(CTX))])
        body = Block(0x1020, 1, statements=[_def(3, _vvar(2)), _store(CTX, _vvar(3))])
        graph = _graph(entry, head, body, edges=[(entry, head), (head, body), (body, head)])
        assert _forward(graph) == 0

    def test_reads_before_a_loop_converge(self):
        # v1 = ctx + 1; if (c) ctx = v2; v3 = ctx + 1; while (1) {}
        # the token of the second read replaces the token of the first read in the loop, which used to hang the solver
        def read(varid):
            return _def(varid, BinaryOp(next(_ids), BinaryOpKind.Add, [_load(CTX), _c(1)]))

        b0 = Block(0x1000, 1, statements=[read(1)])
        b1 = Block(0x1010, 1, statements=[_store(CTX, _vvar(2))])
        b2 = Block(0x1020, 1, statements=[read(3)])
        b3, b4, b5 = (Block(addr, 1, statements=[]) for addr in (0x1030, 0x1040, 0x1050))
        edges = [(b0, b2), (b0, b1), (b1, b2), (b2, b3), (b3, b4), (b4, b5), (b5, b3)]
        passes = 0
        block_pass = VMContextStoreForwarder._block_pass

        def counted(self, *args, **kwargs):
            nonlocal passes
            passes += 1
            assert passes < 1000, "the store forwarder does not converge"
            return block_pass(self, *args, **kwargs)

        with mock.patch.object(VMContextStoreForwarder, "_block_pass", counted):
            _forward(_graph(b0, b1, b2, b3, b4, b5, edges=edges))

    def test_aliasing_store_blocks(self):
        # a pointer derived from a context address may write any context byte
        ptr = _vvar(5)
        block = Block(
            0x1000,
            1,
            statements=[
                _def(5, _c(CTX + 0x10)),
                _store(CTX, _vvar(1)),
                _store(ptr, _vvar(6)),
                _def(2, _load(CTX)),
                _ret(),
            ],
        )
        assert _forward(_graph(block)) == 0
        # a stack pointer cannot write a context byte
        block = Block(
            0x1000,
            1,
            statements=[
                _store(CTX, _vvar(1)),
                _store(StackBaseOffset(next(_ids), 64, -8), _vvar(6)),
                _def(2, _load(CTX)),
            ],
        )
        assert _forward(_graph(block)) == 1

    def test_calls(self):
        def run(*between):
            block = Block(0x1000, 1, statements=[_store(CTX, _vvar(1)), *between, _def(2, _load(CTX)), _ret(_vvar(2))])
            return _forward(_graph(block))

        # a callee that receives no context address cannot reach the context, which the VM expects to survive the call
        assert run(_call(0x400500, StackBaseOffset(next(_ids), 64, -16))) == 1
        # a callee that receives a context address may write the context
        assert run(_call(0x400500, _c(CTX))) == 0
        # once a context address escapes into program memory, any callee may write the context
        assert run(_store(PROG, _c(CTX + 8)), _call(0x400500)) == 0

    def test_lock_atomic_writes_only_the_lock(self):
        block = Block(
            0x1000,
            1,
            statements=[
                _store(CTX, _vvar(1)),
                _store(LOCK, _c(0, 32), 4),
                _acquire(),
                _def(2, _load(CTX)),
                _def(3, _load(LOCK, 4)),
                _ret(),
            ],
        )
        assert _forward(_graph(block)) == 1
        assert isinstance(_src(block, 3), VirtualVariable)
        assert isinstance(_src(block, 4), Load)

    def test_block_copies_are_not_specialized(self):
        entry = Block(0x1000, 1, statements=[ConditionalJump(next(_ids), _vvar(9, 1), _c(0x1010), _c(0x1020))])
        left = Block(0x1010, 1, statements=[_store(CTX, _c(0, 8), 1)])
        right = Block(0x1020, 1, statements=[_store(CTX, _c(1, 8), 1)])
        copy0 = Block(0x1030, 1, statements=[_def(2, _load(CTX, 1))], idx=0)
        copy1 = Block(0x1030, 1, statements=[_def(2, _load(CTX, 1))], idx=1)
        graph = _graph(
            entry, left, right, copy0, copy1, edges=[(entry, left), (entry, right), (left, copy0), (right, copy1)]
        )
        assert _forward(graph) == 0

    def _copies_graph(self, shared_pred: bool = False):
        # left stores 0 and right stores 1 to a flag, and then each jumps to its own copy of the flag test
        entry = Block(0x1000, 1, statements=[ConditionalJump(next(_ids), _vvar(9, 1), _c(0x1010), _c(0x1020))])
        left = Block(0x1010, 1, statements=[_store(CTX, _c(0, 8), 1), Jump(next(_ids), _c(0x1030), ins_addr=1)])
        right = Block(0x1020, 1, statements=[_store(CTX, _c(1, 8), 1), Jump(next(_ids), _c(0x1030), ins_addr=1)])
        test = lambda: ConditionalJump(
            next(_ids), _op(BinaryOpKind.CmpEQ, _load(CTX, 1), _c(0, 8)), _c(0x1040), _c(0x1050)
        )
        copy0 = Block(0x1030, 1, statements=[Label(next(_ids), "L1030", ins_addr=0x1030), test()], idx=0)
        copy1 = Block(0x1030, 1, statements=[Label(next(_ids), "L1030", ins_addr=0x1030), test()], idx=1)
        exits = [Block(a, 1, statements=[_ret()]) for a in (0x1040, 0x1050)]
        edges = [(entry, left), (entry, right), (left, copy0), (right, copy1)]
        if shared_pred:
            # left also flows to another block, so left cannot absorb its copy
            edges.append((left, exits[0]))
        edges += [(c, e) for c in (copy0, copy1) for e in exits]
        return _graph(entry, left, right, copy0, copy1, *exits, edges=edges), left, right

    def test_specialized_block_copies_join_their_predecessors(self):
        graph, left, right = self._copies_graph()
        assert forward_vm_context_stores(graph, LAYOUT, Manager(), entry_addr=0x1000, merge_copies=True) == 2
        assert not any(block.addr == 0x1030 for block in graph)
        for block, value in ((left, 0), (right, 1)):
            assert not any(isinstance(st, (Jump, Label)) for st in block.statements)
            cond = block.statements[-1].condition
            assert isinstance(cond.operands[0], Const) and cond.operands[0].value == value
            assert {succ.addr for succ in graph.successors(block)} == {0x1040, 0x1050}

    def test_block_copy_with_a_branching_predecessor_stays(self):
        graph, left, _ = self._copies_graph(shared_pred=True)
        # the right copy joins its predecessor, and the left copy cannot, so only the left copy stays at the address
        assert forward_vm_context_stores(graph, LAYOUT, Manager(), entry_addr=0x1000, merge_copies=True) >= 1
        copies = [block for block in graph if block.addr == 0x1030]
        assert len(copies) == 1 and list(graph.predecessors(copies[0])) == [left]


class TestPrivateContextLiveness(unittest.TestCase):
    def _dead(self, *between, layout=LAYOUT):
        block = Block(0x1000, 1, statements=[_store(CTX, _vvar(1)), *between, _ret()])
        graph = _graph(block)
        return find_dead_global_stores(graph, None, None, VMContext.analyze(graph, layout)).get((0x1000, 0), set())

    def test_call_does_not_read_private_context(self):
        assert self._dead(_call(0x400500)) == {0}
        assert self._dead(_call(0x400500), layout=VMContextLayout([], [])) == set()

    def test_call_handed_a_context_address_reads_it(self):
        assert self._dead(_call(0x400500, _c(CTX))) == set()
        assert self._dead(_store(PROG, _c(CTX)), _call(0x400500)) == set()

    def test_narrow_integer_argument_carries_no_context_address(self):
        # `memset(p, c, n)` with `c` computed from a context address, where an int is narrower than a pointer on amd64
        def layout(arch):
            return VMContextLayout([SECTION], [(CTX, CTX + 0x80)], NarrowScalarArgs(angr.load_shellcode(b"\xc3", arch)))

        def memset(*args):
            return SideEffectStatement(next(_ids), Call(next(_ids), "memset", args=list(args), bits=64), ins_addr=1)

        key = _op(BinaryOpKind.Or, _vvar(3), _c(CTX + 0x10))
        assert self._dead(memset(_vvar(4), key, _c(16)), layout=layout("amd64")) == {0}
        assert self._dead(memset(key, _vvar(4), _c(16)), layout=layout("amd64")) == set()
        # on x86 an int is as wide as a pointer
        assert self._dead(memset(_vvar(4), key, _c(16)), layout=layout("x86")) == set()

    def test_vm_exit_return_reads_only_nonprivate_globals(self):
        block = Block(0x1000, 1, statements=[_store(CTX, _vvar(1)), _store(PROG, _vvar(2)), _ret()])
        graph = _graph(block)
        dead = find_dead_global_stores(graph, None, None, VMContext.analyze(graph, LAYOUT), returns_read_globals=True)
        assert dead == {(0x1000, 0): {0}}

    def test_lock_operations_are_removed(self):
        stmts = [_acquire(), _store(CTX, _vvar(1)), _call(0x400500), _store(LOCK, _c(0, 32), 4), _acquire(), _ret()]
        graph = _graph(Block(0x1000, 1, statements=stmts))
        dead = find_dead_global_stores(graph, None, None, VMContext.analyze(graph, LAYOUT))
        assert dead == {(0x1000, 0): {0, 1, 3, 4}}


def _op(op: str, a, b):
    return BinaryOp(next(_ids), op, [a, b], False, bits=a.bits)


class TestTaintCancellation(unittest.TestCase):
    """A value whose context-derived terms cancel carries no context address."""

    FRAME = StackBaseOffset(None, 64, -0x40)

    def _private(self, *stmts) -> bool:
        graph = _graph(Block(0x1000, 1, statements=[*stmts, _ret()]))
        return analyze_vm_context(graph, LAYOUT).private

    def test_added_and_subtracted_key_cancels(self):
        key = _def(1, _op(BinaryOpKind.Xor, _vvar(9), _c(CTX + 8)))
        enc = _def(2, _op(BinaryOpKind.Sub, self.FRAME, _vvar(1)))
        assert self._private(key, enc, _store(PROG, _op(BinaryOpKind.Add, _vvar(2), _vvar(1))))
        assert not self._private(key, enc, _store(PROG, _vvar(2)))
        assert not self._private(
            key, enc, _store(PROG, _op(BinaryOpKind.Add, _vvar(2), _op(BinaryOpKind.Mul, _vvar(1), _c(2))))
        )

    def test_xored_key_cancels(self):
        key = _def(1, _op(BinaryOpKind.Add, _vvar(9), _c(CTX)))
        assert self._private(
            key, _store(PROG, _op(BinaryOpKind.Xor, _op(BinaryOpKind.Xor, _vvar(8), _vvar(1)), _vvar(1)))
        )
        assert not self._private(
            key, _store(PROG, _op(BinaryOpKind.Xor, _op(BinaryOpKind.Xor, _vvar(8), _vvar(1)), _vvar(9)))
        )

    def test_context_constants_do_not_fold(self):
        # `&ctx + c - c` is `&ctx` for any `c`
        assert not self._private(
            _store(PROG, _op(BinaryOpKind.Sub, _op(BinaryOpKind.Add, _c(CTX), _c(0x10000000)), _c(0x10000000)))
        )
        assert self._private(_store(PROG, _op(BinaryOpKind.Sub, _op(BinaryOpKind.Add, _c(CTX), _vvar(9)), _c(CTX))))

    def test_distance_between_context_constants_is_an_offset(self):
        assert self._private(
            _store(PROG, _op(BinaryOpKind.Add, _op(BinaryOpKind.Sub, _vvar(9), _c(CTX)), _c(CTX + 0x20)))
        )
        assert not self._private(
            _store(PROG, _op(BinaryOpKind.Add, _op(BinaryOpKind.Add, _vvar(9), _c(CTX)), _c(CTX + 0x20)))
        )

    def test_slot_minus_context_address_in_a_loop_terminates(self):
        # `slot = slot - &ctx` untaints the slot only when the slot was tainted, and the dataflow must still converge
        entry = Block(0x1000, 1, statements=[_store(CTX + 8, _c(0))])
        loop = Block(0x1010, 1, statements=[_store(CTX + 8, _op(BinaryOpKind.Sub, _load(CTX + 8), _c(CTX)))])
        tail = Block(0x1020, 1, statements=[_ret()])
        graph = _graph(entry, loop, tail, edges=[(entry, loop), (loop, loop), (loop, tail)])
        ctx = VMContext.analyze(graph, LAYOUT)
        assert ctx.load_tainted(_load(CTX + 8), ((0x1020, 1), 0))

    def test_temporaries_expand_within_their_block(self):
        from angr.ailment.expression import Tmp

        tmp = Tmp(next(_ids), 7, 64)
        key = Assignment(next(_ids), tmp, _op(BinaryOpKind.Xor, _vvar(9), _c(CTX + 8)), ins_addr=1)
        frame = StackBaseOffset(None, 64, -0x40)
        use = _store(
            PROG, _op(BinaryOpKind.Add, _op(BinaryOpKind.Sub, frame, Tmp(next(_ids), 7, 64)), Tmp(next(_ids), 7, 64))
        )
        assert self._private(key, use)
        assert not self._private(key, _store(PROG, Tmp(next(_ids), 7, 64)))

    def test_stack_address_held_by_a_temporary(self):
        # This is netsky1_themida before stack SSA. A context address that is stored through a frame address held by a
        # temporary goes to the stack, so the context stays private and we can promote the VM stack pointer slot.
        def tmp(idx):
            return Tmp(next(_ids), idx, 64)

        addr = Assignment(next(_ids), tmp(3), _op(BinaryOpKind.Add, self.FRAME, _c(8)), ins_addr=1)
        spill = _store(_op(BinaryOpKind.Add, tmp(3), _c(4)), _c(CTX + 0x10))
        graph = _graph(Block(0x1000, 1, statements=[addr, spill, _ret()]))
        ctx = analyze_vm_context(graph, LAYOUT)
        assert ctx.private and ctx.tainted_stack == {(-0x34, -0x2C)}
        # a temporary of another block is a different temporary
        other = _graph(Block(0x1000, 1, statements=[addr, _ret()]), Block(0x1010, 1, statements=[spill, _ret()]))
        assert not analyze_vm_context(other, LAYOUT).private

    def test_loads_of_one_slot_cancel_only_without_a_write_between(self):
        # the slot holds a context address, and two reads of the slot with no write in between read the same value
        seed = _store(CTX + 8, _c(CTX))
        first = _def(1, _op(BinaryOpKind.Xor, _load(CTX + 8), _vvar(9)))
        use = _store(PROG, _op(BinaryOpKind.Xor, _vvar(1), _load(CTX + 8)))
        assert self._private(seed, first, use)
        assert not self._private(seed, first, _store(CTX + 8, _vvar(7)), use)
        # a pointer that may carry a context address may write the slot
        assert not self._private(seed, first, _def(5, _c(CTX + 0x10)), _store(_vvar(5), _vvar(7)), use)

    def test_lock_and_context_stores_die_through_cancelled_pointers(self):
        key = _def(1, _op(BinaryOpKind.Xor, _vvar(9), _c(CTX + 8)))
        frame_load = _def(3, _load(_op(BinaryOpKind.Xor, _op(BinaryOpKind.Xor, _vvar(8), _vvar(1)), _vvar(1))))
        stmts = [_acquire(), _store(CTX, _vvar(2)), key, frame_load, _ret(_vvar(3))]
        graph = _graph(Block(0x1000, 1, statements=stmts))
        dead = find_dead_global_stores(graph, None, None, analyze_vm_context(graph, LAYOUT))
        assert dead == {(0x1000, 0): {0, 1}}
        # without the cancellation the load may read the context
        stmts[3] = _def(3, _load(_op(BinaryOpKind.Xor, _vvar(8), _vvar(1))))
        graph = _graph(Block(0x1000, 1, statements=stmts))
        assert not find_dead_global_stores(graph, None, None, analyze_vm_context(graph, LAYOUT))


class TestFaintContextStores(unittest.TestCase):
    """Private-context stores are dead when their values are only read to compute other dead private-context stores."""

    def _dead(self, *body_stmts, exit_stmts=(), frame_read_vvars=frozenset()):
        entry = Block(0x1000, 1, statements=[_store(CTX, _vvar(1)), _store(CTX + 8, _vvar(2))])
        body = Block(0x1010, 1, statements=list(body_stmts))
        tail = Block(0x1020, 1, statements=[*exit_stmts, _ret()])
        graph = _graph(entry, body, tail, edges=[(entry, body), (body, body), (body, tail)])
        return find_dead_global_stores(
            graph, None, None, VMContext.analyze(graph, LAYOUT), frame_read_vvars=frame_read_vvars
        )

    def test_rolling_key_dies(self):
        # `k = k + 1` around a loop, and nothing else reads `k`
        dead = self._dead(_def(3, _load(CTX)), _store(CTX, _op(BinaryOpKind.Add, _vvar(3), _c(1))))
        assert dead == {(0x1000, 0): {0, 1}, (0x1010, 0): {1}}

    def test_keys_feeding_each_other_die(self):
        dead = self._dead(
            _def(3, _load(CTX)),
            _def(4, _op(BinaryOpKind.Xor, _load(CTX + 8), _vvar(3))),
            _store(CTX + 8, _vvar(3)),
            _store(CTX, _vvar(4)),
        )
        assert dead == {(0x1000, 0): {0, 1}, (0x1010, 0): {2, 3}}

    def test_reload_into_a_frame_read_variable_lives(self):
        # `node = ctx; ctx = node + 16` runs around a loop, and a frame address also reads the stack slot of `node`.
        # The reload is a real read, so the store that feeds the reload stays, as in open-source-SDL-themida.
        loop = [_def(3, _load(CTX)), _store(CTX, _op(BinaryOpKind.Add, _vvar(3), _c(16)))]
        assert self._dead(*loop).get((0x1010, 0)) == {1}
        assert not self._dead(*loop, frame_read_vvars=frozenset({3})).get((0x1010, 0))

    def test_observed_key_lives(self):
        key = [_def(3, _load(CTX)), _store(CTX, _op(BinaryOpKind.Add, _vvar(3), _c(1)))]
        for observer in (
            _call(0x400500, _load(CTX)),
            _store(PROG, _load(CTX)),
            ConditionalJump(next(_ids), _load(CTX), _c(0x1010), _c(0x1020), ins_addr=1),
            _ret(_load(CTX)),
        ):
            assert not self._dead(*key, exit_stmts=[observer]).get((0x1010, 0)), observer
        # through a variable
        dead = self._dead(*key, _def(5, _op(BinaryOpKind.Add, _vvar(3), _c(2))), exit_stmts=[_store(PROG, _vvar(5))])
        assert not dead.get((0x1010, 0))
        # through a phi
        phi = _def(6, Phi(next(_ids), 64, [((0x1010, 1), _vvar(3))]))
        dead = self._dead(*key, exit_stmts=[phi, _call(0x400500, _vvar(6))])
        assert not dead.get((0x1010, 0))


class TestLoadForwarding(unittest.TestCase):
    def test_reload_becomes_the_first_load(self):
        block = Block(0x1000, 1, statements=[_def(1, _load(CTX)), _def(2, _load(CTX)), _ret(_vvar(2))])
        assert _forward(_graph(block)) == 1
        assert isinstance(_src(block, 1), VirtualVariable) and _src(block, 1).varid == 1

    def test_write_between_blocks(self):
        for between in (_store(CTX + 4, _vvar(5), 4), _call(0x400500, _c(CTX))):
            block = Block(0x1000, 1, statements=[_def(1, _load(CTX)), between, _def(2, _load(CTX)), _ret(_vvar(2))])
            assert _forward(_graph(block)) == 0, between

    def test_stored_value_that_reads_memory_is_named(self):
        ids = itertools.count(5000)

        def run(*between):
            block = Block(
                0x1000,
                1,
                statements=[_store(CTX, _load(PROG)), *between, _def(2, _load(CTX)), _ret(_vvar(2))],
            )
            graph = _graph(block)
            count = forward_vm_context_stores(
                graph, LAYOUT, Manager(), entry_addr=0x1000, new_vvar_id=lambda: next(ids)
            )
            return count, block

        count, block = run()
        assert count == 1
        name = block.statements[0]
        assert isinstance(name, Assignment) and isinstance(name.src, Load) and name.dst.varid >= 5000
        assert block.statements[1].data.varid == name.dst.varid
        assert _src(block, 2).varid == name.dst.varid
        # with a write in between, we forward nothing and undo the name
        count, block = run(_store(CTX + 4, _vvar(5), 4))
        assert count == 0 and isinstance(block.statements[0], Store) and isinstance(block.statements[0].data, Load)

    def test_load_assembled_from_memory_reading_stores_is_named(self):
        # two 32-bit stores are read back as one 64-bit load, and the value of the low store is itself a memory read
        ids = itertools.count(6000)

        def run(hi):
            block = Block(
                0x1000,
                1,
                statements=[
                    _store(CTX, _load(PROG, 4), 4),
                    _store(CTX + 4, hi, 4),
                    _def(2, _load(CTX)),
                    _ret(_vvar(2)),
                ],
            )
            count = forward_vm_context_stores(
                _graph(block), LAYOUT, Manager(), entry_addr=0x1000, new_vvar_id=lambda: next(ids)
            )
            return count, block

        for hi in (_c(0, 32), _vvar(3, 32), _load(PROG + 8, 4)):
            count, block = run(hi)
            assert count == 1
            stores = [st for st in block.statements if isinstance(st, Store)]
            names = {
                st.dst.varid: st.src for st in block.statements if isinstance(st, Assignment) and st.dst.varid >= 6000
            }
            assert all(isinstance(src, Load) for src in names.values())
            lo, hi_v = (to_claripy(st.data) for st in stores)
            value = block.statements[-2].src
            assert not isinstance(value, Load)
            assert (
                claripy.Solver().satisfiable(extra_constraints=[to_claripy(value) != claripy.Concat(hi_v, lo)]) is False
            )

    def test_unnamed_copy_is_replaced_in_phis(self):
        # a phi reads a named copy, so dropping the name also rewrites the phi operand
        entry = Block(0x1000, 1, statements=[ConditionalJump(next(_ids), _vvar(9, 1), _c(0x1010), _c(0x1020))])
        left = Block(0x1010, 1, statements=[_def(7, _vvar(1)), _store(CTX, _vvar(7))])
        right = Block(0x1020, 1, statements=[_store(CTX, _vvar(3))])
        phi = _def(8, Phi(next(_ids), 64, [((0x1010, 1), _vvar(7)), ((0x1020, 1), _vvar(3))]))
        join = Block(0x1030, 1, statements=[phi, _ret(_vvar(8))])
        graph = _graph(entry, left, right, join, edges=[(entry, left), (entry, right), (left, join), (right, join)])
        forward_vm_context_stores(graph, LAYOUT, Manager(), entry_addr=0x1000, named_vvars={7})
        assert not any(isinstance(st, Assignment) and st.dst.varid == 7 for st in left.statements)
        assert left.statements[0].data.varid == 1
        operands = dict(join.statements[0].src.src_and_vvars)
        assert operands[(0x1010, 1)].varid == 1 and operands[(0x1020, 1)].varid == 3

    def test_partial_load_is_not_a_value(self):
        block = Block(0x1000, 1, statements=[_def(1, _load(CTX, 4)), _def(2, _load(CTX)), _ret(_vvar(2))])
        assert _forward(_graph(block)) == 0


class TestSlotPromotion(unittest.TestCase):
    """A private slot whose value differs by path or iteration becomes a phi variable."""

    def _promote(self, graph):
        ids = itertools.count(7000)
        return promote_vm_context_slots(graph, LAYOUT, Manager(), lambda: next(ids), entry_addr=0x1000)

    def _loop(self, *entry_extra, body_extra=()):
        entry = Block(0x1000, 1, statements=[*entry_extra, _store(CTX, _vvar(1))])
        head = Block(0x1010, 1, statements=[_def(2, _load(CTX))])
        body = Block(0x1020, 1, statements=[*body_extra, _store(CTX, _op(BinaryOpKind.Add, _vvar(2), _c(1)))])
        tail = Block(0x1030, 1, statements=[_ret(_vvar(2))])
        graph = _graph(entry, head, body, tail, edges=[(entry, head), (head, body), (body, head), (head, tail)])
        return graph, head, body

    def test_loop_carried_slot_becomes_a_phi(self):
        graph, head, body = self._loop()
        assert self._promote(graph) == 1
        phi = head.statements[0]
        assert isinstance(phi, Assignment) and isinstance(phi.src, Phi)
        assert _src(head, 1).varid == phi.dst.varid
        operands = dict(phi.src.src_and_vvars)
        assert operands[(0x1000, 0)].varid == 1
        # the incremented value is named where it is stored
        named = body.statements[0]
        assert isinstance(named, Assignment) and operands[(0x1020, 0)].varid == named.dst.varid
        assert body.statements[1].data.varid == named.dst.varid

    def test_slot_that_returns_to_its_value_is_not_a_phi(self):
        # the VM frame pointer does `p = p - 0x88 + 0x88` in every iteration
        entry = Block(0x1000, 1, statements=[_store(CTX, _vvar(1))])
        head = Block(0x1010, 1, statements=[_def(2, _load(CTX)), _ret(_vvar(2))])
        body = Block(
            0x1020,
            1,
            statements=[
                _def(3, _op(BinaryOpKind.Sub, _load(CTX), _c(0x88))),
                _store(CTX, _op(BinaryOpKind.Add, _vvar(3), _c(0x88))),
            ],
        )
        graph = _graph(entry, head, body, edges=[(entry, head), (head, body), (body, head)])
        assert self._promote(graph) == 2
        assert not any(isinstance(st, Assignment) and isinstance(st.src, Phi) for b in graph for st in b.statements)
        assert _src(head, 0).varid == 1 and _src(body, 0).operands[0].varid == 1

    def test_folded_phi_is_replaced_in_phis(self):
        # The frame pointer slot is in nested loops. The inner phi folds to the outer phi, which then folds too.
        entry = Block(0x1000, 1, statements=[_store(CTX, _vvar(1))])
        outer = Block(0x1010, 1, statements=[])
        inner = Block(0x1020, 1, statements=[_def(2, _load(CTX))])
        body = Block(
            0x1030,
            1,
            statements=[
                _def(3, _op(BinaryOpKind.Sub, _load(CTX), _c(0x88))),
                _store(CTX, _op(BinaryOpKind.Add, _vvar(3), _c(0x88))),
            ],
        )
        latch = Block(0x1040, 1, statements=[])
        tail = Block(0x1050, 1, statements=[_ret(_vvar(2))])
        edges = [(entry, outer), (outer, inner), (inner, body), (body, inner), (inner, latch), (latch, outer)]
        graph = _graph(entry, outer, inner, body, latch, tail, edges=[*edges, (latch, tail)])
        assert self._promote(graph) == 2
        assert not any(isinstance(st, Assignment) and isinstance(st.src, Phi) for b in graph for st in b.statements)
        assert _src(inner, 0).varid == 1 and _src(body, 0).operands[0].varid == 1

    def test_stack_pointer_slot_before_stack_ssa(self):
        # In loop_themida before stack SSA, the VM stack pointer moves through temporaries, returns to the frame
        # address in every iteration, and is used to write k. A rolling key slot is not a stack pointer.
        def tmp(idx):
            return Tmp(next(_ids), idx, 64)

        def tdef(idx, src):
            return Assignment(next(_ids), tmp(idx), src, ins_addr=1)

        frame = StackBaseOffset(next(_ids), 64, -0x38)
        entry = Block(0x1000, 1, statements=[_store(CTX, frame), _store(CTX + 8, _c(7))])
        head = Block(0x1010, 1, statements=[tdef(5, _load(CTX)), _store(CTX, _op(BinaryOpKind.Sub, tmp(5), _c(0x88)))])
        body = Block(
            0x1020,
            1,
            statements=[
                tdef(16, _load(CTX)),
                _store(CTX, _op(BinaryOpKind.Add, tmp(16), _c(0x88))),
                _store(_op(BinaryOpKind.Add, tmp(16), _c(0xAC)), _c(1, 32), 4),
                _store(CTX + 8, _op(BinaryOpKind.Xor, _load(CTX + 8), _c(5))),
            ],
        )
        tail = Block(0x1030, 1, statements=[_ret(_load(CTX + 8))])
        graph = _graph(entry, head, body, tail, edges=[(entry, head), (head, body), (body, head), (head, tail)])
        ids = itertools.count(7000)
        assert (
            promote_vm_context_slots(
                graph, LAYOUT, Manager(), lambda: next(ids), entry_addr=0x1000, stack_addresses_only=True
            )
            == 2
        )
        # the trivial phi folds because both loads read the frame address
        assert not any(isinstance(st, Assignment) and isinstance(st.src, Phi) for b in graph for st in b.statements)
        name = entry.statements[0]
        assert isinstance(name, Assignment) and isinstance(name.src, StackBaseOffset) and name.src.offset == -0x38
        assert _src(head, 0).varid == name.dst.varid
        assert isinstance(_src(body, 0), VirtualVariable)
        assert isinstance(tail.statements[0].ret_exprs[0], Load)

    def test_flag_set_on_one_path(self):
        entry = Block(0x1000, 1, statements=[_store(CTX, _c(0))])
        setter = Block(0x1010, 1, statements=[_store(CTX, _c(1))])
        join = Block(0x1020, 1, statements=[_def(2, _load(CTX)), _ret(_vvar(2))])
        graph = _graph(entry, setter, join, edges=[(entry, setter), (entry, join), (setter, join)])
        assert self._promote(graph) == 1
        assert isinstance(join.statements[0].src, Phi) and _src(join, 1).varid == join.statements[0].dst.varid

    def test_not_promoted(self):
        # the slot is read before any store on some path
        graph, _, _ = self._loop()
        entry = next(b for b in graph if b.addr == 0x1000)
        entry.statements = [_def(9, _load(CTX)), *entry.statements]
        assert self._promote(graph) == 0
        cases = {
            "pointer that may carry a context address": (_def(5, _c(CTX + 0x10)), _store(_vvar(5), _vvar(6))),
            "call handed a context address": (_call(0x400500, _c(CTX)),),
            "partial store": (_store(CTX + 4, _vvar(6, 32), 4),),
            "atomic on the slot": (_call("InterlockedExchange64", _c(CTX), _c(1)),),
            "escaped context": (_store(PROG, _c(CTX)),),
        }
        for why, stmts in cases.items():
            graph, _, _ = self._loop(body_extra=stmts)
            assert self._promote(graph) == 0, why


def _mini_pe(sections) -> bytes:
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, 0xF0, 0x22)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 108, 16)
    table = b"".join(struct.pack("<8sIIIIIIHHI", n, size, rva, 0, 0, 0, 0, 0, 0, ch) for n, rva, size, ch in sections)
    return bytes(dos) + b"PE\0\0" + coff + bytes(opt) + table


# .text (rx), .prot (rwx: lock at 0x402000, context slot at 0x402008), .data (rw: program global at 0x403000)
_IMAGE = _mini_pe(
    [
        (b".text", 0x1000, 0x1000, 0x60000020),
        (b".prot", 0x2000, 0x1000, 0xE0000060),
        (b".data", 0x3000, 0x1000, 0xC0000040),
    ]
)
# xor eax, eax; mov ecx, 1; lock cmpxchg [0x402000], ecx; mov [0x402008], rdi; mov [0x403000], rsi;
# mov rax, [0x402008]; add rax, [0x403000]; ret
_CODE = bytes.fromhex(
    "31c0b901000000f00fb10c250020400048893c25082040004889342500304000488b0425082040004803042500304000c3"
)


class TestProvenance(unittest.TestCase):
    def _project(self, protector_flags=0xE0000060):
        image = bytearray(_IMAGE.ljust(0x4000, b"\0"))
        struct.pack_into("<I", image, 0x40 + 4 + 20 + 0xF0 + 40 + 36, protector_flags)
        image[0x1000 : 0x1000 + len(_CODE)] = _CODE
        return angr.load_shellcode(bytes(image), arch="amd64", load_address=0x400000)

    def test_layout_needs_a_lock_in_a_writable_executable_section(self):
        lock = Block(0x1000, 1, statements=[_call("InterlockedCompareExchange", _c(0x402000), _c(1, 32), _c(0, 32))])
        access = Block(0x1010, 1, statements=[_store(0x402008, _vvar(1)), _store(0x403000, _vvar(1))])
        graph = _graph(lock, access, edges=[(lock, access)])
        assert spin_lock_words(graph) == {0x402000}
        layout = find_vm_context_layout(self._project(), graph)
        assert layout.sections == [(0x402000, 0x403000)] and layout.regions == [(0x402000, 0x402010)]
        # a lock in a non-executable section does not belong to the protector
        assert not find_vm_context_layout(self._project(protector_flags=0xC0000040), graph)
        # without a lock there is no context
        assert not find_vm_context_layout(self._project(), _graph(access))

    def test_decompiler_drops_vm_context_and_lock(self):
        proj = self._project()
        cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x401000])
        dec = proj.analyses.Decompiler(
            proj.kb.functions[0x401000],
            cfg=cfg.model,
            allow_global_dead_ass_elim=True,
            vm_deobfuscation=True,
            fail_fast=True,
        )
        assert dec.codegen is not None and dec.codegen.text is not None
        text = dec.codegen.text
        assert "g_402008" not in text and "g_402000" not in text and "Interlocked" not in text
        # the program global keeps its store and its load
        assert text.count("g_403000") >= 3


if __name__ == "__main__":
    unittest.main()
