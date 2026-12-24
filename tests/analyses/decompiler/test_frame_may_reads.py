#!/usr/bin/env python3
# pylint: disable=missing-class-docstring,no-self-use
"""Dead store removal in VM mode keeps stack stores that a load through an unresolved frame pointer may read."""

from __future__ import annotations

__package__ = __package__ or "tests.analyses.decompiler"  # pylint:disable=redefined-builtin

import re
import unittest
from unittest import mock

import networkx

import angr
from angr import ailment
from angr.ailment.block import Block
from angr.ailment.expression import (
    BinaryOp,
    BinaryOpKind,
    Call,
    Const,
    Convert,
    Load,
    StackBaseOffset,
    UnaryOp,
    UnaryOpKind,
    VirtualVariable,
    VirtualVariableCategory,
)
from angr.ailment.statement import Assignment, Return, SideEffectStatement, Store
from angr.analyses.decompiler import frame_may_reads
from angr.analyses.decompiler.frame_may_reads import frame_read_vvars, frame_read_vvars_for
from angr.analyses.decompiler.presets.vm import vm_simplification_options


def _decompile(code: bytes) -> str:
    proj = angr.load_shellcode(code, "AMD64", load_address=0x400000, start_offset=0)
    cfg = proj.analyses.CFGFast(normalize=True, function_starts=[0x400000], fail_fast=True, show_progressbar=False)
    proj.analyses.CompleteCallingConventions(recover_variables=False)
    dec = proj.analyses.Decompiler(cfg.functions[0x400000], cfg=cfg, fail_fast=True, vm_deobfuscation=True)
    assert dec.codegen is not None and dec.codegen.text is not None
    return dec.codegen.text


class TestFrameMayReads(unittest.TestCase):
    # sub rsp, 0x48; lea rax, [rsp]; mov [0x600000], rax; mov qword [rsp+0x20], 7; mov rax, [0x600000];
    # mov rax, [rax+DISP]; add rsp, 0x48; ret
    CODE = "4883ec48488d0424488904250000600048c744242007000000488b042500006000488b40{:02x}4883c448c3"

    def test_store_read_through_published_frame_pointer_is_kept(self):
        text = _decompile(bytes.fromhex(self.CODE.format(0x20)))
        assert re.search(r"\bv\d+ = 7;", text), text

    def test_store_out_of_the_pointer_reach_is_removed(self):
        text = _decompile(bytes.fromhex(self.CODE.format(0x30)))
        assert "= 7;" not in text, text

    def test_flag_bits_of_a_frame_address_do_not_point_into_the_frame(self):
        m = ailment.Manager()

        def const(value, bits=64):
            return Const(m.next_atom(), value, bits)

        slot = VirtualVariable(m.next_atom(), 10, 64, VirtualVariableCategory.STACK, oident=-0x28)
        base = VirtualVariable(m.next_atom(), 11, 64, VirtualVariableCategory.STACK, oident=-0x48)
        ref = UnaryOp(m.next_atom(), UnaryOpKind.Reference, base, bits=64)
        # `(&base < 64) * 4` is what the flag computation of a VM would build
        flag = BinaryOp(
            m.next_atom(),
            BinaryOpKind.Mul,
            [
                Convert(
                    m.next_atom(), 1, 64, False, BinaryOp(m.next_atom(), BinaryOpKind.CmpLT, [ref, const(64)], bits=1)
                ),
                const(4),
            ],
            bits=64,
        )
        pointer = Load(m.next_atom(), const(0x5000), 8, "Iend_LE")
        load = Load(
            m.next_atom(), BinaryOp(m.next_atom(), BinaryOpKind.Add, [pointer, const(0x20)], bits=64), 8, "Iend_LE"
        )
        block = Block(
            0x1000,
            0x10,
            statements=[
                Store(m.next_atom(), const(0x5000), flag, 8, "Iend_LE", ins_addr=0x1000),
                Assignment(m.next_atom(), slot, const(7), ins_addr=0x1004),
                Return(m.next_atom(), [load], ins_addr=0x1008),
            ],
            idx=0,
        )
        assert frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}) == set()
        # the frame address itself points into the frame
        block.statements[0] = Store(m.next_atom(), const(0x5000), ref, 8, "Iend_LE", ins_addr=0x1000)
        assert frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}) == {10}

    def test_key_loads_in_one_block_cancel(self):
        m = ailment.Manager()

        def const(value, bits=64):
            return Const(m.next_atom(), value, bits)

        def load(addr):
            return Load(m.next_atom(), const(addr), 8, "Iend_LE")

        def binop(op, a, b):
            return BinaryOp(m.next_atom(), op, [a, b], bits=64)

        slot = VirtualVariable(m.next_atom(), 10, 64, VirtualVariableCategory.STACK, oident=-0x18)
        base = VirtualVariable(m.next_atom(), 11, 64, VirtualVariableCategory.STACK, oident=-0x48)
        key = VirtualVariable(m.next_atom(), 12, 64, VirtualVariableCategory.REGISTER, oident=16)
        # [0x5000] = &base; key = [0x6000]; return *(([0x5000] + [0x6000] - 0x40) - key + 0x60)
        stmts = [
            Store(
                m.next_atom(), const(0x5000), UnaryOp(m.next_atom(), UnaryOpKind.Reference, base, bits=64), 8, "Iend_LE"
            ),
            Assignment(m.next_atom(), slot, const(7)),
            Assignment(m.next_atom(), key, load(0x6000)),
        ]
        addr = binop(
            BinaryOpKind.Add,
            binop(
                BinaryOpKind.Sub,
                binop(BinaryOpKind.Sub, binop(BinaryOpKind.Add, load(0x5000), load(0x6000)), const(0x40)),
                key,
            ),
            const(0x60),
        )
        ret = Return(m.next_atom(), [Load(m.next_atom(), addr, 8, "Iend_LE")])
        block = Block(0x1000, 0x10, statements=[*stmts, ret], idx=0)
        # the address is `&base + 0x20 = s-0x28`, so the slot at s-0x18 is not read
        assert frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}) == set()
        # A store to the key between its loads may change the key. The address is then unknown and reads the whole
        # frame.
        clobber = Store(m.next_atom(), const(0x6000), const(1), 8, "Iend_LE")
        block = Block(0x1000, 0x10, statements=[*stmts, clobber, ret], idx=0)
        assert frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}, unknown_reads=True) == {10}

    def test_callee_reads_the_object_up_to_the_next_address_taken_slot(self):
        m = ailment.Manager()

        def stack(varid, off):
            return VirtualVariable(m.next_atom(), varid, 64, VirtualVariableCategory.STACK, oident=off)

        def const(value):
            return Const(m.next_atom(), value, 64)

        # The object a is at s-0x40, and its field at s-0x38 is written on its own. The address of b at s-0x30 is
        # taken.
        a, field, b = stack(10, -0x40), stack(11, -0x38), stack(12, -0x30)
        reg = VirtualVariable(m.next_atom(), 20, 64, VirtualVariableCategory.REGISTER, oident=16)
        call = Call(m.next_atom(), const(0x2000), args=[UnaryOp(m.next_atom(), UnaryOpKind.Reference, a, bits=64)])
        block = Block(
            0x1000,
            0x10,
            statements=[
                Assignment(m.next_atom(), a, const(1)),
                Assignment(m.next_atom(), field, const(2)),
                Assignment(m.next_atom(), b, const(3)),
                Assignment(m.next_atom(), reg, UnaryOp(m.next_atom(), UnaryOpKind.Reference, b, bits=64)),
                SideEffectStatement(m.next_atom(), call),
                Return(m.next_atom(), []),
            ],
            idx=0,
        )
        assert frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}) == {10, 11}
        # the same, but the address of b is taken as a StackBaseOffset and not as a Reference
        block.statements[3] = Assignment(m.next_atom(), reg, StackBaseOffset(m.next_atom(), 64, -0x30))
        assert frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}) == {10, 11}

    @staticmethod
    def _indexed_read(index_of):
        """
        The slots at s-0x48 to s-0x28 are vvars 10 to 14 and each slot is assigned. The slot at s-0x48 is the base.
        The function under test returns `*(&base + index_of(x))` for `x = [0x6000]`.
        """
        m = ailment.Manager()

        def const(value, bits=64):
            return Const(m.next_atom(), value, bits)

        def binop(op, a, b):
            return BinaryOp(m.next_atom(), op, [a, b], bits=64)

        slots = [
            VirtualVariable(m.next_atom(), 10 + i, 64, VirtualVariableCategory.STACK, oident=-0x48 + 8 * i)
            for i in range(5)
        ]
        x = VirtualVariable(m.next_atom(), 20, 64, VirtualVariableCategory.REGISTER, oident=16)
        idx = VirtualVariable(m.next_atom(), 21, 64, VirtualVariableCategory.REGISTER, oident=24)
        base = UnaryOp(m.next_atom(), UnaryOpKind.Reference, slots[0], bits=64)
        stmts = [Assignment(m.next_atom(), slot, const(i)) for i, slot in enumerate(slots)]
        stmts.append(Assignment(m.next_atom(), x, Load(m.next_atom(), const(0x6000), 8, "Iend_LE")))
        stmts.append(Assignment(m.next_atom(), idx, index_of(x, const, binop)))
        stmts.append(Return(m.next_atom(), [Load(m.next_atom(), binop(BinaryOpKind.Add, base, idx), 8, "Iend_LE")]))
        block = Block(0x1000, 0x10, statements=stmts, idx=0)
        return frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []})

    def test_index_of_known_bits_reads_its_slot(self):
        # `((x & 7) | 0x40) >> 3` is 8
        assert self._indexed_read(
            lambda x, const, binop: binop(
                BinaryOpKind.Shr, binop(BinaryOpKind.Or, binop(BinaryOpKind.And, x, const(7)), const(0x40)), const(3, 8)
            )
        ) == {11}
        # we ignore an index that nothing bounds
        assert self._indexed_read(lambda x, const, binop: x) == set()

    def test_index_range_reads_every_slot_it_covers(self):
        # `(x & 3) * 8` is one of 0, 8, 16, 24
        assert self._indexed_read(
            lambda x, const, binop: binop(BinaryOpKind.Mul, binop(BinaryOpKind.And, x, const(3)), const(8))
        ) == {
            10,
            11,
            12,
            13,
        }
        # `x % 3 * 8` is 0, 8 or 16, which is a range that known bits miss
        assert self._indexed_read(
            lambda x, const, binop: binop(BinaryOpKind.Mul, binop(BinaryOpKind.Mod, x, const(3)), const(8))
        ) == {
            10,
            11,
            12,
        }

    @staticmethod
    def _stack_indexed_read(between=(), unknown_reads=False, regs=(48,), mask_at_load=False):
        """
        The slots at s-0x48 to s-0x28 are vvars 10 to 14 and each slot is assigned.
        The index is `i{s-0x60} = ((x & 7) | 0x40) >> 3`, which is 8.
        After `<between>`, the function under test returns `*(&s-0x48 + i)`.
        With `mask_at_load`, the index is `i = (x & 7) | 0x40` and the load reads `*(&s-0x48 + (i & x))`, which is up
        to 0x47 bytes above the base when i is known.
        """
        m = ailment.Manager()

        def const(value, bits=64):
            return Const(m.next_atom(), value, bits)

        def binop(op, a, b):
            return BinaryOp(m.next_atom(), op, [a, b], bits=64)

        def index():
            return VirtualVariable(m.next_atom(), 21, 64, VirtualVariableCategory.STACK, oident=-0x60)

        slots = [
            VirtualVariable(m.next_atom(), 10 + i, 64, VirtualVariableCategory.STACK, oident=-0x48 + 8 * i)
            for i in range(5)
        ]
        x = VirtualVariable(m.next_atom(), 20, 64, VirtualVariableCategory.REGISTER, oident=16)
        stmts = [Assignment(m.next_atom(), slot, const(i)) for i, slot in enumerate(slots)]
        stmts.append(Assignment(m.next_atom(), x, Load(m.next_atom(), const(0x6000), 8, "Iend_LE")))
        unshifted = binop(BinaryOpKind.Or, binop(BinaryOpKind.And, x, const(7)), const(0x40))
        shifted = binop(BinaryOpKind.Shr, unshifted, const(3))
        stmts.append(Assignment(m.next_atom(), index(), unshifted if mask_at_load else shifted))
        stmts += [stmt(m, const) for stmt in between]
        base = UnaryOp(m.next_atom(), UnaryOpKind.Reference, slots[0], bits=64)
        offset = binop(BinaryOpKind.And, index(), x) if mask_at_load else index()
        stmts.append(Return(m.next_atom(), [Load(m.next_atom(), binop(BinaryOpKind.Add, base, offset), 8, "Iend_LE")]))
        block = Block(0x1000, 0x10, statements=stmts, idx=0)
        return frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}, unknown_reads=unknown_reads, regs=regs)

    def test_index_in_a_stack_variable_reads_its_slot(self):
        for mask_at_load, read in ((False, {11}), (True, {10, 11, 12, 13, 14})):
            assert self._stack_indexed_read(mask_at_load=mask_at_load) == read
            # we know nothing about a stack variable without the frame registers
            assert self._stack_indexed_read(regs=None, mask_at_load=mask_at_load) == set()
            assert self._stack_indexed_read(regs=None, unknown_reads=True, mask_at_load=mask_at_load) == {
                10,
                11,
                12,
                13,
                14,
                21,
            }

    @staticmethod
    def _svar(m, varid, off, bits=64):
        return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.STACK, oident=off)

    def test_index_slot_rewritten_holds_one_of_its_values(self):
        # after `i{s-0x60} = 8; i'{s-0x60} = 0`, the read still names i, so the slot holds 8 or 0
        rewrite = lambda m, const: Assignment(m.next_atom(), self._svar(m, 22, -0x60), const(0))
        assert self._stack_indexed_read((rewrite,)) == {10, 11}
        assert self._stack_indexed_read((rewrite,), unknown_reads=True) == {10, 11}
        assert self._stack_indexed_read((rewrite,), mask_at_load=True) == {10, 11, 12, 13, 14}

    def test_index_slot_written_by_a_call_or_in_part_is_unknown(self):
        def call(m, const):
            ref = UnaryOp(m.next_atom(), UnaryOpKind.Reference, self._svar(m, 21, -0x60), bits=64)
            return SideEffectStatement(m.next_atom(), Call(m.next_atom(), "f", args=[ref]))

        def byte(m, const):
            return Assignment(m.next_atom(), self._svar(m, 23, -0x5F, 8), const(1, 8))

        # the callee reads the slot of the index
        for rewrite, read, others in ((call, {21}, {21}), (byte, set(), {21, 23})):
            for mask_at_load in (False, True):
                assert self._stack_indexed_read((rewrite,), mask_at_load=mask_at_load) == read
                everything = self._stack_indexed_read((rewrite,), unknown_reads=True, mask_at_load=mask_at_load)
                assert everything == {10, 11, 12, 13, 14} | others

    def test_index_slot_after_its_address_escapes(self):
        def escape(m, const):
            ref = UnaryOp(m.next_atom(), UnaryOpKind.Reference, self._svar(m, 21, -0x60), bits=64)
            return Store(m.next_atom(), const(0x5000), ref, 8, "Iend_LE")

        def through(addr):
            def store(m, const):
                return Store(m.next_atom(), addr(m, const), const(0), 8, "Iend_LE")

            return store

        x = through(lambda m, const: VirtualVariable(m.next_atom(), 20, 64, VirtualVariableCategory.REGISTER, 16))
        escaped = through(lambda m, const: Load(m.next_atom(), const(0x5000), 8, "Iend_LE"))
        # A store through x, which holds no frame address, leaves the slot alone. A store through the escaped address
        # may write anything to the slot.
        assert self._stack_indexed_read((escape, x)) == {11}
        assert self._stack_indexed_read((escape, escaped)) == set()

        def frame_pointer(m, const):
            # with `r = &s-0x30`, `*(r + 8) = 0` writes s-0x28 and not i
            r = VirtualVariable(m.next_atom(), 24, 64, VirtualVariableCategory.REGISTER, 32)
            return Assignment(
                m.next_atom(), r, UnaryOp(m.next_atom(), UnaryOpKind.Reference, self._svar(m, 13, -0x30), bits=64)
            )

        def through_r(m, const):
            r = VirtualVariable(m.next_atom(), 24, 64, VirtualVariableCategory.REGISTER, 32)
            return Store(
                m.next_atom(), BinaryOp(m.next_atom(), BinaryOpKind.Add, [r, const(8)], bits=64), const(0), 8, "Iend_LE"
            )

        assert self._stack_indexed_read((escape, frame_pointer, through_r)) == {11}

    def _pointer_slot_read(self, between=(), join=False):
        """
        The slots at s-0x48 to s-0x28 are vvars 10 to 14 and each slot is assigned.
        The function under test runs `p{s-0x70} = &s-0x48 + 8; <between>; return *p`.
        With `join`, p is defined on one arm of a branch only, and the other arm defines nothing.
        """
        m = ailment.Manager()

        def const(value, bits=64):
            return Const(m.next_atom(), value, bits)

        slots = [self._svar(m, 10 + i, -0x48 + 8 * i) for i in range(5)]
        ref = UnaryOp(m.next_atom(), UnaryOpKind.Reference, slots[0], bits=64)
        head = [Assignment(m.next_atom(), slot, const(i)) for i, slot in enumerate(slots)]
        define = Assignment(
            m.next_atom(), self._svar(m, 30, -0x70), BinaryOp(m.next_atom(), BinaryOpKind.Add, [ref, const(8)], bits=64)
        )
        tail = [stmt(m, const, slots) for stmt in between]
        ret = Return(m.next_atom(), [Load(m.next_atom(), self._svar(m, 30, -0x70), 8, "Iend_LE")])
        if not join:
            block = Block(0x1000, 0x10, statements=[*head, define, *tail, ret], idx=0)
            return frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}, regs=(48,))
        blocks = {
            (0x1000, 0): Block(0x1000, 0x10, statements=head, idx=0),
            (0x1010, 0): Block(0x1010, 0x10, statements=[define], idx=0),
            (0x1020, 0): Block(0x1020, 0x10, statements=[], idx=0),
            (0x1030, 0): Block(0x1030, 0x10, statements=[*tail, ret], idx=0),
        }
        succs = {(0x1000, 0): [(0x1010, 0), (0x1020, 0)], (0x1010, 0): [(0x1030, 0)], (0x1020, 0): [(0x1030, 0)]}
        succs[(0x1030, 0)] = []
        return frame_read_vvars(blocks, succs, regs=(48,))

    def test_pointer_slot_rewritten_with_another_frame_address(self):
        assert self._pointer_slot_read() == {11}

        def other(m, const, slots):
            ref = UnaryOp(m.next_atom(), UnaryOpKind.Reference, slots[0], bits=64)
            addr = BinaryOp(m.next_atom(), BinaryOpKind.Add, [ref, const(0x18)], bits=64)
            return Assignment(m.next_atom(), self._svar(m, 31, -0x70), addr)

        def integer(m, const, slots):
            return Assignment(m.next_atom(), self._svar(m, 31, -0x70), const(0x6000))

        # The slot holds &s-0x40 or &s-0x30. An integer written to the slot reads no frame slot.
        assert self._pointer_slot_read((other,)) == {11, 13}
        assert self._pointer_slot_read((integer,)) == {11}

    def test_pointer_slot_after_a_call_or_a_join_is_unknown(self):
        def call(m, const, slots):
            ref = UnaryOp(m.next_atom(), UnaryOpKind.Reference, self._svar(m, 30, -0x70), bits=64)
            return SideEffectStatement(m.next_atom(), Call(m.next_atom(), "f", args=[ref]))

        # The callee reads p. Through p, we only know the address of the definition. The value that the call may have
        # stored in p is an address at an unknown offset, which we ignore by default.
        assert self._pointer_slot_read((call,)) == {11, 30}
        # The definition of p is not on every path to the read. The address of the definition still counts, and the
        # value of the other arm is unknown.
        assert self._pointer_slot_read(join=True) == {11}


class TestStoreDefinedPointerSlot(unittest.TestCase):
    """A slot version defined by a store that may write the slot holds the old value of the slot or the stored value."""

    @staticmethod
    def _read_through(data_kind: str) -> set[int]:
        # s-0x48 .. s-0x28 (10..14) assigned; p{s-0x70} (30) = &s-0x48 + 8; store at &s-0x100 + r of <data>, which
        # defines p' (32) and ends p; return *p'
        m = ailment.Manager()

        def const(value):
            return Const(m.next_atom(), value, 64)

        def svar(varid, off, bits=64):
            return VirtualVariable(m.next_atom(), varid, bits, VirtualVariableCategory.STACK, oident=off)

        def reg(varid, off):
            return VirtualVariable(m.next_atom(), varid, 64, VirtualVariableCategory.REGISTER, oident=off)

        slots = [svar(10 + i, -0x48 + 8 * i) for i in range(5)]

        def ref(delta):
            base = UnaryOp(m.next_atom(), UnaryOpKind.Reference, slots[0], bits=64)
            return BinaryOp(m.next_atom(), BinaryOpKind.Add, [base, delta], bits=64)

        head = [Assignment(m.next_atom(), slot, const(i)) for i, slot in enumerate(slots)]
        define = Assignment(m.next_atom(), svar(30, -0x70), ref(const(8)))
        data = {
            "integer": lambda: const(0x6000),
            "register": lambda: reg(40, 72),
            "frame address": lambda: ref(const(0x18)),
            "unknown frame address": lambda: Load(m.next_atom(), ref(reg(42, 88)), 8, "Iend_LE"),
        }[data_kind]()
        base = UnaryOp(m.next_atom(), UnaryOpKind.Reference, svar(50, -0x100, 8), bits=64)
        addr = BinaryOp(m.next_atom(), BinaryOpKind.Add, [base, reg(41, 80)], bits=64)
        store = Store(
            m.next_atom(), addr, data, 8, "Iend_LE", clobber_stack_defs=[32, -0x70, 64], clobber_stack_reads=[30]
        )
        ret = Return(m.next_atom(), [Load(m.next_atom(), svar(32, -0x70), 8, "Iend_LE")])
        block = Block(0x1000, 0x10, statements=[*head, define, store, ret], idx=0)
        return frame_read_vvars({(0x1000, 0): block}, {(0x1000, 0): []}, regs=(48,))

    def test_the_slot_still_holds_its_frame_address(self):
        assert self._read_through("integer") == {11}
        assert self._read_through("register") == {11}

    def test_or_the_frame_address_stored(self):
        assert self._read_through("frame address") == {11, 13}

    def test_an_unknown_stored_address_keeps_the_known_one(self):
        assert self._read_through("unknown frame address") == {11}


class TestFrameReadNotMovedPastSlotDefinition(unittest.TestCase):
    @staticmethod
    def _fold(overwritten_offset: int, bounded: bool = True, vm: bool = True) -> list:
        # s-0x28 = 1; s-0x20 = 2; t = *(&s-0x28 + (idx & 8)) (or + idx); s<overwritten_offset> = 3; *0x600000 = t + 1
        entry = 0x400000
        proj = angr.load_shellcode(b"\x90" * 0x10 + b"\xc3", arch="amd64", load_address=entry)
        proj.analyses.CFGFast(normalize=True, cross_references=False, function_starts=[entry])
        m = ailment.Manager()

        def svar(varid, off):
            return VirtualVariable(m.next_atom(), varid, 64, VirtualVariableCategory.STACK, oident=off)

        def const(value):
            return Const(m.next_atom(), value, 64)

        slot = svar(10, -0x28)
        idx = VirtualVariable(m.next_atom(), 3, 64, VirtualVariableCategory.REGISTER, oident=72)
        tmp = VirtualVariable(m.next_atom(), 12, 64, VirtualVariableCategory.REGISTER, oident=16)
        sel = BinaryOp(m.next_atom(), BinaryOpKind.And, [idx, const(8)], False, bits=64) if bounded else idx
        addr = BinaryOp(
            m.next_atom(),
            BinaryOpKind.Add,
            [UnaryOp(m.next_atom(), UnaryOpKind.Reference, slot, bits=64), sel],
            False,
            bits=64,
        )
        overwritten = svar(13, overwritten_offset)
        data = BinaryOp(m.next_atom(), BinaryOpKind.Add, [tmp, const(1)], False, bits=64)
        stmts = [
            Assignment(m.next_atom(), slot, const(1), ins_addr=entry),
            Assignment(m.next_atom(), svar(11, -0x20), const(2), ins_addr=entry + 1),
            Assignment(m.next_atom(), tmp, Load(m.next_atom(), addr, 8, "Iend_LE"), ins_addr=entry + 2),
            Assignment(m.next_atom(), overwritten, const(3), ins_addr=entry + 3),
            Store(m.next_atom(), const(0x600000), data, 8, "Iend_LE", ins_addr=entry + 4),
            Return(m.next_atom(), [overwritten], ins_addr=entry + 0x10),
        ]
        graph = networkx.DiGraph()
        graph.add_node(Block(entry, 0x11, idx=0, statements=stmts))
        simp = proj.analyses.AILSimplifier(
            proj.kb.functions[entry],
            func_graph=graph,
            ail_manager=m,
            remove_dead_memdefs=True,
            simplification_options=vm_simplification_options() if vm else None,
        )
        return next(iter(simp.func_graph)).statements

    def test_a_load_through_a_frame_address_stays_before_a_slot_it_may_read_is_rewritten(self):
        stmts = self._fold(-0x28)
        store = next(s for s in stmts if isinstance(s, Store))
        assert "Load" not in str(store.data), stmts

    def test_a_load_at_an_unknown_frame_offset_stays_before_any_slot_is_rewritten(self):
        stmts = self._fold(-0x60, bounded=False)
        store = next(s for s in stmts if isinstance(s, Store))
        assert "Load" not in str(store.data), stmts

    def test_a_load_through_a_frame_address_folds_past_a_slot_it_does_not_read(self):
        stmts = self._fold(-0x60)
        store = next(s for s in stmts if isinstance(s, Store))
        assert "Load" in str(store.data), stmts

    def test_outside_a_devirtualized_vm_the_load_still_folds(self):
        # the check only applies to VM code, so the load still folds in C code
        stmts = self._fold(-0x28, vm=False)
        store = next(s for s in stmts if isinstance(s, Store))
        assert "Load" in str(store.data), stmts

    @staticmethod
    def _defines(stmts, varid: int) -> bool:
        return any(isinstance(s, Assignment) and getattr(s.dst, "varid", None) == varid for s in stmts)

    def test_a_dead_slot_that_a_frame_address_may_read_stays(self):
        # nothing uses the version of s-0x20, and the load may read s-0x20
        assert self._defines(self._fold(-0x60), 11)

    def test_outside_a_devirtualized_vm_the_dead_slot_is_removed(self):
        assert not self._defines(self._fold(-0x60, vm=False), 11)


class TestFrameReadCaches(unittest.TestCase):
    @staticmethod
    def _block(guarded: bool):
        # both blocks use the same atoms, and the hash of a store does not cover its guard
        m = ailment.Manager()
        slot = VirtualVariable(m.next_atom(), 10, 64, VirtualVariableCategory.STACK, oident=-0x28)
        define = Assignment(m.next_atom(), slot, Const(m.next_atom(), 7, 64), ins_addr=0x1000)
        store_idx, addr, data = m.next_atom(), Const(m.next_atom(), 0x5000, 64), Const(m.next_atom(), 1, 64)
        read = Load(m.next_atom(), StackBaseOffset(m.next_atom(), 64, -0x28), 8, "Iend_LE")
        guard = (
            BinaryOp(m.next_atom(), BinaryOpKind.CmpNE, [read, Const(m.next_atom(), 0, 64)], bits=1)
            if guarded
            else None
        )
        store = Store(store_idx, addr, data, 8, "Iend_LE", guard=guard, ins_addr=0x1004)
        return Block(0x1000, 0x10, statements=[define, store], idx=0)

    def test_statements_with_the_same_hash_get_their_own_summaries(self):
        plain, guarded = self._block(False).statements[1], self._block(True).statements[1]
        assert hash(plain) == hash(guarded)
        assert not frame_may_reads._summary(plain)[2]
        assert frame_may_reads._summary(guarded)[2]
        assert not frame_may_reads._summary(plain)[2]

    def test_statements_with_the_same_cache_key_get_their_own_summaries(self):
        plain, guarded = self._block(False).statements[1], self._block(True).statements[1]
        with mock.patch.object(frame_may_reads, "id", lambda _: 0, create=True):
            assert not frame_may_reads._summary(plain)[2]
            assert frame_may_reads._summary(guarded)[2]
            assert not frame_may_reads._summary(plain)[2]

    def test_a_repeated_statement_reuses_its_summary(self):
        stmt = self._block(True).statements[1]
        summary = frame_may_reads._summary(stmt)
        with mock.patch.object(frame_may_reads, "_Summary", side_effect=AssertionError):
            assert frame_may_reads._summary(stmt) is summary

    def test_blocks_with_the_same_hashes_get_their_own_frame_reads(self):
        succs = {(0x1000, 0): []}
        assert frame_read_vvars_for({(0x1000, 0): self._block(False)}, succs) == set()
        assert frame_read_vvars_for({(0x1000, 0): self._block(True)}, succs) == {10}
        assert frame_read_vvars_for({(0x1000, 0): self._block(False)}, succs) == set()

    def test_repeated_blocks_reuse_the_frame_reads(self):
        blocks, succs = {(0x1000, 0): self._block(True)}, {(0x1000, 0): []}
        assert frame_read_vvars_for(blocks, succs) == {10}
        with mock.patch.object(frame_may_reads, "frame_read_vvars", side_effect=AssertionError):
            assert frame_read_vvars_for(blocks, succs) == {10}


if __name__ == "__main__":
    unittest.main()
