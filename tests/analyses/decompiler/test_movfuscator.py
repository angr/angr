"""Independent checks for the table-driven MOV interpreter and decision simplifier."""

from __future__ import annotations

import operator
import struct
from types import SimpleNamespace
from unittest.mock import Mock

import archinfo
import pytest
from cle import ELF, Clemory

from angr.analyses.decompiler.movfuscator.conditions import _conjunction, decision
from angr.analyses.decompiler.movfuscator.libc import Event, external_call
from angr.analyses.decompiler.movfuscator.lifter import (
    Branch,
    Instruction,
    Lifter,
    Operand,
    State,
    _jump_test,
    lift_entry,
)
from angr.analyses.decompiler.movfuscator.memory import Memory
from angr.analyses.decompiler.movfuscator.tables import Tables, Unsupported
from angr.analyses.decompiler.movfuscator.values import (
    MASK,
    Expr,
    binary,
    combine,
    invert,
    is_op,
    lookup,
    part,
    read_guard,
)


def _u32(value):
    return struct.pack("<I", value)


def _matrix(image, address, rows, op, spacing=259, width=4, endness="Iend_LE"):
    # The row order and padding are deliberately different from the example.
    ptrs = [rows + spacing * (255 - i) for i in range(256)]
    order = "little" if endness == "Iend_LE" else "big"
    image.add_backer(address, b"".join(p.to_bytes(width, order) for p in ptrs))
    image.add_backer(
        rows, b"".join(bytes(op(i, j) for j in range(256)).ljust(spacing, b"X") for i in reversed(range(256)))
    )
    return ptrs


@pytest.mark.parametrize(
    ("name", "op"),
    [("^", operator.xor), ("&", operator.and_), ("|", operator.or_), ("==", operator.eq), ("!=", operator.ne)],
)
def test_rows_are_followed_and_fully_verified(name, op):
    image = Clemory(archinfo.ArchX86())
    address = 0x372010
    ptrs = _matrix(image, address, 0x320140, op)
    tables = Tables(image)
    tables.classify(address, 4)
    tables.seal()
    assert tables.operations[address, 4] == name
    tables.check_store(ptrs[160] + 256, 1)
    with pytest.raises(Unsupported, match="aliases"):
        tables.check_store(ptrs[160] - 1, 2)
    with pytest.raises(Unsupported, match="aliases"):
        tables.check_store(address, 4)
    image.store(ptrs[255] + 254, b"\x92")
    invalid = Tables(image)
    invalid.classify(address, 4)
    assert invalid.operations[address, 4] is None


@pytest.mark.parametrize(
    ("op", "width", "data", "index", "expected"),
    [
        ("signed", 4, struct.pack("<256i", *range(128), *range(-128, 0)), 255, MASK),
        ("sign", 4, struct.pack("<256I", *([0] * 128 + [1] * 128)), 128, 1),
        ("invert", 2, struct.pack("<65536H", *range(65535, -1, -1)), 0xFF00, 255),
        ("not", 4, struct.pack("<II", 1, 0), 1, 0),
        ("not", 1, b"\x01\x00", 0, 1),
        ("nonzero", 1, b"\0" + b"\x01" * 256, 255, 1),
    ],
    ids=["sign-extend", "sign-bit", "complement", "word-not", "byte-not", "nonzero"],
)
def test_unary_tables_protect_their_exact_extent(op, width, data, index, expected):
    addr = 0x10000
    image = Clemory(archinfo.ArchX86())
    image.add_backer(addr, data)
    tables = Tables(image)
    tables.classify(addr, width)
    tables.classify(addr, width)
    tables.seal()
    assert tables.operations[addr, width] == op
    state = State(Memory(image, tables, ()))
    state.regs["eax"] = index
    operand = (
        Operand(width, base="eax", disp=addr) if width == 1 else Operand(width, index="eax", scale=width, disp=addr)
    )
    assert state.read(operand) == expected
    with pytest.raises(Unsupported, match="aliases"):
        tables.check_store(addr + len(data) - 1, 1)
    tables.check_store(addr + len(data), 1)


def test_overlapping_addition_table_and_last_carry_entry():
    image = Clemory(archinfo.ArchX86())
    rows, address = 0x10000, 0x150000
    count = 1 << 17
    image.add_backer(rows, struct.pack(f"<{count}I", *range(count)))
    image.add_backer(address, struct.pack(f"<{count}I", *range(rows, rows + count * 4, 4)))
    tables = Tables(image)
    tables.classify(address, 4)
    assert tables.operations[address, 4] == "sum"
    assert lookup("sum", 0x1FFFE, 1) == 0x1FFFF
    with pytest.raises(Unsupported):
        lookup("sum", 0x1FFFF, 1)
    image.store(rows + 4 * (count - 1), b"\x00")
    invalid = Tables(image)
    invalid.classify(address, 4)
    assert invalid.operations[address, 4] is None


@pytest.mark.parametrize("subtract", [True, False])
def test_half_words_require_matching_carry(subtract):
    x, y = Expr("length", "a"), Expr("length", "b")

    def lane(offset, carry):
        b = part(y, offset, 2)
        if subtract:
            b = lookup("invert", b)
        return lookup("sum", lookup("sum", part(x, offset, 2), b), carry)

    low = lane(0, int(subtract))
    high = lane(2, part(low, 2, 2))
    result = binary("-" if subtract else "+", x, y)
    assert combine([part(low, 0, 2), part(high, 0, 2)]) == result
    # A four-byte nonzero reduction must use the same verified carry.
    accumulator = 0
    for word in (low, high):
        for offset in (0, 1):
            accumulator = lookup("nonzero", accumulator, part(word, offset, 1))
    assert accumulator == binary("!=", result, 0)
    with pytest.raises(Unsupported, match="carry"):
        combine([part(low, 0, 2), part(lane(2, 0), 0, 2)])


def _byte(i, name="line"):
    return Expr("byte", name, i)


def _eq(expr):
    return Expr("==", expr, 0)


def test_word_slices_and_signed_independent_byte_domains():
    a, b = Expr("length", "a"), Expr("length", "b")
    lanes = [lookup("^", part(a, i, 1), part(b, i, 1)) for i in range(4)]
    assert combine(lanes) == binary("^", a, b)
    with pytest.raises(Unsupported):
        combine(lanes[::-1])

    # Swapped order, a repeated index, signed promotion, and 32-bit wraparound.
    x = binary("+", lookup("signed", _byte(3)), 1)
    y = binary("^", binary("+", _byte(2), MASK), 64)
    test = _eq(binary("|", binary("|", x, y), binary("&", _byte(2), 2)))
    assert _conjunction([test]) == [Expr("bytes", _byte(2), b"A\xff")]
    assert is_op(_conjunction([_eq(binary("&", _byte(0), 1))])[0], "==")
    assert is_op(_conjunction([_eq(binary("^", _byte(0), _byte(1)))])[0], "==")
    assert len(_conjunction([_eq(binary("|", _byte(0), _byte(3)))])) == 2
    assert len(_conjunction([_eq(binary("|", _byte(0), _byte(1, "other")))])) == 2
    assert _conjunction([_eq(binary("|", _byte(0), binary("^", _byte(0), 1)))]) == [0]
    assert _conjunction([_eq(binary("&", _byte(0), 0xFE))]) == [Expr("in", _byte(0), b"\0\1")]
    assert _conjunction([_eq(binary("&", _byte(0), 0x80))]) == [Expr("range", _byte(0), (0, 127))]
    assert _conjunction([Expr("==", _byte(1), 66), Expr("==", _byte(0), 65)]) == [Expr("bytes", _byte(0), b"AB")]


def test_exact_comparison_needs_matching_length_and_same_failure_path():
    ok, bad = (Event(1, "exit", 0),), (Event(2, "exit", 1),)
    comparison = _eq(binary("^", _byte(0), 65))
    for name, length, expected in (("line", 1, "exact"), ("line", 2, "bytes"), ("other", 1, "bytes")):
        inner = Branch(3, Expr("==", Expr("length", name), length), ok, bad)
        tests, yes, no, suffix, _ = decision(Branch(4, comparison, (inner,), bad))
        assert any(is_op(t, expected) for t in tests)
        assert (yes, no, suffix) == (ok, bad, ())
    inner = Branch(3, Expr("==", Expr("length", "line"), 1), ok, (Event(5, "exit", 2),))
    assert decision(Branch(4, comparison, (inner,), bad))[1] == (inner,)


def test_zero_reduction_requires_all_four_lanes():
    word = Expr("length", "line")
    accumulator = 0
    for i in range(4):
        accumulator = lookup("nonzero", part(word, i, 1), accumulator)
    assert accumulator == Expr("!=", word, 0)
    with pytest.raises(Unsupported, match="accumulator"):
        lookup("nonzero", _byte(0), 1)


def test_selector_simplifies_over_the_complete_byte_domain():
    byte = _byte(0)
    test = Expr("choice", lookup("sign", byte), (binary("==", byte, 65), binary("==", byte, 193)))
    assert _conjunction([test]) == [Expr("in", byte, b"A\xc1")]


class R_386_COPY:
    """Stand in for the loader's copy relocation of the stdin symbol."""

    def __init__(self, addr):
        self.rebased_addr = addr
        self.symbol = SimpleNamespace(name="stdin")


def _fixture(base, expected):
    """An independently assembled, non-signal program with one direct branch.

    fgets into an image buffer, compare its second byte via a matrix of row
    pointers, then choose between two different exit codes. No address or
    register from the corpus is used to identify the operation.
    """
    arch = archinfo.ArchX86()
    image = Clemory(arch)
    obj = Mock(spec=ELF, _init_func=None, _init_arr=[], _fini_arr=[])
    data, matrix, rows = base + 0x5000, base + 0x9000, base + 0xB000
    stack, buf, stdin = data + 0x100, data + 0x200, data + 0x20
    ptrs = _matrix(image, matrix, rows, operator.eq, spacing=263)
    image.add_backer(data, bytes(4096))
    image.store(stdin, _u32(0x4000))
    fgets, exit_ = base + 0x900, base + 0xA00
    code = bytearray()

    def call(target):
        code.extend(b"\xe8" + _u32(target - (base + len(code) + 5)))

    code.extend(b"\xbc" + _u32(stack))  # mov esp, stack
    code.extend(b"\xc7\x04\x24" + _u32(buf))
    code.extend(b"\xc7\x44\x24\x04" + _u32(9))
    code.extend(b"\xa1" + _u32(stdin))
    code.extend(b"\x89\x44\x24\x08")
    call(fgets)
    code.extend(b"\xbb" + _u32(0))  # mov ebx, 0
    code.extend(b"\x8a\x1d" + _u32(buf + 1))  # mov bl, [buf+1]
    code.extend(b"\x8b\x34\x9d" + _u32(matrix))  # mov esi, [ebx*4 + rows]
    code.extend(b"\xbf" + _u32(expected))
    code.extend(b"\x8a\x1c\x3e")  # mov bl, [esi + edi]
    code.extend(b"\x80\xfb\x01")  # cmp bl, 1
    branch = base + len(code)
    code.extend(b"\x74\x0c")  # je second exit
    for status in (7, 3):
        code.extend(b"\xc7\x04\x24" + _u32(status))
        call(exit_)
    image.add_backer(base, bytes(code))
    text = SimpleNamespace(is_executable=True, is_writable=False, max_addr=base + len(code) - 1)
    obj.sections = [
        text,
        SimpleNamespace(name=".data", min_addr=data, max_addr=data + 4095, is_writable=True, is_executable=False),
    ]
    obj.sections_map = {}
    obj.find_section_containing.return_value = text
    obj.contains_addr.side_effect = lambda a: base <= a < rows + 256 * 263
    obj.plt = {"fgets": fgets, "exit": exit_}
    obj.reverse_plt = {addr: name for name, addr in obj.plt.items()}
    obj.get_symbol.return_value = SimpleNamespace(rebased_addr=stdin)
    obj.relocs = [R_386_COPY(stdin)]
    obj.initializers = []
    obj.finalizers = []
    obj.imports = obj.plt
    project = SimpleNamespace(
        arch=arch, loader=SimpleNamespace(main_object=obj, memory=image), entry=base, is_hooked=lambda _: False
    )
    return project, branch, ptrs


class Calls:
    """Model an i386 caller using the same stack and image as the MOV interpreter."""

    def __init__(self):
        project, _, _ = _fixture(0x340000, 65)
        lifter = Lifter(project)
        self.obj = lifter.obj
        self.state = State(Memory(lifter.image, lifter.tables, lifter.writable))
        self.sp = project.entry + 0x5100
        self.buf = self.sp + 0x100
        self.state.regs["esp"] = self.sp
        self.state.stack_top = self.buf + 0x100
        self.events = []
        self.image = lifter.image
        self.literal = self.sp + 0x300

    def __call__(self, name, *args):
        for i, arg in enumerate(args):
            if isinstance(arg, bytes):
                self.image.store(self.literal, arg + b"\0")
                arg, self.literal = self.literal, self.literal + len(arg) + 1
            self.state.mem.store(self.sp + 4 * i, 4, arg)
        external_call(self.obj, self.state, len(self.events) + 1, name, self.events)
        return self.state.regs["eax"]


@pytest.mark.parametrize("fmt", [b"%n", b"%.4100s", b"%5000d", b"%f", b"%lld", b"%ls", b"%#d", b"%+u", b"%1234567d"])
def test_unsupported_format_does_not_publish_a_call(fmt):
    calls = Calls()
    with pytest.raises(Unsupported, match="printf"):
        calls("printf", fmt, 1)
    assert not calls.events


def test_terminated_and_partial_strings():
    calls = Calls()
    assert calls("strlen", b"hello") == 5
    assert calls("strcmp", b"same", b"same") == 0
    assert calls("printf", b"100%%") == 4
    descriptor = calls("open", b"input", 0)
    assert calls("read", descriptor, calls.buf, 8) == Expr("size", "file_data", 8)
    with pytest.raises(Unsupported, match="uninitialized"):
        calls("strlen", calls.buf)
    with pytest.raises(Unsupported, match="input capacity"):
        calls("read", 0, calls.buf, 0)
    with pytest.raises(Unsupported, match="unknown library"):
        calls("open", b"output", 1)


def test_verified_return_through_signal_trampoline():
    # pylint: disable=protected-access
    base = 0x340000
    project, resume, _ = _fixture(base, 97)
    obj = project.loader.main_object
    image = project.loader.memory
    target, handler = base + 0xB00, base + 0xC00
    slots, stack, msg = base + 0x5030, base + 0x5100, base + 0x5200
    obj.plt["puts"] = target
    obj.reverse_plt[target] = "puts"
    # mov esp, [slots]; jmp [slots+4]
    image.add_backer(handler, b"\x8b\x25" + _u32(slots) + b"\xff\x25" + _u32(slots + 4) + bytes(4))
    image.store(slots, _u32(stack) + _u32(target))
    image.store(stack, _u32(resume) + _u32(msg))
    image.store(msg, b"hi\0")
    lifter = Lifter(project)
    state = State(Memory(image, lifter.tables, lifter.writable))
    events = []
    # Register the trampoline using a separate signal-action record and stack.
    action, sp = slots + 16, stack + 32
    state.regs["esp"] = sp
    for addr, value in ((action, handler), (sp, 11), (sp + 4, action), (sp + 8, 0)):
        state.mem.store(addr, 4, value)
    external_call(obj, state, base, "sigaction", events)
    with pytest.raises(Unsupported, match="signal setup"):
        external_call(obj, state, base, "sigaction", events)
    assert not events
    # A fault dispatches puts. Its verified return slot must be consumed
    # before reaching the ordinary exit call.
    state.regs["ebx"] = 0
    lifter.code[base] = Instruction(resume, "mov", (Operand(4, reg="eax"), Operand(4, base="ebx")))
    lifter.code[resume] = Instruction(resume + 5, "call", (Operand(4, imm=obj.plt["exit"]),))
    assert lifter._path(state, base) == (Event(base, "puts", b"hi"), Event(resume, "exit", msg))
    assert state.regs["esp"] == stack + 4 and lifter.handlers == {handler}
    state.mem.store(stack, 4, resume + 1)
    with pytest.raises(Unsupported, match="return address"):
        lifter._path(state, base)
    image.store(handler, b"\x90")
    with pytest.raises(Unsupported, match="unknown fault handler"):
        lifter._path(state, base)


def test_overlay_and_packed_input_bytes_are_path_local():
    base = 0x340000
    lifter = Lifter(_fixture(base, 97)[0])
    mem = Memory(lifter.image, lifter.tables, lifter.writable)
    start = base + 0x5200
    assert mem.load(start, 4) == 0
    other = mem.copy()
    other.store(start + 1, 1, 0xFA)
    assert other.load(start, 4) == 0xFA00 and mem.load(start, 4) == 0
    mem.input_bytes(start, 4, "chunk", terminated=False)
    word = mem.load(start, 4)
    assert [part(word, i, 1) for i in range(4)] == [_byte(i, "chunk") for i in range(4)]
    assert part(part(word, 2, 2), 1, 1) == _byte(3, "chunk")
    mem.store(start + 3, 1, 0)
    assert start not in mem.inputs
    with pytest.raises(Unsupported, match="earlier data"):
        mem.input_bytes(start, 4, "next", terminated=True)
    assert other.load(start, 4) == 0xFA00


def test_high_byte_register_keeps_other_lanes():
    project, _, _ = _fixture(0x340000, 97)
    lifter = Lifter(project)
    state = State(Memory(lifter.image, lifter.tables, lifter.writable))
    insn = next(project.arch.capstone.disasm(b"\xb4\x8e", project.entry))
    high, imm = (Operand.decode(insn, op) for op in insn.operands)
    state.regs["eax"] = 0x12345678
    state.write(high, state.read(imm), project.entry)
    assert state.regs["eax"] == 0x12348E78
    assert state.read(high) == 0x8E


@pytest.mark.parametrize("size", [1, 2, 4])
def test_direct_cmp_uses_original_signedness_and_width(size):
    high = 1 << (8 * size - 1)
    operands = (0, 1, high - 1, high, high + 1, 2 * high - 1)
    for a in operands:
        for b in operands:
            x, y = (int.from_bytes(v.to_bytes(size, "little"), "little", signed=True) for v in (a, b))
            for op, expected in (
                ("je", a == b),
                ("jne", a != b),
                ("jl", x < y),
                ("jle", x <= y),
                ("jg", x > y),
                ("jge", x >= y),
                ("jb", a < b),
                ("jbe", a <= b),
                ("ja", a > b),
                ("jae", a >= b),
            ):
                assert _jump_test(op, (a, b, size)) == expected
    with pytest.raises(Unsupported, match="unknown flags"):
        _jump_test("jb", None)


def test_direct_signed_range_recovers_byte_slice():
    value = lookup("signed", _byte(2))
    tests = [_jump_test("jge", (value, 65, 4)), _jump_test("jle", (value, 90, 4))]
    assert _conjunction(tests) == [Expr("range", _byte(2), (65, 90))]


def test_call_and_jump_use_different_argument_slots():
    project, branch, _ = _fixture(0x440000, 65)
    # Change the CALL on one return path to JMP. A jump reuses the return
    # slot. The status comes from the second word on this path alone.
    project.loader.memory.store(branch + 9, b"\xe9")
    program = Lifter(project).lift()
    test = program.body[-1]
    assert test.yes[0].value == 3
    assert test.no[0].value == 9


def test_folded_high_half_retains_carry_and_lane_order():
    # Promoting a zero-extended byte folds both high halves before adding carry.
    x = _byte(0)
    low = lookup("sum", lookup("sum", x, 0xFF05), 1)
    high = lookup("sum", 0xFFFF, part(low, 2, 2))
    assert combine([part(low, 0, 2), part(high, 0, 2)]) == binary("-", x, 250)
    signed = lookup("signed", x)
    assert combine([part(signed, i, 1) for i in range(4)]) == signed


def test_positive_read_guard_excludes_error_and_eof():
    length = Expr("size", "chunk", 4)
    positive = Expr("positive", length)
    guards = {"jg": positive, "jle": Expr("not", positive)}
    # A nonzero or unsigned count can still be -1. A nonnegative count can be EOF.
    for jump in ("jg", "jle", "jne", "ja", "jge"):
        test = _jump_test(jump, (length, 0, 4))
        assert isinstance(test, Expr)
        assert read_guard(test) == guards.get(jump, test)


def test_last_byte_requires_matching_positive_count_and_unchanged_buffer():
    project, _, _ = _fixture(0x340000, 97)
    lifter = Lifter(project)
    memory = Memory(lifter.image, lifter.tables, lifter.writable)
    address = project.entry + 0x5200
    memory.input_bytes(address, 4, "chunk", terminated=False)
    length = Expr("size", "chunk", 4)
    last = binary("+", length, address - 1)
    with pytest.raises(Unsupported):
        memory.load(last, 1)
    memory.facts[Expr("positive", length)] = 1
    assert memory.load(last, 1) == Expr("last_byte", "chunk", length)
    with pytest.raises(Unsupported):
        memory.load(last, 2)
    with pytest.raises(Unsupported):
        memory.load(binary("+", length, address), 1)
    memory.store(address, 1, 0)
    with pytest.raises(Unsupported):
        memory.load(last, 1)


def test_nested_selector_and_invalid_base():
    project, _, _ = _fixture(0x340000, 97)
    lifter = Lifter(project)
    memory = Memory(lifter.image, lifter.tables, lifter.writable)
    address = project.entry + 0x5200
    for i in range(4):
        memory.store(address + i, 1, i + 2)
    row, column = Expr("==", _byte(0), 1), Expr("==", _byte(1), 1)
    choice = memory.choice(row, address, address + 2)
    assert memory.select(choice, column, 1) == memory.choice(
        row, memory.choice(column, 2, 3), memory.choice(column, 4, 5)
    )
    with pytest.raises(Unsupported, match="selector base"):
        memory.select(Expr("unknown", 10), column, 1)
    with pytest.raises(Unsupported, match="unbounded"):
        memory.select(address, _byte(0), 1)
    assert memory.choice(row, 0, column) == Expr("bool&", row, column)
    assert memory.choice(row, column, 1) == Expr("bool|", row, column)
    assert memory.choice(row, 0, 1) == row
    assert memory.choice(row, 1, 0) == invert(row)
    assert memory.load(choice, 1) == memory.choice(row, 2, 4)
    memory.facts[row] = 1
    assert memory.load(choice, 1) == 4


def test_indirect_write_forks_before_modifying_memory():
    project, branch, _ = _fixture(0x540000, 65)
    image = project.loader.memory
    table = project.entry + 0x5300
    image.store(table, _u32(table + 8) + _u32(project.entry + 0x5100))
    # Replace the conditional jump with a write to either a scratch slot or
    # the exit argument. EBX holds the result of the matrix comparison.
    code = b"\xc7\x04\x24" + _u32(7)  # mov dword [esp], 7
    code += b"\x8b\x3c\x9d" + _u32(table)  # mov edi, [ebx*4 + table]
    code += b"\xc7\x07" + _u32(3)  # mov dword [edi], 3
    image.store(branch - 3, code + b"\x89\xc0" * 2)
    node = lift_entry(project).body[-1]
    assert isinstance(node, Branch)
    assert node.test == Expr("==", _byte(1), 65)
    assert (node.yes[0].value, node.no[0].value) == (3, 7)
    image.store(table, _u32(project.entry))
    with pytest.raises(Unsupported, match="write outside private data"):
        lift_entry(project)


def test_unmodeled_entry_effects_abort_recovery():
    project, branch, _ = _fixture(0x340000, 65)
    obj = project.loader.main_object
    obj.initializers = [project.entry + 1]
    with pytest.raises(Unsupported, match="callbacks"):
        lift_entry(project)
    obj.initializers = []
    obj.relocs = []
    with pytest.raises(Unsupported, match="unknown input stream"):
        lift_entry(project)
    obj.relocs = [R_386_COPY(project.entry + 0x5020)]
    project.is_hooked = lambda addr: addr == obj.plt["fgets"]
    with pytest.raises(Unsupported, match="unverified external call"):
        lift_entry(project)
    project.is_hooked = lambda addr: addr == project.entry
    with pytest.raises(Unsupported, match="hooked instruction"):
        lift_entry(project)
    project.is_hooked = lambda _: False
    project.loader.memory.store(branch, b"\x74\x0d")  # target inside an instruction
    with pytest.raises(Unsupported, match="unresolved MOV operation"):
        lift_entry(project)
