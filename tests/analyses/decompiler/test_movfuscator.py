"""End-to-end and independent checks for readable table-driven MOV recovery."""

from __future__ import annotations

import ast
import io
import operator
import os
import struct
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import archinfo
import pytest
from cle import ELF, Clemory
from cle.backends.elf.relocation.i386 import R_386_COPY

import angr
from angr.__main__ import main
from angr.analyses import AnalysesHub
from angr.analyses.decompiler.movfuscator.codegen import _expr, render
from angr.analyses.decompiler.movfuscator.conditions import _conjunction, decision
from angr.analyses.decompiler.movfuscator.libc import Event, external_call
from angr.analyses.decompiler.movfuscator.lifter import Branch, Lifter, Operand, State, _jump_test
from angr.analyses.decompiler.movfuscator.memory import Memory
from angr.analyses.decompiler.movfuscator.printf import parse_format
from angr.analyses.decompiler.movfuscator.tables import Tables, Unsupported
from angr.analyses.decompiler.movfuscator.values import MASK, Expr, binary, combine, is_op, lookup, part

BINARY = Path(__file__).resolve().parents[4] / "angr-examples/examples/0ctf_momo_3/momo"


def _load_generated(source, name="main"):
    """Only execute Python generated from our controlled fixtures, never a corpus binary."""
    namespace: dict[str, Any] = {"__name__": "test"}
    exec(source, namespace)  # noqa: S102  # pylint: disable=exec-used
    return namespace[name]


def _u32(value):
    return struct.pack("<I", value)


def _matrix(image, address, rows, op, spacing=259):
    # The row order and padding are deliberately different from the example.
    ptrs = [rows + spacing * (255 - i) for i in range(256)]
    image.add_backer(address, b"".join(_u32(ptr) for ptr in ptrs))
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
    assert combine([part(low, 0, 2), part(high, 0, 2)]) == binary("-" if subtract else "+", x, y)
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


def test_coupled_byte_tests_and_predicate_precedence():
    a, b = _byte(0), _byte(1)
    for xor in (binary("^", a, b), lookup("^", a, b)):
        assert _conjunction([_eq(xor)]) == [Expr("==", a, b)]
    predicate = binary("==", a, b)
    is_high = lookup("sign", a)
    source = f"def check(line): return {_expr(Expr('==', predicate, is_high))}, {_expr(lookup('^', predicate, b))}"
    check = _load_generated(source, "check")
    for x in range(256):
        for y in (x, x ^ 255):
            assert check(bytes([x, y])) == ((x == y) == (x >> 7), (x == y) ^ y)


def _stdin_copy(addr):
    return Mock(spec=R_386_COPY, rebased_addr=addr, symbol=SimpleNamespace(name="stdin"))


def _fixture(base=0x340000, expected=65):
    """An independently assembled, non-signal program with one direct branch.

    fgets into an image buffer, compare its second byte via a matrix of row
    pointers, then choose between two different exit codes. No address or
    register from the corpus is used to identify the operation.
    """
    arch = archinfo.ArchX86()
    image = Clemory(arch)
    obj = Mock(spec=ELF, _init_func=None, _init_arr=[])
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
    obj.relocs = [_stdin_copy(stdin)]
    obj.initializers = []
    obj.finalizers = []
    obj.imports = obj.plt
    project = SimpleNamespace(
        arch=arch, loader=SimpleNamespace(main_object=obj, memory=image), entry=base, is_hooked=lambda _: False
    )
    project.kb = SimpleNamespace()
    project.filename = None
    project.analyses = AnalysesHub(project)
    project.analyses.use_plugin_preset("default")
    return project, branch, ptrs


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
    state.handlers[11] = handler
    events = []
    assert not lifter._fault(state, base, events, resume)
    assert events == [Event(base, "puts", b"hi")]
    assert state.regs["esp"] == stack + 4
    state.mem.store(stack, 4, resume + 1)
    with pytest.raises(Unsupported, match="return address"):
        lifter._fault(state, base, events, resume)
    assert len(events) == 1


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


def test_bad_signal_trampoline_and_unmodeled_null_read():
    project, branch, _ = _fixture()
    lifter = Lifter(project)
    state = State(Memory(lifter.image, lifter.tables, lifter.writable))
    handler = project.entry + 0xC00
    state.handlers[11] = handler
    # The trampoline requires an indirect jump through a known pointer slot.
    lifter.image.add_backer(handler, b"\x8b\x25" + _u32(project.entry + 0x5020) + b"\xff\xe0" + bytes(8))
    with pytest.raises(Unsupported, match="trampoline"):
        lifter._fault(state, project.entry, [], branch)  # pylint: disable=protected-access
    # A null dereference in CMP is not a supported MOV transfer.
    lifter.image.store(branch - 11, b"\xbf" + _u32(0))  # mov edi, 0
    lifter.image.store(branch - 3, b"\x80\x3f\x01")  # cmp byte ptr [edi], 1
    result = project.analyses.MovfuscatorDecompiler()
    assert result.text is None and result.reason == "null read outside a MOV transfer"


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


def test_file_read_guard_and_input_bindings(tmp_path, monkeypatch):
    base = 0x340000
    project, _, _ = _fixture(base, 97)
    lifter = Lifter(project)
    mem = Memory(lifter.image, lifter.tables, lifter.writable)
    state = State(mem)
    sp, path, buf, literal = (base + n for n in (0x5100, 0x5200, 0x5300, 0x5400))
    state.regs["esp"] = sp
    state.stack_top = buf + 20
    events: list[Event | Branch] = [Event(1, "printf", "Filename: ")]

    def call(name, *args):
        for i, value in enumerate(args):
            mem.store(sp + 4 * i, 4, value)
        external_call(lifter.obj, state, 2, name, events)
        return state.regs["eax"]

    call("read", 0, path, 4)
    call("read", 0, path + 16, 1)
    fd = call("open", path, 0)
    call("read", fd, buf, 4)
    mem.store(literal, 4, int.from_bytes(b"abc\0", "little"))
    check = _eq(call("strcmp", buf, literal))
    events.append(Branch(3, check, (Event(4, "exit", 0),), (Event(5, "exit", 1),)))
    source, _, _ = render(tuple(events), 1)
    assert "with open(filename.partition(" in source
    assert "sys.stdin.buffer.read(1)" in source and "chunk_2" not in source
    recovered_main = _load_generated(source)
    monkeypatch.chdir(tmp_path)
    for contents, status in ((None, 1), (b"abc", 1), (b"abc\0", 0), (b"abcd", 1)):
        if contents is not None:
            (tmp_path / "test").write_bytes(contents)
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"test!")))
        assert recovered_main() == status


def test_format_sequences_preserve_values_and_call_sites(capsys):
    fmt = parse_format("{%d} %%\n")
    events = [Event(7, "format", fmt, (n,)) for n in (3, 1, MASK)]
    events.extend(Event(8, "format", fmt, (n,)) for n in (2, 8, 9))
    events.extend([Event(9, "printf", "\n"), Event(10, "exit", 0)])
    source, _, _ = render(tuple(events), 1)
    assert "range(3, -3, -2)" in source and "in (2, 8, 9)" in source
    recovered_main = _load_generated(source)
    assert recovered_main() == 0
    assert capsys.readouterr().out == "{3} %\n{1} %\n{-1} %\n{2} %\n{8} %\n{9} %\n\n"


def test_formatting_literal_braces_predicate_and_hex_prefix(capsys):
    parts = parse_format("{%d} %#06x %#06x %d %u\n")
    check = Expr("==", Expr("argc", 0), len(sys.argv))
    body = (Event(1, "format", parts, (check, 0, 23, MASK, MASK)), Event(2, "exit", 0))
    source, _, _ = render(body, 1)
    assert _load_generated(source)() == 0
    assert capsys.readouterr().out == "{1} 000000 0x0017 -1 4294967295\n"


def test_getchar_and_character_output_keep_eof_and_raw_bytes(monkeypatch):
    char = Expr("getc", "char")
    parts = parse_format("%c %d\n")
    source, _, _ = render(
        (
            Event(1, "getchar", "char"),
            Event(2, "format", parts, (char, char)),
            Event(3, "putchar", char),
            Event(4, "exit", Expr("==", char, MASK)),
        ),
        1,
    )
    recovered_main = _load_generated(source)
    for data in (b"A", b"\x00", b"\xff", b""):
        out = io.StringIO()
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
        monkeypatch.setattr(sys, "stdout", out)
        assert recovered_main() == (not data)
        byte = data or b"\xff"
        assert out.getvalue().encode(errors="surrogateescape") == byte + b" %d\n" % (data[0] if data else -1) + byte


@pytest.mark.skipif(not os.getenv("ANGR_TEST_MOVCC"), reason="set ANGR_TEST_MOVCC to the movcc compiler")
@pytest.mark.parametrize("options", [(), ("-Wf--no-mov-extern",), ("-Wf--no-mov-flow",)])
@pytest.mark.parametrize(
    ("body", "fragment", "cases"),
    [
        (
            """char s[8]; fgets(s, sizeof s, stdin);
            if (s[0] >= 'a' && s[0] <= 'f') puts("hex");
            else if (s[0] == 'x' || s[0] == 'X') puts("prefix");
            else puts("other");""",
            "b'a' <= line[:1] <= b'f'",
            [(b"c", "hex\n"), (b"X", "prefix\n"), (b"g", "other\n")],
        ),
        (
            """char s[8]; fgets(s, sizeof s, stdin);
            if (strcmp(s, "xyz") == 0) puts("exact");
            else printf("%c%c%c\\n", s[2], s[1], s[0]);""",
            "[::-1]",
            [(b"abc", "cba\n"), (b"xyz", "exact\n"), (b"xyz!", "zyx\n")],
        ),
        (
            'int i; for (i = 2; i <= 4; ++i) printf("element %d\\n", i);',
            "for i in range(2, 5):",
            [(b"", "element 2\nelement 3\nelement 4\n")],
        ),
    ],
)
def test_real_movcc_stripped_program(tmp_path, monkeypatch, capsys, body, fragment, cases, options):
    """Compile a fresh stripped binary. Only the Python decompilation is executed."""
    src = tmp_path / "sample.c"
    src.write_text("#include <stdio.h>\n#include <string.h>\nint main(void) {\n" + body + "\nreturn 0; }\n")
    binary_path = tmp_path / "sample"
    subprocess.run(
        [os.environ["ANGR_TEST_MOVCC"], "-s", "-Wf--q", *options, str(src), "-o", str(binary_path)],
        check=True,
        timeout=60,
        capture_output=True,
    )
    project = angr.Project(binary_path, auto_load_libs=False)
    result = project.analyses.MovfuscatorDecompiler()
    source = result.text
    assert source is not None, result.reason
    assert fragment in source
    assert project.kb.cfgs.get_most_accurate() is None
    recovered_main = _load_generated(source)
    for data, expected in cases:
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
        recovered_main()
        assert capsys.readouterr().out == expected


@pytest.mark.skipif(not os.getenv("ANGR_TEST_MOVCC"), reason="set ANGR_TEST_MOVCC to the movcc compiler")
def test_direct_flow_cli(tmp_path):
    """The CLI must recover one program even with direct branches and return labels."""
    src = tmp_path / "direct.c"
    src.write_text(
        '#include <stdio.h>\nint main(void) { int i; for (i=3; i>0; --i) printf("step %d\\n", i); return 0; }\n'
    )
    binary_path = tmp_path / "direct"
    subprocess.run(
        [os.environ["ANGR_TEST_MOVCC"], "-s", "-Wf--q", "-Wf--no-mov-flow", str(src), "-o", str(binary_path)],
        check=True,
        timeout=60,
        capture_output=True,
    )
    result = subprocess.run(
        [sys.executable, "-m", "angr", "decompile", str(binary_path), "--movfuscator", "--no-colors"],
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert [n.name for n in ast.parse(result.stdout).body if isinstance(n, ast.FunctionDef)] == ["main"]
    assert "for i in range(3, 0, -1):" in result.stdout


@pytest.mark.parametrize(("base", "expected"), [(0x340000, 65), (0x201B0000, 0xFE)])
def test_independent_direct_branch_real_instructions(base, expected, monkeypatch):
    project, branch, _ = _fixture(base, expected)
    result = project.analyses.MovfuscatorDecompiler()
    source = result.text
    assert source is not None, result.reason
    assert "line[1:2] == " + repr(bytes([expected])) in source
    assert "readline(8)" in source
    pos = source.index("    if ")
    assert result.map_addr_to_pos.get_nearest_pos(branch) == pos
    assert result.map_pos_to_addr.get_node(pos) == branch
    assert project.analyses.MovfuscatorDecompiler().text == source
    recovered_main = _load_generated(source)
    for data, status in [(b"x" + bytes([expected]), 3), (b"z", 7), (b"\x80\x81", 7)]:
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
        assert recovered_main() == status


@pytest.mark.parametrize(("opcode", "matched", "other"), [(0x84, 9, 3), (0x85, 3, 9)])
def test_conditional_transfer_to_plt(opcode, matched, other, monkeypatch):
    project, branch, _ = _fixture(0x440000, 65)
    target = project.loader.main_object.plt["exit"]
    # A taken JE/JNE jumps directly into exit. The argument is at esp+4,
    # whereas the fallthrough path sets up a conventional call with status 3.
    project.loader.memory.store(branch, bytes([0x0F, opcode]) + _u32(target - (branch + 6)) + b"\x89\xc0" * 4)
    result = project.analyses.MovfuscatorDecompiler()
    source = result.text
    assert source is not None, result.reason
    assert "def main():" in source
    recovered_main = _load_generated(source)
    for data, status in [(b"xA", matched), (b"xB", other)]:
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
        assert recovered_main() == status


def test_indirect_write_chooses_stack_or_scratch(monkeypatch):
    base = 0x540000
    project, branch, _ = _fixture(base, 65)
    image = project.loader.memory
    table = base + 0x5300
    image.store(table, _u32(table + 8) + _u32(base + 0x5100))
    # Replace the cmp and two exits with a single store through a selected
    # pointer. EBX still contains the boolean result of the equality lookup.
    code = b"\xc7\x04\x24" + _u32(7)  # mov dword [esp], 7
    code += b"\x8b\x3c\x9d" + _u32(table)  # mov edi, [ebx*4 + table]
    code += b"\xc7\x07" + _u32(3)  # mov dword [edi], 3
    code += b"\x89\xc0" * 2
    image.store(branch - 3, code)  # keep the final call to exit
    result = project.analyses.MovfuscatorDecompiler()
    source = result.text
    assert source is not None, result.reason
    assert "line[1:2] == b'A'" in source
    recovered_main = _load_generated(source)
    for data, status in [(b"xA", 3), (b"xB", 7)]:
        monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
        assert recovered_main() == status
    image.store(table, _u32(base))  # one path would overwrite executable code
    assert project.analyses.MovfuscatorDecompiler().text is None


def test_partial_lifts_do_not_emit_python():
    project, branch, ptrs = _fixture(0x320000, 97)
    image = project.loader.memory
    obj = project.loader.main_object
    obj.initializers = [project.entry + 1]
    assert project.analyses.MovfuscatorDecompiler().text is None
    obj.initializers = []
    obj.relocs = []
    assert project.analyses.MovfuscatorDecompiler().text is None
    obj.relocs = [_stdin_copy(project.entry + 0x5020)]
    assert project.analyses.MovfuscatorDecompiler().text
    image.store(project.entry + 0x5205, b"x")
    assert project.analyses.MovfuscatorDecompiler().text is None
    image.store(project.entry + 0x5205, b"\x00")
    saved = image.load(branch, 2)
    image.store(branch, b"\x74\x0d")  # one target is in the middle of an instruction
    assert project.analyses.MovfuscatorDecompiler().text is None
    image.store(branch, saved)
    image.store(ptrs[254] + 202, b"\x01")  # corrupt a value outside the tested column
    result = project.analyses.MovfuscatorDecompiler()
    assert result.text is None and result.reason is not None
    assert result.map_addr_to_pos is None and result.map_pos_to_addr is None


def test_instruction_budget_and_image_unchanged():
    project, _, _ = _fixture()
    image = project.loader.memory
    data = project.entry + 0x5000
    initial = image.load(data, 4096)
    with pytest.raises(ValueError, match="positive"):
        project.analyses.MovfuscatorDecompiler(max_instructions=0)
    short = project.analyses.MovfuscatorDecompiler(max_instructions=14)
    assert short.text is None and short.reason == "instruction budget"
    assert project.analyses.MovfuscatorDecompiler().reason is None
    assert image.load(data, 4096) == initial


def test_reject_non_elf_and_ordinary_code():
    blob = angr.load_shellcode(b"\x90", arch="x86")
    result = blob.analyses.MovfuscatorDecompiler()
    assert result.text is None and "i386 ELF" in (result.reason or "")
    project, _, _ = _fixture()
    project.loader.memory.store(project.entry, b"\x90" * 80)
    result = project.analyses.MovfuscatorDecompiler()
    assert result.text is None and result.reason == "ordinary startup"


def test_reject_unknown_library_or_hook_on_either_path():
    project, branch, _ = _fixture()
    obj = project.loader.main_object
    project.is_hooked = lambda addr: addr == branch + 2
    assert project.analyses.MovfuscatorDecompiler().reason == "hooked instruction"
    project.is_hooked = lambda _: False
    obj.reverse_plt[obj.plt["fgets"]] = "unrecognized"
    assert project.analyses.MovfuscatorDecompiler().reason == "unverified external call"


@pytest.mark.parametrize("flag", ["--go", "--rust", "--llm", "--scope-to-functions", "--blob"])
def test_cli_rejects_conflicting_modes(flag, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["angr", "decompile", "unused", "--movfuscator", flag])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 2
    captured = capsys.readouterr()
    assert "--movfuscator" in captured.err and not captured.out


def test_cli_skips_cfg_and_fails_without_partial_output(monkeypatch, capsys):
    project, _, _ = _fixture()
    monkeypatch.setattr(angr, "Project", lambda *args, **kwargs: project)
    monkeypatch.setattr(sys, "argv", ["angr", "dec", "sample", "--movfuscator", "--no-colors"])
    main()
    assert capsys.readouterr().out == project.analyses.MovfuscatorDecompiler().text
    project.loader.main_object.plt = {}
    with pytest.raises(SystemExit, match="missing exit import"):
        main()
    assert not capsys.readouterr().out


@pytest.mark.parametrize("text", ["%n", "%lld", "%.*s", "%2$d", "%f", "%999999s", "%ls", "%#o"])
def test_unsupported_printf_directives_are_rejected(text):
    with pytest.raises(Unsupported):
        parse_format(text)


def test_momo_cli():
    if not BINARY.is_file():
        pytest.skip("angr-examples corpus unavailable")
    result = subprocess.run(
        [sys.executable, "-m", "angr", "decompile", str(BINARY), "--movfuscator", "--no-colors"],
        capture_output=True,
        text=True,
        check=True,
        timeout=300,
    )
    assert "Failed to decompile" not in result.stderr
    source = result.stdout
    assert not any(token in source for token in ("__angr", "memory.", "sigaction", "while True"))
    tree = ast.parse(source)
    assert [n.name for n in tree.body if isinstance(n, ast.FunctionDef)] == ["main"]
    assert "readline(63)" in source and "[:-1]" in source
    constants = [c.value for c in ast.walk(tree) if isinstance(c, ast.Constant) and isinstance(c.value, bytes)]
    # The many XOR/reduction checks should become one complete comparison.
    assert len([c for c in constants if len(c) == 28 and c.startswith(b"0ctf{")]) == 1
    assert "Congratulations!" in source and "0ops, try again..." in source
    # The signal trampoline jumps into exit with a return slot below argc.
    assert "return len(sys.argv)" in source


def test_momo_changed_constants_and_messages():
    if not BINARY.is_file():
        pytest.skip("angr-examples corpus unavailable")
    project = angr.Project(BINARY, auto_load_libs=False)
    image = project.loader.memory
    # Alter only the in-memory image. The first constraint, length, and prompt
    # are deliberately made inconsistent with the original complete equality.
    image.store(0x8049C20 + 6, _u32(0x3B))
    image.store(0x80532A5 + 6, _u32(29))
    image.store(0x8055734, b"new: \0")
    result = project.analyses.MovfuscatorDecompiler()
    source = result.text
    assert source is not None, result.reason
    assert "new: " in source and "password: " not in source
    assert "data[:28] == b'2ctf" in source and "len(data) == 29" in source
    limited = project.analyses.MovfuscatorDecompiler(max_instructions=20)
    assert limited.text is None and limited.reason == "instruction budget"


def test_call_and_jump_use_different_argument_slots():
    project, branch, _ = _fixture(0x440000, 65)
    # Change the CALL on one return path to JMP. A jump reuses the return
    # slot. The status comes from the second word on this path alone.
    project.loader.memory.store(branch + 9, b"\xe9")
    program = Lifter(project).lift()
    test = program[-1]
    assert isinstance(test, Branch)
    assert isinstance(test.yes[0], Event) and test.yes[0].value == 3
    assert isinstance(test.no[0], Event) and test.no[0].value == 9
