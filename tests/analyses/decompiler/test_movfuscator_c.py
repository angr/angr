"""MOV entry recovery through the regular C decompiler, independent of any secondary language target."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import networkx
import pytest

import angr
from angr import ailment
from angr.__main__ import main
from angr.analyses.decompiler.decompilation_cache import DecompilationCache
from angr.analyses.decompiler.movfuscator import decompiler as mov
from angr.analyses.decompiler.movfuscator.libc import Event
from angr.analyses.decompiler.movfuscator.lifter import Branch, Operand, Program
from angr.analyses.decompiler.movfuscator.tables import Unsupported
from angr.analyses.decompiler.movfuscator.values import Expr, lookup, part
from angr.analyses.decompiler.movfuscator.values import binary as binop
from angr.analyses.decompiler.printf_format import parse_format
from angr.analyses.decompiler.structured_codegen.c import CStructuredCodeGenerator
from angr.analyses.decompiler.structurer_nodes import LoopNode
from angr.enums import Flavors
from angr.errors import AngrDecompilationComplexityError

from .test_movfuscator import Calls, _byte, _eq, _fixture

MOMO = Path(__file__).resolve().parents[4] / "angr-examples/examples/0ctf_momo_3/momo"
FAUXWARE = Path(__file__).resolve().parents[4] / "binaries/tests/i386/fauxware"
HEADERS = "#include <stdio.h>\n#include <string.h>\n#include <stdint.h>\n#include <fcntl.h>\n#include <unistd.h>\n"


def _project(base=0x340000, expected=65):
    """Feed real MOV instructions and a synthetic ELF layout through the analysis hub."""
    # pylint: disable=protected-access
    fixture, branch, rows = _fixture(base, expected)
    p = angr.load_shellcode(b"\xc3", arch="x86", load_address=base, start_offset=base)
    obj = fixture.loader.main_object
    obj.cached_content = fixture.loader.memory.load(base, obj.sections[0].max_addr - base + 1)
    obj.binary = "synthetic-mov"
    p.loader._main_object = obj
    p.loader._memory = fixture.loader.memory
    return p, branch, rows


def _render(monkeypatch, *body):
    p, _, _ = _project()
    monkeypatch.setattr(mov, "lift_entry", lambda *_args, **_kwargs: Program(body, frozenset()))
    result = p.analyses.MovfuscatorDecompiler()
    assert result.text, result.reason
    return result


def _assert_graph(project, graph):
    assert networkx.is_weakly_connected(graph)
    assert [n.addr for n in graph if not graph.in_degree(n)] == [project.entry]
    for block in graph:
        last = block.statements[-1]
        if isinstance(last, ailment.Stmt.Return):
            targets = set()
        elif isinstance(last, ailment.Stmt.Jump):
            targets = {(last.target.value, last.target_idx)}
        else:
            assert isinstance(last, ailment.Stmt.ConditionalJump)
            targets = {(last.true_target.value, last.true_target_idx), (last.false_target.value, last.false_target_idx)}
        assert targets == {(n.addr, n.idx) for n in graph[block]}


def _compile(tmp_path, text):
    """Only compile C recovered from test-authored fixtures. Never run an input ELF."""
    compiler = shutil.which("cc")
    if compiler is None or os.name != "posix":
        pytest.skip("requires a host C compiler and POSIX headers")
    source = tmp_path / "output.c"
    source.write_text(HEADERS + text, encoding="ascii")
    binary = tmp_path / "output"
    # Fortified libc warns when the original program discards a read or fgets
    # result. Keep that warning visible without requiring a synthetic assignment.
    flags = ["-std=c11", "-O1", "-Werror", "-Wformat", "-Wno-error=unused-result"]
    subprocess.run(
        [compiler, *flags, str(source), "-o", str(binary)],
        check=True,
        timeout=30,
    )

    def run(data=b""):
        return subprocess.run([str(binary)], check=False, cwd=tmp_path, input=data, capture_output=True, timeout=5)

    return run


@pytest.mark.parametrize(("base", "expected"), [(0x340000, 65), (0x201B0000, 0xFE)])
def test_direct_entry_and_graph(base, expected):
    p, branch, _ = _project(base, expected)
    assert not p.kb.functions
    result = p.analyses.MovfuscatorDecompiler()
    assert result.reason is None
    assert isinstance(result.codegen, CStructuredCodeGenerator)
    assert result.codegen.kb is not p.kb
    assert not p.kb.functions
    assert result.seq_node is not None and result.seq_node.addr == p.entry
    assert result.variable_map is not None
    assert result.ail_graph is not None and result.codegen.map_addr_to_pos is not None
    _assert_graph(p, result.ail_graph)
    assert networkx.is_directed_acyclic_graph(result.ail_graph)
    assert branch in dict(result.codegen.map_addr_to_pos.items())
    text = result.text
    assert text is not None
    assert "int main(void)" in text and "char line[9];" in text
    assert "fgets(line, 9, stdin);" in text
    assert ("line[1] == 'A'" if expected == 65 else "(line[1] & 0xff) == 0xfe") in text
    assert "return 3;" in text and "return 7;" in text
    result.codegen.regenerate_text()
    assert result.text == text


def test_no_partial_results():
    p, _, rows = _project()
    for bad in (0, -1, True):
        with pytest.raises(ValueError):
            p.analyses.MovfuscatorDecompiler(max_instructions=bad)
    result = p.analyses.MovfuscatorDecompiler(max_instructions=2)
    assert result.reason and "budget" in result.reason
    assert result.program is None and result.codegen is None and result.ail_graph is None
    p.loader.memory.store(rows[244] + 84, b"\x01")
    result = p.analyses.MovfuscatorDecompiler()
    assert result.reason and result.text is None
    blob = angr.load_shellcode(b"\xc3", arch="x86")
    for project in (blob, angr.load_shellcode(b"\xc3", arch="amd64")):
        reason = project.analyses.MovfuscatorDecompiler().reason
        assert reason and "i386 ELF" in reason


def test_no_whole_module_fold_for_unrelated_functions():
    project, branch, _ = _project()
    program = Program((), frozenset(), frozenset({branch}))
    entry = SimpleNamespace(addr=project.entry)
    fragment = SimpleNamespace(addr=branch, is_default_name=True)
    assert program.covers(project, [entry, fragment])
    fragment.is_default_name = False
    assert not program.covers(project, [entry, fragment])
    assert not program.covers(project, [entry, SimpleNamespace(addr=branch + 1, is_default_name=True)])


def _format_event(addr, fmt, *args):
    parts = parse_format(fmt)
    assert parts is not None
    return Event(addr, "format", tuple(parts), args)


def test_native_integer_formats(monkeypatch, tmp_path):
    calls = Calls()
    calls("printf", b"%.4d %#o %hhd %hu %.0u\n", 9, 10, 255, 65537, 0)
    calls("exit", 0)
    result = _render(monkeypatch, *calls.events)
    assert result.text and "%.4d %#o %hhd %hu %.0u" in result.text
    run = _compile(tmp_path, result.text)
    assert run().stdout == b"0009 012 -1 1 \n"


def test_signed_constants_percent_and_output_loop(monkeypatch, tmp_path):
    def number(addr, n):
        return _format_event(addr, "a%% %d\n", n & 0xFFFFFFFF)

    result = _render(
        monkeypatch,
        *(number(10, i) for i in (3, 1, -1, -3)),
        number(14, -5),
        Event(17, "printf", "100% done\n"),
        _format_event(20, "%x %d %X\n", 0xFFFFFFFF, 0x80000000, 0x12345678),
        Event(23, "exit", 0),
    )
    assert result.seq_node is not None and result.ail_graph is not None and result.text is not None
    assert sum(isinstance(node, LoopNode) for node in result.seq_node.nodes) == 1
    assert "for (i = 3; i > -5;" in result.text
    assert 'printf("a%% %d\\n", -5);' in result.text
    assert "0x12345678" in result.text
    assert not networkx.is_directed_acyclic_graph(result.ail_graph)
    _assert_graph(result.project, result.ail_graph)
    run = _compile(tmp_path, result.text)
    assert run().stdout == b"a% 3\na% 1\na% -1\na% -3\na% -5\n100% done\nffffffff -2147483648 12345678\n"


def test_short_read_guard_and_literal_prompts(monkeypatch, tmp_path):
    calls = Calls()
    calls("printf", b"Username: ")
    calls("read", 0, calls.buf, 4)
    calls("read", 0, calls.buf + 16, 1)
    fd = calls("open", calls.buf, 0)
    calls("read", fd, calls.buf + 32, 4)
    result_code = calls("strcmp", calls.buf + 32, b"abc")
    result = _render(
        monkeypatch,
        *calls.events,
        Branch(6, _eq(result_code), (Event(7, "exit", 0),), (Event(8, "exit", 1),)),
    )
    assert result.text is not None
    assert "open(username, 0)" in result.text
    assert "read(0, discard, 1);" in result.text
    assert "memchr(file_data, 0, file_data_size)" in result.text
    run = _compile(tmp_path, result.text)
    for data, expected in ((None, 1), (b"", 1), (b"abc", 1), (b"abc\0", 0), (b"abcd", 1)):
        if data is not None:
            (tmp_path / "test").write_bytes(data)
        assert run(b"test!").returncode == expected


def test_binary_prefix_and_high_bytes(monkeypatch, tmp_path):
    first = Expr("byte", "chunk", 0)
    test = Expr("|", Expr("^", first, 255), Expr("^", Expr("byte", "chunk", 1), 65))
    result = _render(
        monkeypatch,
        Event(1, "printf", "return: "),
        Event(2, "read", "chunk", (0, 8)),
        Branch(
            3,
            Expr("==", test, 0),
            (Event(4, "exit", 5),),
            (Branch(5, Expr("==", first, 254), (Event(6, "exit", 6),), (Event(7, "exit", 7),)),),
        ),
    )
    assert result.text is not None
    assert r'memcmp(chunk, "\377A", 2)' in result.text
    assert "else if" in result.text and "strcmp" not in result.text
    _assert_graph(result.project, result.ail_graph)
    run = _compile(tmp_path, result.text)
    for data, expected in ((b"\xffABC", 5), (b"\xff", 7), (b"\xfe", 6), (b"A", 7), (b"", 7)):
        assert run(data).returncode == expected


@pytest.mark.parametrize(
    "binary",
    [None, pytest.param(MOMO, marks=pytest.mark.skipif(not MOMO.is_file(), reason="angr-examples corpus unavailable"))],
)
def test_native_decompiler_and_cache(binary):
    if binary is None:
        project, _, _ = _project()
        cfg = None
        func = project.kb.functions.function(addr=project.entry, create=True, name="_start")
    else:
        project = angr.Project(binary, auto_load_libs=False)
        cfg = project.analyses.CFGFast(normalize=True)
        func = cfg.functions[project.entry]
    assert func is not None
    name, proto = func.name, func.prototype
    decompile = project.analyses[angr.analyses.Decompiler].prep(fail_fast=True)
    result = decompile(func, cfg=cfg, options=[("display_notes", False)])
    assert result.codegen is not None and result.codegen.text is not None
    assert (func.name, func.prototype) == (name, proto)
    assert "movfuscator" in result.notes and "// MOVfuscator:" not in result.codegen.text
    assert result.ail_graph is not None and result.seq_node is not None
    _assert_graph(project, result.ail_graph)
    assert project.kb.decompilations[(project.entry, Flavors.DEFAULT_FLAVOR)].codegen is result.codegen
    assert result.cache is not None
    saved = DecompilationCache.parse(result.cache.serialize(), project=project, kb=project.kb, function=func)
    assert isinstance(saved.codegen, CStructuredCodeGenerator)
    assert saved.codegen.text == result.codegen.text and "movfuscator" in saved.notes
    saved.codegen.regenerate_text()
    assert saved.codegen.text == result.codegen.text
    if binary is None:
        assert "line[1] == 'A'" in result.codegen.text
    else:
        assert "password[strlen(password) - 1] = 0;" in result.codegen.text
        assert 'strcmp(password, "0ctf{m0V_I5_tUr1N9_c0P1Et3!}")' in result.codegen.text
        assert "return argc;" in result.codegen.text
    with pytest.raises(AngrDecompilationComplexityError, match="max_ail_statements"):
        decompile(func, cfg=cfg, options=[("max_ail_statements", 1)])


def _cli(binary, *args, check=True):
    return subprocess.run(
        [sys.executable, "-m", "angr", "decompile", str(binary), "--no-colors", *args],
        check=check,
        capture_output=True,
        text=True,
        timeout=120,
    )


@pytest.mark.skipif(not FAUXWARE.is_file(), reason="angr binaries corpus unavailable")
def test_regular_i386_cli():
    auto = _cli(FAUXWARE).stdout
    assert auto and auto == _cli(FAUXWARE, "--no-movfuscator").stdout
    strict = _cli(FAUXWARE, "--movfuscator", check=False)
    assert strict.returncode == 1 and "MOVfuscator recovery failed" in strict.stderr
    assert not strict.stdout.strip()


def test_strict_cli_needs_no_cfg(monkeypatch, capsys):
    project, _, _ = _project()
    monkeypatch.setattr(angr, "Project", lambda *_, **__: project)
    args = ["angr", "decompile", "synthetic-mov", "--no-colors"]
    monkeypatch.setattr(sys, "argv", [*args, "--movfuscator"])
    main()
    assert capsys.readouterr().out == project.analyses.MovfuscatorDecompiler().text
    assert not project.kb.functions
    monkeypatch.setattr(sys, "argv", [*args, "--movfuscator-budget", "2"])
    with pytest.raises(SystemExit, match="instruction budget"):
        main()
    assert not capsys.readouterr().out


@pytest.mark.skipif(not MOMO.is_file(), reason="angr-examples corpus unavailable")
def test_momo_cli():
    auto = _cli(MOMO).stdout.rstrip()
    assert auto == _cli(MOMO, "--movfuscator").stdout.rstrip() == _cli(MOMO, "--functions", "_start").stdout.rstrip()
    assert auto.count("int main(") == 1 and "0ops, try again..." in auto and "Congratulations!" in auto
    assert "MOVfuscator:" not in _cli(MOMO, "--no-movfuscator").stdout
    limited = _cli(MOMO, "--movfuscator-budget", "2", check=False)
    assert limited.returncode == 1 and "instruction budget" in limited.stderr and not limited.stdout.strip()


def _compile_movcc(tmp_path, body, options=()):
    source = tmp_path / "sample.c"
    source.write_text(HEADERS + "int main(void) {\n" + body + "\nreturn 0; }\n")
    binary = tmp_path / "sample"
    subprocess.run(
        [os.environ["ANGR_TEST_MOVCC"], "-s", "-Wf--q", *options, str(source), "-o", str(binary)],
        capture_output=True,
        timeout=60,
        check=True,
    )
    return angr.Project(binary, auto_load_libs=False).analyses.MovfuscatorDecompiler()


@pytest.mark.skipif(not os.getenv("ANGR_TEST_MOVCC"), reason="set ANGR_TEST_MOVCC to movcc")
@pytest.mark.parametrize("options", [(), ("-Wf--no-mov-extern",), ("-Wf--no-mov-flow",)])
def test_stripped_variants(tmp_path, options):
    result = _compile_movcc(
        tmp_path,
        'char s[8]; printf("Tag: "); fgets(s, 8, stdin); if (!strcmp(s, "red\\n")) puts("ok"); else puts("other");',
        options,
    )
    assert result.text and 'strcmp(tag, "red\\n")' in result.text, result.reason
    run = _compile(tmp_path, result.text)
    assert run(b"red\n").stdout == b"Tag: ok\n"
    assert run(b"red!\n").stdout == b"Tag: other\n"


def test_eof_and_sliced_input(monkeypatch, tmp_path):
    calls = Calls()
    value = calls("getchar")
    calls("printf", b"0x%02x\n", part(value, 0, 1))
    calls("exit", Expr("==", value, 0xFFFFFFFF))
    result = _render(monkeypatch, *calls.events)
    assert result.text is not None and "ch & 0xff" in result.text and "ch == -1" in result.text
    run = _compile(tmp_path, result.text)
    for data, text, code in ((b"", b"0xff\n", 1), (b"\xff", b"0xff\n", 0), (b"A", b"0x41\n", 0)):
        completed = run(data)
        assert (completed.stdout, completed.returncode) == (text, code)


def test_trim_and_match_whole_line(monkeypatch, tmp_path):
    calls = Calls()
    calls("printf", b"Enter a tag: ")
    line = calls("fgets", calls.buf, 8, 0x4000)
    assert isinstance(line, int)
    length = calls("strlen", line)
    calls.state.regs["eax"] = binop("+", length, line - 1)
    dst = Operand(1, base="eax")
    trim = calls.state.write(dst, 0, 3)
    assert trim == Event(3, "trim", "line")
    calls.events.append(trim)
    with pytest.raises(Unsupported, match="mismatched"):
        calls.state.write(dst, 0, 4)
    # The byte checks and the length must refer to the same version of the buffer.
    length = calls("strlen", line)
    calls.state.regs["eax"] = binop("+", length, line - 1)
    with pytest.raises(Unsupported, match="repeated"):
        calls.state.write(dst, 0, 4)
    tail = Event(8, "exit", Expr("argc", 0))
    ok = (Event(6, "puts", b"yes"), tail)
    bad = (Event(7, "puts", b"no"), tail)
    match = Branch(5, Expr("==", length, 2), ok, bad)
    a, b = (calls.state.mem.load(line + i, 1) for i in range(2))
    check = _eq(binop("|", binop("^", a, ord("o")), binop("^", b, ord("k"))))
    result = _render(monkeypatch, *calls.events, Branch(4, check, (match,), bad))
    assert result.text and 'strcmp(tag, "ok")' in result.text and "tag[strlen(tag) - 1]" in result.text
    assert result.text.count("return argc;") == 1
    run = _compile(tmp_path, result.text)
    for data in (b"ok\n", b"okay\n", b"ok", b"", b"\n"):
        completed = run(data)
        assert completed.stdout == b"Enter a tag: " + (b"yes\n" if data == b"ok\n" else b"no\n")
        assert completed.returncode == 1


def test_guarded_last_byte_and_early_return(monkeypatch, tmp_path):
    calls = Calls()
    size = calls("read", 0, calls.buf, 4)
    guard = Expr("positive", size)
    calls.state.mem.facts[guard] = 1
    last = calls.state.mem.load(binop("+", size, calls.buf - 1), 1)
    calls("printf", b"%d:%c\n", size, lookup("signed", last))
    read, output = calls.events[0], calls.events[1]
    done = Event(4, "exit", 0)
    result = _render(monkeypatch, read, Branch(3, guard, (output, done), (done,)))
    assert result.text and "chunk_size > 0" in result.text and "chunk[chunk_size - 1]" in result.text
    run = _compile(tmp_path, result.text)
    for data, expected in ((b"", b""), (b"A", b"1:A\n"), (b"abcde", b"4:d\n"), (b"\xff", b"1:\xff\n")):
        assert run(data).stdout == expected


def test_shared_tail_after_nested_guard(monkeypatch, tmp_path):
    calls = Calls()
    first = calls("getchar")
    second = calls("getchar")
    a, b = calls.events[0], calls.events[1]
    tail = (Event(6, "puts", b"done"), Event(7, "exit", 0))
    fail = (Event(5, "exit", 1),)
    check = Branch(4, Expr("==", second, ord("!")), tail, fail)
    result = _render(monkeypatch, a, Branch(3, Expr("==", first, ord("A")), (b, check), tail))
    assert result.text and result.text.count('puts("done")') == 1
    assert result.ail_graph is not None
    _assert_graph(result.project, result.ail_graph)
    run = _compile(tmp_path, result.text)
    for data, expected in ((b"B", 0), (b"A", 1), (b"A!", 0)):
        completed = run(data)
        assert (completed.returncode, completed.stdout) == (expected, b"" if expected else b"done\n")


def test_byte_ranges_and_coupled_inputs(monkeypatch, tmp_path):
    calls = Calls()
    calls("read", 0, calls.buf, 2)
    a, b = _byte(0, "chunk"), _byte(1, "chunk")
    done = Event(8, "exit", 0)
    same = (Event(5, "puts", b"same"), done)
    digit = (Event(6, "puts", b"digit"), done)
    other = (Event(7, "puts", b"other"), done)
    pair = _eq(binop("^", lookup("signed", a), lookup("signed", b)))
    in_range = Expr("<", binop("-", a, ord("0")), 10)
    result = _render(monkeypatch, *calls.events, Branch(2, pair, same, (Branch(3, in_range, digit, other),)))
    assert result.text and "== chunk[1]" in result.text and "else if" in result.text
    assert ">= '0'" in result.text and "<= '9'" in result.text
    assert result.text.count("return 0;") == 1
    run = _compile(tmp_path, result.text)
    for data, expected in ((b"00", b"same"), (b"\xff\xff", b"same"), (b"90", b"digit"), (b":0", b"other")):
        assert run(data).stdout == expected + b"\n"


def test_unsupported_value_or_branch_does_not_publish_partial_text(monkeypatch):
    p = angr.load_shellcode(b"\xc3", arch="x86")
    for body in (
        (Event(10, "puts", b"first"), Event(11, "exit", Expr("unknown", 12))),
        (Event(10, "puts", b"first"),),
        (Event(10, "exit", Expr("part", Expr("argc", 0), (4, 1))),),
        (Event(10, "read", "chunk", (0, 0)), Event(11, "exit", 0)),
        (Event(10, "read", "chunk", (0, 4)), Event(11, "exit", _byte(5, "chunk"))),
        (Event(10, "puts", Expr("cstring", "unknown")), Event(11, "exit", 0)),
    ):
        monkeypatch.setattr(mov, "lift_entry", lambda *_, body=body, **_kw: Program(body, frozenset()))
        result = p.analyses.MovfuscatorDecompiler()
        assert result.reason and result.text is result.program is result.ail_graph is None


@pytest.mark.parametrize(
    "flags",
    [
        ("--functions", "main"),
        ("--rust",),
        ("--go",),
        ("--blob",),
        ("--llm",),
        ("--movfuscator-budget", "0"),
        ("--movfuscator-budget", "1", "--no-movfuscator"),
    ],
)
def test_strict_cli_rejects_incompatible_options(flags, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["angr", "decompile", "unused", "--movfuscator", *flags])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    assert "movfuscator" in capsys.readouterr().err.lower()


@pytest.mark.skipif(not os.getenv("ANGR_TEST_MOVCC"), reason="set ANGR_TEST_MOVCC to movcc")
@pytest.mark.parametrize(
    ("body", "expected", "samples"),
    [
        (
            'char s[5]; int n = read(0, s, 4); if (n > 0) printf("%d:%c\\n", n, s[n - 1]);',
            "chunk[chunk_size - 1]",
            [(b"", b""), (b"A", b"1:A\n"), (b"abcde", b"4:d\n")],
        ),
        (
            (
                'char s[8]; int a,b; fgets(s,8,stdin); a=s[0]; b=s[1]; if(a==b) printf("match\\n");'
                ' else printf("mismatch\\n");'
            ),
            "== line[1]",
            [(b"AA", b"match\n"), (b"AB", b"mismatch\n"), (b"\xff\xff", b"match\n")],
        ),
        (
            (
                'char s[8]; fgets(s,8,stdin); if ((unsigned char)s[0] == 250 && s[1] == 65) puts("alpha");'
                ' else puts("beta");'
            ),
            r'memcmp(line, "\372A", 2)',
            [(b"\xfaABC", b"alpha\n"), (b"AA", b"beta\n"), (b"\xfa\0", b"beta\n")],
        ),
    ],
)
def test_indexed_input(tmp_path, body, expected, samples):
    result = _compile_movcc(tmp_path, body)
    assert result.text and expected in result.text, result.reason
    run = _compile(tmp_path, result.text)
    for data, stdout in samples:
        assert run(data).stdout == stdout
