"""Render a complete MOV entry as Python decisions and I/O."""

from __future__ import annotations

import ast
import builtins
import keyword
import re
from collections import Counter

from angr.analyses.decompiler.structured_codegen.base import InstructionMapping, PositionMapping
from angr.utils.bits import sign_extend

from .conditions import decision
from .libc import Event
from .lifter import Branch
from .printf import Field
from .tables import Unsupported
from .values import bound, is_op


def _name(var):
    if var.endswith("_trimmed"):
        base = var.removesuffix("_trimmed")
        return "data" + base.removeprefix("line") if base.startswith("line") else base + "_data"
    return var


def _literal(source):
    """Use the input up to its first NUL for C string operations."""
    return _name(source) if source.endswith("_trimmed") else f"{source}.partition(b'\\0')[0]"


def _operand(value):
    """Group predicate values inside arithmetic and prevent Python comparison chains."""
    text = _expr(value)
    return f"({text})" if is_op(value, "==", "!=", "<", "bool&", "bool|", "not") else text


def _expr(x):
    if isinstance(x, int):
        return str(x)
    if isinstance(x, bytes):
        return repr(x)
    left, right = x.left, x.right
    if x.op == "argc":
        return "len(sys.argv)"
    if x.op == "cstring":
        return _literal(left)
    if x.op == "getc":
        return left
    if x.op == "size":
        return f"len({left})"
    if x.op == "exact":
        return f"{_literal(left)} == {right!r}"
    if x.op == "bytes":
        start, stop = left.right, left.right + len(right)
        data = _name(left.left)
        if 0 in right:
            data += f".ljust({stop}, b'\\0')"
        return f"{data}[{start or ''}:{stop}] == {right!r}"
    if x.op == "in":
        if is_op(left, "byte") and 0 not in right:
            return f"{_slice(left)} in {tuple(bytes([v]) for v in right)!r}"
        return f"{_expr(left)} in {right!r}"
    if x.op == "range":
        if is_op(left, "byte") and 32 <= right[0] <= right[1] < 127:
            low, high = (bytes([n]) for n in right)
            return f"{low!r} <= {_slice(left)} <= {high!r}"
        return f"{right[0]} <= {_expr(left)} <= {right[1]}"
    if x.op == "length":
        return f"len({_literal(left)})"
    if x.op == "byte":
        return f"{_name(left)}.ljust({right + 1}, b'\\0')[{right}]"
    if x.op == "sign":
        return f"({_operand(left)} >> 7)"
    if x.op == "signed" and is_op(left, "byte") and isinstance(left.right, int):
        return f"memoryview({_name(left.left)}.ljust({left.right + 1}, b'\\0')).cast('b')[{left.right}]"
    if x.op == "<":
        lhs, rhs = (
            f"({_operand(v)} & 0xffffffff)" if is_op(v, "signed", "getc") else _operand(v) for v in (left, right)
        )
        return f"{lhs} < {rhs}"
    if x.op in {"==", "!="}:
        if is_op(left, "partial_string") or is_op(right, "partial_string"):
            # Never claim equality based on uninitialized bytes. This is a
            # readable approximation when the C result is indeterminate.
            tests = []
            for side in (left, right):
                if is_op(side, "partial_string"):
                    if x.op == "==":
                        tests.append(f"(len({side.left}) == {side.right} or b'\\0' in {side.left})")
                    else:
                        tests.append(f"(len({side.left}) < {side.right} and b'\\0' not in {side.left})")
            lhs = _literal(left.left) if is_op(left, "partial_string") else _operand(left)
            rhs = _literal(right.left) if is_op(right, "partial_string") else _operand(right)
            tests.append(f"{lhs} {x.op} {rhs}")
            return (" and " if x.op == "==" else " or ").join(tests)
        if is_op(left, "signed", "getc") and isinstance(right, int) and right > 0x7FFFFFFF:
            right -= 1 << 32
        return f"{_operand(left)} {x.op} {_operand(right)}"
    if x.op == "not":
        return f"not ({_expr(left)})"
    if x.op in {"bool&", "bool|"}:
        return f"({_expr(left)}) {'and' if x.op == 'bool&' else 'or'} ({_expr(right)})"
    if x.op in {"lane|", "lane&", "lane^"}:
        return f"({_operand(left)} {x.op[-1]} {_operand(right)})"
    if x.op in {"^", "|", "&", "+", "-"}:
        op = x.op
        if op == "+" and isinstance(right, int) and right >= 1 << 31:
            op, right = "-", (1 << 32) - right
        text = f"({_operand(left)} {op} {_operand(right)})"
        return text if op == "&" and isinstance(right, int) else f"({text} & 0xffffffff)"
    raise Unsupported("unrenderable native value")


def _slice(byte):
    return f"{_name(byte.left)}[{byte.right or ''}:{byte.right + 1}]"


def _text(value):
    if isinstance(value, bytes):
        return repr(value.decode("ascii"))
    return f"{_expr(value)}.decode(errors='surrogateescape')"


def _character(value):
    if is_op(value, "signed"):
        value = value.left
    if isinstance(value, int):
        return repr(bytes([value & 255]).decode(errors="surrogateescape"))
    return f"bytes([{_operand(value)} & 0xff]).decode(errors='surrogateescape')"


def _numeric(field, value):
    if field.kind == "s":
        return _text(value)
    if field.kind == "c":
        return _character(value)
    if is_op(value, "==", "!=", "<", "bool&", "bool|", "not"):
        return f"int({_expr(value)})"
    if field.kind in "di":
        if isinstance(value, int):
            return str(sign_extend(value, 32))
        if is_op(value, "signed", "getc", "length", "size", "argc") or bound(value) < 1 << 31:
            return _expr(value)
        return f"(({_operand(value)} + 0x80000000) & 0xffffffff) - 0x80000000"
    if is_op(value, "signed", "getc"):
        return f"{_operand(value)} & 0xffffffff"
    return _expr(value)


def _character_run(args):
    """A fixed contiguous %c run can be a single forward or reversed slice."""
    source = None
    indices = []
    for value in args:
        if is_op(value, "signed"):
            value = value.left
        if not is_op(value, "byte") or not isinstance(value.right, int) or not isinstance(value.left, str):
            return None
        if source is not None and source != value.left:
            return None
        source = value.left
        indices.append(value.right)
    if source is None:
        return None
    start, stop = min(indices), max(indices) + 1
    data = f"{_name(source)}[{start or ''}:{stop}].ljust({stop - start}, b'\\0')"
    if indices == list(range(start, stop)):
        return data
    if indices == list(range(stop - 1, start - 1, -1)):
        return data + "[::-1]"
    return None


def _format_text(event, counter=None):
    parts = list(event.value)
    args = event.extra
    newline = isinstance(parts[-1], str) and parts[-1].endswith("\n")
    if newline:
        parts[-1] = parts[-1][:-1]
    suffix = "" if newline else ", end='', flush=True"
    if all(not item or item == Field("c") for item in parts) and (run := _character_run(args)) is not None:
        return f"print({run}.decode(errors='surrogateescape'){suffix})"
    fields = []
    index = 0
    for item in parts:
        if isinstance(item, str):
            fields.append(ast.Constant(item))
            continue
        value = counter or _numeric(item, args[index])
        fields.append(item.formatted_value(value))
        index += 1
    return f"print({ast.unparse(ast.JoinedStr(fields))}{suffix})"


def _sequence(body, start):
    """Fold repeated integer output at a single printf site, preserving every value."""
    event = body[start]
    if len(event.extra) != 1 or not isinstance(event.extra[0], int):
        return None
    field = next(f for f in event.value if isinstance(f, Field))
    if field.kind not in "diuoxX":
        return None
    numbers = []
    for item in body[start:]:
        if (
            isinstance(item, Branch)
            or item.addr != event.addr
            or item.op != event.op
            or item.value != event.value
            or not isinstance(item.extra[0], int)
        ):
            break
        n = item.extra[0]
        numbers.append(sign_extend(n, 32) if field.kind in "di" else n)
    if len(numbers) < 3:
        return None
    step = numbers[1] - numbers[0]
    if not step or any(n != numbers[0] + i * step for i, n in enumerate(numbers)):
        return len(numbers), repr(tuple(numbers))
    args = [numbers[0], numbers[-1] + step]
    if step != 1:
        args.append(step)
    elif numbers[0] == 0:
        args.pop(0)
    return len(numbers), f"range({', '.join(str(n) for n in args)})"


def _lines(body, level):
    skip = 0
    for index, event in enumerate(body):
        if index < skip:
            continue
        if isinstance(event, Branch):
            tests, yes, no, suffix, origins = decision(event)
            if tests in ([0], [1]):
                yield from _lines(yes if tests[0] else no, level)
                yield from _lines(suffix, level)
                continue
            parts = []
            for test in tests:
                clause = _expr(test)
                if len(tests) > 1 and (
                    is_op(test, "bool|")
                    or (
                        is_op(test, "!=")
                        and (is_op(test.left, "partial_string") or is_op(test.right, "partial_string"))
                    )
                ):
                    clause = f"({clause})"
                parts.append(clause)
            condition = " and ".join(parts)
            origin = tuple(origins)
            if len(parts) > 1 and len(condition) > 88:
                yield "if (", level, origin
                for i, clause in enumerate(parts):
                    yield ("and " if i else "") + clause, level + 1, origin
                yield "):", level, origin
            else:
                yield f"if {condition}:", level, origin
            yield from _lines(yes, level + 1)
            other = list(_lines(no, level + 1))
            if (
                other
                and other[0][0].startswith("if ")
                and all(
                    indent > level + 1 or text.startswith(("elif ", "else:", "):")) for text, indent, _ in other[1:]
                )
            ):
                for i, (text, indent, node) in enumerate(other):
                    yield ("el" + text if i == 0 else text), indent - 1, node
            elif other:
                yield "else:", level, event
                yield from other
            yield from _lines(suffix, level)
            continue
        value = event.value
        if event.op == "printf":
            line = f"print({value[:-1]!r})" if value.endswith("\n") else f"print({value!r}, end='', flush=True)"
            if value == "\n":
                line = "print()"
        elif event.op == "format":
            result = _sequence(body, index)
            if result:
                count, iterable = result
                skip = index + count
                yield f"for i in {iterable}:", level, event
                yield _format_text(event, "i"), level + 1, event
                continue
            line = _format_text(event)
        elif event.op == "puts":
            line = f"print({_text(value)})"
        elif event.op == "getchar":
            line = f"{value} = next(iter(sys.stdin.buffer.read(1)), -1)"
        elif event.op == "putchar":
            line = f"print({_character(value)}, end='')"
        elif event.op == "open":
            line = f"{value} = open({_expr(event.extra)}, 'rb')"
        elif event.op == "read":
            fd, size = event.extra
            source = "sys.stdin.buffer" if fd == 0 else fd.left
            line = f"{value} = {source}.read({size})"
        elif event.op == "fgets":
            line = f"{value} = sys.stdin.buffer.readline({event.extra})"
        elif event.op == "trim":
            line = f"{_name(value + '_trimmed')} = {_literal(value)}[:-1]"
        elif event.op == "exit":
            line = f"return {_expr(value)}"
        else:
            raise Unsupported("unknown observable effect")
        yield line, level, event


def _label(prompt):
    """A single literal field prompt may name the following input."""
    match = re.fullmatch(
        r"\s*(?:(?:please\s+)?enter\s+(?:(?:an?|the|your)\s+)?)?([a-z][a-z0-9_]{0,30})\s*:\s*",
        prompt,
        re.IGNORECASE | re.ASCII,
    )
    if match:
        name = match[1].lower()
        if not keyword.iskeyword(name) and name not in vars(builtins):
            return name
    return None


def _fresh_name(label, occupied):
    name = label
    suffix = 2
    while name in occupied:
        name = f"{label}_{suffix}"
        suffix += 1
    occupied.add(name)
    return name


def _readable_io(lines, tree):
    """Use literal input prompts and recognize single-use file reads."""
    identifiers = [n for n in ast.walk(tree) if isinstance(n, ast.Name)]
    used = Counter(n.id for n in identifiers if isinstance(n.ctx, ast.Load))
    occupied = {n.id for n in identifiers}
    names = {}
    for i, (_, level, node) in enumerate(lines):
        if not i or getattr(node, "op", None) != "read" or node.extra[0] != 0 or not used[node.value]:
            continue
        _, prev_level, prev = lines[i - 1]
        if level == prev_level and getattr(prev, "op", None) == "printf" and (label := _label(prev.value)):
            names[node.value] = _fresh_name(label, occupied)
    if names:
        edits = {}
        for n in identifiers:
            if n.id in names:
                edits.setdefault(n.lineno - 1, []).append((n.col_offset, n.end_col_offset, names[n.id]))
        # AST columns are UTF-8 byte offsets into the indented source.
        for i, changes in edits.items():
            text, level, node = lines[i]
            prefix = 4 * level
            data = text.encode()
            for start, end, replacement in sorted(changes, reverse=True):
                data = data[: start - prefix] + replacement.encode() + data[end - prefix :]
            lines[i] = data.decode(), level, node

    result = []
    for text, level, node in lines:
        if getattr(node, "op", None) == "read":
            fd, size = node.extra
            if fd == 0 and not used[node.value]:
                text = f"sys.stdin.buffer.read({size})"
            elif is_op(fd, "file") and isinstance(fd.left, str) and used[fd.left] == 1 and result:
                previous, indent, opened = result[-1]
                if indent == level and getattr(opened, "op", None) == "open" and opened.value == fd.left:
                    path = previous.removeprefix(f"{opened.value} = ")
                    result[-1:] = [
                        ("try:", level, opened),
                        (f"with {path} as {opened.value}:", level + 1, opened),
                        (text, level + 2, node),
                        ("except OSError:", level, opened),
                        (f"{node.value} = b''", level + 1, node),
                    ]
                    continue
        result.append((text, level, node))
    return result


def render(body: tuple[Branch | Event, ...], entry: int) -> tuple[str, InstructionMapping, PositionMapping]:
    """Generate a complete module and map emitted lines back to native instructions."""
    lines = [
        ("def main():", 0, None),
        ("# Approximate Python: native memory and error semantics are simplified.", 1, None),
        *_lines(body, 1),
    ]
    tree = ast.parse("\n".join("    " * level + text for text, level, _ in lines))
    if any(isinstance(node, Event) and node.op == "read" for _, _, node in lines):
        lines = _readable_io(lines, tree)
    if any(isinstance(n, ast.Name) and n.id == "sys" for n in ast.walk(tree)):
        lines[2:2] = [("import sys", 1, None), ("", 0, None)]
    output = []
    by_address = InstructionMapping()
    by_position = PositionMapping()
    by_address.add_mapping(entry, 0)
    pos = 0
    for text, level, origin in lines:
        line = "    " * level + text + "\n"
        if origin is not None:
            nodes = origin if isinstance(origin, tuple) else (origin,)
            for node in nodes:
                by_address.add_mapping(node.addr, pos)
            by_position.add_mapping(pos, len(line) - 1, nodes[0].addr)
        output.append(line)
        pos += len(line)
    output.append('\nif __name__ == "__main__":\n    raise SystemExit(main())\n')
    source = "".join(output)
    ast.parse(source)
    return source, by_address, by_position
