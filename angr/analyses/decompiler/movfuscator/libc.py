"""Effects of verified i386 libc calls, including calls via a signal trampoline."""

from __future__ import annotations

from dataclasses import dataclass

from angr.analyses.decompiler.printf_format import Field, parse_format
from angr.utils.bits import sign_extend

from .tables import Unsupported
from .values import Expr, integer, is_op


@dataclass(frozen=True, slots=True)
class Event:
    """A recovered library call or buffer edit and its native instruction address."""

    addr: int
    op: str
    value: object
    extra: object = None


def integer_output_run(body, start) -> list[int] | None:
    """Collect consecutive single-integer outputs at the same printf site."""
    event = body[start]
    if not isinstance(event.extra, tuple) or len(event.extra) != 1 or not isinstance(event.extra[0], int):
        return None
    field = next(f for f in event.value if isinstance(f, Field))
    if field.kind not in "diuoxX":
        return None
    numbers = []
    for item in body[start:]:
        if (
            not isinstance(item, Event)
            or item.addr != event.addr
            or item.op != event.op
            or item.value != event.value
            or not isinstance(item.extra, tuple)
            or len(item.extra) != 1
            or not isinstance(item.extra[0], int)
        ):
            break
        n = item.extra[0]
        numbers.append(sign_extend(n, 32) if field.kind in "di" else n)
    if len(numbers) < 3:
        return None
    return numbers


def _literal(state, address):
    data = bytearray()
    for i in range(4096):
        c = integer(state.mem.load(integer(address) + i, 1))
        if not c:
            return data.decode("ascii")
        data.append(c)
    raise Unsupported("unterminated string")


def _string(state, address):
    """Require a known terminator, including for fixed-length binary reads."""
    address = integer(address)
    if address not in state.mem.inputs:
        return _literal(state, address).encode("ascii")
    size, var = state.mem.inputs[address]
    if state.mem.load(address + size - 1, 1) != 0:
        raise Unsupported("unbounded C string")
    if var in state.mem.partial_strings:
        return Expr("partial_string", var, state.mem.partial_strings[var])
    return Expr("cstring", var)


def _format(state, addr, sp, text):
    parts = parse_format(text)
    if parts is None:
        raise Unsupported("unsupported printf format")
    args = []
    for field in parts:
        if not isinstance(field, Field):
            continue
        if (
            field.kind not in "diuoxXsc"
            or field.length not in ("", "hh", "h", "l", "z", "t")
            or len(args) >= 32
            or int(field.width or 0) > 4096
            or (field.precision or 0) > 4096
        ):
            raise Unsupported("unsupported printf argument")
        sp += 4
        value = state.mem.load(sp, 4)
        args.append(_string(state, value) if field.kind == "s" else value)
    if not args:
        return Event(addr, "printf", text.replace("%%", "%"))
    return Event(addr, "format", tuple(parts), tuple(args))


def external_call(obj, state, addr, name, events, *, tail=False, resume=None):
    sp = integer(state.regs["esp"])
    # CALL would push a return address, whereas a jump enters the PLT
    # with the return slot already present (even for a noreturn exit).
    if tail:
        if name not in {"exit", "_exit"} and (resume is None or state.mem.load(sp, 4) != resume):
            raise Unsupported("unverified synthetic return address")
        sp += 4
        state.regs["esp"] = sp
    arg = state.mem.load(sp, 4)
    result = Expr("unknown", addr)
    if name == "sigaction":
        handler = state.mem.load(integer(state.mem.load(sp + 4, 4)), 4)
        if arg not in (4, 11) or arg in state.handlers or state.mem.load(sp + 8, 4) != 0:
            raise Unsupported("unexpected signal setup")
        state.handlers[arg] = integer(handler)
        result = 0
    elif name == "printf":
        event = _format(state, addr, sp, _literal(state, arg))
        events.append(event)
        if isinstance(event.value, str):
            result = len(event.value)
    elif name == "puts":
        events.append(Event(addr, name, _string(state, arg)))
    elif name == "getchar":
        var = state.mem.input_name("char")
        events.append(Event(addr, name, var))
        result = Expr("getc", var)
    elif name == "putchar":
        events.append(Event(addr, name, arg))
    elif name == "strcmp":
        lhs, rhs = _string(state, arg), _string(state, state.mem.load(sp + 4, 4))
        # Only a zero test can be substituted by C string equality.
        result = 0 if lhs == rhs else Expr("strcmp", lhs, rhs)
    elif name == "open" and state.mem.load(sp + 4, 4) == 0:
        var = state.mem.input_name("file")
        events.append(Event(addr, "open", var, _string(state, arg)))
        result = Expr("file", var)
    elif name == "read" and (arg == 0 or is_op(arg, "file")):
        dest = integer(state.mem.load(sp + 4, 4))
        size = integer(state.mem.load(sp + 8, 4))
        var = state.mem.input_name("chunk" if arg == 0 else "file_data")
        # The Linux signal frame and earlier library calls can leave residue
        # on the virtual stack even if the file image contains all zeroes.
        # A short read into such a slot does not define a C string unless
        # the bytes read already contain a NUL.
        if (
            arg != 0
            and 0 < size <= 4096
            and sp <= dest < state.stack_top
            and not all(dest + i in state.mem.cells for i in range(size))
        ):
            state.mem.partial_strings[var] = size
        state.mem.input_bytes(dest, size, var, terminated=False)
        events.append(Event(addr, "read", var, (arg, size)))
        result = Expr("size", var, size)
    elif name == "fgets":
        dest = integer(arg)
        limit = integer(state.mem.load(sp + 4, 4))
        stdin = obj.get_symbol("stdin")
        if (
            stdin is None
            or not any(
                r.rebased_addr == stdin.rebased_addr
                and type(r).__name__.endswith("_COPY")
                and r.symbol is not None
                and r.symbol.name == "stdin"
                for r in obj.relocs
            )
            or any(stdin.rebased_addr + i in state.mem.cells for i in range(4))
            or not integer(state.mem.load(stdin.rebased_addr, 4))
            or state.mem.load(sp + 8, 4) != state.mem.load(stdin.rebased_addr, 4)
        ):
            raise Unsupported("unknown input stream")
        var = state.mem.input_name("line")
        state.mem.input_bytes(dest, limit, var, terminated=True)
        events.append(Event(addr, "fgets", var, limit - 1))
        result = dest
    elif name == "strlen":
        string = _string(state, arg)
        if is_op(string, "partial_string"):
            raise Unsupported("length of a potentially uninitialized string")
        result = len(string) if isinstance(string, bytes) else Expr("length", string.left)
    elif name in {"exit", "_exit"}:
        events.append(Event(addr, "exit", arg))
        return True
    else:
        raise Unsupported("unknown library transfer")
    state.regs.update(eax=result, ecx=Expr("unknown", addr), edx=Expr("unknown", addr))
    state.comparison = None
    return False
