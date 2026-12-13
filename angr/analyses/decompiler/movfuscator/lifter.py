"""Recover the observable paths in a MOV-only i386 ELF entry point.

This is a static interpreter. No target code, system calls or signal handlers
run on the host. Keep instruction boundaries, including the original
conditional tail calls, which are difficult to reconstruct from structured AIL.
"""

from __future__ import annotations

from dataclasses import dataclass

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from cle import ELF

from .libc import Event, external_call
from .memory import Fork, Memory
from .tables import Tables, Unsupported
from .values import MASK, Expr, binary, bound, integer, invert, is_op, lookup, part, replace_low

_CONDITIONAL_JUMPS = {"je", "jne", "jl", "jge", "jg", "jle", "jb", "jae", "ja", "jbe"}


def _jump_test(op, comparison):
    """Recover the relation requested by Jcc from the most recent CMP."""
    if comparison is None:
        raise Unsupported("unknown flags")
    left, right, size = comparison
    if op in {"je", "jne"}:
        return binary("==" if op == "je" else "!=", left, right)
    if op in {"jl", "jge", "jg", "jle"}:
        # Flipping the sign bit maps signed order onto unsigned order at
        # the width of the original comparison, including byte comparisons.
        sign = 1 << (size * 8 - 1)
        left, right = binary("^", left, sign), binary("^", right, sign)
    if op in {"jg", "jle", "ja", "jbe"}:
        left, right = right, left
    test = binary("<", left, right)
    return invert(test) if op in {"jge", "jle", "jae", "jbe"} else test


@dataclass(frozen=True, slots=True)
class Branch:
    """Exclusive sequences of observable effects selected by a predicate."""

    addr: int
    test: Expr
    yes: tuple[Branch | Event, ...]
    no: tuple[Branch | Event, ...]


@dataclass(frozen=True, slots=True)
class Operand:
    """Decoded x86 operand, with byte offsets for the high halves of 16-bit registers."""

    size: int
    reg: str | None = None
    imm: int | None = None
    base: str | None = None
    index: str | None = None
    scale: int = 1
    disp: int = 0
    offset: int = 0

    @classmethod
    def decode(cls, insn, op):
        if op.size not in (1, 2, 4):
            raise Unsupported("operand width")
        if op.type == X86_OP_REG:
            name = insn.reg_name(op.reg)
            if name == "cs":
                return cls(op.size, reg=name)
            if op.size < 4:
                if name in {"ah", "bh", "ch", "dh"}:
                    return cls(1, reg="e" + name[0] + "x", offset=1)
                if name not in {"al", "bl", "cl", "dl", "ax", "bx", "cx", "dx"}:
                    raise Unsupported("partial register")
                name = "e" + name[0] + "x"
            if name not in {"eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi"}:
                raise Unsupported("special register")
            return cls(op.size, reg=name)
        if op.type == X86_OP_IMM:
            return cls(op.size, imm=op.imm & ((1 << (8 * op.size)) - 1))
        if op.type == X86_OP_MEM and not op.mem.segment and insn.addr_size == 4:
            mem = op.mem
            return cls(
                op.size,
                base=insn.reg_name(mem.base),
                index=insn.reg_name(mem.index),
                scale=mem.scale,
                disp=mem.disp & MASK,
            )
        raise Unsupported("addressing mode")


@dataclass(frozen=True, slots=True)
class Instruction:
    """A supported instruction, including its original fallthrough address."""

    next_addr: int
    op: str
    args: tuple[Operand, ...]


class State:
    """Registers, condition operands, signal handlers and memory for one execution path."""

    def __init__(self, mem):
        self.mem = mem
        self.regs: dict[str, Expr | int] = {"esp": Expr("stack", 0)}
        self.handlers = {}
        self.comparison = None
        self.stack_top = 0

    def copy(self):
        state = State(self.mem.copy())
        state.regs = self.regs.copy()
        state.handlers = self.handlers.copy()
        state.comparison = self.comparison
        state.stack_top = self.stack_top
        return state

    def _reg(self, name):
        if not name:
            return 0
        if name not in self.regs:
            raise Unsupported(f"read from undefined register {name}")
        return self.mem.resolve(self.regs[name])

    def read(self, op):
        if op.imm is not None:
            return op.imm
        if op.reg:
            return part(self._reg(op.reg), op.offset, op.size)
        base, index = self._reg(op.base), self._reg(op.index)
        if is_op(base, "row"):
            if op.disp or op.scale != op.size or op.size != (4 if base.left == "sum" else 1):
                raise Unsupported("invalid column access")
            return lookup(base.left, base.right, index)
        table = self.mem.tables.operations.get((op.disp, op.size))
        if table and (op.index or op.base):
            if table == "nonzero" and op.scale == 1 and op.size == 1:
                return lookup(table, base, index)
            if op.index and not op.base and op.scale == op.size:
                if table in {"sum", "|", "&", "^", "==", "!="}:
                    if bound(index) >= (1 << 17 if table == "sum" else 256):
                        raise Unsupported("row index outside verified table")
                    return Expr("row", table, index)
                return lookup(table, index)
            if not op.index and op.size == 1 and table == "not":
                return lookup(table, base)
            raise Unsupported("unexpected table access")
        if op.scale == op.size and op.index:
            if is_op(base, "choice"):
                if op.disp:
                    raise Unsupported("offset into choice")
                no, yes = base.pair
                return self.mem.choice(
                    base.left, self.mem.select(no, index, op.size), self.mem.select(yes, index, op.size)
                )
            return self.mem.select((integer(base) + op.disp) & MASK, index, op.size)
        if not op.index and not op.disp:
            if is_op(base, "stack") and op.size == 4:
                return Expr("argc", 0)
            if base == 0:
                raise NullRead("null read outside a MOV transfer")
            return self.mem.load(base, op.size)
        return self.mem.load((integer(base) + integer(index) * op.scale + op.disp) & MASK, op.size)

    def write(self, op, value, addr):
        if op.reg:
            if op.reg == "esp" and isinstance(value, int):
                self.stack_top = max(self.stack_top, value)
            if op.size == 4:
                self.regs[op.reg] = value
            elif op.offset:
                previous = integer(self._reg(op.reg))
                self.regs[op.reg] = (previous & ~0xFF00) | integer(value) << 8
            else:
                previous = self.regs.get(op.reg)
                if previous is None:
                    previous = Expr("unknown", op.reg)
                self.regs[op.reg] = replace_low(previous, value, op.size)
            return None
        if op.imm is not None:
            raise Unsupported("invalid destination")
        base = self.mem.destination(self._reg(op.base))
        offset = (op.disp + integer(self._reg(op.index)) * op.scale) & MASK
        if is_op(base, "+") and is_op(base.left, "length") and value == 0 and op.size == 1:
            # buf[strlen(buf) - 1] = 0 is a slice, even for a line without LF.
            start = (integer(base.right) + offset + 1) & MASK
            if start not in self.mem.inputs:
                raise Unsupported("unrecognized string truncation")
            limit, name = self.mem.inputs[start]
            if base.left.left != name:
                raise Unsupported("mismatched string length")
            self.mem.trim(start, name, limit)
            return Event(addr, "trim", name)
        target = (integer(base) + offset) & MASK
        self.mem.store(target, op.size, value)
        return None


class NullRead(Unsupported):
    """An intentional fault, accepted only with a recognized signal trampoline."""


class Lifter:
    """Decode once, then follow the MOV stream under a shared instruction budget."""

    def __init__(self, project, *, max_instructions: int = 1_000_000):
        self.project = project
        self.obj = project.loader.main_object
        if self.project.arch.name != "X86" or not isinstance(self.obj, ELF):
            raise Unsupported("expected an i386 ELF executable")
        self.image = project.loader.memory
        self.tables = Tables(self.image)
        self.code = {}
        # Even short bounded loops can traverse the entire MOV stream on
        # each iteration. Share this limit across all explored paths.
        self.budget = max_instructions
        self.forks = 0
        self.calls = 0
        self.writable = tuple(
            (s.min_addr, s.max_addr + 1)
            for s in self.obj.sections
            if s.is_writable and not s.is_executable and s.name in {".data", ".bss", ".sdata", ".sbss"}
        )

    def _decode(self):
        entry = self.project.entry
        section = self.obj.find_section_containing(entry)
        if not section or not section.is_executable or not 32 <= section.max_addr + 1 - entry <= 512 * 1024:
            raise Unsupported("no bounded executable entry section")
        cs = self.project.arch.capstone
        # Eliminate ordinary startup code before walking a large executable.
        prefix = self.image.load(entry, min(96, section.max_addr + 1 - entry))
        if sum(mnemonic == "mov" for _, _, mnemonic, _ in cs.disasm_lite(prefix, entry, count=12)) < 6:
            raise Unsupported("ordinary startup")
        raw = self.image.load(entry, section.max_addr + 1 - entry)
        for insn in cs.disasm(raw, entry):
            if insn.mnemonic not in {"mov", "cmp", "call", "jmp", "nop"} and insn.mnemonic not in _CONDITIONAL_JUMPS:
                raise Unsupported("not a MOV program")
            args = tuple(Operand.decode(insn, op) for op in insn.operands)
            if self.project.is_hooked(insn.address):
                raise Unsupported("hooked instruction")
            end = insn.address + insn.size
            self.code[insn.address] = Instruction(end, insn.mnemonic, args)
            if insn.mnemonic == "mov" and args[0].reg == "cs":
                break
            if insn.mnemonic == "mov":
                src = args[1]
                if (src.index or src.base) and self.obj.contains_addr(src.disp):
                    self.tables.classify(src.disp, src.size)
        if sum(i.op == "mov" for i in self.code.values()) * 3 < 2 * len(self.code):
            raise Unsupported("not predominantly MOV")
        if not {"sum", "|", "&", "^", "==", "!="}.intersection(self.tables.operations.values()):
            raise Unsupported("missing indexed arithmetic")
        # CLE only reports the preinit array in the main object's initializers.
        callbacks = self.obj.initializers or self.obj.finalizers
        if callbacks or self.obj._init_arr or self.obj._init_func is not None:  # pylint: disable=protected-access
            raise Unsupported("unmodeled startup or termination callbacks")
        self.tables.seal()

    def _call(self, state, addr, target, events, *, tail=False, resume=None):
        name = self.obj.reverse_plt.get(integer(target))
        self.calls += 1
        if self.calls > 256:
            raise Unsupported("external call budget")
        if not name or name not in self.obj.imports or self.project.is_hooked(target):
            raise Unsupported("unverified external call")
        return external_call(self.obj, state, addr, name, events, tail=tail, resume=resume)

    def _trampoline(self, handler):
        section = self.obj.find_section_containing(handler)
        if section is None or not section.is_executable or self.project.is_hooked(handler):
            raise Unsupported("unverified signal handler")
        insns = list(self.project.arch.capstone.disasm(self.image.load(handler, 16), handler, count=2))
        if [i.mnemonic for i in insns] != ["mov", "jmp"] or self.project.is_hooked(insns[1].address):
            raise Unsupported("unknown fault handler")
        operands = [Operand.decode(i, op) for i in insns for op in i.operands]
        dst, stack, jump = operands
        # Both operands must be absolute 32-bit loads. Do not treat a
        # register or an immediate target as a function pointer slot.
        if dst != Operand(4, reg="esp") or not all(op.disp and op == Operand(4, disp=op.disp) for op in (stack, jump)):
            raise Unsupported("unknown fault trampoline")
        return stack, jump

    def _fault(self, state, addr, events, resume):
        if 11 not in state.handlers:
            raise Unsupported("null read without an installed SIGSEGV handler")
        handler = state.handlers[11]
        stack, jump = self._trampoline(handler)
        state.regs["esp"] = state.read(stack)
        # The default backend uses this trampoline for returning calls too.
        # Like an explicit conditional jump, it must have pushed the address
        # immediately after the fault before it can safely resume there.
        return self._call(state, addr, state.read(jump), events, tail=True, resume=resume)

    def _branch(self, state, addr, test):
        self.forks += 1
        if self.forks > 16 or bound(test) != 1:
            raise Unsupported("unbounded branch")
        yes = state.copy()
        yes.mem.facts[test] = state.mem.facts[invert(test)] = 1
        state.mem.facts[test] = yes.mem.facts[invert(test)] = 0
        # Revisit the instruction with a known predicate. This keeps selected
        # stores and conditional tail calls on the same paths as concrete ones.
        return Branch(addr, test, self._path(yes, addr), self._path(state, addr))

    def _path(self, state, addr):
        events = []
        while self.budget > 0:
            self.budget -= 1
            if addr not in self.code:
                raise Unsupported(f"control transfer outside the decoded instructions at {addr:#x}")
            insn = self.code[addr]
            args = insn.args
            nxt = insn.next_addr
            if insn.op == "mov":
                if args[0].reg == "cs":
                    if 4 not in state.handlers:
                        raise Unsupported("illegal MOV without an installed SIGILL handler")
                    nxt = state.handlers[4]
                else:
                    try:
                        value = state.read(args[1])
                        event = state.write(args[0], value, addr)
                    except NullRead:
                        if self._fault(state, addr, events, nxt):
                            return tuple(events)
                        addr = nxt
                        continue
                    except Fork as exc:
                        events.append(self._branch(state, addr, exc.args[0]))
                        return tuple(events)
                    if event:
                        events.append(event)
            elif insn.op == "cmp":
                state.comparison = state.read(args[0]), state.read(args[1]), args[0].size
            elif insn.op in {"call", "jmp"} or insn.op in _CONDITIONAL_JUMPS:
                target = integer(state.read(args[0]))
                if insn.op in _CONDITIONAL_JUMPS:
                    test = state.mem.resolve(_jump_test(insn.op, state.comparison))
                    if not isinstance(test, int):
                        events.append(self._branch(state, addr, test))
                        return tuple(events)
                    if not test:
                        addr = nxt
                        continue
                if target in self.code and insn.op != "call":
                    nxt = target
                elif self._call(state, addr, target, events, tail=insn.op != "call", resume=nxt):
                    return tuple(events)
            addr = nxt
        raise Unsupported("instruction budget")

    def lift(self) -> tuple[Branch | Event, ...]:
        """Interpret the entry without executing target code or modifying the loaded image."""
        if not {"exit", "_exit"}.intersection(self.obj.plt):
            raise Unsupported("missing exit import")
        self._decode()
        state = State(Memory(self.image, self.tables, self.writable))
        return self._path(state, self.project.entry)
