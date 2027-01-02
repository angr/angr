"""Lower a recovered MOV entry to structured AIL for the regular C generator.

Only the paths and effects of the abstract interpreter are represented here.
The synthetic locals belong to the recovered entry, not to the native
function's register file or to its original stack frame.
"""

from __future__ import annotations

import re
from itertools import count

from angr import ailment
from angr.ailment import BinaryOpKind, Expr, Stmt, UnaryOpKind
from angr.analyses.decompiler.printf_format import Field
from angr.analyses.decompiler.structured_codegen.base import CConstantType
from angr.analyses.decompiler.structurer_nodes import CascadingConditionNode, ConditionNode, LoopNode, SequenceNode
from angr.analyses.decompiler.variable_map import VariableMap
from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.functions import Function
from angr.procedures import SIM_LIBRARIES
from angr.sim_type import SimTypeArray, SimTypeChar, SimTypeFunction, SimTypeInt, SimTypePointer
from angr.sim_variable import SimMemoryVariable, SimTemporaryVariable
from angr.utils.bits import sign_extend

from .conditions import decision
from .libc import Event, integer_output_run
from .lifter import Branch
from .tables import Unsupported
from .values import Expr as Value
from .values import is_op

_OPS = {
    "+": "Add",
    "-": "Sub",
    "&": "And",
    "|": "Or",
    "^": "Xor",
    "bool&": "LogicalAnd",
    "bool|": "LogicalOr",
    "==": "CmpEQ",
    "!=": "CmpNE",
    "<": "CmpLT",
}

_PROMPT = re.compile(
    r"\s*(?:(?:please\s+)?enter\s+(?:(?:an?|the|your)\s+)?)?([a-z][a-z0-9_]{0,30})\s*[:?]\s*",
    re.IGNORECASE | re.ASCII,
)
_RESERVED = frozenset(
    """
    auto break case char const continue default do double else enum extern float for goto if inline int long register
    restrict return short signed sizeof static struct switch typedef union unsigned void volatile while alignas alignof
    bool constexpr false nullptr static_assert thread_local true typeof typeof_unqual
    stdin stdout stderr argc argv i main discard errno size_t
    """.split()  # noqa: SIM905
)


class AILBuilder:
    """Build typed AIL without changing the project's native names or prototypes."""

    def __init__(self, project):
        self.project = project
        self.kb = KnowledgeBase(project)
        self.entry = self.addr = project.entry
        self.arch = project.arch
        self.ids = count(1)
        self.variable_map = VariableMap()
        self.variables = {}
        self.const_formats = {}
        self.int_ty = SimTypeInt().with_arch(self.arch)
        self.uint_ty = SimTypeInt(signed=False).with_arch(self.arch)
        self.char_ty = SimTypeChar().with_arch(self.arch)
        self.char_ptr = SimTypePointer(self.char_ty).with_arch(self.arch)
        self.argv_ty = SimTypePointer(self.char_ptr).with_arch(self.arch)
        self.used_sizes = set()
        self.sizes = {}
        self.offsets = {}
        self.names = {}
        self.used_inputs = set()
        self.used_argc = False

    def _var(self, name, ty=None):
        if name not in self.variables:
            if ty is None:
                raise Unsupported(f"unknown input {name}")
            var = SimTemporaryVariable(next(self.ids), ty.size // 8)
            var.name = var.ident = self.names.get(name, name)
            var.region = self.entry
            self.kb.dec_variables[self.entry].set_variable_type(var, ty)
            self.variables[name] = var
        return self.variables[name]

    def _ref(self, name, ty=None):
        var = self._var(name, ty)
        # Use a pointer-sized reference for arrays even when the buffer is large.
        if name in self.sizes:
            ref = Expr.StackBaseOffset(next(self.ids), 32, self.offsets[name], ins_addr=self.addr)
        else:
            ref = Expr.VirtualVariable(
                next(self.ids), var.tmp_id, 32, Expr.VirtualVariableCategory.TMP, oident=var.tmp_id, ins_addr=self.addr
            )
        self.variable_map.set_variable(ref, var)
        return ref

    def _stdin(self):
        stdin = self.project.loader.main_object.get_symbol("stdin")
        if stdin is None:
            raise Unsupported("missing stdin")
        var = SimMemoryVariable(stdin.rebased_addr, 4, name="stdin", ident="stdin")
        self.kb.dec_variables.global_manager.set_variable_type(var, self._prototype("fgets").args[2])
        ref = Expr.Load(next(self.ids), self._num(stdin.rebased_addr), 4, self.arch.memory_endness, ins_addr=self.addr)
        self.variable_map.set_variable(ref, var)
        return ref

    def _num(self, value, bits=32, *, signed=False, char=False, hexadecimal=False):
        value &= (1 << bits) - 1
        if signed:
            value = sign_extend(value, bits)
            # The literal 2147483648 is a long on LP64 hosts, even under a
            # unary minus. Keep INT_MIN an int in variadic calls.
            if value == -0x80000000:
                return self._op("Sub", self._num(-0x7FFFFFFF, signed=True), self._num(1, signed=True), signed=True)
        expr = Expr.Const(next(self.ids), value, bits, ins_addr=self.addr)
        if bits == 32:
            ty = self.int_ty if signed else self.uint_ty
            self.variable_map.set_reference_values(expr, {ty: value})
        if char and 32 <= value < 127 and value != ord("'"):
            self.const_formats[self.addr, CConstantType.INT.value, str(value)] = {"char": True}
        elif (char and 128 <= value <= 255) or hexadecimal:
            self.const_formats[self.addr, CConstantType.INT.value, str(value)] = {"hex": True}
        elif value < 0 or value >= 0x80000000:
            self.const_formats[self.addr, CConstantType.INT.value, str(value)] = {"hex": value > 0}
        return expr

    def _string(self, value):
        if isinstance(value, str):
            value = value.encode("ascii")
        ref = Expr.Const(
            next(self.ids), self.kb.custom_strings.allocate(value), 32, ins_addr=self.addr, display_hint="byte_string"
        )
        self.variable_map.set_custom_string(ref)
        self.variable_map.set_reference_values(ref, {self.char_ptr: value})
        return ref

    def _op(self, op, left, right, *, signed=False):
        return Expr.BinaryOp(next(self.ids), BinaryOpKind.from_name(op), [left, right], signed, ins_addr=self.addr)

    def _combine(self, op, values):
        values = iter(values)
        result = next(values)
        for value in values:
            result = self._op(op, result, value)
        return result

    def _prototype(self, name):
        proto = SIM_LIBRARIES["libc.so.6"][0].get_prototype(name, arch=self.arch)
        if proto is None:
            raise Unsupported(f"missing libc prototype for {name}")
        if name == "read":
            return SimTypeFunction(proto.args, self.int_ty).with_arch(self.arch)
        if name == "open":
            return SimTypeFunction(proto.args[:2], self.int_ty, variadic=True).with_arch(self.arch)
        return proto

    def _call(self, name, *args):
        call = Expr.Call(next(self.ids), name, args=list(args), bits=32, ins_addr=self.addr)
        self.variable_map.set_prototype(call, self._prototype(name))
        return call

    def _invoke(self, name, *args, dest=None):
        return Stmt.SideEffectStatement(next(self.ids), self._call(name, *args), ret_expr=dest, ins_addr=self.addr)

    def _block(self, *stmts):
        return ailment.Block(self.addr, 0, statements=list(stmts), idx=next(self.ids))

    def _buffer(self, name):
        name = name.removesuffix("_trimmed")
        if name not in self.sizes:
            raise Unsupported("missing input buffer")
        return self._ref(name, SimTypeArray(self.char_ty, self.sizes[name]).with_arch(self.arch))

    def _byte(self, name, index):
        name = name.removesuffix("_trimmed")
        if is_op(index, "size") and index.left == name:
            offset = self._op("Sub", self._expr(index), self._num(1))
            addr = self._op("Add", self._buffer(name), offset)
            return Expr.Load(next(self.ids), addr, 1, self.arch.memory_endness, ins_addr=self.addr)
        if not isinstance(index, int) or not 0 <= index < self.sizes.get(name, 0):
            raise Unsupported("out of bounds byte access")
        base = self._buffer(name)
        addr = self._op("Add", base, self._num(index)) if index else base
        byte = Expr.Load(next(self.ids), addr, 1, self.arch.memory_endness, ins_addr=self.addr)
        self.variable_map.set_variable(byte, self._var(name), index)
        return byte

    def _string_comparison(self, left, right, equal):
        # A short read into a stack slot does not establish a string unless
        # the bytes actually read include a terminator.
        tests = []
        for value in (left, right):
            if is_op(value, "partial_string"):
                length = self._ref(f"{value.left}_size", self.int_ty)
                # Only inspect bytes actually returned by read. A negative
                # count must never be passed as a size_t to memchr.
                tests.append(self._op("CmpGT" if equal else "CmpLE", length, self._num(0, signed=True), signed=True))
                complete = self._op("CmpEQ", length, self._num(value.right))
                nul = self._call("memchr", self._buffer(value.left), self._num(0), length)
                terminated = self._op("LogicalOr", complete, self._op("CmpNE", nul, self._num(0)))
                tests.append(terminated if equal else self._op("CmpEQ", terminated, self._num(0, 1)))
        cmp = self._call("strcmp", self._expr(left), self._expr(right))
        tests.append(self._op("CmpEQ" if equal else "CmpNE", cmp, self._num(0)))
        return self._combine("LogicalAnd" if equal else "LogicalOr", tests)

    def _bytes(self, byte, expected):
        name, offset = byte.left, byte.right
        if len(expected) == 1:
            return self._op("CmpEQ", self._byte_value(byte, expected[0]), self._num(expected[0], char=True))
        if offset + len(expected) > self.sizes.get(name.removesuffix("_trimmed"), 0):
            raise Unsupported("out of bounds comparison")
        data = self._buffer(name)
        if offset:
            data = self._op("Add", data, self._num(offset))
        cmp = self._call("memcmp", data, self._string(expected), self._num(len(expected)))
        return self._op("CmpEQ", cmp, self._num(0))

    def _byte_value(self, value, maximum=255):
        """Plain char promotes to a signed int on i386. Preserve its byte value."""
        if not is_op(value, "byte", "last_byte"):
            return self._expr(value)
        byte = Expr.Convert(next(self.ids), 8, 32, False, self._byte(value.left, value.right), ins_addr=self.addr)
        return byte if maximum < 128 else self._op("And", byte, self._num(255))

    def _expr(self, x):
        if isinstance(x, int):
            return self._num(x)
        if isinstance(x, bytes):
            return self._string(x)
        left, right = x.left, x.right
        if x.op == "argc":
            self.used_argc = True
            return self._ref("argc", self.int_ty)
        if x.op in {"cstring", "partial_string"}:
            return self._buffer(left)
        if x.op == "length":
            return self._call("strlen", self._buffer(left))
        if x.op == "size":
            return self._ref(left + "_size", self.int_ty)
        if x.op == "positive":
            return self._op("CmpGT", self._expr(left), self._num(0, signed=True), signed=True)
        if x.op == "file":
            return self._ref(left)
        if x.op == "getc":
            return self._ref("ch" + left.removeprefix("char"))
        if x.op == "choice":
            no, yes = x.pair
            return Expr.ITE(next(self.ids), self._expr(left), self._expr(yes), self._expr(no), ins_addr=self.addr)
        if x.op == "part":
            offset, size = x.pair
            if offset < 0 or size not in (1, 2, 4) or offset + size > 4:
                raise Unsupported("invalid word slice")
            value = self._expr(left)
            if offset:
                value = self._op("Shr", value, self._num(offset * 8))
            return self._op("And", value, self._num((1 << (size * 8)) - 1))
        if x.op == "exact":
            return self._op("CmpEQ", self._call("strcmp", self._buffer(left), self._string(right)), self._num(0))
        if x.op == "bytes":
            return self._bytes(left, right)
        if x.op == "range":
            lo, hi = right
            value = self._byte_value(left, hi)
            return self._op(
                "LogicalAnd",
                self._op("CmpGE", value, self._num(lo, char=True)),
                self._op("CmpLE", value, self._num(hi, char=True)),
            )
        if x.op == "in":
            value = self._byte_value(left, max(right))
            return self._combine("LogicalOr", (self._op("CmpEQ", value, self._num(n, char=True)) for n in right))
        if x.op in {"byte", "last_byte"}:
            return self._byte_value(x)
        if x.op == "signed" and is_op(left, "byte", "last_byte"):
            return Expr.Convert(next(self.ids), 8, 32, True, self._byte(left.left, left.right), ins_addr=self.addr)
        if x.op == "sign":
            return self._op("Shr", self._expr(left), self._num(7))
        if x.op == "not":
            return Expr.UnaryOp(next(self.ids), UnaryOpKind.Not, self._expr(left), bits=1, ins_addr=self.addr)
        if x.op in {"==", "!="} and (isinstance(left, bytes) or is_op(left, "cstring", "partial_string")):
            return self._string_comparison(left, right, x.op == "==")
        if x.op in {"==", "!="} and is_op(left, "byte") and is_op(right, "byte"):
            return self._op(_OPS[x.op], self._byte(left.left, left.right), self._byte(right.left, right.right))
        if x.op in {"lane&", "lane|", "lane^"}:
            return self._op(_OPS[x.op[-1]], self._expr(left), self._expr(right))
        if x.op in _OPS:
            rhs = (
                self._num(right, signed=True)
                if isinstance(right, int) and x.op in {"==", "!="} and is_op(left, "signed", "getc")
                else self._expr(right)
            )
            if x.op == "+" and isinstance(right, int) and right > 0x7FFFFFFF:
                return self._op("Sub", self._expr(left), self._num((1 << 32) - right))
            return self._op(_OPS[x.op], self._expr(left), rhs)
        raise Unsupported(f"cannot lower native value {x.op}")

    def _printf(self, event, counter=None):
        if event.op == "printf":
            return self._invoke("printf", self._string(event.value.replace("%", "%%")))
        text, args = [], []
        for part in event.value:
            if isinstance(part, str):
                text.append(part.replace("%", "%%"))
                continue
            if not isinstance(part, Field):
                raise Unsupported("unknown printf field")
            # Each validated integer conversion consumes one i386 word.
            # Spell long, t and z conversions using the same-width int form.
            precision = f".{part.precision}" if part.precision is not None else ""
            length = part.length if part.length in {"h", "hh"} else ""
            text.append(f"%{part.flags}{part.width}{precision}{length}{part.kind}")
            arg = event.extra[len(args)]
            if counter is not None:
                args.append(counter)
            elif isinstance(arg, int):
                args.append(
                    self._num(arg, signed=part.kind in "di", char=part.kind == "c", hexadecimal=part.kind in "xX")
                )
            elif part.kind == "c" and is_op(arg, "signed") and is_op(arg.left, "byte", "last_byte"):
                args.append(self._byte(arg.left.left, arg.left.right))
            else:
                args.append(self._expr(arg))
        return self._invoke("printf", self._string("".join(text)), *args)

    def _output_loop(self, body, start):
        numbers = integer_output_run(body, start)
        if not numbers:
            return None
        step = numbers[1] - numbers[0]
        if not step or abs(step) > 0x7FFFFFFF:
            return None
        # Split at discontinuities. Never combine runs across a call site.
        size = next((i for i, n in enumerate(numbers) if n != numbers[0] + i * step), len(numbers))
        last = numbers[size - 1] + step
        if size < 3 or not all(-0x80000000 <= v <= 0x7FFFFFFF for v in (numbers[0], last)):
            return None
        i = self._ref("i", self.int_ty)
        init = Stmt.Assignment(next(self.ids), i, self._num(numbers[0], signed=True), ins_addr=self.addr)
        update = self._op("Add" if step > 0 else "Sub", i, self._num(abs(step)))
        inc = Stmt.Assignment(next(self.ids), i, update, ins_addr=self.addr)
        cond = self._op("CmpLT" if step > 0 else "CmpGT", i, self._num(last, signed=True), signed=True)
        seq = SequenceNode(self.addr, [self._block(self._printf(body[start], i))])
        return size, LoopNode("for", cond, seq, addr=self.addr, initializer=init, iterator=inc)

    def _event(self, event):
        op, value, extra = event.op, event.value, event.extra
        if op in {"printf", "format"}:
            return self._block(self._printf(event))
        if op in {"puts", "putchar"}:
            return self._block(self._invoke(op, self._expr(value)))
        if op == "getchar":
            var = self._ref("ch" + value.removeprefix("char"), self.int_ty) if value in self.used_inputs else None
            return self._block(self._invoke(op, dest=var))
        if op == "open":
            return self._block(self._invoke(op, self._expr(extra), self._num(0), dest=self._ref(value, self.int_ty)))
        if op in {"read", "fgets"}:
            if op == "read" and value not in self.used_inputs and extra[1] == 1:
                # Keep the input consumption even when the destination is dead.
                fd, _ = extra
                scratch = self._buffer("discard")
                length = self._ref(value + "_size", self.int_ty) if value in self.used_sizes else None
                return self._block(self._invoke("read", self._expr(fd), scratch, self._num(1), dest=length))
            buf = self._buffer(value)
            clear = self._invoke("memset", buf, self._num(0), self._num(self.sizes[value]))
            if op == "fgets":
                call = self._invoke(op, buf, self._num(extra + 1), self._stdin())
            else:
                fd, n = extra
                length = self._ref(value + "_size", self.int_ty) if value in self.used_sizes else None
                call = self._invoke(op, self._expr(fd), buf, self._num(n), dest=length)
            return self._block(clear, call)
        if op == "trim":
            buf = self._buffer(value)
            index = self._op("Sub", self._call("strlen", buf), self._num(1))
            target = self._op("Add", buf, index)
            store = Stmt.Store(next(self.ids), target, self._num(0, 8), 1, self.arch.memory_endness, ins_addr=self.addr)
            nonempty = self._op("CmpNE", self._byte(value, 0), self._num(0, 8))
            return ConditionNode(self.addr, None, nonempty, self._block(store))
        if op == "exit":
            result = self._num(value, signed=True) if isinstance(value, int) else self._expr(value)
            return self._block(Stmt.Return(next(self.ids), [result], ins_addr=self.addr))
        raise Unsupported(f"cannot lower {op}")

    def _sequence(self, body):
        seq = SequenceNode(body[0].addr if body else self.addr)
        skip = 0
        for index, item in enumerate(body):
            if index < skip:
                continue
            self.addr = item.addr
            if isinstance(item, Branch):
                tests, yes, no, suffix, _ = decision(item)
                if tests in ([0], [1]):
                    seq.nodes.extend(self._sequence(yes if tests[0] else no).nodes)
                else:
                    condition = self._combine("LogicalAnd", (self._expr(test) for test in tests))
                    then = self._sequence(yes)
                    other = self._sequence(no) if no else None
                    if other and len(other.nodes) == 1 and isinstance(other.nodes[0], ConditionNode):
                        child = other.nodes[0]
                        node = CascadingConditionNode(
                            item.addr, [(condition, then), (child.condition, child.true_node)], child.false_node
                        )
                    else:
                        node = ConditionNode(item.addr, None, condition, then, other)
                    seq.add_node(node)
                seq.nodes.extend(self._sequence(suffix).nodes)
            elif item.op == "format" and (loop := self._output_loop(body, index)):
                length, node = loop
                skip = index + length
                seq.add_node(node)
            else:
                seq.add_node(self._event(item))
        return seq

    def _collect(self, nodes):
        for index, node in enumerate(nodes):
            if isinstance(node, Branch):
                self._collect(node.yes)
                if node.yes != node.no:
                    self._collect(node.no)
                    self._collect((node.test,))
            elif isinstance(node, tuple):
                self._collect(node)
            elif isinstance(node, Value):
                if node.op in {"size", "partial_string"}:
                    self.used_sizes.add(node.left)
                if node.op in {"byte", "last_byte", "length", "cstring", "partial_string", "exact", "getc"}:
                    self.used_inputs.add(str(node.left).removesuffix("_trimmed"))
                self._collect((node.left, node.right))
            elif isinstance(node, Event):
                if node.op in {"read", "fgets"}:
                    fd, n = node.extra if isinstance(node.extra, tuple) else (0, node.extra)
                    if not isinstance(n, int) or not 0 < n <= 4096:
                        raise Unsupported("invalid input size")
                    self.sizes[node.value] = max(n + 1, self.sizes.get(node.value, 0))
                    prev = nodes[index - 1] if index else None
                    if (
                        isinstance(prev, Event)
                        and prev.op == "printf"
                        and isinstance(prev.value, str)
                        and fd == 0
                        and (match := _PROMPT.fullmatch(prev.value))
                    ):
                        label = match[1].lower()
                        if self.names.setdefault(node.value, label) != label:
                            self.names[node.value] = node.value
                elif node.op == "trim":
                    self.used_inputs.add(node.value)
                self._collect((node.value, node.extra))

    def lower(self, program):
        """Produce an independent main function and a structured, tagged AIL body."""
        self._collect(program.body)
        self.sizes["discard"] = 1
        # Give each array a disjoint synthetic stack range. Keep prompt-based
        # names only when they cannot shadow locals, keywords or libc calls.
        offset = 0
        occupied = _RESERVED.union(self.sizes, {f"{name}_size" for name in self.used_sizes})
        for name, size in self.sizes.items():
            offset -= size
            self.offsets[name] = offset
            if name in self.names:
                label = self.names[name]
                if (
                    label in occupied
                    or re.fullmatch(r"(?:file|ch)(?:_\d+)?", label)
                    or SIM_LIBRARIES["libc.so.6"][0].has_prototype(label)
                ):
                    del self.names[name]
                else:
                    occupied = occupied.union({label})
        seq = self._sequence(program.body)
        seq.addr = self.entry
        args = [self._var("argc"), self._var("argv", self.argv_ty)] if self.used_argc else []
        types = [self.int_ty, self.argv_ty] if args else []
        proto = SimTypeFunction(types, self.int_ty).with_arch(self.arch)
        func = Function(self.kb.functions, self.entry, name="main", prototype=proto)
        return func, args, seq
