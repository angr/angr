from __future__ import annotations

import pickle
from contextlib import redirect_stdout
from io import StringIO
from unittest import TestCase
from unittest.mock import patch

import angr
from angr import claripy
from angr.state_plugins.solver import SimSolver
from angr.storage.file import SimPackets, SimPacketsStream
from tests.common import minimal_project
from tests.perf.perf_posix_dumps import replay_output


def _state():
    return angr.SimState(project=minimal_project("AMD64"))


def _packet(data):
    return claripy.BVV(data), claripy.BVV(len(data), 64)


def _stdout(state):
    fd = state.posix.get_fd(1)
    assert fd is not None
    return fd


class TestPacketOutput(TestCase):
    """Repeated standard stream reads follow state and packet changes."""

    def test_concrete_output_across_forks(self):
        state = _state()
        fd = _stdout(state)
        fd.write_data(b"one\0")
        fd.write_data(b"two", size=2)
        fd.write_data(b"unused", size=0)
        self.assertEqual(state.posix.dumps(1), b"one\0tw")
        self.assertEqual(state.posix.stdout.concretize(), [b"one\0", b"tw", b""])
        child = state.copy()
        with patch.object(child.solver, "eval", wraps=child.solver.eval) as evaluate:
            self.assertEqual(child.posix.dumps(1), b"one\0tw")
            evaluate.assert_not_called()
        _stdout(child).write_data(b"o!")
        fd.write_data(b"o.")
        self.assertEqual(child.posix.dumps(1), b"one\0two!")
        self.assertEqual(state.posix.dumps(1), b"one\0two.")
        self.assertEqual(child.posix.dumps(2), b"")
        assert state.posix.stdout.content is not child.posix.stdout.content

    def test_symbolic_packet_and_length_are_reevaluated(self):
        state = _state()
        data = claripy.BVS("data", 8)
        size = claripy.BVS("length", 64)
        state.add_constraints(size <= 2)
        fd = _stdout(state)
        fd.write_data(b"prefix:")
        fd.write_data(data)
        fd.write_data(b"ab", size=size)
        _ = state.posix.dumps(1)
        self.assertEqual(state.posix.dumps(1, extra_constraints=(size == 1, data == 88)), b"prefix:Xa")
        child = state.copy()
        child.add_constraints(size == 0, data == 89)
        state.add_constraints(size == 2, data == 90)
        self.assertEqual(child.posix.dumps(1), b"prefix:Y")
        self.assertEqual(state.posix.dumps(1), b"prefix:Zab")

    def test_zeroes_and_partial_packets(self):
        state = _state()
        fd = _stdout(state)
        for data, length in ((b"", 0), (b"\0\0\xffa", 3), (b"\x80", 1), (b"\xff", 0)):
            fd.write_data(data, size=length)
            self.assertEqual(state.posix.dumps(1), b"".join(state.posix.stdout.concretize()))
        self.assertEqual(state.posix.dumps(1), b"\0\0\xff\x80")

    def test_short_write_converts_only_the_written_bytes(self):
        state = _state()
        data = claripy.BVV(b"abc" + bytes(65536))
        _stdout(state).write_data(data, size=0)
        _stdout(state).write_data(data, size=3)
        original = claripy.ast.BV.concrete_value

        def checked(expr):
            self.assertLessEqual(len(expr), state.arch.bits)
            return original.__get__(expr)

        with patch.object(claripy.ast.BV, "concrete_value", property(checked)):
            self.assertEqual(state.posix.dumps(1), b"abc")

    def test_solver_and_annotation_fallbacks(self):
        state = _state()
        _stdout(state).write_data(b"a")
        self.assertEqual(state.posix.dumps(1), b"a")
        _stdout(state).write_data(claripy.BVV(b"b").annotate(claripy.Annotation()))
        with patch.object(state.solver, "eval", wraps=state.solver.eval) as evaluate:
            self.assertEqual(state.posix.dumps(1), b"ab")
            evaluate.assert_called()

        class CustomSolver(SimSolver):
            """Custom evaluation must also apply to a previously cached prefix."""

        state.register_plugin("solver", CustomSolver())
        with patch.object(state.solver, "eval", wraps=state.solver.eval) as evaluate:
            self.assertEqual(state.posix.dumps(1), b"ab")
            self.assertEqual(evaluate.call_count, 4)

    def test_replay_output(self):
        with redirect_stdout(StringIO()):
            replay_output(b"first\nsecond\nthird")

    def test_merged_output_depends_on_branch(self):
        state = _state()
        _stdout(state).write_data(b"answer=")
        self.assertEqual(state.posix.dumps(1), b"answer=")
        other = state.copy()
        _stdout(state).write_data(b"yes")
        _stdout(other).write_data(b"no")
        self.assertEqual(state.posix.dumps(1), b"answer=yes")
        self.assertEqual(other.posix.dumps(1), b"answer=no")
        merged, conditions, _ = state.merge(other)
        for condition, expected in zip(conditions, (b"answer=yes", b"answer=no"), strict=True):
            branch = merged.copy()
            branch.add_constraints(condition)
            self.assertEqual(branch.posix.dumps(1), expected)

    def test_packet_list_edits_and_pickle(self):
        state = _state()
        history = state.posix.stderr.content
        history.extend([_packet(b"a"), _packet(b"b")])
        self.assertEqual(state.posix.dumps(2), b"ab")
        history[0] = _packet(b"c")
        self.assertEqual(state.posix.dumps(2), b"cb")
        history[:] = [_packet(b"d"), _packet(b"e")]
        self.assertEqual(state.posix.dumps(2), b"de")
        history.reverse()
        self.assertEqual(state.posix.dumps(2), b"ed")
        history.insert(1, _packet(b"f"))
        self.assertEqual(state.posix.dumps(2), b"efd")
        del history[0]
        self.assertEqual(state.posix.dumps(2), b"fd")
        history.pop()
        self.assertEqual(state.posix.dumps(2), b"f")
        history *= 2
        self.assertEqual(state.posix.dumps(2), b"ff")
        history += [_packet(b"x")]
        self.assertEqual(state.posix.dumps(2), b"ffx")
        restored, alias = pickle.loads(pickle.dumps((state.posix.stderr, history)))
        self.assertIs(type(restored.content), list)
        self.assertIs(restored.content, alias)
        restored.set_state(state)
        self.assertEqual(restored.concretize_flat(), b"ffx")
        alias[0] = _packet(b"g")
        self.assertEqual(restored.concretize_flat(), b"gfx")
        copied = restored.copy({})
        copied.set_state(state)
        with patch.object(state.solver, "eval", wraps=state.solver.eval) as evaluate:
            self.assertEqual(copied.concretize_flat(), b"gfx")
            evaluate.assert_not_called()
        history.sort(key=lambda item: item[0].concrete_value, reverse=True)
        self.assertEqual(state.posix.dumps(2), b"xff")
        history.remove(history[0])
        self.assertEqual(state.posix.dumps(2), b"ff")
        history.clear()
        self.assertEqual(state.posix.dumps(2), b"")
        # Plain lists can come from old pickles or a replacement by the caller.
        state.posix.stderr.content = [_packet(b"y")]
        self.assertEqual(state.posix.dumps(2), b"y")
        state.posix.stderr.content[0] = _packet(b"z")
        self.assertEqual(state.posix.dumps(2), b"z")

    def test_mutable_packet_is_never_cached(self):
        state = _state()
        packet = list(_packet(b"x"))
        state.posix.stderr.content.append(packet)
        self.assertEqual(state.posix.dumps(2), b"x")
        packet[0] = claripy.BVV(b"y")
        self.assertEqual(state.posix.dumps(2), b"y")

    def test_initial_packets_and_custom_stream(self):
        state = _state()
        packets = SimPackets("test", content=[b"a", _packet(b"bc")])
        packets.set_state(state)
        state.posix.stdin = packets
        self.assertEqual(state.posix.dumps(0), b"abc")

        class CustomStream(SimPacketsStream):
            """A stream with a different concrete representation."""

            def concretize(self, **kwargs):
                return [b"custom"]

        state.posix.stdout = CustomStream("test")
        state.posix.stdout.set_state(state)
        self.assertEqual(state.posix.dumps(1), b"custom")
