from __future__ import annotations

import pickle
from unittest import TestCase
from unittest.mock import patch

import angr
from angr.codenode import BlockNode
from angr.knowledge_plugins.functions import Function


def _function(code=b"\x90" * 32):
    project = angr.load_shellcode(code, arch="AMD64", load_address=0x1000)
    return Function(project.kb.functions, 0x1000, name="test", syscall=False, is_simprocedure=False)


def _check_against_blocks(func):
    sizes = {}
    covering = {}
    for block in func.blocks:
        end = block.addr + block.size
        starts = list(block.instruction_addrs)
        for index, start in enumerate(starts):
            last = index == len(starts) - 1
            sizes.setdefault(start, (block.addr + block.size if last else starts[index + 1]) - start)
            for addr in range(start, end if last else starts[index + 1]):
                covering.setdefault(addr, start)
    for addr in range(0xFFF, 0x1022):
        assert func.instruction_size(addr) == sizes.get(addr)
        assert func.addr_to_instruction_addr(addr) == covering.get(addr)


class TestInstructionLookup(TestCase):
    """Instruction queries use current graph ranges and bytes."""

    def test_overlapping_blocks_preserve_registration_order(self):
        for reverse in (False, True):
            func = _function()
            # A two-byte NOP overlays two one-byte NOPs. Each block supplies its own bytes.
            blocks = [BlockNode(0x1004, 2, bytestr=b"\x66\x90"), BlockNode(0x1000, 12, bytestr=b"\x90" * 12)]
            for block in reversed(blocks) if reverse else blocks:
                func.register(True, block)
            func.register(True, BlockNode(0x1007, 0))
            func.register(False, BlockNode(0x1010, 4))
            _check_against_blocks(func)
            self.assertEqual(func.instruction_size(0x1004), 1 if reverse else 2)
            self.assertEqual(func.addr_to_instruction_addr(0x1005), 0x1005 if reverse else 0x1004)
            self.assertEqual(func.instruction_size(0x1005), 1)

    def test_lookup_after_graph_changes(self):
        func = _function()
        func.register(True, BlockNode(0x1000, 6))
        func.register(True, BlockNode(0x1004, 2, bytestr=b"\x66\x90"))
        self.assertEqual(func.instruction_size(0x1004), 1)
        self.assertIsNone(func.instruction_size(0x1010))
        func.register(True, BlockNode(0x1010, 4))
        self.assertEqual(func.instruction_size(0x1010), 1)
        func.normalize()
        self.assertEqual(func.instruction_size(0x1004), 2)
        _check_against_blocks(func)
        other = func.copy()
        func.clear_transition_graph()
        self.assertIsNone(func.instruction_size(0x1000))
        self.assertIsNone(func.addr_to_instruction_addr(0x1010))
        _check_against_blocks(other)

    def test_explicit_cache_clear(self):
        func = _function()
        func.register(True, BlockNode(0x1000, 4))
        func.register(True, BlockNode(0x1004, 4))
        self.assertEqual(func.instruction_size(0x1005), 1)
        self.assertIsNotNone(func._block_ranges)  # pylint: disable=protected-access
        func.clear_cache()
        self.assertIsNone(func._block_ranges)  # pylint: disable=protected-access
        self.assertEqual(func.addr_to_instruction_addr(0x1005), 0x1005)

    def test_lookup_tracks_current_bytes(self):
        func = _function()
        func.register(True, BlockNode(0x1000, 4))
        func.register(True, BlockNode(0x1004, 4))
        self.assertEqual(func.instruction_size(0x1004), 1)
        self.assertEqual(func.instruction_size(0x1000), 1)
        assert func.project is not None
        func.project.kb.patches.add_patch(0x1000, b"\x66\x90")
        self.assertEqual(func.instruction_size(0x1000), 2)
        self.assertEqual(func.addr_to_instruction_addr(0x1001), 0x1000)
        func.project.kb.patches.remove_patch(0x1000)
        self.assertEqual(func.instruction_size(0x1000), 1)

    def test_thumb_addresses_keep_the_mode_bit(self):
        project = angr.load_shellcode(b"\x00\xbf" * 8, arch="ARMEL", load_address=0x1000)
        func = Function(project.kb.functions, 0x1001, name="test", syscall=False, is_simprocedure=False)
        for addr in (0x1009, 0x1001):
            func.register(True, BlockNode(addr, 8, thumb=True))
        self.assertEqual(func.instruction_size(0x100B), 2)
        self.assertEqual(func.addr_to_instruction_addr(0x100C), 0x100B)
        _check_against_blocks(func)

    def test_lookup_lifts_only_candidates_and_does_not_pickle_index(self):
        func = _function()
        for i in range(0, 32, 2):
            func.register(True, BlockNode(0x1000 + i, 2))
        assert func.project is not None
        factory = func.project.factory
        with patch.object(factory, "block", wraps=factory.block) as lift:
            self.assertEqual(func.instruction_size(0x101F), 1)
            self.assertIsNone(func.addr_to_instruction_addr(0xFFF))
            self.assertIsNone(func.instruction_size(0x1020))
            self.assertEqual([call.args[0] for call in lift.call_args_list], [0x101E])
        self.assertNotIn("_block_ranges", func.__getstate__())
        restored = pickle.loads(pickle.dumps(func))
        assert restored._block_ranges is None  # pylint: disable=protected-access
        restored._project = func.project  # pylint: disable=protected-access
        _check_against_blocks(restored)
