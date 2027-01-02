# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import struct
import unittest

from angr.analyses.cfg.pe_msvc_eh_structs import (
    FUNCINFO64_SIZE,
    FUNCINFO_MAGIC,
    FUNCINFO_MAGIC_V1,
    FUNCINFO_SIZE,
    HANDLERTYPE64_SIZE,
    HANDLERTYPE_SIZE,
    IPTOSTATEMAPENTRY_SIZE,
    TRYBLOCKMAPENTRY_SIZE,
    UNWINDMAPENTRY_SIZE,
    parse_funcinfo,
    parse_handler_array,
    parse_ip_to_state_map,
    parse_try_block_map,
    parse_unwind_map,
)


class _DictMemory:
    def __init__(self) -> None:
        self._buf = bytearray()
        self._base = 0

    @classmethod
    def from_regions(cls, base: int, size: int, chunks: dict[int, bytes]) -> _DictMemory:
        mem = cls()
        mem._base = base
        mem._buf = bytearray(size)
        for va, raw in chunks.items():
            off = va - base
            mem._buf[off : off + len(raw)] = raw
        return mem

    def load(self, addr: int, size: int) -> bytes:
        off = addr - self._base
        if off < 0 or off >= len(self._buf):
            raise KeyError(addr)
        end = min(len(self._buf), off + size)
        return bytes(self._buf[off:end])


class TestPEMsvcEHStructsX64(unittest.TestCase):
    def test_parse_x64_relative_funcinfo_unwind_tryblock_handler_and_iptostate(self):
        image_base = 0x140000000
        fi_rva = 0x29000
        umap_rva = 0x29100
        tbmap_rva = 0x29200
        ht_rva = 0x29300
        ipmap_rva = 0x29400
        dtor_rva = 0x1100
        catch0_rva = 0x1240
        catch1_rva = 0x1280
        type_desc_rva = 0x35000

        fi_bytes = struct.pack(
            "<IIIIIIIiII",
            FUNCINFO_MAGIC,
            2,  # maxState
            umap_rva,
            1,  # nTryBlocks
            tbmap_rva,
            3,  # nIPMapEntries
            ipmap_rva,
            0x20,  # dispUwindHelp
            0,  # dispESTypeList (NULL -> stays 0)
            5,  # EHFlags
        )
        self.assertEqual(len(fi_bytes), FUNCINFO64_SIZE)

        umap_bytes = struct.pack("<iI", -1, 0) + struct.pack("<iI", 0, dtor_rva)
        self.assertEqual(len(umap_bytes), 2 * UNWINDMAPENTRY_SIZE)

        tb_bytes = struct.pack("<iiiII", 0, 1, 2, 2, ht_rva)
        self.assertEqual(len(tb_bytes), TRYBLOCKMAPENTRY_SIZE)

        # Two 20-byte x64 HandlerType entries: typed catch + catch(...) with dispType=0
        ht_bytes = struct.pack("<IIiIi", 0x08, type_desc_rva, 0x48, catch0_rva, 0x38) + struct.pack(
            "<IIiIi", 0x40, 0, 0, catch1_rva, 0x38
        )
        self.assertEqual(len(ht_bytes), 2 * HANDLERTYPE64_SIZE)

        ipmap_bytes = struct.pack("<Ii", 0x1000, -1) + struct.pack("<Ii", 0x1024, 0) + struct.pack("<Ii", 0x1058, 1)
        self.assertEqual(len(ipmap_bytes), 3 * IPTOSTATEMAPENTRY_SIZE)

        mem = _DictMemory.from_regions(
            image_base,
            0x40000,
            {
                image_base + fi_rva: fi_bytes,
                image_base + umap_rva: umap_bytes,
                image_base + tbmap_rva: tb_bytes,
                image_base + ht_rva: ht_bytes,
                image_base + ipmap_rva: ipmap_bytes,
            },
        )

        fi = parse_funcinfo(mem, image_base + fi_rva, image_base=image_base)
        assert fi is not None
        self.assertEqual(fi.magic_number, FUNCINFO_MAGIC)
        self.assertEqual(fi.max_state, 2)
        self.assertEqual(fi.p_unwind_map, image_base + umap_rva)
        self.assertEqual(fi.n_try_blocks, 1)
        self.assertEqual(fi.p_try_block_map, image_base + tbmap_rva)
        self.assertEqual(fi.n_ip_map_entries, 3)
        self.assertEqual(fi.p_ip_to_state_map, image_base + ipmap_rva)
        self.assertEqual(fi.disp_unwind_help, 0x20)
        self.assertEqual(fi.p_es_type_list, 0)
        self.assertEqual(fi.eh_flags, 5)

        unwinds = parse_unwind_map(mem, fi.p_unwind_map, fi.max_state, image_base=image_base)
        self.assertEqual(len(unwinds), 2)
        self.assertEqual(unwinds[0].to_state, -1)
        self.assertEqual(unwinds[0].action, 0)
        self.assertEqual(unwinds[1].to_state, 0)
        self.assertEqual(unwinds[1].action, image_base + dtor_rva)

        try_blocks = parse_try_block_map(mem, fi.p_try_block_map, fi.n_try_blocks, image_base=image_base)
        self.assertEqual(len(try_blocks), 1)
        tb = try_blocks[0]
        self.assertEqual((tb.try_low, tb.try_high, tb.catch_high), (0, 1, 2))
        self.assertEqual(tb.p_handler_array, image_base + ht_rva)
        self.assertEqual(len(tb.handlers), 2)
        self.assertEqual(tb.handlers[0].p_type, image_base + type_desc_rva)
        self.assertEqual(tb.handlers[0].disp_catch_obj, 0x48)
        self.assertEqual(tb.handlers[0].address_of_handler, image_base + catch0_rva)
        self.assertEqual(tb.handlers[0].disp_frame, 0x38)
        self.assertEqual(tb.handlers[1].p_type, 0)
        self.assertEqual(tb.handlers[1].address_of_handler, image_base + catch1_rva)

        ip_map = parse_ip_to_state_map(mem, fi.p_ip_to_state_map, fi.n_ip_map_entries, image_base=image_base)
        self.assertEqual(len(ip_map), 3)
        self.assertEqual([(e.ip, e.state) for e in ip_map], [(0x140001000, -1), (0x140001024, 0), (0x140001058, 1)])
        self.assertIn("IPToStateMapEntry", repr(ip_map[0]))

        # Raw RVA mode when image_base is omitted on parse_ip_to_state_map
        ip_map_raw = parse_ip_to_state_map(mem, fi.p_ip_to_state_map, fi.n_ip_map_entries)
        self.assertEqual([e.ip for e in ip_map_raw], [0x1000, 0x1024, 0x1058])

    def test_x86_32bit_backward_compatibility_and_truncated_bounds(self):
        base = 0x400000
        fi32 = struct.pack(
            "<IIIIIIIII",
            FUNCINFO_MAGIC_V1 | (1 << 29),  # bbtFlags in top 3 bits + EH_MAGIC_NUMBER1
            1,
            0x402000,
            1,
            0x402100,
            0,
            0,
            0,
            1,
        )
        self.assertEqual(len(fi32), FUNCINFO_SIZE)
        ht32 = struct.pack("<IIiI", 0, 0x403000, -16, 0x401500)
        self.assertEqual(len(ht32), HANDLERTYPE_SIZE)

        mem = _DictMemory.from_regions(
            base,
            0x4004,
            {
                0x401000: fi32,
                0x402000: struct.pack("<iI", -1, 0x401200),
                0x402100: struct.pack("<iiiII", 0, 0, 1, 1, 0x402200),
                0x402200: ht32,
                0x404000: b"\x12\x34\x56\x78",  # truncated tail (4 bytes)
            },
        )

        fi = parse_funcinfo(mem, 0x401000)
        assert fi is not None
        self.assertIsNone(fi.disp_unwind_help)
        self.assertEqual(fi.p_unwind_map, 0x402000)
        tbs = parse_try_block_map(mem, fi.p_try_block_map, fi.n_try_blocks)
        self.assertEqual(len(tbs), 1)
        self.assertEqual(tbs[0].handlers[0].address_of_handler, 0x401500)
        self.assertEqual(tbs[0].handlers[0].disp_frame, 0)

        # Unmapped / truncated / invalid magic edge cases
        self.assertIsNone(parse_funcinfo(mem, 0x999000, image_base=base))
        self.assertIsNone(parse_funcinfo(mem, 0x404000, image_base=base))
        self.assertIsNone(parse_funcinfo(mem, 0x402000, image_base=base))
        self.assertEqual(parse_ip_to_state_map(mem, 0x999000, 2, image_base=base), [])
        self.assertEqual(parse_ip_to_state_map(mem, 0x404000, 2, image_base=base), [])
        self.assertEqual(parse_handler_array(mem, 0x404000, 1, image_base=base), [])


if __name__ == "__main__":
    unittest.main()
