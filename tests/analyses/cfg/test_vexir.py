#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

__package__ = __package__ or "tests.analyses.cfg"  # pylint:disable=redefined-builtin

import io
import os
import struct
import unittest

import pyvex
from archinfo.arch_amd64 import ArchAMD64
from archinfo.arch_arm import ArchARM
from pyvex import expr as E
from pyvex import stmt as S
from pyvex.enums import get_int_from_enum
from pyvex.lifting.libvex import _libvex_lock

import angr
from angr.engines.vex.lifter import VEXLifter
from angr.rustylib.vexlift import VexLifter, register_readonly_region
from tests.common import bin_location

test_location = os.path.join(bin_location, "tests")


def _const(c):
    if c.tag in ("Ico_F32", "Ico_F32i"):
        return c.tag, struct.unpack("<I", struct.pack("<f", c.value))[0]
    if c.tag in ("Ico_F64", "Ico_F64i"):
        return c.tag, struct.unpack("<Q", struct.pack("<d", c.value))[0]
    return c.tag, int(c.value)


def _expr(e):  # pylint:disable=too-many-return-statements
    if e is None:
        return None
    t = type(e)
    if t is E.Binder:
        return ("Binder", e.binder)
    if t is E.Get:
        return ("Get", e.offset, e.ty)
    if t is E.GetI:
        return ("GetI", (e.descr.base, e.descr.elemTy, e.descr.nElems), _expr(e.ix), e.bias)
    if t is E.RdTmp:
        return ("RdTmp", e.tmp)
    if t in (E.Qop, E.Triop, E.Binop, E.Unop):
        return (t.__name__, e.op, tuple(_expr(a) for a in e.args))
    if t is E.Load:
        return ("Load", e.end, e.ty, _expr(e.addr))
    if t is E.Const:
        return ("Const", _const(e.con))
    if t is E.ITE:
        return ("ITE", _expr(e.cond), _expr(e.iftrue), _expr(e.iffalse))
    if t is E.CCall:
        return ("CCall", e.retty, e.cee.name, tuple(_expr(a) for a in e.args))
    if t is E.VECRET:
        return ("VECRET",)
    if t is E.GSPTR:
        return ("GSPTR",)
    raise TypeError(t)


def _stmt(s):  # pylint:disable=too-many-return-statements
    t = type(s)
    if t is S.NoOp:
        return ("NoOp",)
    if t is S.IMark:
        return ("IMark", s.addr, s.len, s.delta)
    if t is S.AbiHint:
        return ("AbiHint", _expr(s.base), s.len, _expr(s.nia))
    if t is S.Put:
        return ("Put", s.offset, _expr(s.data))
    if t is S.PutI:
        return ("PutI", (s.descr.base, s.descr.elemTy, s.descr.nElems), _expr(s.ix), s.bias, _expr(s.data))
    if t is S.WrTmp:
        return ("WrTmp", s.tmp, _expr(s.data))
    if t is S.Store:
        return ("Store", s.end, _expr(s.addr), _expr(s.data))
    if t is S.LoadG:
        return ("LoadG", s.end, get_int_from_enum(s.cvt), s.dst, _expr(s.addr), _expr(s.alt), _expr(s.guard))
    if t is S.StoreG:
        return ("StoreG", s.end, _expr(s.addr), _expr(s.data), _expr(s.guard))
    if t is S.CAS:
        return (
            "CAS",
            _expr(s.addr),
            _expr(s.dataLo),
            _expr(s.dataHi),
            _expr(s.expdLo),
            _expr(s.expdHi),
            s.oldLo,
            s.oldHi,
            s.end,
        )
    if t is S.LLSC:
        return ("LLSC", s.end, s.result, _expr(s.addr), _expr(s.storedata))
    if t is S.Dirty:
        args = tuple(_expr(a) for a in s.args)
        return ("Dirty", s.cee.name, _expr(s.guard), args, s.tmp, s.mFx, _expr(s.mAddr), s.mSize, s.nFxState)
    if t is S.MBE:
        return ("MBE", s.event)
    if t is S.Exit:
        return ("Exit", _expr(s.guard), _const(s.dst), s.jk, s.offsIP)
    raise TypeError(t)


def canonical(irsb: pyvex.IRSB):
    return [_stmt(s) for s in irsb.statements], _expr(irsb.next), list(irsb.tyenv.types)


def _lifter(proj: angr.Project) -> VexLifter:
    proj.loader.gen_ro_memview()
    memory = proj.loader.memory_ro_view
    assert memory is not None
    assert proj.arch.vex_arch is not None and proj.arch.vex_archinfo is not None
    return VexLifter(
        proj.arch.vex_arch,
        proj.arch.vex_archinfo,
        isinstance(proj.arch, ArchARM),
        memory._flattened_backers,
        _libvex_lock,
    )


def _block_addrs(proj: angr.Project, limit: int = 40) -> list[int]:
    """
    Collect block addresses in the main object by following constant jump targets and call fallthroughs from the
    entry point and the function symbols.
    """
    main_object = proj.loader.main_object
    seen: set[int] = set()
    queue = [proj.entry]
    queue += sorted({s.rebased_addr for s in main_object.symbols if s.is_function and not s.is_import and s.size})
    while queue and len(seen) < limit:
        addr = queue.pop(0)
        if addr in seen or not main_object.contains_addr(addr) or proj.is_hooked(addr):
            continue
        try:
            block = proj.factory.block(addr)
        except angr.errors.SimEngineError:
            continue
        if block.size == 0:
            continue
        seen.add(addr)
        queue.extend(sorted(block.vex.constant_jump_targets))
        if block.vex.jumpkind == "Ijk_Call":
            queue.append(addr + block.size)
    return sorted(seen)


class TestVexIr(unittest.TestCase):
    def _check(self, name: str, summaries: bool = False) -> list[int]:
        proj = angr.Project(os.path.join(test_location, name), auto_load_libs=False)
        lifter = _lifter(proj)
        engine = proj.factory.default_engine
        assert isinstance(engine, VEXLifter)
        addrs = _block_addrs(proj)
        for addr in addrs:
            size = proj.factory.block(addr).size
            assert size is not None
            for max_size, cross in ((size, False), (None, True)):
                engine.clear_cache()
                ref = proj.factory.block(addr, size=max_size, cross_insn_opt=cross).vex
                assert isinstance(ref, pyvex.IRSB)
                ir = lifter.lift_ir(addr, max_size or 400, 1, cross, False, proj._sim_procedures, None)
                assert ir is not None, hex(addr)
                stmts, nxt, tyenv = ir.to_tuple()
                assert (list(stmts), nxt, list(tyenv)) == canonical(ref), hex(addr)
                assert (ir.addr, ir.size, ir.jumpkind, ir.instructions) == (
                    ref.addr,
                    ref.size,
                    ref.jumpkind,
                    ref.instructions,
                )
                assert list(ir.instruction_addresses) == list(ref.instruction_addresses)

            if summaries:
                engine.clear_cache()
                ref = proj.factory.block(addr, size=size, cross_insn_opt=False).vex
                lifted = lifter.lift(addr, size)
                assert lifted is not None, hex(addr)
                summary = lifted[0]
                assert (summary.addr, summary.size, summary.jumpkind) == (ref.addr, ref.size, ref.jumpkind)
                assert {e.dst for e in summary.exits} == {
                    s.dst.value for s in ref.statements if isinstance(s, S.Exit)
                }, hex(addr)
                assert summary.default_exit_target == ref.default_exit_target, hex(addr)
        return addrs

    def test_ir_matches_pyvex_amd64(self):
        assert len(self._check("x86_64/fauxware", summaries=True)) >= 30

    def test_ir_matches_pyvex_thumb(self):
        addrs = self._check("armhf/fauxware")
        assert sum(addr & 1 for addr in addrs) >= 20

    def test_ir_matches_pyvex_mips(self):
        assert len(self._check("mips/fauxware")) >= 30

    def test_stop_point_cut(self):
        # A hook in the middle of a block cuts the statement lift there, as `VEXLifter._first_stoppoint` does
        proj = angr.Project(os.path.join(test_location, "x86_64/fauxware"), auto_load_libs=False)
        lifter = _lifter(proj)
        main_symbol = proj.loader.find_symbol("main")
        assert main_symbol is not None
        main = main_symbol.rebased_addr
        full = proj.factory.block(main).vex
        cut_at = full.instruction_addresses[2]
        ir = lifter.lift_ir(main, 400, 1, False, False, proj._sim_procedures, {cut_at})
        assert ir is not None
        assert ir.addr + ir.size == cut_at
        ref = proj.factory.block(main, cross_insn_opt=False, extra_stop_points={cut_at}).vex
        assert list(ir.to_tuple()[0]) == canonical(ref)[0]

    def test_lift_does_not_read_past_the_backer(self):
        # three s390x instructions and the first 4 bytes of a 6-byte instruction
        code = bytes.fromhex("b3cd0018b3cd0039b9040046e3201010")
        results = []
        for behind in (b"\x00" * 8, b"\x00\x04" + b"\x00" * 6):
            proj = angr.Project(
                io.BytesIO(code),
                main_opts={"backend": "blob", "arch": "s390x", "base_addr": 0x10000},
                auto_load_libs=False,
            )
            backer = next(b for _, b in proj.loader.main_object.memory.backers())
            assert isinstance(backer, bytearray)
            # We leave `behind` in the spare capacity of the bytearray
            backer.extend(behind)
            del backer[len(code) :]
            lifter = _lifter(proj)
            results.append((lifter.lift(0x10000, 400), lifter.last_fallback))
        # The truncated instruction does not decode, whatever follows the backer
        assert results[0] == results[1] == (None, "partial_nodecode")

    def test_load_with_a_huge_size(self):
        vex_archinfo = ArchAMD64().vex_archinfo
        assert vex_archinfo is not None
        lifter = VexLifter("VexArchAMD64", vex_archinfo, False, [(0x1000, b"\x90" * 16)], _libvex_lock)
        assert lifter.load(0x1001, 3) == b"\x90" * 3
        assert lifter.load(0x1001, 16) is None
        assert lifter.load(0x1001, 2**64 - 1) is None

    def test_readonly_region_larger_than_its_content(self):
        with self.assertRaises(ValueError):
            register_readonly_region(0x1000, 17, b"\x00" * 16)


if __name__ == "__main__":
    unittest.main()
