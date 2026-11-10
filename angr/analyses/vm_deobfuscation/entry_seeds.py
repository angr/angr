"""
Entry seeds are the VM bookkeeping values that every explored arrival at a VM-CFG block ID agrees on.

We keep these kinds of entry seeds. Each entry seed maps `(kind, register offset, size)` to a value.

* `vip` is the VIP register and its value.
* `key` is a decode-key register, which the block combines with a byte-code read through the VIP.
* `vsp` is a VM stack pointer, which is a register that the block addresses memory through and adjusts by a
  constant. The value is the distance from the entry stack pointer.
* `ctx` is a VM context base, which is a register that the block adds a byte-code operand to in order to address
  memory. The byte-code operand is a VM register index. The value is the distance from the entry stack pointer.
* `mem` is one byte of a VM context, with the key `("mem", base register offset, byte offset from the base)`.
  The VM context is the range that the operand index can reach. We only keep bytes that are concrete at the arrival.

A general register that only holds a stack address is not an entry seed.
"""

from __future__ import annotations

import logging
import os

import pyvex

from angr import claripy

_l = logging.getLogger(name=__name__)

_ARITH = ("Iop_Add", "Iop_Sub", "Iop_Xor", "Iop_And", "Iop_Or")
_CONVERSIONS = ("to", "Uto", "Sto")


class _Val:
    """The facts that the static scan knows about a value."""

    __slots__ = ("base", "bc", "const", "ctx", "index", "op", "regs")

    def __init__(self, regs=frozenset(), bc=False, base=None, const=None, op=None):
        self.regs = regs  # the entry registers that the value derives from
        self.bc = bc  # whether the value derives from a byte-code read through the VIP
        self.base = base  # `(entry register, constant offset)` when the value has this form
        self.const = const
        self.op = op  # the bit width of a zero-extended value that is computed from a byte-code read
        self.index = None  # the entry register when the value is this register as an unscaled index
        self.ctx = None  # `(entry register, constant offset, operand width)` when the value is register + operand


_UNKNOWN = _Val()


def seed_registers(irsb: pyvex.IRSB, vip_off: int, arch) -> tuple[frozenset, frozenset]:
    """
    Return the decode-key register offsets and the VM stack pointer register offsets of `irsb`.
    `vip_off` is the offset of the VIP register.
    """
    return seed_locations(irsb, vip_off, arch)[:2]


def seed_locations(irsb: pyvex.IRSB, vip_off: int, arch, entry_operands=()) -> tuple[frozenset, frozenset, frozenset]:
    """
    Return the result of `seed_registers` and the VM contexts of `irsb`.

    Each VM context is `(base register offset, first byte offset, end byte offset)` of a range that the block
    addresses as base register + byte-code operand.
    """
    return seed_scan(irsb, vip_off, arch, entry_operands)[:3]


def seed_scan(irsb: pyvex.IRSB, vip_off: int, arch, entry_operands=()) -> tuple[frozenset, ...]:
    """
    Return the result of `seed_locations` and the operand registers at the end of the block.

    Each operand register is `(register offset, operand width)` of a register that holds a zero-extended byte-code
    operand. `entry_operands` are the operand registers of the block that runs before this block.
    """
    entry_ops = dict(entry_operands)
    gprs = {r.vex_offset for r in arch.register_list if r.general_purpose and r.size == arch.bytes}
    gprs -= {arch.sp_offset, arch.ip_offset, vip_off}
    word = f"Ity_I{arch.bits}"
    tmps: dict[int, _Val] = {}
    regs: dict[int, _Val] = {}  # the full-width registers that the block has written so far
    written: set[int] = set()
    keys: set[int] = set()
    addr_regs: set[int] = set()
    adjusted: set[int] = set()
    operands: dict[int, int] = {}  # maps a written register to the operand width of its value
    ctxs: dict[int, tuple[int, int]] = {}

    def bits(e) -> int | None:
        try:
            return pyvex.const.get_type_size(e.result_type(irsb.tyenv))
        except Exception:  # pylint:disable=broad-exception-caught
            return None

    def val(e) -> _Val:
        if isinstance(e, pyvex.expr.RdTmp):
            return tmps.get(e.tmp, _UNKNOWN)
        if isinstance(e, pyvex.expr.Const):
            return _Val(const=e.con.value)
        return _UNKNOWN

    def addr_use(addr):
        v = val(addr)
        if v.base is not None:
            addr_regs.add(v.base[0])
        if v.ctx is not None:
            reg, off, width = v.ctx
            lo, hi = ctxs.get(reg, (off, off))
            ctxs[reg] = (min(lo, off), max(hi, off + (1 << width) - 1 + arch.bytes))

    def expr(e) -> _Val:
        if isinstance(e, (pyvex.expr.RdTmp, pyvex.expr.Const)):
            return val(e)
        if isinstance(e, pyvex.expr.Get):
            if e.offset in operands and e.ty != word:
                # this expression reads the low part of an operand
                prev = regs.get(e.offset, _UNKNOWN)
                return _Val(prev.regs, prev.bc, op=min(operands[e.offset], bits(e) or arch.bits))
            if e.offset in regs:
                return regs[e.offset]
            if e.offset in written:
                return _Val(op=operands[e.offset]) if e.offset in operands and e.ty == word else _UNKNOWN
            if e.offset in entry_ops:
                return _Val(frozenset((e.offset,)), op=min(entry_ops[e.offset], bits(e) or arch.bits))
            base = (e.offset, 0) if e.offset in gprs and e.ty == word else None
            return _Val(frozenset((e.offset,)), base=base)
        if isinstance(e, pyvex.expr.Load):
            addr_use(e.addr)
            bc = vip_off in val(e.addr).regs and not val(e.addr).bc
            return _Val(bc=bc, op=bits(e) if bc else None)
        args = [val(x) for x in e.child_expressions if isinstance(x, (pyvex.expr.RdTmp, pyvex.expr.Const))]
        out = _Val(frozenset().union(*(x.regs for x in args)) if args else frozenset(), any(x.bc for x in args))
        op = getattr(e, "op", "")
        if any(x.op is not None for x in args):
            out.op = bits(e)
        if isinstance(e, pyvex.expr.Binop) and len(args) == 2:
            x, y = args
            if op.startswith(_ARITH) and x.bc != y.bc and x.const is None and y.const is None:
                # a byte-code value is combined with a register value, so the register is a decode key
                keys.update(r for r in (y if x.bc else x).regs if r in gprs)
            if op.startswith(("Iop_Add", "Iop_Sub")):
                sign = -1 if op.startswith("Iop_Sub") else 1
                if x.base is not None and y.const is not None:
                    out.base = (x.base[0], x.base[1] + sign * y.const)
                elif sign == 1 and y.base is not None and x.const is not None:
                    out.base = (y.base[0], y.base[1] + x.const)
                elif sign == 1 and x.const is None and y.const is None:
                    # register + operand is an index into a VM context
                    for b, i in ((x, y), (y, x)):
                        base = b.base if b.base is not None else (b.index, 0) if b.index is not None else None
                        if base is not None and i.op is not None and i.op < arch.bits and i.base is None:
                            out.ctx = (*base, i.op)
            elif op.startswith("Iop_Shl") and y.const is not None:
                if x.op is not None:
                    # the shift scales an operand
                    out.op = min(x.op + y.const, bits(e) or arch.bits)
                if not y.const:
                    # a shift by zero gives an unscaled index register
                    out.index = x.base[0] if x.base is not None and not x.base[1] else None
        elif isinstance(e, pyvex.expr.Unop) and len(args) == 1 and any(c in op for c in _CONVERSIONS):
            if op.endswith(("to64", "to32")) and args[0].base is not None:
                out.base = args[0].base
            if "Uto" in op:
                out.op = args[0].op
        return out

    for stmt in irsb.statements:
        if isinstance(stmt, pyvex.stmt.WrTmp):
            tmps[stmt.tmp] = expr(stmt.data)
        elif isinstance(stmt, pyvex.stmt.Store):
            addr_use(stmt.addr)
        elif isinstance(stmt, (pyvex.stmt.LoadG, pyvex.stmt.StoreG)):
            addr_use(stmt.addr)
        elif isinstance(stmt, pyvex.stmt.Put):
            v = val(stmt.data)
            if stmt.offset in gprs and stmt.offset not in written and v.base is not None and \
                    v.base[0] == stmt.offset and v.base[1]:
                # `reg = reg +/- c` is a push or a pop
                adjusted.add(stmt.offset)
            size = pyvex.const.get_type_size(stmt.data.result_type(irsb.tyenv)) // 8
            # a narrower operand that is written over the low bytes of an operand leaves an operand
            low = operands.get(stmt.offset) if size < arch.bytes and v.op is not None else None
            for r in [r for r in gprs | set(regs) if r < stmt.offset + size and stmt.offset < r + arch.bytes]:
                written.add(r)
                regs.pop(r, None)
                operands.pop(r, None)
            written.add(stmt.offset)
            if size == arch.bytes:
                regs[stmt.offset] = v
                if v.op is not None:
                    operands[stmt.offset] = v.op
            elif low is not None:
                operands[stmt.offset] = max(low, size * 8)
    contexts = frozenset((r, lo, hi) for r, (lo, hi) in ctxs.items() if r not in adjusted)
    exit_ops = {r: w for r, w in entry_ops.items() if r not in written}
    exit_ops.update((r, w) for r, w in operands.items() if w < arch.bits)
    return frozenset(keys), frozenset(addr_regs & adjusted), contexts, frozenset(exit_ops.items())


def _sp_distance(state, value) -> int | None:
    """Return `value - sp` at entry if the difference is a constant structurally."""
    d = (value - state.regs.sp)
    if d.symbolic:
        d = claripy.simplify(d)
    if d.symbolic:
        return None
    v = d.concrete_value
    return v - (1 << d.size()) if v >> (d.size() - 1) else v


def entry_seeds(state, vip_reg, keys, vsps, single_value, contexts=()) -> dict:
    """
    Return the seeds that `state` holds at a block entry.
    `single_value(state, (off, size))` returns the one value of a register.
    """
    seeds = {}
    vip = single_value(state, vip_reg)
    if vip is None:
        return seeds
    seeds[("vip", vip_reg[0], vip_reg[1])] = vip
    size = state.arch.bytes
    for off in sorted(keys):
        v = state.registers.load(off, size, inspect=False, disable_actions=True)
        value = v.concrete_value if not v.symbolic else single_value(state, (off, size))
        if value is not None:
            seeds[("key", off, size)] = value
    for off in sorted(vsps):
        v = state.registers.load(off, size, inspect=False, disable_actions=True)
        if v.symbolic and v.variables:
            d = _sp_distance(state, v)
            if d is not None:
                seeds[("vsp", off, size)] = d
    probe = None
    for off, lo, hi in sorted(contexts):
        v = state.registers.load(off, size, inspect=False, disable_actions=True)
        d = _sp_distance(state, v) if v.symbolic and v.variables else None
        if d is None:
            continue
        seeds[("ctx", off, size)] = d
        if probe is None:
            probe = state.copy()  # we copy the state because a load fills unbacked bytes
        try:
            hi += -(hi - lo) % size
            data = probe.memory.load(v + lo, hi - lo, inspect=False, disable_actions=True)
        except Exception:  # pylint:disable=broad-exception-caught
            continue
        for w, word in enumerate(data.chop(8 * size)) if not (hi - lo) % size else ():
            if not word.symbolic:
                for i, b in enumerate(word.concrete_value.to_bytes(size, "big")):
                    seeds[("mem", off, lo + w * size + i)] = b
                continue
            for i, byte in enumerate(word.chop(8)):
                if not byte.symbolic:
                    seeds[("mem", off, lo + w * size + i)] = byte.concrete_value
    return seeds


def context_snapshot(state, single_value, baseline=None) -> tuple | None:
    """
    Return what a later `context_seeds` call needs from an arrival whose context is not known yet.

    The result has the registers at a constant distance from the entry stack pointer, and the concrete bytes of the
    pages written since `baseline`, by their distance from the entry stack pointer.
    We return None when no register can be a context base. We leave out bytes that are part of a symbolic value.
    """
    arch = state.arch
    bases = {}
    for reg in arch.register_list:
        if not reg.general_purpose or reg.size != arch.bytes or reg.vex_offset in (arch.sp_offset, arch.ip_offset):
            continue
        v = state.registers.load(reg.vex_offset, arch.bytes, inspect=False, disable_actions=True)
        d = _sp_distance(state, v) if v.symbolic and v.variables else None
        if d is not None:
            bases[reg.vex_offset] = d
    if not bases:
        return None
    sp = single_value(state, (arch.sp_offset, arch.bytes))
    if sp is None:
        try:
            values = state.solver.eval_upto(state.regs.sp, 2)
        except Exception:  # pylint:disable=broad-exception-caught
            return None
        if len(values) != 1:
            return None
        sp = values[0]
    mem = state.memory
    pages = mem._pages if baseline is None else mem.changed_pages(baseline.memory)
    runs = []
    for pageno in sorted(pages):
        start, size = pageno * mem.page_size, mem.page_size
        try:
            page = mem._get_page(pageno, False)
            bitmap = getattr(page, "symbolic_bitmap", None)
            if bitmap is None:
                continue
            i = bitmap.next_clear(0, size)
            while i < size:
                j = bitmap.next_set(i, size)
                runs.append((start + i - sp, bytes(page.concrete_load(i, j - i))))
                i = bitmap.next_clear(j, size)
        except Exception:  # pylint:disable=broad-exception-caught
            continue
    return bases, tuple(runs), arch.bytes


def context_seeds(snapshots, contexts) -> dict:
    """Return the context seeds that every context snapshot in `snapshots` agrees on."""
    common = None
    for bases, runs, size in snapshots:
        seeds = {}
        for off, lo, hi in contexts:
            if off not in bases:
                continue
            seeds[("ctx", off, size)] = bases[off]
            hi += bases[off] + -(hi - lo) % size
            lo += bases[off]
            for start, data in runs:
                for a in range(max(start, lo), min(start + len(data), hi)):
                    seeds[("mem", off, a - bases[off])] = data[a - start]
        common = seeds if common is None else {k: v for k, v in common.items() if seeds.get(k) == v}
    return common or {}


def merge_seeds(prev: dict | None, new: dict) -> dict | None:
    """Return the seeds that two arrivals agree on, or None when the block is no longer tracked."""
    if prev is None:
        return None
    merged = {k: v for k, v in prev.items() if new.get(k) == v}
    if not any(k[0] == "vip" for k in merged):
        return None
    # we drop the context bytes whose base is gone
    bases = {k[1] for k in merged if k[0] == "ctx"}
    return {k: v for k, v in merged.items() if k[0] != "mem" or k[1] in bases}


def seeds_for_block_id(project, block_id) -> dict | None:
    """Return the seeds recorded for `block_id`, or None. We follow the relabels of block IDs."""
    table = getattr(project, "vm_entry_seeds", None) or {}
    upd = getattr(project, "updated_block_id_map", None) or {}
    seen = set()
    b = block_id
    while b is not None and b not in table and b in upd and b not in seen:
        seen.add(b)
        b = upd[b]
    return table.get(b) if b is not None else None


def encode_seeds(seeds: dict | None, enc_int) -> list | None:
    if not seeds:
        return None
    return [[k[0], k[1], k[2], enc_int(v)] for k, v in sorted(seeds.items())]



def seeded_fold_enabled(project) -> bool:
    if os.environ.get("PUSHAN_ENTRY_SEEDS", "1").lower() in {"0", "false", "no", "n"}:
        return False
    return getattr(project, "vm_deob_entry_seeds", True)


def apply_seeded_fold(project, nodes, volatile_pages=()) -> int:
    """
    Fold the IRSB of each node with `seeded_fold_tmps` from the entry seeds recorded for its block ID.

    Both the in-process pipeline and the dump reader call this function before data references are collected.
    This function returns the number of changed nodes.
    """
    from .vex_concrete_fold import seeded_fold_tmps  # pylint:disable=import-outside-toplevel

    synthetic = getattr(project, "synthetic_irsbs", None)
    changed = 0
    for node in nodes:
        irsb = getattr(node, "irsb", None)
        block_id = getattr(node, "block_id", None)
        if irsb is None or not irsb.statements or block_id is None:
            continue
        seeds = seeds_for_block_id(project, block_id)
        if not seeds:
            continue
        folded = seeded_fold_tmps(project, irsb, seeds, getattr(block_id, "vm_vpc", None), volatile_pages)
        if folded is None:
            continue
        node.irsb = folded
        if synthetic is not None:
            synthetic[node.addr] = folded
        changed += 1
    _l.info("entry seeds: folded %d of %d nodes", changed, len(nodes))
    return changed
