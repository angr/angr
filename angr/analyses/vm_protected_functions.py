"""
Locate code that VMProtect and Themida/WinLicense virtualized in a PE image.
The PE image is a loaded file or a memory dump that is loaded as a blob.

A virtualized function or region keeps its address. The protector replaces its bytes with a transfer into the
protector section, where a VM entry handler saves every general-purpose register and the flags before the handler
interprets bytecode.

We find candidates and then confirm each candidate.

* A candidate is a `jmp rel32` or a `call rel32` from one executable section into another.
* We execute concretely from the candidate with a distinct tag in each register. The execution must store every
  tag and push the flags within a small instruction budget.

With `find_exits=True`, we also emulate the VM with unicorn from the entry under a few input configurations.
We record where control first lands in native code as the VM exits.
"""

from __future__ import annotations

import bisect
import logging
import re
from dataclasses import dataclass, field

import capstone

from angr import sim_options as o
from angr.state_plugins.inspect import BP_AFTER

from .analysis import AnalysesHub, Analysis

l = logging.getLogger(name=__name__)

_SCN_EXECUTE = 0x20000000
_SCN_WRITE = 0x80000000
_THEMIDA_SECTIONS = (".themida", ".winlice", ".winlicen", ".boot")
_VMP_SECTIONS = (".vmp0", ".vmp1", ".vmp2")
_VMP_NAME = re.compile(r"^\.[A-Za-z0-9]{3}[01]$")  # VMProtect's randomized section names
_OREANS_SECTIONS = (".v-lizer",)
# a ret or a direct jmp, followed by the padding between functions
_FUNCTION_END = re.compile(
    rb"(?:\xc3|\xc2..|\xe9....|\xeb.)"
    rb"((?:\x90|\xcc|\x66\x90|\x8d\x76\x00|\x8d\x49\x00|\x8d\x74\x26\x00|\x8d[\xb6\x9b]\x00{4}"
    rb"|\x8d[\xb4\xbc\xa4][\x26\x27\x24]\x00{4}"
    rb"|(?:\x66)*(?:\x2e)?\x0f\x1f(?:\x00|\x40\x00|\x44\x00\x00|\x80\x00{4}|\x84\x00\x00{4}))*)\Z",
    re.DOTALL,
)
_GPRS = {
    64: ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"),
    32: ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"),
}


@dataclass
class PESection:
    name: str
    addr: int
    end: int
    raw_size: int
    writable: bool
    executable: bool

    def __contains__(self, addr: int) -> bool:
        return self.addr <= addr < self.end

    @property
    def init_end(self) -> int:
        return self.addr + min(self.end - self.addr, self.raw_size) if self.raw_size else self.addr


@dataclass
class VMExit:
    """
    A place where control leaves the VM.

    With the kind `native`, control goes back into the native code of the protected function.
    The address of such an exit is a `deobfuscation_end_addr`.
    With the kind `return`, the VM returns from the protected function to the caller.
    With the kind `call`, the VM calls a native function or an API. `reentry` is the VM re-entry stub that the VM
    pushed as the return address.

    `sp_delta` is the stack pointer relative to the value of the stack pointer at the stub.
    """

    addr: int | None
    kind: str
    reentry: int | None = None
    hits: int = 1
    sp_delta: int | None = None


@dataclass
class VMProtectedFunction:
    function_addr: int | None
    function_extent: tuple[int, int] | None
    stub_start: int
    entry_site: int
    entry_kind: str
    vm_entry: int
    protector: str
    variant: str
    confidence: float
    whole_function: bool
    stub_addrs: list[int] = field(default_factory=list)
    # Entries in the same function that the native code of the function does not reach from the function start.
    # These entries are regions that are entered after an earlier region exits, and VM re-entry stubs.
    later_entry_sites: list[int] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    exits: list[VMExit] | None = None

    @property
    def native_exits(self) -> list[int]:
        return sorted(e.addr for e in self.exits or () if e.kind == "native")

    def vmdeobfuscation_kwargs(self) -> dict:
        """
        Get the parameters for VMDeobfuscation and CFGVMDeobfuscation.
        `start_addr` is where callers enter. Interpretation starts at `vm_entry`, which is the first block in the
        protector.
        """
        start = self.function_addr if self.function_addr is not None else self.stub_start
        kw = {
            "start_addr": start,
            "vm_start_addr": start,
            "vm_entry_sites": sorted({self.stub_start, self.entry_site, *self.stub_addrs, *self.later_entry_sites}),
            "vm_function_extent": self.function_extent,
        }
        if self.whole_function:
            kw["start_deobfuscation_immediately"] = True
        else:
            kw["deobfuscation_start_addr"] = self.vm_entry
        if self.native_exits:
            kw["deobfuscation_end_addr"] = self.native_exits
        return kw

    def __repr__(self):
        f = "%#x" % self.function_addr if self.function_addr is not None else "?"
        return (
            f"<VMProtectedFunction {self.protector}/{self.variant} func={f} stub={self.stub_start:#x} "
            f"vm_entry={self.vm_entry:#x} conf={self.confidence:.2f}>"
        )


class VMProtectedFunctionsAnalysis(Analysis):
    """
    Find functions and regions that VMProtect and Themida virtualized.

    :param find_exits:      Also emulate each VM with unicorn to find where the VM hands control back to native code.
    :param max_save_insns:  The entry must save every register and the flags within this instruction budget.
    :param exit_max_insns:  Instruction budget of each exit emulation run.
    """

    def __init__(
        self,
        find_exits: bool = False,
        max_save_insns: int = 1000,
        back_search_bytes: int = 96,
        exit_max_insns: int = 20_000_000,
        store_in_kb: bool = True,
    ):
        self._max_save_insns = max_save_insns
        self._back_search_bytes = back_search_bytes
        self._exit_max_insns = exit_max_insns
        self._bits = self.project.arch.bits
        self._md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if self._bits == 64 else capstone.CS_MODE_32)

        self.image_base, self.sections, self._pe = self._load_sections()
        self._table = None
        self.protector_sections: list[PESection] = []
        self.functions: list[VMProtectedFunction] = []
        self.candidates: list[tuple[int, int, str]] = []
        self.unreachable_stubs: list[int] = []

        if self.project.arch.name not in ("AMD64", "X86"):
            l.warning("VMProtectedFunctions supports x86 and AMD64 only")
            return
        self._analyze()
        if find_exits:
            for f in self.functions:
                f.exits = self.find_exits(f)
        if store_in_kb:
            self.kb.obfuscations.vm_protected_functions = {f.stub_start: f for f in self.functions}

    #
    # Image layout
    #

    def _mem(self, addr: int, size: int) -> bytes:
        try:
            return bytes(self.project.loader.memory.load(addr, size))
        except KeyError:
            out = bytearray()
            a = addr
            while a < addr + size:
                n = min(0x1000 - (a & 0xFFF), addr + size - a)
                try:
                    out += self.project.loader.memory.load(a, n)
                except KeyError:
                    out += b"\0" * n
                a += n
            return bytes(out)

    def _load_sections(self):
        """
        Load the sections from the PE header in memory. A loaded PE and a dumped image that is loaded as a blob both
        have this header.
        """
        import pefile  # pylint:disable=import-outside-toplevel

        mo = self.project.loader.main_object
        base = mo.mapped_base
        hdr = self._mem(base, 0x1000)
        if hdr[:2] != b"MZ":
            return base, [], None
        try:
            pe = pefile.PE(data=hdr, fast_load=True)
        except pefile.PEFormatError:
            return base, [], None
        secs = [
            PESection(
                s.Name.rstrip(b"\0").decode(errors="replace"),
                base + s.VirtualAddress,
                base + s.VirtualAddress + s.Misc_VirtualSize,
                s.SizeOfRawData,
                bool(s.Characteristics & _SCN_WRITE),
                bool(s.Characteristics & _SCN_EXECUTE),
            )
            for s in pe.sections
            if s.Misc_VirtualSize
        ]
        return base, secs, pe

    def _section_of(self, addr: int) -> PESection | None:
        for s in self.sections:
            if addr in s:
                return s
        return None

    def _function_table(self) -> list[tuple[int, int]]:
        """Get `(begin, end)` of every RUNTIME_FUNCTION in the exception directory of an x64 image."""
        if self._table is None:
            self._table = self._load_function_table()
        return self._table

    def _load_function_table(self) -> list[tuple[int, int]]:
        if self._pe is None or self._bits != 64:
            return []
        dd = self._pe.OPTIONAL_HEADER.DATA_DIRECTORY
        if len(dd) <= 3 or not dd[3].VirtualAddress or not dd[3].Size:
            return []
        raw = self._mem(self.image_base + dd[3].VirtualAddress, dd[3].Size)
        out = []
        for i in range(0, len(raw) - 11, 12):
            b, e = int.from_bytes(raw[i : i + 4], "little"), int.from_bytes(raw[i + 4 : i + 8], "little")
            if 0 < b < e:
                out.append((self.image_base + b, self.image_base + e))
        return sorted(out)

    def _is_prologue(self, addr: int) -> bool:
        ins = self._insn(addr)
        if ins is None:
            return False
        ops = ins.op_str.replace(" ", "")
        return (
            (ins.mnemonic == "push" and "ptr" not in ops and not ops.startswith("0x"))
            or (ins.mnemonic == "sub" and ops.split(",")[0] in ("esp", "rsp"))
            or (ins.mnemonic == "mov" and ops in ("edi,edi", "rax,rsp", "r11,rsp"))
            or (ins.mnemonic == "mov" and ops.startswith("qwordptr[rsp+"))
        )

    def _known_function_starts(self, native: list[PESection], cfg: bool = True) -> set[int]:
        starts = {f for f in self.kb.functions} if cfg and len(self.kb.functions) else set()
        table = self._function_table()
        starts |= {b for b, _ in table}
        mo = self.project.loader.main_object
        if getattr(mo, "entry", None):
            starts.add(mo.entry)
        for sym in getattr(mo, "symbols", ()):
            if sym.is_function or getattr(sym, "is_export", False):
                starts.add(sym.rebased_addr)
        starts = {a for a in starts if any(a in s for s in native)}
        # direct call targets within native code
        for s in native:
            starts.add(s.addr)
            data = self._mem(s.addr, s.init_end - s.addr)
            for m in re.finditer(b"\xe8", data):
                i = m.start()
                if i + 5 > len(data):
                    break
                tgt = s.addr + i + 5 + int.from_bytes(data[i + 1 : i + 5], "little", signed=True)
                if s.addr <= tgt < s.init_end:
                    starts.add(tgt)
            # We take a prologue after int3 padding as a function start. Functions that are only called from
            # virtualized code have lost their call sites.
            if not table:
                for m in re.finditer(b"\xcc+", data):
                    a = s.addr + m.end()
                    if a % 16 == 0 and a < s.init_end and self._is_prologue(a):
                        starts.add(a)
        return starts

    def _is_function_boundary(self, addr: int, firm: set[int], vm_targets: set[int]) -> bool:
        """
        Check whether a function starts at `addr` when the image has no exception directory.

        CFG recovery also creates functions on the VM code and the junk that fill a virtualized body. A function
        start that we only know from CFG recovery must be a prologue that follows a return or padding, and the VM
        must not jump to this prologue.
        """
        if addr in firm:
            return True
        if addr in vm_targets or not self._is_prologue(addr):
            return False
        prev = self._mem(addr - 3, 3)
        return prev[2] in (0xC3, 0xCC) or prev[0] == 0xC2

    def _follows_function_end(self, addr: int) -> bool:
        """
        Check whether `addr` follows the end of a function and the padding after this function. When there is no
        padding, `addr` must be 16-byte aligned.
        """
        m = _FUNCTION_END.search(self._mem(addr - 32, 32))
        return m is not None and (bool(m.group(1)) or addr % 16 == 0)

    #
    # Entry discovery
    #

    def _scan_cross_section_transfers(self) -> list[tuple[int, int, str]]:
        xs = [s for s in self.sections if s.executable and s.raw_size]
        out = []
        for s in xs:
            data = self._mem(s.addr, s.init_end - s.addr)
            for m in re.finditer(b"[\xe8\xe9]", data):
                i = m.start()
                if i + 5 > len(data):
                    break
                tgt = s.addr + i + 5 + int.from_bytes(data[i + 1 : i + 5], "little", signed=True)
                for t in xs:
                    if t is not s and t.addr <= tgt < t.init_end:
                        out.append((s.addr + i, tgt, "jmp" if data[i] == 0xE9 else "call"))
                        break
        return out

    def _insn(self, addr: int):
        for ins in self._md.disasm(self._mem(addr, 16), addr):
            return ins
        return None

    def _plausible_target(self, tgt: int) -> bool:
        ins = self._insn(tgt)
        # The target is a push or a transfer. Obfuscated entries may start with a junk conditional jump.
        return ins is not None and (ins.mnemonic.startswith(("push", "j")) or ins.mnemonic == "call")

    def _lift(self, addr: int):
        blk = self.project.factory.block(addr)
        if blk.vex.jumpkind == "Ijk_NoDecode" and blk.instructions:
            # we stop before the instruction that the lifter rejects
            blk = self.project.factory.block(addr, num_inst=blk.instructions)
        return blk

    def _junk_prefix_size(self, addr: int) -> int:
        """
        Get the number of leading f2/f3 bytes at `addr` that do not change the instruction after them, or 0.
        Obfuscators add these bytes as junk, and the lifter rejects some of them.
        """
        data = self._mem(addr, 16)
        n = 0
        while n < 4 and data[n] in (0xF2, 0xF3):
            n += 1
        if not n:
            return 0
        ins, bare = self._insn(addr), self._insn(addr + n)
        if ins is None or bare is None or ins.size != bare.size + n:
            return 0
        return n if (ins.mnemonic, ins.op_str) == (bare.mnemonic, bare.op_str) else 0

    def register_save(self, addr: int, max_insns: int | None = None) -> dict:
        """
        Execute concretely from `addr` with every GPR set to a distinct tag. We return which tags were stored to the
        stack, whether the flags were pushed, the instruction count at which the save completed, and the trace.
        """
        max_insns = max_insns or self._max_save_insns
        regs = _GPRS[self._bits]
        st = self.project.factory.blank_state(
            addr=addr,
            add_options={o.ZERO_FILL_UNCONSTRAINED_MEMORY, o.ZERO_FILL_UNCONSTRAINED_REGISTERS},
        )
        tags = {}
        for i, r in enumerate(regs):
            v = (0x5A17 << 48 | (i + 1) << 40 | 0x1234) if self._bits == 64 else (0x5A000000 | (i + 1) << 16 | 0x123)
            setattr(st.regs, r, v)
            tags[v] = r
        sp0 = st.solver.eval(st.regs.sp)
        word = self._bits // 8
        mask = (1 << self._bits) - 1
        saved: dict[str, int] = {}
        saved_at: list[int] = []
        count = [0]

        def on_write(state):
            a, e = state.inspect.attrs.mem_write_address, state.inspect.attrs.mem_write_expr
            if a is None or e is None or a.symbolic or e.symbolic:
                return
            a = state.solver.eval(a)
            if not sp0 - 0x4000 <= a < sp0:
                return
            v, n = state.solver.eval(e), e.size() // 8
            for k in range(0, n - word + 1, 4):
                r = tags.get((v >> (8 * k)) & mask)
                if r is not None and r not in saved:
                    saved[r] = count[0]
                    saved_at.append(state.scratch.ins_addr)

        st.inspect.b("mem_write", when=BP_AFTER, action=on_write)
        res = {"saved": saved, "saved_at": saved_at, "pushf": None, "insns": 0, "trace": [], "stop": None}
        cur = st
        while True:
            try:
                blk = self._lift(cur.addr)
                insns = blk.capstone.insns
            except Exception:  # pylint:disable=broad-except
                res["stop"] = "decode"
                break
            if not insns:
                skip = self._junk_prefix_size(cur.addr)
                if not skip:
                    res["stop"] = "decode"
                    break
                cur = cur.copy()
                cur.regs.ip = cur.addr + skip
                continue
            for ins in insns:
                if res["pushf"] is None and ins.mnemonic.startswith("pushf"):
                    res["pushf"] = count[0]
                res["trace"].append(ins.address)
                count[0] += 1
            try:
                succs = self.project.factory.successors(cur, irsb=blk.vex).flat_successors
            except Exception:  # pylint:disable=broad-except
                res["stop"] = "step"
                break
            if len(saved) == len(regs) and res["pushf"] is not None:
                res["stop"] = "saved"
                break
            if not succs or count[0] >= max_insns:
                res["stop"] = "budget" if succs else "nosucc"
                break
            if count[0] >= 128 and len(saved) < 3 and res["pushf"] is None:
                # VM entries save registers right away, so we give up on this address
                res["stop"] = "nosave"
                break
            cur = succs[0]
            if self._section_of(cur.addr) is None:
                res["stop"] = "left"
                break
        res["insns"] = count[0]
        res["ok"] = res["stop"] == "saved"
        return res

    def _back_starts(self, site: int, anchor: int | None) -> list[int]:
        """
        Get the instruction starts within the window before `site`.

        When a linear sweep from `anchor`, which is a known function start, lands on `site`, we return the starts of
        this sweep. Otherwise we return every start whose linear decode lands exactly on `site`.
        """
        w = self._back_search_bytes
        if anchor is not None and 0 < site - anchor <= 0x4000:
            out, a = [], anchor
            data = self._mem(anchor, site - anchor)
            for ins in self._md.disasm(data, anchor):
                if ins.address >= site - w:
                    out.append(ins.address)
                a = ins.address + ins.size
                if a >= site:
                    break
            if a == site:
                return out[::-1]
            if site - anchor <= w:
                w = site - anchor
        data = self._mem(site - w, w)
        out = []
        for d in range(1, w + 1):
            for ins in self._md.disasm(data[w - d :], site - d):
                end = ins.address + ins.size
                if end == site:
                    out.append(site - d)
                if end >= site:
                    break
        return out

    def _reachable(self, site: int, seeds: list[int], window: int = 0x4000) -> bool:
        """Check whether `site` is an instruction start that direct branches and fallthrough reach from a seed."""
        lo = site - window
        seen = set()
        work = [a for a in seeds if lo <= a <= site]
        while work:
            a = work.pop()
            while lo <= a <= site and a not in seen:
                if a == site:
                    return True
                seen.add(a)
                ins = self._insn(a)
                if ins is None or ins.mnemonic.startswith("ret") or ins.mnemonic in ("int3", "hlt", "ud2"):
                    break
                if a < site < a + ins.size:
                    break
                branch = ins.mnemonic.startswith(("j", "loop"))
                tgt = int(ins.op_str, 16) if branch and ins.op_str.startswith("0x") else None
                if ins.mnemonic == "jmp":
                    if tgt is None:
                        break
                    a = tgt
                    continue
                if tgt is not None:
                    work.append(tgt)
                a = ins.address + ins.size
        return False

    def _confirm(self, site: int, tgt: int, kind: str, func_start: int | None):
        r = self.register_save(site)
        if r["ok"]:
            # a call that returns before the registers are saved is an ordinary call
            return (site, r) if kind != "call" or site + 5 not in r["trace"] else None
        # VMProtect 3.6+ builds `push <bytecode ref>; call <entry>` in place before the call, so we search for the
        # stub start. A start inside the stub restores garbage into the registers that the stub borrowed, so we take
        # the shortest complete save as the stub start.
        if kind != "call" or r["pushf"] is None:
            return None
        best = None
        for p in self._back_starts(site, func_start):
            rr = self.register_save(p, max_insns=min(600, self._max_save_insns))
            if not rr["ok"] or site not in rr["trace"] or site + 5 in rr["trace"]:
                continue
            if best is None or rr["insns"] < best[1]["insns"]:
                best = (p, rr)
        return best

    def _analyze(self):
        cands = self._scan_cross_section_transfers()
        self.candidates = cands
        execs = [s for s in self.sections if s.executable and s.raw_size]
        table = self._function_table()
        anchors = None

        found = []
        for site, tgt, kind in cands:
            if not self._plausible_target(tgt):
                continue
            entry = self._containing_table_entry(table, site)
            if entry is not None:
                anchor = entry[0]
            else:
                if anchors is None:
                    anchors = sorted(self._known_function_starts(execs))
                k = bisect.bisect_right(anchors, site) - 1
                anchor = anchors[k] if k >= 0 else None
            r = self._confirm(site, tgt, kind, anchor)
            if r is None:
                continue
            found.append((site, tgt, kind, r[0], r[1]))

        # A section is native when an exception-directory function reaches a confirmed stub in it from its start.
        native_ev = set()
        for f in found:
            entry = self._containing_table_entry(table, f[3])
            if entry is not None and self._reachable(f[3], [entry[0]]):
                native_ev.add(id(self._section_of(f[3])))

        # VM code must save the registers. VM code is in another section than the section of the transfer, or is
        # reached through the target section when VM code is interleaved with the section of the transfer. This
        # section is a protector section unless it is native. Transfers from a protector section are VM internals.
        valid, prot = [], set()
        for f in found:
            ssec = self._section_of(f[0])
            sec = self._save_section(f[4])
            if sec is ssec:
                sec = self._section_of(f[1])
            if sec is not None and sec is not ssec and id(sec) not in native_ev:
                valid.append(f)
                prot.add(id(sec))
        found = [f for f in valid if id(self._section_of(f[0])) not in prot]
        self.protector_sections = [s for s in execs if id(s) in prot]
        native = [s for s in execs if id(s) not in prot]
        starts = self._known_function_starts(native)
        if not table:
            firm = self._known_function_starts(native, cfg=False)
            vm_targets = {t for s, t, k in cands if k == "jmp" and id(self._section_of(s)) in prot}
            starts = {a for a in starts if self._is_function_boundary(a, firm, vm_targets)}
            # A whole-function entry replaces the prologue with the jump into the VM. A whole-function entry without
            # direct callers follows the end of another function, and neither native code nor the VM reaches it.
            vm_refs = {t for s, t, _ in cands if id(self._section_of(s)) in prot}
            known = sorted(starts)
            for site, _, kind, stub, _ in found:
                if (
                    kind == "jmp"
                    and stub == site
                    and stub not in starts
                    and stub not in vm_refs
                    and self._follows_function_end(stub)
                    and not self._reachable(stub, known)
                ):
                    starts.add(stub)
        starts = sorted(starts)

        # Stubs that only the VM reaches are not function entries, for example the re-entry stubs that VMProtect
        # puts in the space of a virtualized body. The native code of the function must reach the entry.
        later = []
        if table or starts:
            reach = []
            for f in found:
                entry = self._containing_table_entry(table, f[3])
                seeds = [entry[0]] if entry is not None else starts
                if self._reachable(f[3], seeds):
                    reach.append(f)
                else:
                    self.unreachable_stubs.append(f[3])
                    later.append(f)
            found = reach

        by_stub = {}
        for site, tgt, kind, stub, r in found:
            if stub in by_stub and by_stub[stub][4]["insns"] <= r["insns"]:
                continue
            by_stub[stub] = (site, tgt, kind, stub, r)
        for site, tgt, kind, stub, r in sorted(by_stub.values(), key=lambda x: x[3]):
            self.functions.append(self._describe(site, tgt, kind, stub, r, table, starts, native))
        for site, _, _, stub, _ in later:
            for func in self.functions:
                ext = func.function_extent
                if ext is not None and ext[0] <= stub < ext[1]:
                    func.later_entry_sites = sorted({*func.later_entry_sites, stub, site})

    def _save_section(self, r) -> PESection | None:
        counts = {}
        for a in r["saved_at"]:
            sec = self._section_of(a)
            if sec is not None:
                counts[id(sec)] = (counts.get(id(sec), (0, sec))[0] + 1, sec)
        if not counts:
            return None
        return max(counts.values(), key=lambda x: x[0])[1]

    @staticmethod
    def _containing_table_entry(table, addr):
        lo, hi = 0, len(table)
        while lo < hi:
            mid = (lo + hi) // 2
            if table[mid][0] <= addr:
                lo = mid + 1
            else:
                hi = mid
        if lo and table[lo - 1][0] <= addr < table[lo - 1][1]:
            return table[lo - 1]
        return None

    def _describe(self, site, tgt, kind, stub, r, table, starts, native) -> VMProtectedFunction:
        ssec, tsec = self._section_of(site), self._section_of(tgt)
        ev = []
        n_regs = len(_GPRS[self._bits])
        ev.append(
            f"{kind} {site:#x} ({ssec.name if ssec else '?'}) -> {tgt:#x} ({tsec.name if tsec else '?'}, "
            f"{'RWX' if tsec and tsec.writable else 'R-X'})"
        )
        ev.append(f"all {n_regs} GPRs and flags saved to the stack within {r['insns']} instructions from {stub:#x}")

        i0 = self._insn(tgt)
        i1 = self._insn(tgt + i0.size) if i0 is not None else None
        push_call = (
            i0 is not None
            and i1 is not None
            and i0.mnemonic == "push"
            and i0.op_str.lstrip("-").startswith("0x")
            and i1.mnemonic == "call"
            and i1.op_str.startswith("0x")
            and self._section_of(int(i1.op_str, 16)) is tsec
        )
        push_jmp = (
            i0 is not None
            and i1 is not None
            and i0.mnemonic == "push"
            and i0.op_str.lstrip("-").startswith("0x")
            and i1.mnemonic == "jmp"
            and i1.op_str.startswith("0x")
            and (self._insn(int(i1.op_str, 16)) or i0).mnemonic.startswith(("pushal", "pushad", "pushf"))
        )
        name = tsec.name.lower() if tsec else ""
        if stub != site or kind == "call":
            protector, variant = "vmprotect", "3.6+ inline entry stub"
            ev.append(
                f"mutated push/call entry stub built in place at {stub:#x}, ends in call into {tsec.name if tsec else '?'}"
            )
            conf = 0.8
        elif push_call:
            protector, variant = "vmprotect", "3.x push/call entry stub"
            ev.append(f"vm entry {tgt:#x}: push {i0.op_str}; call {i1.op_str}")
            conf = 0.9
        elif i0 is not None and i0.mnemonic.startswith("pushf"):
            protector, variant = "themida", "pushf entry"
            ev.append(f"vm entry {tgt:#x} begins with {i0.mnemonic}")
            conf = 0.85 if tsec and tsec.writable else 0.75
        elif push_jmp:
            protector, variant, conf = "oreans", "push/jmp entry", 0.75
            ev.append(f"vm entry {tgt:#x}: push {i0.op_str}; jmp {i1.op_str} to a pushad/pushf handler")
        else:
            protector, variant, conf = "unknown", "register-saving entry", 0.6
        if name.startswith(_THEMIDA_SECTIONS):
            ev.append(f"target section {tsec.name} is a Themida/WinLicense section")
            conf = min(1.0, conf + 0.1) if protector == "themida" else conf
        elif name.startswith(_VMP_SECTIONS) or _VMP_NAME.match(tsec.name if tsec else ""):
            ev.append(f"target section {tsec.name} is named like VMProtect's sections")
            if protector == "unknown":
                protector = "vmprotect"
            conf = min(1.0, conf + 0.1) if protector == "vmprotect" else conf
        elif name.startswith(_OREANS_SECTIONS):
            ev.append(f"target section {tsec.name} is a Code Virtualizer section")
            conf = min(1.0, conf + 0.1) if protector == "oreans" else conf

        entry = self._containing_table_entry(table, stub)
        if entry is not None:
            fstart, extent = entry[0], entry
            ev.append(f"exception directory: function {entry[0]:#x}-{entry[1]:#x}")
        else:
            k = bisect.bisect_right(starts, stub) - 1
            fstart = starts[k] if k >= 0 else None
            nxt = starts[k + 1] if k + 1 < len(starts) else None
            sec_end = ssec.init_end if ssec else None
            extent = (fstart, min(x for x in (nxt, sec_end) if x is not None)) if fstart is not None else None
            if fstart is not None:
                ev.append(f"nearest preceding function start {fstart:#x}")
        if fstart is not None and fstart <= stub and fstart in starts:
            conf = min(1.0, conf + 0.05)
        whole = fstart == stub
        # the stub is the part of the trace before control leaves the section of the stub
        prefix = []
        for a in r["trace"]:
            if ssec is None or a not in ssec:
                break
            prefix.append(a)
        stub_blocks = sorted(self._block_starts(prefix)) if prefix else [stub]
        return VMProtectedFunction(
            function_addr=fstart,
            function_extent=tuple(extent) if extent else None,
            stub_start=stub,
            entry_site=site,
            entry_kind=kind,
            vm_entry=tgt,
            protector=protector,
            variant=variant,
            confidence=round(conf, 2),
            whole_function=whole,
            stub_addrs=stub_blocks,
            evidence=ev,
        )

    def _block_starts(self, prefix: list[int]) -> set[int]:
        """Get the block starts along a straight-line trace, which are the first instruction and every branch target."""
        out = {prefix[0]}
        for a, b in zip(prefix, prefix[1:]):
            ins = self._insn(a)
            if ins is None or a + ins.size != b:
                out.add(b)
        return out

    #
    # Exit discovery
    #

    def find_exits(self, func: VMProtectedFunction, configs=None) -> list[VMExit]:
        """
        Emulate the VM from the stub under a few input configurations and record where control lands outside VM code.
        An input configuration is the value that calls from the VM return and the fill pattern of the stack frame.
        The emulation is bounded, and we miss the paths that these inputs do not drive.
        """
        try:
            from .vm_exit_emulator import VMExitEmulator  # pylint:disable=import-outside-toplevel
        except ImportError:
            l.warning("unicorn is not available; VM exits are not computed")
            return []
        emu = VMExitEmulator(self, func)
        return emu.run(configs, max_insns=self._exit_max_insns)


AnalysesHub.register_default("VMProtectedFunctions", VMProtectedFunctionsAnalysis)
