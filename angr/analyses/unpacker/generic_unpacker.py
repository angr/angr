from __future__ import annotations

import bisect
import logging
import re
import struct
import time
from dataclasses import dataclass, field
from typing import Literal

import capstone
import pefile

from angr.analyses.analysis import AnalysesHub, Analysis
from angr.project import Project

from .emulation import EmulationStop, SimWindowsEmulated, StopReason, UnlistedExport, WindowsEmulator
from .packer_identifier import call_target_score, entropy, section_name
from .pe_rebuilder import RecoveredImport, rebuild_pe

_l = logging.getLogger(__name__)

Engine = Literal["icicle", "unicorn"]

PAGE = 0x1000
_MIN_CODE_CALLS = 20
_MAX_WRAPPERS = 4096
_WRAPPER_BUDGET = 120.0
_DIRECT_BRANCH_RE = re.compile(rb"[\xe8\xe9]", re.DOTALL)
# call, jmp, push, mov and cmp with an absolute or RIP-relative memory operand
_SLOT_READ_RE = re.compile(
    rb"(?=(?:\xff[\x15\x25\x35]|[\x39\x3b\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(....))", re.DOTALL
)
# mov eax, [address]
_SLOT_READ_EAX_RE = re.compile(rb"(?=\xa1(....))", re.DOTALL)
_SKIPPED_SECTIONS = {".rsrc", ".reloc", ".tls", ".idata", ".edata", ".pdata", ".taggant"}


@dataclass
class UnpackedLayer:
    """
    A snapshot of the image.

    We normally take a snapshot when the program first jumps into memory that the program wrote at run time.
    `oep` is None for a snapshot that we take at the end of a run in which the program never made this jump.
    """

    oep: int | None
    section: str
    blocks: int
    seconds: float
    calls: int
    entropy: float
    image: bytes
    imports: list[RecoveredImport] = field(default_factory=list)
    restored_calls: int = 0

    def rebuild(self, image_base: int) -> bytes:
        """
        This method returns a loadable PE whose entry point is the OEP of this layer and whose import table is rebuilt.
        """
        entry_rva = None if self.oep is None else self.oep - image_base
        try:
            return rebuild_pe(self.image, entry_rva=entry_rva, imports=self.imports)
        except ValueError:
            return rebuild_pe(self.image, entry_rva=entry_rva)


class GenericUnpackerCore:
    """
    This class runs a packed PE in WindowsEmulator. We take a snapshot of the image each time the program first jumps
    into a section whose bytes the program wrote at run time.
    We report the target of the last jump as the original entry point.

    The stack level of the entry point is the value of the stack pointer when the process entry starts.
    A protector that is done has removed everything that the protector pushed, so the original entry point starts at
    the stack level of the entry point.
    A layer that starts with more on the stack can be a function that the protector calls or a later stage of the
    loader. We keep such a layer, and we take another snapshot if the program later enters the same section at the
    stack level of the entry point.
    """

    def __init__(
        self,
        path: str,
        watch_sections: set[int] | None = None,
        engine: Engine = "unicorn",
        icicle_jit: bool = True,
        icicle_jit_threshold: int = 32,
        icicle_thread_slice: int = 4_000_000,
        exports_dir: str | None = None,
    ):
        self.project = Project(path, auto_load_libs=False, selfmodifying_code=True, simos=SimWindowsEmulated)
        if engine == "icicle":
            from .emulation.icicle_environment import IcicleWindowsEmulator  # pylint:disable=import-outside-toplevel

            self.emu = IcicleWindowsEmulator(
                self.project,
                exports_dir=exports_dir,
                jit=icicle_jit,
                jit_threshold=icicle_jit_threshold,
                thread_slice=icicle_thread_slice,
            )
        elif engine == "unicorn":
            self.emu = WindowsEmulator(self.project, exports_dir=exports_dir)
        else:
            raise ValueError(f"Unknown emulation engine {engine!r}")
        self.layers: list[UnpackedLayer] = []
        self.stop: EmulationStop | None = None
        self._initial: dict[int, bytes] = {}
        self._sections: dict[int, pefile.SectionStructure] = {}
        self._wrappers: dict[int, int] = {}
        self._cell_of_target: dict[int, int] = {}
        # the RVA ranges of the sections that we do not watch, which hold the code of the protector
        self._unwatched: list[tuple[int, int]] = []
        self._started = 0.0
        # The watched section that holds the entry point. We only watch this section at the request of the caller.
        self._entry_section: int | None = None
        # The sections whose layer did not start at the stack level of the entry point, with the pages of each
        # section that we stopped watching.
        self._open_pages: dict[int, set[int]] = {}
        # The executable ranges of the image outside the watched sections.
        self._protector_code: list[tuple[int, int]] | None = None
        self._protector_watched = False
        # the time in seconds that we keep running after the last layer
        self._settle = 0.0
        emu = self.emu
        ep_rva = emu.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        for idx, section in enumerate(emu.pe.sections):
            size = max(section.Misc_VirtualSize, section.SizeOfRawData)
            name = section_name(section).strip().lower()
            if (
                size == 0
                or (watch_sections is not None and idx not in watch_sections)
                or (watch_sections is None and (section.contains_rva(ep_rva) or name in _SKIPPED_SECTIONS))
            ):
                self._unwatched.append((section.VirtualAddress, section.VirtualAddress + size))
                continue
            start = emu.image_base + section.VirtualAddress
            if section.contains_rva(ep_rva):
                self._entry_section = start
            self._sections[start] = section
            self._initial[start] = emu.read(start, size)
            emu.watch_exec(start, size)

    def run(
        self, timeout: float = 300.0, settle_timeout: float = 20.0, max_layers: int = 8, return_timeout: float = 20.0
    ) -> None:
        """
        :param timeout:         The total time budget in seconds.
        :param settle_timeout:  The time in seconds that we keep running after we find a layer.
        :param return_timeout:  The time in seconds that we keep running after we find a layer that the protector
                                called.
        """
        emu = self.emu
        self._started = time.monotonic()
        deadline = self._started + timeout
        emu.start()
        while len(self.layers) < max_layers:
            now = time.monotonic()
            budget = deadline - now
            if self.layers:
                budget = min(budget, self._started + self.layers[-1].seconds + self._settle - now)
            if budget <= 0:
                if not self.layers or self.stop is None:
                    self.stop = EmulationStop(StopReason.BUDGET, emu.pc)
                break
            stop = emu.run(timeout=budget)
            if stop.reason is not StopReason.EXEC_TRAP:
                self.stop = stop
                break
            # an execution trap is only the reason of the stop when we take a layer and stop there
            self.stop = None
            page = stop.addr & ~(PAGE - 1)
            start = self._section_start(stop.addr)
            if start is None:
                if self._protector_watched:
                    self._watch_sections_again()
                else:
                    emu.unwatch_exec_range(page, PAGE)
                continue
            size = len(self._initial[start])
            open_pages = self._open_pages.get(start)
            at_entry_level = emu.at_entry_stack_level()
            if open_pages is None and not at_entry_level and self.layers:
                # After the time to settle, we only keep running because the protector called the last layer. We
                # then only take a layer at the stack level of the entry point.
                settled = self._started + self.layers[-1].seconds + settle_timeout
                if time.monotonic() > settled:
                    open_pages = self._open_pages[start] = set()
            if self._was_written(stop.addr, start) and (open_pages is None or at_entry_level):
                self.layers.append(self._snapshot(emu.pc, start))
                self.stop = stop
                self._settle = settle_timeout
                if at_entry_level:
                    self._open_pages.pop(start, None)
                    emu.unwatch_exec_range(start, size)
                    if not self._open_pages:
                        self._unwatch_protector_code()
                    continue
                if self._in_protector_code(emu.read_ptr(emu.sp)):
                    # The protector called the layer, so the protector runs again when the layer returns.
                    self._settle = max(settle_timeout, return_timeout)
                open_pages = self._open_pages[start] = set()
            if open_pages is not None:
                # We only stop watching the page that the program entered. We watch the code of the protector, so
                # that we can watch the page again after the program leaves the section.
                open_pages.add(page)
                emu.unwatch_exec_range(page, PAGE)
                self._watch_protector_code()
            elif start == self._entry_section:
                # The program runs the entry stub of the protector in the entry section. We keep watching the rest
                # of the section, and we watch this page again after the program leaves the page.
                emu.unwatch_exec_range(page, PAGE)
                emu.watch_page_after_leaving(page)
            else:
                emu.unwatch_exec_range(start, size)
        self._unwatch_protector_code()
        for start in self._open_pages:
            emu.unwatch_exec_range(start, len(self._initial[start]))
        self._open_pages = {}
        if not self.layers:
            self._snapshot_unpacked_code()

    def _watch_protector_code(self) -> None:
        emu = self.emu
        if self._protector_watched:
            return
        if self._protector_code is None:
            self._protector_code = []
            sections = sorted((start, start + len(initial)) for start, initial in self._initial.items())
            image_end = emu.image_base + emu.image_size
            cursor = emu.image_base
            for begin, end in [*sections, (image_end, image_end)]:
                for page in range(cursor, begin & ~(PAGE - 1), PAGE):
                    if not (emu.is_mapped(page) and emu.perms(page) & 4):
                        continue
                    if self._protector_code and self._protector_code[-1][1] == page:
                        self._protector_code[-1] = (self._protector_code[-1][0], page + PAGE)
                    else:
                        self._protector_code.append((page, page + PAGE))
                cursor = max(cursor, (end + PAGE - 1) & ~(PAGE - 1))
        for begin, end in self._protector_code:
            emu.watch_exec(begin, end - begin)
        self._protector_watched = True

    def _unwatch_protector_code(self) -> None:
        if not self._protector_watched or self._protector_code is None:
            return
        for begin, end in self._protector_code:
            self.emu.unwatch_exec_range(begin, end - begin)
        self._protector_watched = False

    def _watch_sections_again(self) -> None:
        """
        This method handles the return of the program to the code of the protector. We watch every page of the
        sections in `_open_pages` again.
        """
        self._unwatch_protector_code()
        for start, pages in self._open_pages.items():
            self.emu.watch_exec(start, len(self._initial[start]))
            pages.clear()

    def _in_protector_code(self, addr: int) -> bool:
        emu = self.emu
        return emu.image_base <= addr < emu.image_base + emu.image_size and self._section_start(addr) is None

    def _snapshot_unpacked_code(self) -> None:
        """
        This method handles a run that never jumped into a watched section, for example when the entry point is
        virtualized or the protector quit first. If the program filled a watched section with code anyway, we keep
        the image.
        """
        emu = self.emu
        best: UnpackedLayer | None = None
        for start in self._sections:
            if emu.read(start, len(self._initial[start])) == self._initial[start]:
                continue
            layer = self._snapshot(None, start)
            if layer.calls >= _MIN_CODE_CALLS and (best is None or layer.calls > best.calls):
                best = layer
        if best is not None:
            self.layers.append(best)

    def _section_start(self, addr: int) -> int | None:
        """
        This method returns the start of the watched section that holds `addr`.
        """
        starts = sorted(self._sections)
        idx = bisect.bisect_right(starts, addr) - 1
        if idx < 0 or addr >= ((starts[idx] + len(self._initial[starts[idx]]) + PAGE - 1) & ~(PAGE - 1)):
            return None
        return starts[idx]

    def _was_written(self, addr: int, start: int) -> bool:
        initial = self._initial[start]
        page = (addr & ~(PAGE - 1)) - start
        return self.emu.read(start + page, PAGE) != initial[page : page + PAGE].ljust(PAGE, b"\0")

    def _decodes(self, addr: int) -> bool:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if self.emu.is_64bit else capstone.CS_MODE_32)
        return len(list(md.disasm(self.emu.read(addr, 64), addr, count=6))) >= 4

    def _snapshot(self, addr: int | None, start: int) -> UnpackedLayer:
        emu = self.emu
        section = self._sections[start]
        image = bytearray(emu.read(emu.image_base, emu.image_size))
        header_size = emu.pe.OPTIONAL_HEADER.SizeOfHeaders
        image[:header_size] = emu.image_file[:header_size]
        body = bytes(image[section.VirtualAddress : section.VirtualAddress + section.Misc_VirtualSize])
        imports = self._recover_imports(image)
        restored = self._restore_calls(image)
        layer = UnpackedLayer(
            oep=addr,
            section=section_name(section),
            blocks=emu.blocks,
            seconds=time.monotonic() - self._started,
            calls=call_target_score(body, start, emu.image_base, emu.image_base + emu.image_size),
            entropy=entropy(body),
            image=bytes(image),
            imports=imports,
            restored_calls=restored,
        )
        _l.info("Layer %d: OEP %s in %s after %d blocks", len(self.layers), addr, layer.section, emu.blocks)
        return layer

    def _recover_imports(self, image: bytearray) -> list[RecoveredImport]:
        """
        This method finds the slots of the import address table. A slot is a pointer-aligned value in the image that
        is an API trap address, or that points at a wrapper that ends up in an API.
        A wrapper is outside the image or in a section of the protector. We only look for slots with a wrapper of the
        second kind in the sections that we watch.
        """
        emu = self.emu
        size = emu.ptr_size
        lo = min(m.base for m in emu.module_order)
        hi = max(m.base + m.size for m in emu.module_order)
        allocations = sorted(emu.allocations.items())
        starts = [start for start, _ in allocations]
        base = emu.image_base
        image_end = base + len(image)
        watched = sorted(
            (section.VirtualAddress // size, (section.VirtualAddress + len(self._initial[start])) // size)
            for start, section in self._sections.items()
        )
        watched_starts = [first for first, _ in watched]
        view = memoryview(image).cast("Q" if size == 8 else "I")
        direct: dict[int, int] = {}
        wrapped: dict[int, int] = {}
        for idx, value in enumerate(view):
            if lo <= value < hi:
                if value in emu.api_slots:
                    direct[idx] = value
            elif base <= value < image_end:
                pos = bisect.bisect_right(watched_starts, idx) - 1
                if pos >= 0 and idx < watched[pos][1] and self._in_protector(value - base):
                    wrapped[idx] = value
            elif starts and value >= starts[0]:
                pos = bisect.bisect_right(starts, value) - 1
                if value < starts[pos] + allocations[pos][1]:
                    wrapped[idx] = value
        # A wrapper sits in the table next to other imports. Any other value that points at code is data.
        cells = dict(direct)
        resolved: dict[int, int | None] = {}
        deadline = time.monotonic() + _WRAPPER_BUDGET
        for idx in sorted(wrapped):
            if not any(idx + delta in direct or idx + delta in wrapped for delta in (-2, -1, 1, 2)):
                continue
            target = wrapped[idx]
            if target not in resolved:
                if len(resolved) >= _MAX_WRAPPERS or time.monotonic() > deadline:
                    break
                resolved[target] = emu.trace_to_api(target)
            api = resolved[target]
            if api is not None:
                cells[idx] = api
        self._wrappers = {target: api for target, api in resolved.items() if api is not None}
        found = []
        for idx, api in sorted(cells.items()):
            module, name = emu.api_slots[api]
            ordinal = module.unnamed_ordinal(api)
            if ordinal is None:
                found.append(RecoveredImport(idx * size, module.name, name))
            else:
                found.append(RecoveredImport(idx * size, module.name, None, ordinal))
        # A real import address table is a run of slots, so we drop a slot that has no neighbor unless an instruction
        # reads the slot or the slot is in the import table of the packed file. A DLL with one import has a slot with
        # no neighbor.
        rvas = {imp.iat_rva for imp in found}
        lone = {rva for rva in rvas if rva - size not in rvas and rva + size not in rvas}
        lone -= self._packed_import_table()
        lone -= self._slots_read_by_code(image, lone)
        found = [imp for imp in found if imp.iat_rva not in lone]
        found = self._drop_copies_in_packed_table(image, found)
        self._cell_of_target = {}
        for imp in found:
            self._cell_of_target.setdefault(view[imp.iat_rva // size], imp.iat_rva)
        return found

    def _in_protector(self, rva: int) -> bool:
        return any(start <= rva < end for start, end in self._unwatched)

    def _packed_import_table(self) -> set[int]:
        """
        This method returns the RVAs of the slots of the import table of the packed file.
        """
        pe = self.emu.pe
        base = pe.OPTIONAL_HEADER.ImageBase
        return {imp.address - base for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) for imp in entry.imports}

    def _drop_copies_in_packed_table(self, image: bytearray, found: list[RecoveredImport]) -> list[RecoveredImport]:
        """
        A protector can keep the imports of the program in the import table of the packed file and also fill the
        import address table of the program at run time. The loader fills the first table and the program only uses
        the second table, so every import has two slots.

        We drop a slot of the import table of the packed file when no instruction reads the slot and the same import
        has a slot outside the import table of the packed file.
        """
        packed_table = self._packed_import_table()
        elsewhere = {(imp.dll, imp.name, imp.ordinal) for imp in found if imp.iat_rva not in packed_table}
        copies = {
            imp.iat_rva
            for imp in found
            if imp.iat_rva in packed_table and (imp.dll, imp.name, imp.ordinal) in elsewhere
        }
        if not copies:
            return found
        copies -= self._slots_read_by_code(image, copies)
        return [imp for imp in found if imp.iat_rva not in copies]

    def _slots_read_by_code(self, image: bytearray, slots: set[int]) -> set[int]:
        """
        This method returns the slots that an instruction in an executable section reads with an absolute or
        RIP-relative operand.
        We match byte patterns instead of disassembling, so data that looks like such an instruction also counts.
        """
        emu = self.emu
        read: set[int] = set()
        for section in emu.pe.sections:
            if not section.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]:
                continue
            rva = section.VirtualAddress
            code = bytes(image[rva : rva + max(section.Misc_VirtualSize, section.SizeOfRawData)])
            for match in _SLOT_READ_RE.finditer(code):
                if emu.is_64bit:
                    # the operand is relative to the end of the 6-byte instruction
                    slot = rva + match.start() + 6 + struct.unpack("<i", match.group(1))[0]
                else:
                    slot = struct.unpack("<I", match.group(1))[0] - emu.image_base
                if slot in slots:
                    read.add(slot)
            if not emu.is_64bit:
                for match in _SLOT_READ_EAX_RE.finditer(code):
                    slot = struct.unpack("<I", match.group(1))[0] - emu.image_base
                    if slot in slots:
                        read.add(slot)
        return read

    def _restore_calls(self, image: bytearray) -> int:
        """
        Protectors rewrite `call/jmp [import slot]` into a direct call or jump to the target of the slot, padded with
        a nop. This method undoes the rewriting and returns the number of restored sites.
        """
        emu = self.emu
        if not self._cell_of_target:
            return 0
        restored = 0
        for start, section in self._sections.items():
            rva = section.VirtualAddress
            end = min(rva + max(section.Misc_VirtualSize, section.SizeOfRawData), len(image))
            for match in _DIRECT_BRANCH_RE.finditer(bytes(image[rva:end])):
                site = rva + match.start()
                if site + 6 > end:
                    break
                target = (start - rva + site + 5 + struct.unpack_from("<i", image, site + 1)[0]) & (
                    (1 << (8 * emu.ptr_size)) - 1
                )
                cell = self._cell_of_target.get(target)
                if cell is None:
                    continue
                # The nop follows or precedes the branch. When both nops are there, we start at the branch.
                if image[site + 5] != 0x90:
                    if site == rva or image[site - 1] != 0x90:
                        continue
                    site -= 1
                operand = cell - (site + 6) if emu.is_64bit else emu.image_base + cell
                opcode = b"\xff\x15" if match.group() == b"\xe8" else b"\xff\x25"
                image[site : site + 6] = opcode + struct.pack("<I", operand & 0xFFFFFFFF)
                restored += 1
        return restored

    @property
    def final_layer(self) -> UnpackedLayer | None:
        """
        The layer that we report.

        A later jump into written memory is often the runtime of the protector, for example a VM section that the
        program calls, so we prefer the last layer in the primary code section.
        Otherwise, we report the last layer that looks like code.
        """
        if not self.layers:
            return None
        primary = next((s for s in self.emu.pe.sections if s.Characteristics & 0x20000000), None)
        primary_name = section_name(primary) if primary is not None else None
        for candidates in (
            [layer for layer in self.layers if layer.section == primary_name],
            [layer for layer in self.layers if layer.calls >= _MIN_CODE_CALLS],
        ):
            if candidates:
                return candidates[-1]
        return self.layers[-1]


class EmulatingUnpacker(Analysis):
    """
    Base class of the unpackers that emulate the main PE object until the program jumps into code that the program
    wrote at run time.

    `unpacked` is a rebuilt PE for the reported layer, or None if the program never ran code that the program wrote.
    `oep` is the entry point of the reported layer.
    `layers` lists every layer that we saw.

    :param return_timeout:       The time in seconds that we keep running after we find a layer that the protector
                                 called.
    :param engine:               The emulator that runs the program, which is "icicle" or "unicorn".
    :param icicle_jit:           Whether Icicle compiles hot blocks to native code.
    :param icicle_jit_threshold: The number of times Icicle runs a block before Icicle compiles the block.
    :param icicle_thread_slice:  The number of instructions that a thread runs on Icicle before the next thread runs.
    :param exports_dir:          The directory of the export lists of the DLLs. We use the lists of angr-data by
                                 default.
    """

    def __init__(
        self,
        timeout: float = 300.0,
        settle_timeout: float = 20.0,
        engine: Engine = "unicorn",
        icicle_jit: bool = True,
        icicle_jit_threshold: int = 32,
        icicle_thread_slice: int = 4_000_000,
        exports_dir: str | None = None,
        return_timeout: float = 20.0,
    ):
        binary = self.project.loader.main_object.binary
        if binary is None:
            raise ValueError("Unpacking requires a file-backed main object")
        self.binary: str = binary
        self.engine: Engine = engine
        self.icicle_jit = icicle_jit
        self.icicle_jit_threshold = icicle_jit_threshold
        self.icicle_thread_slice = icicle_thread_slice
        self.exports_dir = exports_dir
        self.return_timeout = return_timeout
        with open(binary, "rb") as f:
            self.data: bytes = f.read()
        self.layers: list[UnpackedLayer] = []
        self.stop: EmulationStop | None = None
        self.oep: int | None = None
        self.unpacked: bytes | None = None
        self.core: GenericUnpackerCore | None = None
        #: The exports that the program asked for and that the export lists of the DLLs do not have.
        self.unlisted_exports: list[UnlistedExport] = []
        self._emulate(self._sections_to_watch(), timeout, settle_timeout)

    def _sections_to_watch(self) -> set[int] | None:
        """
        This method returns the indices of the sections that hold the original program, or None to watch every
        plausible section.
        """
        return None

    def _emulate(self, watch_sections: set[int] | None, timeout: float, settle_timeout: float) -> None:
        core = GenericUnpackerCore(
            self.binary,
            watch_sections,
            self.engine,
            icicle_jit=self.icicle_jit,
            icicle_jit_threshold=self.icicle_jit_threshold,
            icicle_thread_slice=self.icicle_thread_slice,
            exports_dir=self.exports_dir,
        )
        core.run(timeout=timeout, settle_timeout=settle_timeout, return_timeout=self.return_timeout)
        self.core = core
        self.layers = core.layers
        self.stop = core.stop
        self.unlisted_exports = core.emu.unlisted_exports
        final = core.final_layer
        if final is not None:
            self.oep = final.oep
            self.unpacked = final.rebuild(core.emu.image_base)


class GenericUnpacker(EmulatingUnpacker):
    """
    This analysis unpacks a PE without knowing which tool packed the PE.

    We watch every section except the entry section. After we find a layer, the program keeps running for
    `settle_timeout` seconds in case a deeper layer follows.
    """


AnalysesHub.register_default("GenericUnpacker", GenericUnpacker)
