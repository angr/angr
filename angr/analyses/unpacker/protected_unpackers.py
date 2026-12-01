from __future__ import annotations

import logging
from typing import NotRequired, TypedDict

import pefile

from angr.analyses.analysis import AnalysesHub, Analysis

from .emulation import EmulationStop, UnlistedExport
from .generic_unpacker import EmulatingUnpacker, Engine, GenericUnpackerCore, UnpackedLayer
from .packer_identifier import PackerInfo, identify_packer
from .pe_rebuilder import rebuild_pe
from .vmprotect_static import VMProtectStaticError, VMProtectStaticResult, VMProtectStaticUnpacker

_l = logging.getLogger(__name__)

_CODE_AND_DATA = 0x60
_LOADER_SECTION_NAMES = {".idata", ".imports", ".rsrc", ".tls", ".themida", ".boot", ".winlice", ".taggant", ".reloc"}


def _name(section: pefile.SectionStructure) -> str:
    return section.Name.split(b"\0")[0].decode("latin-1").strip().lower()


def vmprotect_original_sections(data: bytes) -> set[int] | None:
    """
    This function returns the indices of the sections of a VMProtect-protected PE that belong to the original program.
    """
    pe = pefile.PE(data=data, fast_load=True)
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    # VMProtect adds new sections at the end, so every section before the first new section belongs to the original
    # program.
    first = next(
        (
            idx
            for idx, section in enumerate(pe.sections)
            if section.contains_rva(ep)
            or _name(section).startswith(".vmp")
            or (idx > 0 and section.Characteristics & _CODE_AND_DATA == _CODE_AND_DATA)
        ),
        0,
    )
    if first == 0 and pe.sections and pe.sections[0].contains_rva(ep) and not _name(pe.sections[0]).startswith(".vmp"):
        # VMProtect leaves the entry point in the original code section when the entry function is virtualized.
        # The loader returns to the original code section after unpacking, so we watch the original code section.
        return {0}
    return set(range(first)) or None


def themida_original_sections(data: bytes) -> set[int]:
    """
    This function returns the indices of the sections of a Themida-protected PE that belong to the original program.
    """
    pe = pefile.PE(data=data, fast_load=True)
    # The original sections come first. The import stub, the resources and the engine sections of Themida follow.
    first = next((idx for idx, section in enumerate(pe.sections) if _name(section) in _LOADER_SECTION_NAMES), 0)
    return set(range(first)) or {0}


class VMProtectUnpacker(EmulatingUnpacker):
    """
    This analysis unpacks a VMProtect-packed PE.

    We emulate the loader until the program first reaches one of the original sections, which gives the OEP and a
    rebuilt import table.
    If the emulation does not reach an original section, we use the static PACKER_INFO unpacker instead. The output
    of the static unpacker has the original sections, but keeps the entry point and the import handling of VMProtect.

    `method` is "emulation", "static", or None when both failed.
    """

    def __init__(
        self,
        timeout: float = 600.0,
        static_only: bool = False,
        engine: Engine = "unicorn",
        icicle_jit: bool = True,
        icicle_jit_threshold: int = 32,
        icicle_thread_slice: int = 4_000_000,
        exports_dir: str | None = None,
        return_timeout: float = 20.0,
    ):
        self.method: str | None = None
        self.static_result: VMProtectStaticResult | None = None
        self._static_only = static_only
        super().__init__(
            timeout=timeout,
            settle_timeout=0.0,
            engine=engine,
            icicle_jit=icicle_jit,
            icicle_jit_threshold=icicle_jit_threshold,
            icicle_thread_slice=icicle_thread_slice,
            exports_dir=exports_dir,
            return_timeout=return_timeout,
        )

    def _sections_to_watch(self) -> set[int] | None:
        return vmprotect_original_sections(self.data)

    def _emulate(self, watch_sections: set[int] | None, timeout: float, settle_timeout: float) -> None:
        if not self._static_only:
            super()._emulate(watch_sections, timeout, settle_timeout)
            if self.unpacked is not None:
                self.method = "emulation"
                return
        try:
            self.static_result = VMProtectStaticUnpacker.unpack(self.data)
        except VMProtectStaticError as ex:
            _l.info("Static VMProtect unpacking failed: %s", ex)
            return
        self.unpacked = rebuild_pe(self.static_result.image)
        self.method = "static"


class ThemidaUnpacker(EmulatingUnpacker):
    """
    This analysis unpacks a PE protected by Themida or WinLicense. We emulate the PE until the program reaches the
    sections of the original program.

    We do not watch the sections of Themida, so we do not mistake the long start-up of Themida for an unpacked layer.
    The start-up of Themida includes anti-debug checks, worker threads and decryption.
    """

    def __init__(
        self,
        timeout: float = 1800.0,
        engine: Engine = "unicorn",
        icicle_jit: bool = True,
        icicle_jit_threshold: int = 32,
        icicle_thread_slice: int = 4_000_000,
        exports_dir: str | None = None,
        return_timeout: float = 20.0,
    ):
        super().__init__(
            timeout=timeout,
            settle_timeout=0.0,
            engine=engine,
            icicle_jit=icicle_jit,
            icicle_jit_threshold=icicle_jit_threshold,
            icicle_thread_slice=icicle_thread_slice,
            exports_dir=exports_dir,
            return_timeout=return_timeout,
        )

    def _sections_to_watch(self) -> set[int] | None:
        return themida_original_sections(self.data)


class _UnpackerOptions(TypedDict):
    engine: Engine
    icicle_jit: bool
    icicle_jit_threshold: int
    icicle_thread_slice: int
    exports_dir: str | None
    return_timeout: float
    timeout: NotRequired[float]


class Unpacker(Analysis):
    """
    This analysis identifies the packer of the main PE object and runs the matching unpacker.

    `info` holds the identification.
    `unpacker` is the analysis that did the work, or None if the file is not packed.

    :param timeout: The time limit in seconds of the emulation. Each unpacker has its own time limit by default.
    """

    def __init__(
        self,
        timeout: float | None = None,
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
        with open(binary, "rb") as f:
            self.info: PackerInfo = identify_packer(f.read())
        self.unpacker: EmulatingUnpacker | None = None
        if self.info.packed is False:
            return
        options: _UnpackerOptions = {
            "engine": engine,
            "icicle_jit": icicle_jit,
            "icicle_jit_threshold": icicle_jit_threshold,
            "icicle_thread_slice": icicle_thread_slice,
            "exports_dir": exports_dir,
            "return_timeout": return_timeout,
        }
        if timeout is not None:
            options["timeout"] = timeout
        if self.info.protector == "VMProtect" and self.info.outer_packer is None:
            self.unpacker = self.project.analyses.VMProtectUnpacker(**options)
        elif self.info.protector in ("Themida", "Themida+VMProtect"):
            self.unpacker = self.project.analyses.ThemidaUnpacker(**options)
        else:
            self.unpacker = self.project.analyses.GenericUnpacker(**options)

    @property
    def layers(self) -> list[UnpackedLayer]:
        return self.unpacker.layers if self.unpacker is not None else []

    @property
    def stop(self) -> EmulationStop | None:
        return self.unpacker.stop if self.unpacker is not None else None

    @property
    def oep(self) -> int | None:
        return self.unpacker.oep if self.unpacker is not None else None

    @property
    def unpacked(self) -> bytes | None:
        return self.unpacker.unpacked if self.unpacker is not None else None

    @property
    def core(self) -> GenericUnpackerCore | None:
        return self.unpacker.core if self.unpacker is not None else None

    @property
    def unlisted_exports(self) -> list[UnlistedExport]:
        """
        The exports that the program asked for and that the export lists of the DLLs do not have.
        """
        return self.unpacker.unlisted_exports if self.unpacker is not None else []


AnalysesHub.register_default("VMProtectUnpacker", VMProtectUnpacker)
AnalysesHub.register_default("ThemidaUnpacker", ThemidaUnpacker)
AnalysesHub.register_default("Unpacker", Unpacker)
