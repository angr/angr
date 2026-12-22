"""PatternContext: the architecture / platform / language facts a KnownPattern
template needs to instantiate itself for a given binary.

A pattern is defined once as a :class:`~.pattern.KnownPatternTemplate` whose
``build(ctx)`` computes concrete field offsets, load sizes, and return types
from a ``PatternContext``, so a single definition covers 32- and 64-bit,
libstdc++ and MSVC, etc.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from weakref import WeakKeyDictionary

if TYPE_CHECKING:
    from angr.project import Project

# MSVC RTTI type descriptor: ``.?AV<name>@@`` (class) / ``.?AU<name>@@`` (struct).
_MSVC_RTTI_RE = re.compile(rb"\.\?A[VU][\w@?$]{1,255}?@@")
# Itanium ABI (libstdc++/libc++) typeinfo-name / typeinfo / vtable symbol names.
_ITANIUM_RTTI_RE = re.compile(rb"_ZT[ISV][A-Za-z0-9_]{2,255}")

# C++ runtime identifiers
LIBSTDCXX = "libstdcxx"
MSVC = "msvc"

# language identifiers
C = "c"
CPP = "cpp"

# the Intel arch family the STL/vecmath patterns are calibrated on
INTEL = frozenset({"X86", "AMD64"})


def size_t_typename(bits: int) -> str:
    """The C spelling of size_t for a given word width."""
    return "unsigned long long" if bits >= 64 else "unsigned int"


def _deps(project: Project) -> list[str]:
    return [d.lower() for d in getattr(project.loader.main_object, "deps", None) or []]


# The kinds of symbol names that _scan_symbol_names reports
_KSYM = "ksym"
_ITANIUM_MANGLING = "_Z"
_MSVC_MANGLING = "?"


def _scan_symbol_names(project: Project, look_for: frozenset[str]) -> set[str]:
    """Walk the symbols of the main object once and report which of ``_KSYM``,
    ``_ITANIUM_MANGLING`` and ``_MSVC_MANGLING`` their names show. The walk
    stops as soon as everything in ``look_for`` is found, so the result is only
    complete for the kinds in ``look_for``."""
    found: set[str] = set()
    try:
        symbols = project.loader.main_object.symbols
    except (AttributeError, TypeError):
        return found
    for sym in symbols:
        name = getattr(sym, "name", None)
        if not name:
            continue
        # 32-bit PE and Mach-O prefix every symbol with an underscore, so an
        # Itanium-mangled name arrives as "__ZNSt..." there. Matching only "_Z"
        # made detect_cxx_runtime return "c" for i386 mingw C++ binaries, which
        # silently declined every languages=("cpp",) template, 518 of them,
        # reading as a flat 0% recall for all 17 libstdc++ families on that arm.
        if name.startswith(("_Z", "__Z")):
            kind = _ITANIUM_MANGLING
        elif name.startswith("?"):
            kind = _MSVC_MANGLING
        elif name.startswith(_LINUX_KSYM_PREFIXES):
            kind = _KSYM
        else:
            continue
        if kind not in found:
            found.add(kind)
            if look_for <= found:
                break
    return found


def _mangled_symbol_prefixes(project: Project) -> set[str]:
    """The set of C++ mangling prefixes present among the binary's own symbols
    ({"_Z"} Itanium/libstdc++, {"?"} MSVC)."""
    found = _scan_symbol_names(project, frozenset({_ITANIUM_MANGLING, _MSVC_MANGLING}))
    found.discard(_KSYM)
    return found


def _rtti_evidence(project: Project) -> str | None:
    """Scan initialized data sections for C++ RTTI type descriptors, which
    survive even when a binary is statically linked (no runtime-DLL dependency)
    and stripped (no C++ symbols), for example a static MSVC build whose only
    import is kernel32. MSVC emits ``.?AV…@@`` / ``.?AU…@@`` type descriptors; the
    Itanium ABI (libstdc++/libc++) emits ``_ZTS``/``_ZTI``/``_ZTV`` names."""
    try:
        sections = project.loader.main_object.sections
    except (AttributeError, TypeError):
        return None
    for sec in sections or []:
        if getattr(sec, "is_executable", False) or getattr(sec, "only_contains_uninitialized_data", False):
            continue
        size = min(getattr(sec, "filesize", 0) or 0, getattr(sec, "memsize", 0) or 0)
        if size <= 0:
            continue
        try:
            data = project.loader.memory.load(sec.vaddr, size)
        except Exception:  # pylint:disable=broad-except
            # best-effort fallback: an unreadable section is simply not evidence
            continue
        if _MSVC_RTTI_RE.search(data):
            return MSVC
        if _ITANIUM_RTTI_RE.search(data):
            return LIBSTDCXX
    return None


# Sections every Linux kernel module carries (even fully stripped ones): the
# modinfo blob and the `struct module` singleton emitted by modpost.
_LINUX_KMOD_SECTIONS = frozenset({".modinfo", ".gnu.linkonce.this_module"})
# EXPORT_SYMBOL machinery: present in vmlinux and in modules that export.
_LINUX_KSYM_PREFIXES = ("__ksymtab", "__kcrctab")
# Import libraries that only kernel-mode Windows code links against.
_WINDOWS_KERNEL_IMPORTS = (
    "ntoskrnl",
    "hal.dll",
    "ndis.sys",
    "wdfldr.sys",
    "storport.sys",
    "scsiport.sys",
    "ks.dll",
    "ksecdd.sys",
    "netio.sys",
    "fltmgr.sys",
    "wmilib.sys",
    "videoprt.sys",
    "usbport.sys",
    "bootvid.dll",
    "pshed.dll",
)


def _has_linux_kmod_sections(project: Project) -> bool:
    obj = project.loader.main_object
    return any(getattr(sec, "name", None) in _LINUX_KMOD_SECTIONS for sec in getattr(obj, "sections", None) or [])


def detect_linux_kernel_object(project: Project) -> bool:
    """Whether the main object is a Linux kernel module or the kernel image.

    Sections are checked first because they are the cheap and decisive signal:
    modpost emits ``.modinfo`` and ``.gnu.linkonce.this_module`` into every
    ``.ko``, and they survive stripping. The ``__ksymtab``/``__kcrctab`` symbol
    scan additionally catches a vmlinux and modules whose section names were
    renamed."""
    return _has_linux_kmod_sections(project) or _KSYM in _scan_symbol_names(project, frozenset({_KSYM}))


def detect_windows_kernel_driver(project: Project) -> bool:
    """Whether the main object is a Windows kernel-mode driver, i.e. imports the
    kernel executive / HAL / a kernel-mode port or class library instead of the
    user-mode Win32 DLLs."""
    return any(any(k in d for k in _WINDOWS_KERNEL_IMPORTS) for d in _deps(project))


def _cxx_runtime_of_deps(project: Project) -> str | None:
    deps = _deps(project)
    if any("msvcp" in d for d in deps):
        return MSVC
    if any("libstdc++" in d for d in deps):
        return LIBSTDCXX
    return None


def _cxx_runtime_of_symbol_names(found: set[str]) -> str | None:
    if _ITANIUM_MANGLING in found:
        return LIBSTDCXX
    if _MSVC_MANGLING in found:
        return MSVC
    return None


def detect_cxx_runtime(project: Project) -> str | None:
    """Identify the C++ standard-library runtime: ``"msvc"``, ``"libstdcxx"``,
    or None. Mirrors the old is_cpp_binary / is_msvc_cpp_binary heuristics:
    dependency names first, then mangled-symbol evidence (mingw PEs link
    libstdc++ and use its layouts even though they are PEs), then, for
    statically linked, stripped binaries that carry neither, RTTI type
    descriptors embedded in data sections."""
    runtime = _cxx_runtime_of_deps(project)
    if runtime is not None:
        return runtime
    # An Itanium-mangled name takes precedence over an MSVC-mangled name
    found = _scan_symbol_names(project, frozenset({_ITANIUM_MANGLING}))
    return _cxx_runtime_of_symbol_names(found) or _rtti_evidence(project)


@dataclass(frozen=True)
class PatternContext:
    """Target facts used to instantiate pattern templates.

    The last two fields are binary evidence: facts about what kind of program
    this is, used by :mod:`.gating` to switch whole pattern families on for
    targets where the idioms are certain to appear and off everywhere else."""

    arch_name: str
    bits: int
    ptr_size: int  # bytes
    platform: str | None  # "linux" / "windows" / ...
    cxx_runtime: str | None  # LIBSTDCXX / MSVC / None
    is_cpp: bool
    is_linux_kernel_object: bool = False
    is_windows_kernel_driver: bool = False

    @classmethod
    def from_project(cls, project: Project) -> PatternContext:
        """The pattern context of a project. We only rebuild the context of a
        project when the number of symbols of its main object changes."""
        symbol_count = len(project.loader.main_object.symbols)
        cached = _CONTEXTS.get(project)
        if cached is not None and cached[0] == symbol_count:
            return cached[1]
        ctx = cls._build(project)
        _CONTEXTS[project] = symbol_count, ctx
        return ctx

    @classmethod
    def _build(cls, project: Project) -> PatternContext:
        os_name = getattr(project.simos, "name", None) if project.simos is not None else None
        simos = os_name.lower() if os_name else None
        # normalize a few common simos names to a platform family
        platform = simos
        if simos is not None:
            if "win" in simos:
                platform = "windows"
            elif "linux" in simos:
                platform = "linux"
        # We follow detect_linux_kernel_object and detect_cxx_runtime, but only walk the symbols once
        is_linux_kernel_object = _has_linux_kmod_sections(project)
        runtime = _cxx_runtime_of_deps(project)
        look_for = set()
        if not is_linux_kernel_object:
            look_for.add(_KSYM)
        if runtime is None:
            look_for.add(_ITANIUM_MANGLING)
        if look_for:
            found = _scan_symbol_names(project, frozenset(look_for))
            is_linux_kernel_object = is_linux_kernel_object or _KSYM in found
            if runtime is None:
                runtime = _cxx_runtime_of_symbol_names(found) or _rtti_evidence(project)
        return cls(
            arch_name=project.arch.name,
            bits=project.arch.bits,
            ptr_size=project.arch.bytes,
            platform=platform,
            cxx_runtime=runtime,
            is_cpp=runtime is not None,
            is_linux_kernel_object=is_linux_kernel_object,
            is_windows_kernel_driver=detect_windows_kernel_driver(project),
        )

    def word(self, n: int) -> int:
        """Byte offset of the ``n``-th pointer-word field."""
        return n * self.ptr_size

    @property
    def word_size(self) -> int:
        """Load size (bytes) of a pointer / size_t field."""
        return self.ptr_size

    @property
    def language(self) -> str:
        return CPP if self.is_cpp else C


_CONTEXTS: WeakKeyDictionary[Project, tuple[int, PatternContext]] = WeakKeyDictionary()
