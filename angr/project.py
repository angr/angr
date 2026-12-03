from __future__ import annotations

import logging
import os
import pickle
import string
import types
from collections import defaultdict
from io import BytesIO, IOBase
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import archinfo
import cle
from archinfo.arch_soot import ArchSoot, SootAddressDescriptor

from angr.knowledge_base import KnowledgeBase
from angr.knowledge_plugins.functions.function_manager import DEFAULT_FUNCTION_CACHE_LIMIT

from .analyses.analysis import AnalysesHub, AnalysesHubWithDefault
from .engines.pcode.lifter import PcodeBasicBlockLifter
from .errors import AngrNoPluginError, AngrValueError
from .factory import AngrObjectFactory
from .llm_client import LLMClient
from .procedures import SIM_LIBRARIES, SIM_PROCEDURES
from .sim_procedure import SimProcedure
from .simos import SimOS, os_mapping

if TYPE_CHECKING:
    from angr.go.utils.version import GoVersionRange
    from angr.rustylib.cfg_scan import LoaderSnapshot

l = logging.getLogger(name=__name__)


def load_shellcode(shellcode: bytes | str, arch, start_offset=0, load_address=0, thumb=False, **kwargs):
    """
    Load a new project based on a snippet of assembly or bytecode.

    :param shellcode:       The data to load, as either a bytestring of instructions or a string of assembly text
    :param arch:            The name of the arch to use, or an archinfo class
    :param start_offset:    The offset into the data to start analysis (default 0)
    :param load_address:    The address to place the data in memory (default 0)
    :param thumb:           Whether this is ARM Thumb shellcode
    """
    if not isinstance(arch, archinfo.Arch):
        arch = archinfo.arch_from_id(arch)
    if isinstance(shellcode, str):
        shellcode_bytes = arch.asm(shellcode, load_address, thumb=thumb)
        if shellcode_bytes is None:
            raise ValueError("Could not assemble shellcode")
        assert isinstance(shellcode_bytes, bytes)
    else:
        shellcode_bytes = shellcode
    if thumb:
        start_offset |= 1

    if "force_tls" not in kwargs:
        simos = kwargs.get("simos")
        if simos == "windows":
            kwargs["force_tls"] = "windows"
        elif simos == "linux":
            kwargs["force_tls"] = "linux"

    return Project(
        BytesIO(shellcode_bytes),
        main_opts={
            "backend": "blob",
            "arch": arch,
            "entry_point": start_offset,
            "base_addr": load_address,
        },
        **kwargs,
    )


CACHE_CONFIG_KEYS = {"functions", "cfg_nodes", "cfg_segment_bytes"}
# Graphs of binaries with more executable code than this are paged to the RuntimeDb.
CFG_PAGED_EXECUTABLE_BYTES = 1024 * 1024
CFG_SEGMENT_BUDGET_MIN = 128 * 1024 * 1024
CFG_SEGMENT_BUDGET_MAX = 1024 * 1024 * 1024
# The default budget for resident CFG graph segments in bytes per byte of executable code.
CFG_SEGMENT_BUDGET_PER_CODE_BYTE = 32
_SIM_LIBRARY_COMPATIBILITY_ALIASES = {"wsock32.dll": "ws2_32.dll"}

_UNSET = object()


class Project:
    """
    This is the main class of the angr module. It is meant to contain a set of binaries and the relationships between
    them, and perform analyses on them.

    :param thing:                       The path to the main executable object to analyze, or a CLE Loader object.
    :param default_analysis_mode:       The mode of analysis to use by default. Defaults to 'symbolic'.
    :param ignore_functions:            A list of function names that, when imported from shared libraries, should
                                        never be stepped into in analysis (calls will return an unconstrained value).
    :param use_sim_procedures:          Whether to replace resolved dependencies for which simprocedures are
                                        available with said simprocedures.
    :param exclude_sim_procedures_func: A function that, when passed a function name, returns whether or not to wrap
                                        it with a simprocedure.
    :param exclude_sim_procedures_list: A list of functions to *not* wrap with simprocedures.
    :param arch:                        The target architecture (auto-detected otherwise).
    :param simos:                       a SimOS class to use for this project.
    :param engine:                      The SimEngine class to use for this project.
    :param bool translation_cache:      If True, cache translated basic blocks rather than re-translating them.
    :param selfmodifying_code:          Whether we aggressively support self-modifying code. When enabled, emulation
                                        will try to read code from the current state instead of the original memory,
                                        regardless of the current memory protections.
    :param store_function:              A function that defines how the Project should be stored. Default to pickling.
    :param load_function:               A function that defines how the Project should be loaded. Default to unpickling.
    :param analyses_preset:             The plugin preset for the analyses provider (i.e. Analyses instance).
    :type analyses_preset:              angr.misc.PluginPreset

    Any additional keyword arguments passed will be passed onto ``cle.Loader``.

    :ivar analyses:     The available analyses.
    :type analyses:     angr.analysis.Analyses
    :ivar entry:        The program entrypoint.
    :ivar factory:      Provides access to important analysis elements such as path groups and symbolic execution
                        results.
    :type factory:      AngrObjectFactory
    :ivar filename:     The filename of the executable.
    :ivar loader:       The program loader.
    :type loader:       cle.Loader
    :ivar storage:      Dictionary of things that should be loaded/stored with the Project.
    :type storage:      defaultdict(list)
    """

    arch: archinfo.Arch
    # class-level default so that projects unpickled from before this attribute existed still work
    _language_confidence: str | None = None
    # The number of changes of `_sim_procedures`. CFGFast uses this value to tell when its copy of the hooks is stale.
    # Remember to update this number if you add code that changes `_sim_procedures`.
    _hook_version: int = 0

    def __init__(
        self,
        thing,
        default_analysis_mode=None,
        ignore_functions=None,
        use_sim_procedures=True,
        exclude_sim_procedures_func=None,
        exclude_sim_procedures_list=(),
        arch=None,
        simos=None,
        engine=None,
        load_options: dict[str, Any] | None = None,
        translation_cache=True,
        selfmodifying_code: bool = False,
        support_selfmodifying_code: bool | None = None,  # deprecated. use selfmodifying_code instead
        store_function=None,
        load_function=None,
        analyses_preset=None,
        eager_ifunc_resolution=None,
        cache_limits: dict[str, int | None] | None = None,
        rustc_version=None,
        rustc_optimization_level=None,
        **kwargs,
    ):
        self.rustc_version = rustc_version
        self.rustc_optimization_level = rustc_optimization_level

        # Scratch state of VM deobfuscation. The CFG, the symbolizer and the decompilation stages
        # share these values.
        self.merger_top_dict_debug = {}
        self.symbolizer_top_expr_values = {}
        self.symbolizer_solve_times = []
        self.to_symbolize = defaultdict(dict)
        self.breakpoint_flag = False
        self.breakpoint_flag_2 = False
        self.load_addr_mba_to_jump_addr_mapping = {}
        self.initial_sp_value = None
        self.new_block_id_embed_dict = None
        self.enc_stmt_addr_to_original = {}
        self.simprocedures_to_remove = set()
        self.byte_code_regions = None
        # the override of the VIP candidate exclusions of `VMPointerTrackingMixin.find_vip`, or None for the built-in exclusions
        self.vip_candidate_exclusions = None
        self.min_entropy_threshold = None
        self.start_deobfuscation_immediately = None
        self.global_counter = 0
        self.bt_ins_addrs = set()
        self.rdtsc_ins_addrs = set()
        self.unsolvable_expr_cache = {}
        self.split_same_ips_block_addrs = defaultdict(list)
        # A map from the block ID of a same-ip split to `(register offset, {successor VPC: register value})`.
        # See `CFGVMDeobfuscation._record_same_ip_split_guard`.
        self.same_ip_split_guards = {}
        # a map from the address of a VM select load to `{(slot address - stack part of the load address, size)}`
        self.vm_select_load_deltas = defaultdict(set)
        self.symbolic_reads = {}
        self.loop_start_nodes = set()
        self.vpc_reg_at_merge_points = {}
        self.semantically_same_branch_points = set()
        self.updated_block_id_map = {}
        self.existing_vpc_values = set()
        # VPC keys that are not bytecode addresses, such as sums of branch targets and loop unroll IDs
        self.composite_vpc_values = set()
        # a map from a block ID to `(register offset, size, value)` of the VIP when the VM CFG entered the block
        self.vip_at_block_entry = {}
        # A map from a block ID to the VM bookkeeping values that every arrival agreed on, or None. See `entry_seeds`.
        self.vm_entry_seeds = {}
        # A map from a VM context base register offset to the `(first, end)` byte offsets of the context. See
        # `entry_seeds.seed_locations`.
        self.vm_seed_contexts = {}
        # Maps between a pair of branch targets and its stand-in VPC. See `VEXMixin.composite_vpc`.
        self.composite_vpc_by_pair = {}
        self.composite_vpc_owners = {}

        self.enable_rep_movsb_shortcut = False
        self.rep_movsb_addr = set()

        self.prev_symbolic_expr_locations = None
        # True while a VMDeobfuscation analysis owns this project. pushan deviates from stock angr in
        # several places only when this flag is True.
        self.vm_deobfuscation = False
        # Track calls and returns in the callstack of each successor. VM deobfuscation turns this off.
        self.manage_callstack = True
        # a map from an address to the IRSB of a block that was created and not lifted from the binary
        self.synthetic_irsbs = {}

        # Step 1: Load the binary

        if load_options is None:
            load_options = {}

        load_options.update(kwargs)
        if arch is not None:
            load_options.update({"arch": arch})
        if isinstance(thing, cle.Loader):
            if load_options:
                l.warning("You provided CLE options to angr but you also provided a completed cle.Loader object!")
            self.loader = thing
            self.filename = self.loader.main_object.binary
        elif isinstance(thing, cle.Backend):
            self.filename = thing.binary
            self.loader = cle.Loader(thing, **load_options)
        elif hasattr(thing, "read") and hasattr(thing, "seek"):
            l.info("Loading binary from stream")
            self.filename = None
            self.loader = cle.Loader(thing, **load_options)
        elif not isinstance(thing, (str, Path)) or not os.path.exists(thing) or not os.path.isfile(thing):
            raise Exception(f"Not a valid binary file: {thing!r}")
        else:
            # use angr's loader, provided by cle
            l.info("Loading binary %s", thing)
            self.filename = str(thing)
            self.loader = cle.Loader(self.filename, **load_options)

        # Step 2: determine its CPU architecture, ideally falling back to CLE's guess
        if isinstance(arch, str):
            self.arch = archinfo.arch_from_id(arch)  # may raise ArchError, let the user see this
        elif isinstance(arch, archinfo.Arch):
            self.arch: archinfo.Arch = arch
        elif arch is None:
            self.arch = self.loader.main_object.arch
        else:
            raise ValueError("Invalid arch specification.")
        # Step 3: Set some defaults and set the public and private properties
        if not default_analysis_mode:
            default_analysis_mode = "symbolic"
        if not ignore_functions:
            ignore_functions = []

        if isinstance(exclude_sim_procedures_func, types.LambdaType):
            l.warning(
                "Passing a lambda type as the exclude_sim_procedures_func argument to "
                "Project causes the resulting object to be un-serializable."
            )

        self._sim_procedures = {}

        self._default_analysis_mode = default_analysis_mode
        self._exclude_sim_procedures_func = exclude_sim_procedures_func
        self._exclude_sim_procedures_list = exclude_sim_procedures_list
        self.use_sim_procedures = use_sim_procedures
        self._ignore_functions = ignore_functions
        self.selfmodifying_code = selfmodifying_code
        self._translation_cache = translation_cache
        self._eager_ifunc_resolution = eager_ifunc_resolution
        self._executing = False  # this is a flag for the convenience API, exec() and terminate_execution() below

        # deprecation warning
        if support_selfmodifying_code is not None:
            l.warning(
                'Parameter "support_selfmodifying_code" is deprecated. Please use "selfmodifying_code"'
                ' instead. "support_selfmodifying_code" will be removed in the near future.'
            )
            self.selfmodifying_code = bool(support_selfmodifying_code)

        self.entry = self.loader.main_object.entry
        if isinstance(self.entry, int) and self.entry < 0:
            raise AngrValueError(f"Main object {self.loader.main_object} has a negative entry address {self.entry}")
        self.storage = defaultdict(list)
        self.store_function = store_function or self._store
        self.load_function = load_function or self._load

        # FIXME: BIG HACK
        if isinstance(self.filename, str) and self.filename.endswith(".xcal") and not simos:
            simos = "snimmuc_nxp"

        # Step 4: determine the guest OS
        if isinstance(simos, type) and issubclass(simos, SimOS):
            self.simos = simos(self)  # pylint:disable=invalid-name
        elif isinstance(simos, str):
            self.simos = os_mapping[simos](self)
        elif simos is None:
            self.simos = os_mapping[self.loader.main_object.os](self)
        else:
            raise ValueError("Invalid OS specification or non-matching architecture.")

        # Step 5: Set up the project's hubs
        # Step 5.1 Factory
        self.factory = AngrObjectFactory(self, default_engine=engine)

        # Step 5.2: Analyses
        self._analyses_preset = analyses_preset
        self._analyses = None
        self._initialize_analyses_hub()

        # Step 5.3: ...etc
        self._knowledge_bases = {"default": KnowledgeBase(self, name="global")}
        self.cache_limits = cache_limits if cache_limits is not None else {}
        if not set(self.cache_limits.keys()).issubset(CACHE_CONFIG_KEYS):
            raise ValueError(f"Invalid cache configuration keys: {set(self.cache_limits.keys()) - CACHE_CONFIG_KEYS}")

        self._pcode_block_lifter: PcodeBasicBlockLifter | None = None

        self._languages: list[str] | None = None
        self._language_confidence: str | None = None
        self._detected_languages: list[str] | None = None
        self._go_version_range: Any = _UNSET
        # (key, snapshot) of the last loader_snapshot()
        self._loader_snapshot_cache: tuple[tuple, LoaderSnapshot] | None = None
        self.is_java_project = isinstance(self.arch, ArchSoot)
        self.is_java_jni_project = isinstance(self.arch, ArchSoot) and getattr(
            self.simos, "is_javavm_with_jni_support", False
        )

        # Step 6: Register simprocedures as appropriate for library functions
        if isinstance(self.arch, ArchSoot) and getattr(self.simos, "is_javavm_with_jni_support", False):
            # If we execute a Java archive that includes native JNI libraries,
            # we need to use the arch of the native simos for all (native) sim
            # procedures.
            sim_proc_arch = self.simos.native_arch
        else:
            sim_proc_arch = self.arch
        for obj in self.loader.initial_load_objects:
            self._register_object(obj, sim_proc_arch)

        # Step 7: Run OS-specific configuration
        self.simos.configure_project()

        # Step 8: LLM client (lazy-initialized from env vars on first access)
        self._llm_client = _UNSET

    @property
    def llm_client(self):
        """
        The LLM client for this project. Lazy-initialized from environment variables on first access.
        Set manually via ``project.llm_client = LLMClient(...)`` or configure via environment variables
        ``ANGR_LLM_MODEL``, ``ANGR_LLM_API_KEY``, ``ANGR_LLM_API_BASE``.
        """
        if self._llm_client is _UNSET:
            self._llm_client = LLMClient.from_env()
        return self._llm_client

    @llm_client.setter
    def llm_client(self, value):
        self._llm_client = value

    @property
    def kb(self):
        return self._knowledge_bases["default"]

    @kb.setter
    def kb(self, kb):
        self._knowledge_bases["default"] = kb

    def get_kb(self, name):
        try:
            return self._knowledge_bases[name]
        except KeyError:
            kb = KnowledgeBase(self, name=name)
            self._knowledge_bases[name] = kb
            return kb

    @property
    def analyses(self) -> AnalysesHubWithDefault:
        result = self._analyses
        if result is None:
            raise ValueError("Cannot access analyses this early in project lifecycle")
        return result

    @analyses.setter
    def analyses(self, v: AnalysesHubWithDefault):
        self._analyses = v

    def _initialize_analyses_hub(self):
        """
        Initializes self.analyses using a given preset.
        """
        self._analyses = cast("AnalysesHubWithDefault", AnalysesHub(self))
        self._analyses.use_plugin_preset(self._analyses_preset if self._analyses_preset is not None else "default")

    def _register_object(self, obj, sim_proc_arch):
        """
        This scans through an objects imports and hooks them with simprocedures from our library whenever possible
        """

        # Step 1: get the set of libraries we are allowed to use to resolve unresolved symbols
        missing_libs = []
        missing_wincore_dlls = False
        for requested_lib_name in sorted(self.loader.missing_dependencies):
            lib_name = _SIM_LIBRARY_COMPATIBILITY_ALIASES.get(requested_lib_name, requested_lib_name)
            try:
                missing_libs.extend(SIM_LIBRARIES[lib_name])
            except KeyError:
                l.info("There are no simprocedures for missing library %s :(", requested_lib_name)
                if requested_lib_name.startswith("api-ms-win-"):
                    missing_wincore_dlls = True
        if missing_wincore_dlls:
            # some of the missing api-ms-win-*.dll libraries are actually provided by kernel32.dll and advapi32.dll
            if "kernel32.dll" not in self.loader.missing_dependencies:
                missing_libs.extend(SIM_LIBRARIES["kernel32.dll"])
            if "advapi32.dll" not in self.loader.missing_dependencies:
                missing_libs.extend(SIM_LIBRARIES["advapi32.dll"])

        # additionally provide libraries we _have_ loaded as a fallback fallback
        # this helps in the case that e.g. CLE picked up a linux arm libc to satisfy an android arm binary
        for lib in self.loader.all_objects:
            if lib.provides is None:
                continue
            lib_name = _SIM_LIBRARY_COMPATIBILITY_ALIASES.get(lib.provides, lib.provides)
            if lib_name in SIM_LIBRARIES:
                simlibs = SIM_LIBRARIES[lib_name]
                for simlib in simlibs:
                    if simlib not in missing_libs:
                        missing_libs.append(simlib)

        # Step 2: Categorize every "import" symbol in each object.
        # If it's IGNORED, mark it for stubbing
        # If it's blacklisted, don't process it
        # If it matches a simprocedure we have, replace it
        for reloc in obj.imports.values():
            # Step 2.1: Quick filter on symbols we really don't care about
            func = reloc.symbol
            if func is None:
                continue
            if isinstance(func, cle.backends.macho.symbol.SymbolTableSymbol):
                # in macho we cannot determine if a symbol is a function symbol or not
                pass
            elif not func.is_function and func.type != cle.backends.symbol.SymbolType.TYPE_NONE:
                continue
            if func.resolvedby is None:
                # I don't understand the binary which made me add this case. If you are debugging and see this comment,
                # good luck.
                # ref: https://github.com/angr/angr/issues/1782
                # (I also don't know why the TYPE_NONE check in the previous clause is there but I can't find a ref for
                # that. they are probably related.)
                # (I believe the TYPE_NONE check is to support ELF object files)
                continue
            if not reloc.resolved:
                # This is a hack, effectively to support Binary Ninja, which doesn't provide access to dependency
                # library names. The backend creates the Relocation objects, but leaves them unresolved so that
                # we can try to guess them here.
                if reloc.owner.guess_simprocs:
                    l.debug(
                        "Looking for matching SimProcedure for unresolved %s from %s with hint %s",
                        func.name,
                        reloc.owner,
                        reloc.owner.guess_simprocs_hint,
                    )
                    self._guess_simprocedure(func, reloc.owner.guess_simprocs_hint)
                else:
                    l.debug("Ignoring unresolved import '%s' from %s ...?", func.name, reloc.owner)
                continue
            export = reloc.resolvedby
            if self.is_hooked(export.rebased_addr):
                l.debug("Already hooked %s (%s)", export.name, export.owner)
                continue

            # Step 2.2: If this function has been resolved by a static dependency,
            # check if we actually can and want to replace it with a SimProcedure.
            # We opt out of this step if it is blacklisted by ignore_functions, which
            # will cause it to be replaced by ReturnUnconstrained later.
            if export.owner is not self.loader._extern_object and export.name not in self._ignore_functions:
                if self._check_user_blacklists(export.name):
                    continue
                owner_name = export.owner.provides
                if isinstance(self.loader.main_object, cle.backends.pe.PE):
                    owner_name = owner_name.lower()
                owner_name = _SIM_LIBRARY_COMPATIBILITY_ALIASES.get(owner_name, owner_name)
                if owner_name not in SIM_LIBRARIES:
                    continue
                sim_libs = SIM_LIBRARIES[owner_name]
                for sim_lib in sim_libs:
                    if not sim_lib.has_implementation(export.name):
                        continue
                    l.info("Using builtin SimProcedure for %s from %s", export.name, sim_lib.name)
                    self.hook_symbol(export.rebased_addr, sim_lib.get(export.name, sim_proc_arch))
                    break

            # Step 2.3: If 2.2 didn't work, check if the symbol wants to be resolved
            # by a library we already know something about. Resolve it appropriately.
            # Note that _check_user_blacklists also includes _ignore_functions.
            # An important consideration is that even if we're stubbing a function out,
            # we still want to try as hard as we can to figure out where it comes from
            # so we can get the calling convention as close to right as possible.
            elif (
                reloc.resolvewith is not None
                and (sim_lib_name := _SIM_LIBRARY_COMPATIBILITY_ALIASES.get(reloc.resolvewith, reloc.resolvewith))
                in SIM_LIBRARIES
            ):
                sim_lib = max(SIM_LIBRARIES[sim_lib_name], key=lambda lib: lib.has_prototype(export.name))
                if self._check_user_blacklists(export.name):
                    if not func.is_weak:
                        l.info("Using stub SimProcedure for unresolved %s from %s", func.name, sim_lib.name)
                        self.hook_symbol(export.rebased_addr, sim_lib.get_stub(export.name, sim_proc_arch))
                else:
                    l.info("Using builtin SimProcedure for unresolved %s from %s", export.name, sim_lib.name)
                    self.hook_symbol(export.rebased_addr, sim_lib.get(export.name, sim_proc_arch))

            # Step 2.4: If 2.3 didn't work (the symbol didn't request a provider we know of), try
            # looking through each of the SimLibraries we're using to resolve unresolved
            # functions. If any of them know anything specifically about this function,
            # resolve it with that. As a final fallback, just ask any old SimLibrary
            # to resolve it.
            elif missing_libs:
                for sim_lib in missing_libs:
                    if sim_lib.has_metadata(export.name):
                        if self._check_user_blacklists(export.name):
                            if not func.is_weak:
                                l.info("Using stub SimProcedure for unresolved %s from %s", export.name, sim_lib.name)
                                self.hook_symbol(export.rebased_addr, sim_lib.get_stub(export.name, sim_proc_arch))
                        else:
                            l.info("Using builtin SimProcedure for unresolved %s from %s", export.name, sim_lib.name)
                            self.hook_symbol(export.rebased_addr, sim_lib.get(export.name, sim_proc_arch))
                        break
                else:
                    if not func.is_weak:
                        l.info("Using stub SimProcedure for unresolved %s", export.name)
                        the_lib = missing_libs[0]
                        if export.name and export.name.startswith("_Z"):
                            # GNU C++ name. Use a C++ library to create the stub
                            if "libstdc++.so" in SIM_LIBRARIES:
                                the_lib = SIM_LIBRARIES["libstdc++.so"][0]
                            else:
                                l.critical(
                                    "Does not find any C++ library in SIM_LIBRARIES. We may not correctly "
                                    "create the stub or resolve the function prototype for name %s.",
                                    export.name,
                                )

                        self.hook_symbol(export.rebased_addr, the_lib.get(export.name, sim_proc_arch))

            # Step 2.5: If the requesting object wants us to guess simprocedures, do the guessing
            elif reloc.owner.guess_simprocs and self._guess_simprocedure(func, reloc.owner.guess_simprocs_hint):
                continue

            # Step 2.6: If 2.4/2.5 didn't work (we have NO SimLibraries to work with), just
            # use the vanilla ReturnUnconstrained, assuming that this isn't a weak func
            elif not func.is_weak:
                l.info("Using stub SimProcedure for unresolved %s", export.name)
                self.hook_symbol(
                    export.rebased_addr,
                    SIM_PROCEDURES["stubs"]["ReturnUnconstrained"](display_name=export.name, is_stub=True),
                )

    def _guess_simprocedure(self, f, hint):
        """
        Does symbol name `f` exist as a SIM_PROCEDURE? If so, return it, else return None.
        Narrows down the set of libraries to search based on hint.
        """
        # First, filter the SIM_LIBRARIES to a reasonable subset based on the hint
        if hint == "win":
            hinted_libs = [lib for lib in SIM_LIBRARIES if lib.endswith(".dll")]
        else:
            hinted_libs = [lib for lib in SIM_LIBRARIES if ".so" in lib]

        for lib in hinted_libs:
            for simlib in SIM_LIBRARIES[lib]:
                if simlib.has_implementation(f.name):
                    l.debug("Found implementation for %s in %s", f, lib)
                    hook_at = f.resolvedby.rebased_addr if f.resolvedby else f.relative_addr  # ????
                    self.hook_symbol(hook_at, (simlib.get(f.name, self.arch)))
                    return True

        l.debug("Could not find matching SimProcedure for %s, ignoring.", f.name)
        return False

    def _check_user_blacklists(self, f):
        """
        Has symbol name `f` been marked for exclusion by any of the user
        parameters?
        """
        return (
            not self.use_sim_procedures
            or f in self._exclude_sim_procedures_list
            or f in self._ignore_functions
            or (self._exclude_sim_procedures_func is not None and self._exclude_sim_procedures_func(f))
        )

    @staticmethod
    def _addr_to_str(addr):
        return f"{addr!r}" if isinstance(addr, SootAddressDescriptor) else f"{addr:#x}"

    #
    # Public methods
    # They're all related to hooking!
    #

    # pylint: disable=inconsistent-return-statements
    def hook(self, addr, hook=None, length=0, kwargs=None, replace: bool | None = False):
        """
        Hook a section of code with a custom function. This is used internally to provide symbolic
        summaries of library functions, and can be used to instrument execution or to modify
        control flow.

        When hook is not specified, it returns a function decorator that allows easy hooking.
        Usage::

            # Assuming proj is an instance of angr.Project, we will add a custom hook at the entry
            # point of the project.
            @proj.hook(proj.entry)
            def my_hook(state):
                print("Welcome to execution!")

        :param addr:        The address to hook.
        :param hook:        A :class:`angr.project.Hook` describing a procedure to run at the
                            given address. You may also pass in a SimProcedure class or a function
                            directly and it will be wrapped in a Hook object for you.
        :param length:      If you provide a function for the hook, this is the number of bytes
                            that will be skipped by executing the hook by default.
        :param kwargs:      If you provide a SimProcedure for the hook, these are the keyword
                            arguments that will be passed to the procedure's `run` method
                            eventually.
        :param replace:     Control the behavior on finding that the address is already hooked. If
                            true, silently replace the hook. If false (default), warn and do not
                            replace the hook. If none, warn and replace the hook.
        """
        if hook is None:
            # if we haven't been passed a thing to hook with, assume we're being used as a decorator
            return self._hook_decorator(addr, length=length, kwargs=kwargs, replace=replace)

        if kwargs is None:
            kwargs = {}

        l.debug("hooking %s with %s", self._addr_to_str(addr), str(hook))

        if self.is_hooked(addr):
            if replace is True:
                pass
            elif replace is False:
                l.warning(
                    "Address is already hooked, during hook(%s, %s). Not re-hooking.", self._addr_to_str(addr), hook
                )
                return None
            else:
                l.warning("Address is already hooked, during hook(%s, %s). Re-hooking.", self._addr_to_str(addr), hook)

        if isinstance(hook, type):
            raise TypeError("Please instantiate your SimProcedure before hooking with it")

        if callable(hook):
            hook = SIM_PROCEDURES["stubs"]["UserHook"](user_func=hook, length=length, **kwargs)

        # if not hook.is_stub and hook.guessed_prototype:
        #    l.error(
        #        "You need to instantiate %s with a prototype. "
        #        "It will attempt to guess one but the consequences of guessing wrong are dire.",
        #        hook,
        #    )
        #    l.error("Consider also using angr.SIM_LIBRARIES instead of angr.SIM_PROCEDURES or angr.procedures.")

        self._sim_procedures[addr] = hook
        self._hook_version += 1
        return None

    def is_hooked(self, addr) -> bool:
        """
        Returns True if `addr` is hooked.

        :param addr: An address.
        :returns:    True if addr is hooked, False otherwise.
        """
        return addr in self._sim_procedures

    def hooked_by(self, addr) -> SimProcedure | None:
        """
        Returns the current hook for `addr`.

        :param addr: An address.

        :returns:    None if the address is not hooked.
        """

        if not self.is_hooked(addr):
            l.warning("Address %s is not hooked", self._addr_to_str(addr))
            return None

        return self._sim_procedures[addr]

    def unhook(self, addr):
        """
        Remove a hook.

        :param addr:    The address of the hook.
        """
        if not self.is_hooked(addr):
            l.warning("Address %s not hooked", self._addr_to_str(addr))
            return

        del self._sim_procedures[addr]
        self._hook_version += 1

    def hook_symbol(self, symbol_name, simproc, kwargs=None, replace: bool | None = None):
        """
        Resolve a dependency in a binary. Looks up the address of the given symbol, and then hooks that
        address. If the symbol was not available in the loaded libraries, this address may be provided
        by the CLE externs object.

        Additionally, if instead of a symbol name you provide an address, some secret functionality will
        kick in and you will probably just hook that address, UNLESS you're on powerpc64 ABIv1 or some
        yet-unknown scary ABI that has its function pointers point to something other than the actual
        functions, in which case it'll do the right thing.

        :param symbol_name: The name of the dependency to resolve.
        :param simproc:     The SimProcedure instance (or function) with which to hook the symbol
        :param kwargs:      If you provide a SimProcedure for the hook, these are the keyword
                            arguments that will be passed to the procedure's `run` method
                            eventually.
        :param replace:     Control the behavior on finding that the address is already hooked. If
                            true, silently replace the hook. If false, warn and do not replace the
                            hook. If none (default), warn and replace the hook.
        :returns:           The address of the new symbol.
        :rtype:             int
        """
        if type(symbol_name) is not int:
            sym = self.loader.find_symbol(symbol_name)
            if sym is None:
                # it could be a previously unresolved weak symbol..?
                new_sym = None
                for reloc in self.loader.find_relevant_relocations(symbol_name):
                    assert reloc.symbol is not None
                    if not reloc.symbol.is_weak:
                        raise ValueError("Symbol is strong but we couldn't find its resolution? Report to @rhelmot.")
                    if new_sym is None:
                        new_sym = self.loader.extern_object.make_extern(symbol_name)
                    reloc.resolve(new_sym)
                    reloc.relocate()

                if new_sym is None:
                    l.error("Could not find symbol %s", symbol_name)
                    return None
                sym = new_sym

            basic_addr = sym.rebased_addr
        else:
            basic_addr = symbol_name
            symbol_name = None

        hook_addr, _ = self.simos.prepare_function_symbol(symbol_name, basic_addr=basic_addr)

        self.hook(hook_addr, simproc, kwargs=kwargs, replace=replace)
        return hook_addr

    def symbol_hooked_by(self, symbol_name) -> SimProcedure | None:
        """
        Return the SimProcedure, if it exists, for the given symbol name.

        :param str symbol_name: Name of the symbol.

        :returns:    None if the address is not hooked.
        """
        sym = self.loader.find_symbol(symbol_name)
        if sym is None:
            l.warning("Could not find symbol %s", symbol_name)
            return None
        hook_addr, _ = self.simos.prepare_function_symbol(symbol_name, basic_addr=sym.rebased_addr)
        if not self.is_hooked(hook_addr):
            return None
        return self.hooked_by(hook_addr)

    def is_symbol_hooked(self, symbol_name):
        """
        Check if a symbol is already hooked.

        :param str symbol_name: Name of the symbol.
        :return: True if the symbol can be resolved and is hooked, False otherwise.
        :rtype: bool
        """
        sym = self.loader.find_symbol(symbol_name)
        if sym is None:
            l.warning("Could not find symbol %s", symbol_name)
            return False
        hook_addr, _ = self.simos.prepare_function_symbol(symbol_name, basic_addr=sym.rebased_addr)
        return self.is_hooked(hook_addr)

    def unhook_symbol(self, symbol_name):
        """
        Remove the hook on a symbol.
        This function will fail if the symbol is provided by the extern object, as that would result in a state where
        analysis would be unable to cope with a call to this symbol.
        """
        sym = self.loader.find_symbol(symbol_name)
        if sym is None:
            l.warning("Could not find symbol %s", symbol_name)
            return False
        if sym.owner is self.loader._extern_object:
            l.warning(
                "Refusing to unhook external symbol %s, replace it with another hook if you want to change it",
                symbol_name,
            )
            return False

        hook_addr, _ = self.simos.prepare_function_symbol(symbol_name, basic_addr=sym.rebased_addr)
        self.unhook(hook_addr)
        return True

    def rehook_symbol(self, new_address, symbol_name, stubs_on_sync):
        """
        Move the hook for a symbol to a specific address
        :param new_address: the new address that will trigger the SimProc execution
        :param symbol_name: the name of the symbol (f.i. strcmp )
        :return: None
        """
        new_sim_procedures = {}
        for key_address, simproc_obj in self._sim_procedures.items():
            # if we don't want stubs during the sync let's skip those, we will execute the real function.
            if not stubs_on_sync and simproc_obj.is_stub:
                continue

            if simproc_obj.display_name == symbol_name:
                new_sim_procedures[new_address] = simproc_obj
            else:
                new_sim_procedures[key_address] = simproc_obj

        self._sim_procedures = new_sim_procedures
        self._hook_version += 1

    #
    # A convenience API (in the style of triton and manticore) for symbolic execution.
    #

    def execute(self, *args, **kwargs):
        """
        This function is a symbolic execution helper in the simple style
        supported by triton and manticore. It designed to be run after
        setting up hooks (see Project.hook), in which the symbolic state
        can be checked.

        This function can be run in three different ways:

            - When run with no parameters, this function begins symbolic execution
              from the entrypoint.
            - It can also be run with a "state" parameter specifying a SimState to
              begin symbolic execution from.
            - Finally, it can accept any arbitrary keyword arguments, which are all
              passed to project.factory.full_init_state.

        If symbolic execution finishes, this function returns the resulting
        simulation manager.
        """

        state = args[0] if args else self.factory.full_init_state(**kwargs)

        pg = self.factory.simulation_manager(state)
        self._executing = True
        return pg.run(until=lambda lpg: not self._executing)

    def terminate_execution(self):
        """
        Terminates a symbolic execution that was started with Project.execute().
        """
        self._executing = False

    #
    # Private methods related to hooking
    #

    def _hook_decorator(self, addr, length=0, kwargs=None, replace=False):
        """
        Return a function decorator that allows easy hooking. Please refer to hook() for its usage.

        :return: The function decorator.
        """

        def hook_decorator(func):
            self.hook(addr, func, length=length, kwargs=kwargs, replace=replace)
            return func

        return hook_decorator

    #
    # P-code
    #

    def pcode_block_lifter(self, arch: archinfo.Arch) -> PcodeBasicBlockLifter:
        """
        Get the p-code basic block lifter, and therefore the Sleigh context, this project decodes `arch` with.

        Sleigh records context variables per address, so the blocks of one binary decode with one context and no
        block of another binary touches it. `arch` is normally this project's own; a `Block` may name another, and
        decoding that with this project's context would answer for the wrong architecture, so it gets its own.
        """
        if self._pcode_block_lifter is None or self._pcode_block_lifter.arch != arch:
            self._pcode_block_lifter = PcodeBasicBlockLifter(arch)
        return self._pcode_block_lifter

    #
    # Pickling
    #

    def __getstate__(self):
        store_func, load_func = self.store_function, self.load_function
        try:
            self.store_function, self.load_function = None, None
            # ignore analyses. we re-initialize analyses when restoring from pickling so that we do not lose any newly
            # added analyses classes
            return {
                k: v
                for k, v in self.__dict__.items()
                if k
                not in {
                    "analyses",
                    "_llm_client",
                    "_pcode_block_lifter",
                    "_loader_snapshot_cache",
                }
            }
        finally:
            self.store_function, self.load_function = store_func, load_func

    def __setstate__(self, s):
        self.__dict__.update(s)
        self.__dict__.setdefault("_go_version_range", _UNSET)
        self._llm_client = _UNSET
        self._pcode_block_lifter = None
        self._loader_snapshot_cache = None
        try:
            self._initialize_analyses_hub()
        except AngrNoPluginError:
            l.warning(
                "Plugin preset %s does not exist any more. Fall back to the default preset.", self._analyses_preset
            )
            self._analyses_preset = "default"
            self._initialize_analyses_hub()

    def _store(self, container):
        # If container is a filename.
        if isinstance(container, str):
            with open(container, "wb") as f:
                try:
                    pickle.dump(self, f, pickle.HIGHEST_PROTOCOL)
                except RuntimeError as e:  # maximum recursion depth can be reached here
                    l.error("Unable to store Project: '%s' during pickling", e)

        # If container is an open file.
        elif isinstance(container, IOBase):
            try:
                pickle.dump(self, container, pickle.HIGHEST_PROTOCOL)
            except RuntimeError as e:  # maximum recursion depth can be reached here
                l.error("Unable to store Project: '%s' during pickling", e)

        # If container is just a variable.
        else:
            try:
                container = pickle.dumps(self, pickle.HIGHEST_PROTOCOL)
            except RuntimeError as e:  # maximum recursion depth can be reached here
                l.error("Unable to store Project: '%s' during pickling", e)

    @staticmethod
    def _load(container):
        if isinstance(container, str):
            # If container is a filename.
            if all(c in string.printable for c in container) and os.path.exists(container):
                with open(container, "rb") as f:
                    return pickle.load(f)
            else:
                raise ValueError(container)

        # If container is an open file
        elif isinstance(container, IOBase):
            return pickle.load(container)

        # What else could it be?
        else:
            l.error("Cannot unpickle container of type %s", type(container))
            return None

    def __repr__(self):
        return "<Project %s>" % (self.filename if self.filename is not None else "loaded from stream")

    #
    # Binary languages
    #

    def languages(self) -> list[str]:
        if self._languages is not None:
            return self._languages
        self._languages = []
        if self.is_java_project:
            self._languages.append("java")
        if self.is_java_jni_project:
            self._languages.append("c")
        if not self._languages:
            detector = self.analyses.LanguageDetector()
            self._languages = [detector.language]
            self._detected_languages = self._languages
            self._language_confidence = detector.confidence.value
        if not self._languages:
            self._languages.append("unknown")
        return self._languages

    @property
    def language_confidence(self) -> str | None:
        """
        How sure LanguageDetector is about :meth:`languages` ("high", "medium" or "low"), or None when the language did
        not come from detection.
        """
        self.languages()
        detected_languages = getattr(self, "_detected_languages", self._languages)
        return self._language_confidence if self._languages is detected_languages else None

    @property
    def language_is_certain(self) -> bool:
        """
        Whether the detected language is solid enough to base language-specific ABI decisions on. A single matching
        symbol name is enough for LanguageDetector to report a language, but not enough to reinterpret every argument
        and return value in the binary.
        """
        return self.language_confidence in (None, "high")

    @property
    def is_rust_binary(self) -> bool:
        """
        Whether the main binary was identified as Rust with enough confidence to enable Rust-specific analyses.
        """
        return "rust" in self.languages() and self.language_confidence in (None, "medium", "high")

    @property
    def is_go_binary(self) -> bool:
        """
        Whether the main binary was confidently identified as Go. Go's ABI differs from the platform default in every
        argument and return value, so a low-confidence detection is deliberately not enough.
        """
        return "go" in self.languages() and self.language_is_certain

    @property
    def go_version_range(self) -> GoVersionRange | None:
        """
        The (oldest, newest) Go releases the main binary may have been built with; see
        :func:`angr.go.utils.version.go_version_range`.
        """
        if self._go_version_range is _UNSET:
            from angr.go.utils.version import go_version_range  # pylint:disable=import-outside-toplevel

            self._go_version_range = go_version_range(self)
        return self._go_version_range

    def loader_snapshot(self) -> LoaderSnapshot:
        """
        A LoaderSnapshot of the loader, rebuilt only when objects are loaded or removed, a memory backer is added or
        replaced, or an object gains symbols. The snapshot shares the backers, so in-place memory writes are visible.
        """
        from angr.analyses.cfg import loader_snapshot  # pylint:disable=import-outside-toplevel

        loader = self.loader
        key = (
            tuple((id(obj), len(obj.symbols)) for obj in loader.all_objects),
            tuple((start, id(data)) for start, data in loader.memory.backers()),
        )
        cached = self._loader_snapshot_cache
        if cached is None or cached[0] != key:
            cached = (key, loader_snapshot.build_loader_snapshot(loader, self.arch))
            self._loader_snapshot_cache = cached
        return cached[1]

    @property
    def goos(self) -> str | None:
        """The main binary's GOOS, when its container format tells."""
        from angr.go.utils.version import identify_goos  # pylint:disable=import-outside-toplevel

        return identify_goos(self)

    #
    # Cache limit settings
    #

    def get_function_cache_limit(self) -> int | None:
        """
        Get the cache limit for function-level caches.

        :return: The cache limit, or None for disabling the cache.
        """
        if "functions" in self.cache_limits:
            return self.cache_limits["functions"]

        if self.loader.main_object.cached_content is not None:
            sz = len(self.loader.main_object.cached_content)
        else:
            # estimate a size using max address - min address
            if self.loader.main_object.max_addr is not None and self.loader.main_object.min_addr is not None:
                sz = self.loader.main_object.max_addr - self.loader.main_object.min_addr
            else:
                sz = None

        if sz is None:
            return DEFAULT_FUNCTION_CACHE_LIMIT  # sigh
        if sz < 256 * 1024:
            return None  # if the binary is small, don't cache functions
        return DEFAULT_FUNCTION_CACHE_LIMIT

    def get_cfg_node_cache_limit(self) -> int | None:
        """
        Get the cache limit for CFG node caches.

        :return: The cache limit, or None to disable the cache.
        """
        if "cfg_nodes" in self.cache_limits:
            return self.cache_limits["cfg_nodes"]

        if self.loader.main_object.cached_content is not None:
            sz = len(self.loader.main_object.cached_content)
        else:
            # estimate a size using max address - min address
            if self.loader.main_object.max_addr is not None and self.loader.main_object.min_addr is not None:
                sz = self.loader.main_object.max_addr - self.loader.main_object.min_addr
            else:
                sz = None

        if sz is None:
            return 5000  # sigh
        if sz < 256 * 1024:
            return None  # if the binary is small, don't cache CFG nodes
        return min(((sz // 256) // 100 + 1) * 30, 5000)

    def _main_object_size(self) -> int | None:
        if self.loader.main_object.cached_content is not None:
            return len(self.loader.main_object.cached_content)
        if self.loader.main_object.max_addr is not None and self.loader.main_object.min_addr is not None:
            return self.loader.main_object.max_addr - self.loader.main_object.min_addr
        return None

    def executable_bytes(self) -> int:
        """
        The number of bytes of executable code in the main object (sections, else segments, else the whole object).
        """
        obj = self.loader.main_object
        size = sum(sec.memsize for sec in obj.sections if sec.is_executable)
        if size == 0:
            size = sum(seg.memsize for seg in obj.segments if seg.is_executable)
        if size == 0:
            size = self._main_object_size() or 0
        return size

    def get_cfg_segment_budget(self) -> int | None:
        """
        Byte budget for resident CFG graph segments (cache_limits key ``cfg_segment_bytes``); a graph with a budget
        is paged to the RuntimeDb from the start. None keeps the graph fully resident. By default only binaries with
        more than CFG_PAGED_EXECUTABLE_BYTES of executable code are paged, and their budget is
        CFG_SEGMENT_BUDGET_PER_CODE_BYTE times the executable code size, limited to the range between
        CFG_SEGMENT_BUDGET_MIN and CFG_SEGMENT_BUDGET_MAX.
        """
        if "cfg_segment_bytes" in self.cache_limits:
            return self.cache_limits["cfg_segment_bytes"]
        code = self.executable_bytes()
        if code <= CFG_PAGED_EXECUTABLE_BYTES:
            return None
        return min(max(CFG_SEGMENT_BUDGET_MIN, code * CFG_SEGMENT_BUDGET_PER_CODE_BYTE), CFG_SEGMENT_BUDGET_MAX)
