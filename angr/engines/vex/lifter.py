from __future__ import annotations

import logging

import cle
import pyvex
from archinfo import ArchARM
from cachetools import LRUCache

from angr import claripy
from angr import sim_options as o
from angr.engines.engine import SimEngine
from angr.errors import SimEngineError, SimError, SimTranslationError
from angr.misc.ux import once
from angr.state_plugins.inspect import BP_AFTER, BP_BEFORE, NO_OVERRIDE

l = logging.getLogger(__name__)

VEX_IRSB_MAX_SIZE = 400
VEX_IRSB_MAX_INST = 99


class VEXLifter(SimEngine):
    """
    Implements the VEX lifter engine mixin.

    :cvar irsb_max_size:    The maximum size of a lifted block in bytes.
    """

    irsb_max_size = VEX_IRSB_MAX_SIZE

    def __init__(
        self,
        project,
        use_cache=None,
        cache_size=5000,
        default_opt_level=1,
        selfmodifying_code=None,
        single_step=False,
        default_strict_block_end=False,
        **kwargs,
    ):
        super().__init__(project, **kwargs)

        self._use_cache = use_cache
        self._default_opt_level = default_opt_level
        self._cache_size = cache_size
        self.selfmodifying_code = selfmodifying_code
        self._single_step = single_step
        self.default_strict_block_end = default_strict_block_end

        if self._use_cache is None:
            if self.project is not None:
                self._use_cache = self.project._translation_cache
            else:
                self._use_cache = False
        if self.selfmodifying_code is None:
            if self.project is not None:
                self.selfmodifying_code = self.project.selfmodifying_code
            else:
                self.selfmodifying_code = False

        # block cache
        self._block_cache: LRUCache = None
        self._block_cache_hits = 0
        self._block_cache_misses = 0

        self._initialize_block_cache()

    def _initialize_block_cache(self):
        self._block_cache = LRUCache(maxsize=self._cache_size)
        self._block_cache_hits = 0
        self._block_cache_misses = 0

    def clear_cache(self):
        self._block_cache = LRUCache(maxsize=self._cache_size)

        self._block_cache_hits = 0
        self._block_cache_misses = 0

    def lift_vex(
        self,
        addr=None,
        state=None,
        clemory: cle.Clemory | cle.ClemoryReadOnlyView | None = None,
        insn_bytes: bytes | None = None,
        offset=None,
        arch=None,
        size=None,
        num_inst=None,
        traceflags=0,
        thumb=False,
        extra_stop_points=None,
        opt_level=None,
        strict_block_end=None,
        skip_stmts=False,
        collect_data_refs=False,
        cross_insn_opt=None,
        load_from_ro_regions=False,
        const_prop=False,
    ) -> pyvex.IRSB:
        """
        Lift an IRSB.

        There are many possible valid sets of parameters. You at the very least must pass some
        source of data, some source of an architecture, and some source of an address.

        Sources of data in order of priority: insn_bytes, clemory, state

        Sources of an address, in order of priority: addr, state

        Sources of an architecture, in order of priority: arch, clemory, state

        :param state:           A state to use as a data source.
        :param clemory:         A cle.memory.Clemory object to use as a data source.
        :param addr:            The address at which to start the block.
        :param thumb:           Whether the block should be lifted in ARM's THUMB mode.
        :param opt_level:       The VEX optimization level to use. The final IR optimization level is determined by
                                (ordered by priority):
                                - Argument opt_level
                                - opt_level is set to 1 if OPTIMIZE_IR exists in state options
                                - self._default_opt_level
        :param insn_bytes:      A string of bytes to use as a data source.
        :param offset:          If using insn_bytes, the number of bytes in it to skip over.
        :param size:            The maximum size of the block, in bytes.
        :param num_inst:        The maximum number of instructions.
        :param traceflags:      traceflags to be passed to VEX. (default: 0)
        :param strict_block_end:   Whether to force blocks to end at all conditional branches (default: false)
        """

        # phase 0: sanity check
        if not state and not clemory and not insn_bytes:
            raise ValueError("Must provide state or clemory or insn_bytes!")
        if not state and not clemory and not arch:
            raise ValueError("Must provide state or clemory or arch!")
        if addr is None and not state:
            raise ValueError("Must provide state or addr!")
        if arch is None:
            arch = clemory._arch if clemory else state.arch
        cr0 = state.globals.get("x86_cr0") if state else None
        if arch.name.startswith("MIPS") and self._single_step:
            l.error("Cannot specify single-stepping on MIPS.")
            self._single_step = False

        # phase 1: parameter defaults
        if addr is None:
            addr = state.solver.eval(state._ip)
        if size is not None:
            size = min(size, self.irsb_max_size)
        if size is None:
            size = self.irsb_max_size
        if num_inst is not None:
            num_inst = min(num_inst, VEX_IRSB_MAX_INST)
        if num_inst is None and self._single_step:
            num_inst = 1
        if opt_level is None:
            opt_level = 1 if state and o.OPTIMIZE_IR in state.options else self._default_opt_level
        if cross_insn_opt is None:
            cross_insn_opt = not (state and o.NO_CROSS_INSN_OPT in state.options)
        if strict_block_end is None:
            strict_block_end = self.default_strict_block_end
        if self.selfmodifying_code and opt_level > 0:
            if once("vex-engine-smc-opt-warning"):
                l.warning(
                    "Self-modifying code is not always correctly optimized by PyVEX. "
                    "To guarantee correctness, VEX optimizations have been disabled."
                )
            opt_level = 0
            if state and o.OPTIMIZE_IR in state.options:
                state.options.remove(o.OPTIMIZE_IR)
        if skip_stmts is not True:
            skip_stmts = False
        if offset is None:
            offset = 0

        have_patches = self.project and self.project.kb.patches.items()

        use_cache = self._use_cache and not (skip_stmts or collect_data_refs or have_patches or const_prop)

        # phase 2: thumb normalization
        thumb = int(thumb)
        if isinstance(arch, ArchARM):
            if addr % 2 == 1:
                thumb = 1
            if thumb:
                addr &= ~1
        elif thumb:
            l.error("thumb=True passed on non-arm architecture!")
            thumb = 0

        # phase 3: check the cache by address
        # code bytes may change under self-modifying code, so we use the bytes as the key of the cache
        cache_by_bytes = self.selfmodifying_code
        cache_key = None
        if use_cache and not cache_by_bytes:
            cache_key = (addr, insn_bytes, size, num_inst, thumb, opt_level, strict_block_end, cross_insn_opt, cr0)
            if cache_key in self._block_cache:
                self._block_cache_hits += 1
                l.debug("Cache hit IRSB of %s at %#x", arch, addr)
                irsb = self._block_cache[cache_key]
                stop_point = self._first_stoppoint(irsb, extra_stop_points)
                if stop_point is None:
                    return irsb
                size = stop_point - addr
                # check the cache again
                cache_key = (addr, insn_bytes, size, num_inst, thumb, opt_level, strict_block_end, cross_insn_opt, cr0)
                if cache_key in self._block_cache:
                    self._block_cache_hits += 1
                    return self._block_cache[cache_key]
                self._block_cache_misses += 1
            else:
                # a special case: `size` is used as the maximum allowed size
                tmp_cache_key = (
                    addr,
                    insn_bytes,
                    self.irsb_max_size,
                    num_inst,
                    thumb,
                    opt_level,
                    strict_block_end,
                    cross_insn_opt,
                    cr0,
                )
                try:
                    irsb = self._block_cache[tmp_cache_key]
                    if irsb.size <= size:
                        self._block_cache_hits += 1
                        return self._block_cache[tmp_cache_key]
                except KeyError:
                    self._block_cache_misses += 1

        # phase 4: get bytes
        # vex_lift breakpoints are not triggered when the address cache hits
        buff = NO_OVERRIDE
        if state:
            state._inspect("vex_lift", BP_BEFORE, vex_lift_addr=addr, vex_lift_size=size, vex_lift_buff=NO_OVERRIDE)
            buff = state._inspect_getattr("vex_lift_buff", NO_OVERRIDE)
            addr = state._inspect_getattr("vex_lift_addr", addr)
            size = state._inspect_getattr("vex_lift_size", size)

        if buff is NO_OVERRIDE:
            if insn_bytes is not None:
                buff, size = insn_bytes, len(insn_bytes)
                # offset stays unchanged
            else:
                buff, size, offset = self._load_bytes(addr, size, state, clemory)

        if isinstance(buff, claripy.ast.BV):  # pylint:disable=isinstance-second-argument-not-valid-type
            if len(buff) == 0:
                raise SimEngineError(f"No bytes in memory for block starting at {addr:#x}.")
            if cache_by_bytes:
                use_cache = False
        elif not buff:
            raise SimEngineError(f"No bytes in memory for block starting at {addr:#x}.")

        # phase 5: check the cache by bytes
        if use_cache and cache_by_bytes:
            window, lookback = self._lift_window(buff, offset, size)
            cache_key = (
                addr,
                window,
                lookback,
                size,
                num_inst,
                thumb,
                opt_level,
                strict_block_end,
                cross_insn_opt,
                cr0,
                arch.name,
                arch.memory_endness,
                load_from_ro_regions,
            )
            irsb = self._block_cache.get(cache_key)
            if irsb is not None:
                self._block_cache_hits += 1
                l.debug("Cache hit IRSB of %s at %#x", arch, addr)
                stop_point = self._first_stoppoint(irsb, extra_stop_points)
                if stop_point is None:
                    return irsb
                size = stop_point - addr
                # check the cache again
                window, lookback = self._lift_window(buff, offset, size)
                cache_key = (
                    addr,
                    window,
                    lookback,
                    size,
                    num_inst,
                    thumb,
                    opt_level,
                    strict_block_end,
                    cross_insn_opt,
                    cr0,
                    arch.name,
                    arch.memory_endness,
                    load_from_ro_regions,
                )
                irsb = self._block_cache.get(cache_key)
                if irsb is not None:
                    self._block_cache_hits += 1
                    return irsb
            self._block_cache_misses += 1

        # phase 6: call into pyvex
        buff: bytes | claripy.ast.BV
        l.debug("Creating IRSB of %s at %#x", arch, addr)
        try:
            for subphase in range(2):
                irsb = pyvex.lift(
                    buff,
                    addr + thumb,
                    arch,
                    max_bytes=size,
                    max_inst=num_inst,
                    bytes_offset=offset + thumb,
                    traceflags=traceflags,
                    opt_level=opt_level,
                    strict_block_end=strict_block_end,
                    skip_stmts=skip_stmts,
                    collect_data_refs=collect_data_refs,
                    load_from_ro_regions=load_from_ro_regions,
                    cross_insn_opt=cross_insn_opt,
                    const_prop=const_prop,
                    **({"vex_archinfo": {**arch.vex_archinfo, "x86_cr0": cr0}} if cr0 is not None else {}),
                )

                if subphase == 0 and irsb.statements is not None:
                    # check for possible stop points
                    stop_point = self._first_stoppoint(irsb, extra_stop_points)
                    if stop_point is not None:
                        size = stop_point - addr
                        continue

                if use_cache:
                    self._block_cache[cache_key] = irsb
                if state:
                    state._inspect("vex_lift", BP_AFTER, vex_lift_addr=addr, vex_lift_size=size)
                return irsb

        # phase x: error handling
        except pyvex.PyVEXError as e:
            l.debug("VEX translation error at %#x", addr)
            l.debug("Using bytes: %r", buff[offset : offset + size])
            raise SimTranslationError("Unable to translate bytecode") from e

    # The bytes that libVEX may read around the lift window. libVEX decodes an instruction that starts
    # inside the window, and rolls the instruction back if the instruction crosses the end. On thumb,
    # libVEX inspects the 9 halfwords before the block to decide whether the block can start inside an
    # IT block. libVEX only does this when at least 18 bytes precede the block in the buffer.
    _LIFT_LOOKAHEAD = 32
    _LIFT_LOOKBEHIND = 18

    @classmethod
    def _lift_window(cls, buff, offset: int, size: int) -> tuple[bytes, bool]:
        lookback = offset >= cls._LIFT_LOOKBEHIND
        start = offset - cls._LIFT_LOOKBEHIND if lookback else offset
        end = offset + size + cls._LIFT_LOOKAHEAD
        # clemory backers are plain buffers with the nanobind pyvex
        return bytes(memoryview(buff)[start:end]), lookback

    def _clemory_has_lookbehind(self, addr: int) -> bool:
        # The loader memory path only gives libVEX the bytes before a block when the backer holds them.
        # We follow the same rule so that both paths lift the same IR.
        if self.project is None:
            return False
        try:
            start, _ = next(self.project.loader.memory.backers(addr))
        except StopIteration:
            return False
        return start + self._LIFT_LOOKBEHIND <= addr

    def _load_state_bytes(self, state, addr: int, max_size: int):
        """
        Load the bytes of the block from the state, together with the surrounding bytes that libVEX may
        inspect. A lift from the state then gets the same IR and cache key as a lift from the loader memory.
        We only load the surrounding bytes when the cache uses the bytes as the key.
        """
        if not self.selfmodifying_code:
            if state.memory.SUPPORTS_CONCRETE_LOAD:
                buff = state.memory.concrete_load(addr, max_size)
            else:
                buff = state.solver.eval(state.memory.load(addr, max_size, inspect=False), cast_to=bytes)
            return buff, len(buff), 0
        lb = self._LIFT_LOOKBEHIND if self._clemory_has_lookbehind(addr) else 0
        for lookbehind in (lb, 0) if lb else (0,):
            n = lookbehind + max_size + self._LIFT_LOOKAHEAD
            try:
                if state.memory.SUPPORTS_CONCRETE_LOAD:
                    buff = state.memory.concrete_load(addr - lookbehind, n)
                else:
                    buff = state.solver.eval(state.memory.load(addr - lookbehind, n, inspect=False), cast_to=bytes)
            except SimError:
                continue
            if len(buff) > lookbehind:
                return buff, min(max_size, len(buff) - lookbehind), lookbehind
        return b"", 0, 0

    def _load_bytes(
        self, addr, max_size, state=None, clemory: cle.Clemory | cle.ClemoryReadOnlyView | None = None
    ) -> tuple[bytes, int, int]:
        if clemory is None and state is None:
            raise SimEngineError("state and clemory cannot both be None in _load_bytes().")

        buff, size, offset = b"", 0, 0

        # XXX: Prioritize loading from patched state, if we have patches
        have_patches = self.project and self.project.kb.patches.items()
        if state is None and have_patches:
            state = self.project.kb.patches.patched_entry_state

        load_from_state = self.selfmodifying_code or have_patches

        # skip loading from the clemory if we're using the ultra page
        # TODO: is this a good change? it neuters lookback optimizations
        # we can try concrete loading the full page but that has drawbacks too...
        # if state is not None and issubclass(getattr(state.memory, 'PAGE_TYPE', object), UltraPage):
        #    load_from_state = True

        # Load from the clemory if we can
        if not load_from_state or not state:
            if isinstance(clemory, (cle.Clemory, cle.ClemoryReadOnlyView)):
                try:
                    start, backer = next(clemory.backers(addr))
                except StopIteration:
                    pass
                else:
                    if start <= addr:
                        offset = addr - start
                        if isinstance(backer, (bytes, bytearray)):
                            buff = backer
                            size = len(backer) - offset
                        elif isinstance(backer, list):
                            raise SimTranslationError(
                                "Cannot lift block for arch with strange byte width. If you "
                                "think you ought to be able to, open an issue."
                            )
                        else:
                            raise TypeError(f"Unsupported backer type {type(backer)}.")
            elif state:
                buff, size, offset = self._load_state_bytes(state, addr, max_size)

        # If that didn't work and if load_from_state is enabled, try to load from the state
        if load_from_state and state and size == 0:
            buff, size, offset = self._load_state_bytes(state, addr, max_size)
            if self.selfmodifying_code and size < min(max_size, 10):  # arbitrary metric for doing the slow path
                l.debug("SMC slow path")
                offset = 0
                buff_lst = []
                symbolic_warned = False
                for i in range(max_size):
                    try:
                        byte = state.memory.load(addr + i, 1, inspect=False)
                        if byte.symbolic and not symbolic_warned:
                            symbolic_warned = True
                            l.warning("Executing symbolic code at %#x", addr + i)
                        buff_lst.append(state.solver.eval(byte))
                    except SimError:
                        break

                buff = bytes(buff_lst)
                size = len(buff)

        size = min(max_size, size)
        return buff, size, offset

    def _first_stoppoint(self, irsb, extra_stop_points=None):
        """
        Enumerate the imarks in the block. If any of them (after the first one) are at a stop point, returns the address
        of the stop point. None is returned otherwise.
        """
        if extra_stop_points is None and self.project is None:
            return None

        first_imark = True
        for stmt in irsb.statements:
            if type(stmt) is pyvex.stmt.IMark:  # pylint: disable=unidiomatic-typecheck
                addr = stmt.addr + stmt.delta
                if not first_imark:
                    if self.__is_stop_point(addr, extra_stop_points):
                        # could this part be moved by pyvex?
                        return addr
                    if stmt.delta != 0 and self.__is_stop_point(stmt.addr, extra_stop_points):
                        return addr

                first_imark = False
        return None

    def __is_stop_point(self, addr, extra_stop_points=None):
        return bool(
            (self.project is not None and addr in self.project._sim_procedures)
            or (extra_stop_points is not None and addr in extra_stop_points)
        )

    def __getstate__(self):
        ostate = super().__getstate__()
        s = {
            "_use_cache": self._use_cache,
            "_default_opt_level": self._default_opt_level,
            "selfmodifying_code": self.selfmodifying_code,
            "_single_step": self._single_step,
            "_cache_size": self._cache_size,
            "default_strict_block_end": self.default_strict_block_end,
        }

        return (s, ostate)

    def __setstate__(self, state):
        s, ostate = state
        self._use_cache = s["_use_cache"]
        self._default_opt_level = s["_default_opt_level"]
        self.selfmodifying_code = (
            s["selfmodifying_code"] if "selfmodifying_code" in s else s["_support_selfmodifying_code"]
        )
        self._single_step = s["_single_step"]
        self._cache_size = s["_cache_size"]
        self.default_strict_block_end = s["default_strict_block_end"]

        # rebuild block cache
        self._initialize_block_cache()
        super().__setstate__(ostate)
