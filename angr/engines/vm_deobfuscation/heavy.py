from __future__ import annotations

import contextlib

from angr import claripy, errors
from angr import sim_options as o
from angr.claripy.errors import ClaripySolverInterruptError
from angr.engines.vex.heavy.heavy import HeavyVEXMixin, SimStateStorageMixin
from angr.utils.solver_errors import SOLVER_EVAL_ERRORS

from .context import existing_vm_context, knob
from .dirty import VM_DIRTY_HELPERS
from .fast_register_store import NO_FAST_LOAD, fast_register_load, fast_register_store
from .state_options import VM_RUN_STATE_OPTIONS


def _vm_deobfuscation_active(project) -> bool:
    ctx = existing_vm_context(project)
    return ctx is not None and ctx.active


class VMStateStorageMixin(SimStateStorageMixin):
    """
    An engine mixin that adjusts the memory loads and stores of the state for VM deobfuscation.
    This mixin also reads and writes the registers of list-page memory through a shortcut.
    """

    # pylint:disable=arguments-differ

    def _perform_vex_expr_Get(self, offset, ty, action=None, inspect=True):
        if action is None:
            r = fast_register_load(self.state, offset, self._ty_to_bytes(ty), inspect)
            if r is not NO_FAST_LOAD:
                return r
        return super()._perform_vex_expr_Get(offset, ty, action=action, inspect=inspect)

    def _perform_vex_stmt_Put(self, offset, data, action=None, inspect=True):
        if action is None and fast_register_store(self.state, offset, data, inspect):
            return
        super()._perform_vex_stmt_Put(offset, data, action=action, inspect=inspect)

    def _perform_vex_expr_Load(self, addr, ty, endness, action=None, inspect=True, condition=None, **kwargs):
        if _vm_deobfuscation_active(self.project) and not self.state.solver.symbolic(addr):
            conc_addr = addr if isinstance(addr, int) else addr.concrete_value
            # Some protectors read back the bytes of an imported function to check for tampering.
            # A hooked address has no bytes, so we store one plausible byte at the hooked address.
            if (
                not self.state.project.loader.main_object.contains_addr(conc_addr)
                and self.project.is_hooked(conc_addr)
                and self.state.solver.symbolic(self.state.memory.load(conc_addr, 1))
            ):
                self.state.memory.store(conc_addr, b"\x48")
        return super()._perform_vex_expr_Load(
            addr, ty, endness, action=action, inspect=inspect, condition=condition, **kwargs
        )

    def _perform_vex_stmt_Store(self, addr, data, endness, action=None, inspect=True, condition=None):
        if _vm_deobfuscation_active(self.project) and self.state.solver.symbolic(addr):
            addr = self._concretize_store_addr(addr, data)

        super()._perform_vex_stmt_Store(addr, data, endness, action=action, inspect=inspect, condition=condition)

    def _concretize_store_addr(self, addr, data):
        """
        Resolve a symbolic store address.

        If the address has a single solution under the partial-symbolic constraints, we store to this address.
        The MBA-obfuscated jumps of VMProtect produce addresses with exactly two solutions that depend on the
        last state-split condition. In this case we write a conditional value to both addresses.
        """
        solver = getattr(self.state, "partial_symbolic_constraint_solver", None)
        if solver is None:
            return addr

        with contextlib.suppress(SOLVER_EVAL_ERRORS):
            return claripy.BVV(solver.eval_one(addr), addr.size())

        try:
            addrs = solver.eval_upto(addr, 3)
        except Exception:  # pylint:disable=broad-except
            return addr
        if len(addrs) != 2:
            return addr

        state_split_cond = self.state.globals.get("last_added_state_split_cond", None)
        if state_split_cond is None:
            return addr
        if state_split_cond.args[0] not in addr.variables:
            return addr

        try:
            solns = solver._solver.batch_eval([state_split_cond, addr], 2)
        except (errors.SimValueError, ClaripySolverInterruptError):
            return addr

        # `solns[i]` is `(cond_value, addr_value)`. The address of the true condition takes the new data
        # when the condition holds. The other address takes the new data when the condition does not hold.
        (cond0, addr0), (_cond1, addr1) = solns[0], solns[1]
        true_addr, false_addr = (addr0, addr1) if cond0 is True else (addr1, addr0)
        size_bytes = data.size() // 8
        endness = self.state.arch.memory_endness
        for target, take_new_when_true in ((true_addr, True), (false_addr, False)):
            existing = self.state.memory.load(target, size_bytes, endness=endness)
            to_store = (
                claripy.If(state_split_cond, data, existing)
                if take_new_when_true
                else claripy.If(state_split_cond, existing, data)
            )
            self.state.memory.store(target, to_store, endness=endness)
        return addr


class VMHeavyMixin(HeavyVEXMixin):
    """
    An engine mixin that adjusts block lifting and dirty calls for VM deobfuscation.
    """

    # pylint:disable=arguments-differ

    # VM handlers have long blocks
    irsb_max_size = 700

    def process(self, state, *args, **kwargs):
        # The state code of angr selects the behaviours of VM deobfuscation with state options. We add the state
        # options here because the analyses also execute states that they did not create.
        options = state.options
        options.add(o.SYMBOLIZE_FLAGS_ON_SYMBOLIC_CC_OP)
        if _vm_deobfuscation_active(self.project):
            options.update(VM_RUN_STATE_OPTIONS)
        if knob(self.project, "vm_deob_clobber_volatile"):
            options.add(o.SIMPROCEDURES_ZERO_CALLER_SAVED_REGISTERS)
        return super().process(state, *args, **kwargs)

    def _post_lift(self, irsb, addr, insn_bytes, thumb, size, num_inst, extra_stop_points, opt_level, strict_block_end):
        irsb = super()._post_lift(
            irsb, addr, insn_bytes, thumb, size, num_inst, extra_stop_points, opt_level, strict_block_end
        )
        if not _vm_deobfuscation_active(self.project):
            return irsb
        # the statement loop of VM deobfuscation needs the disassembly of this block
        self.state.globals["cur_bbl"] = self._block_for_disassembly(addr, irsb)
        return self._relift_around_nodecode(
            irsb, addr, insn_bytes, thumb, size, num_inst, extra_stop_points, opt_level, strict_block_end
        )

    def _perform_vex_stmt_Dirty_call(self, func_name, ty, args, func=None):
        if func is None and _vm_deobfuscation_active(self.project):
            func = VM_DIRTY_HELPERS.get(func_name)
        return super()._perform_vex_stmt_Dirty_call(func_name, ty, args, func=func)

    def _block_for_disassembly(self, addr, irsb):
        """
        Get the Block of an IRSB that was lifted from the state. A Block reads its bytes from the loader memory, so we
        pass the bytes from the state when the loader memory does not have the code.
        """
        _, size, _ = self._load_bytes(addr, 1, clemory=self.project.loader.memory)
        if size:
            return self.state.block(addr)
        if not irsb.size:
            return None
        data = bytes(self.state.memory.concrete_load(addr, irsb.size))
        return self.state.block(addr, byte_string=data) if data else None

    def _relift_around_nodecode(
        self, irsb, addr, insn_bytes, thumb, size, num_inst, extra_stop_points, opt_level, strict_block_end
    ):
        """
        Themida and VMProtect emit instruction encodings that libVEX refuses to decode.
        When a block ends in Ijk_NoDecode, we temporarily patch the bytes with an equivalent encoding, lift
        the block again, and restore the original bytes.
        We handle a stray byte before a `pushfq`, and the `66 0f b7` form of movzx.
        """
        if irsb.jumpkind != "Ijk_NoDecode":
            return irsb
        # the temporary patches are not writes of the program, so we hide them from the self-modifying code check
        scratch = self.state.scratch
        dirty_addrs, dirty_last_byte = scratch.dirty_addrs.copy(), scratch._dirty_last_byte

        def _restore_dirty_addrs():
            scratch.dirty_addrs = dirty_addrs
            scratch._dirty_last_byte = dirty_last_byte

        def _relift():
            new_irsb = self.lift_vex(
                addr=addr,
                state=self.state,
                insn_bytes=insn_bytes,
                thumb=thumb,
                size=size,
                num_inst=num_inst,
                extra_stop_points=extra_stop_points,
                opt_level=opt_level,
                strict_block_end=strict_block_end,
            )
            self.state.globals["cur_bbl"] = self._block_for_disassembly(addr, new_irsb)
            return new_irsb

        try:
            if (
                self.state.block(addr + irsb.size).size == 0
                and self.state.block(addr + irsb.size + 1).size != 0
                and self.state.block(addr + irsb.size + 1).disassembly.insns[0].mnemonic == "pushfq"
            ):
                saved_byte = self.state.memory.load(addr + irsb.size, 1)
                old_size = irsb.size
                self.state.memory.store(addr + irsb.size, b"\x90")
                irsb = _relift()
                self.state.memory.store(addr + old_size, saved_byte)
        except (errors.SimError, IndexError):
            pass

        if irsb.jumpkind != "Ijk_NoDecode":
            _restore_dirty_addrs()
            return irsb

        try:
            if self.state.block(addr + irsb.size, 5).disassembly.insns[0].mnemonic == "movzx":
                saved_bytes = self.state.memory.load(addr + irsb.size, 5)
                old_size = irsb.size
                first_three_bytes = self.state.memory.load(addr + irsb.size, 3).concrete_value
                last_two_bytes = self.state.memory.load(addr + irsb.size + 3, 2).concrete_value.to_bytes(
                    2, byteorder="big"
                )
                if first_three_bytes == 0x660FB7:
                    self.state.memory.store(addr + irsb.size, b"\x66\x8b" + last_two_bytes + b"\x90")
                irsb = _relift()
                self.state.memory.store(addr + old_size, saved_bytes)
        except (errors.SimError, IndexError):
            pass

        _restore_dirty_addrs()
        return irsb
