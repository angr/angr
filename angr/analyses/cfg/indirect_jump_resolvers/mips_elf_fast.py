# pylint:disable=too-many-boolean-expressions,global-statement,too-many-positional-arguments
from __future__ import annotations

import logging
from enum import Enum
from typing import TYPE_CHECKING

import archinfo
import pyvex

from angr.blade import Blade
from angr.utils.constants import DEFAULT_STATEMENT

from .resolver import IndirectJumpResolver

if TYPE_CHECKING:
    from angr.block import Block


l = logging.getLogger(name=__name__)

PROFILING = False
HITS_CASE_1, HITS_CASE_2, MISSES = 0, 0, 0


def enable_profiling():
    global PROFILING, HITS_CASE_1, HITS_CASE_2, MISSES

    PROFILING = True
    HITS_CASE_1 = 0
    HITS_CASE_2 = 0
    MISSES = 0


def disable_profiling():
    global PROFILING
    PROFILING = False


class Case2Result(Enum):
    """
    Describes the result of resolving case 2 function calls.
    """

    SUCCESS = 0
    FAILURE = 1
    RESUME = 2


class MipsElfFastResolver(IndirectJumpResolver):
    """
    A timeless indirect jump resolver for R9-based indirect function calls in MIPS ELFs.
    """

    def __init__(self, project):
        super().__init__(project, timeless=True)

    def filter(self, cfg, addr, func_addr, block, jumpkind):
        return isinstance(self.project.arch, (archinfo.ArchMIPS32, archinfo.ArchMIPS64))

    def resolve(  # pylint:disable=unused-argument
        self, cfg, addr, func_addr, block, jumpkind, func_graph_complete: bool = True, **kwargs
    ):
        """
        Wrapper for _resolve that slowly increments the max_depth used by Blade for finding sources
        until we can resolve the addr or we reach the default max_depth

        :param cfg: A CFG instance.
        :param int addr: IRSB address.
        :param int func_addr: The function address.
        :param pyvex.IRSB block: The IRSB.
        :param str jumpkind: The jumpkind.
        :return: If it was resolved and targets alongside it
        :rtype: tuple
        """
        global MISSES

        resolved, resolved_targets = self._resolve(cfg, addr, func_addr, block, jumpkind, max_level=2)
        if resolved:
            return resolved, resolved_targets

        if PROFILING:
            MISSES += 1
        return False, []

    def _resolve(self, cfg, addr, func_addr, block, jumpkind, max_level):  # pylint:disable=unused-argument
        """
        Resolves the indirect jump in MIPS ELF binaries where all external function calls are indexed using gp.

        :param cfg: A CFG instance.
        :param int addr: IRSB address.
        :param int func_addr: The function address.
        :param pyvex.IRSB block: The IRSB.
        :param str jumpkind: The jumpkind.
        :param int max_level: maximum level for Blade to resolve when looking for sources
        :return: If it was resolved and targets alongside it
        :rtype: tuple
        """

        global HITS_CASE_1, HITS_CASE_2

        func = cfg.kb.functions.function(addr=func_addr)
        b = Blade(
            cfg.graph,
            addr,
            -1,
            cfg=cfg,
            project=self.project,
            ignore_sp=True,
            ignore_bp=True,
            ignored_regs=("gp",),
            cross_insn_opt=False,
            stop_at_calls=True,
            max_level=max_level,
            include_imarks=False,
        )

        gp_value = func.info.get("gp", None)

        # see if gp is used on this slice at all
        gp_used = self._is_gp_used_on_slice(self.project, b)
        if gp_used and gp_value is None:
            # this might a special case: gp is only used once in this function, and it can be initialized right
            # before its use site.
            # however, it should have been determined in CFGFast
            # cannot determine the value of gp. quit
            l.warning("Failed to determine value of register gp for function %#x.", func.addr)
            return False, []

        # we support two cases:
        # Case 1. t9 is set in the current block, and jalr $t9 at the end of the same block.
        # Case 2. t9 is set in the predecessor blocks, and jalr $t9 at the end of the current block.

        # The PIC calling convention puts the address of a function in t9 when the function starts.
        # A block that derives the call target from its incoming t9 gets the value from its predecessor, unless the
        # block is the first block of the function.
        block_addrs = {block_addr for block_addr, _ in b.slice}
        t9_from_predecessor = addr != func_addr and self._t9_from_incoming_t9(addr, block.size)
        t9_value = None if t9_from_predecessor else func_addr
        # Each predecessor block on the slice may leave its own value in t9
        targets: list[int] = []
        first_block_addrs = sorted(block_addrs - {addr}) if addr in block_addrs else []
        t9_values: list[int | None] = [] if first_block_addrs else [t9_value]
        for first_block_addr in first_block_addrs:
            if first_block_addr != func_addr and self._t9_from_incoming_t9(first_block_addr):
                first_t9_value = None
            else:
                first_t9_value = func_addr
            r, target = self._resolve_case_2(first_block_addr, block, first_t9_value, gp_value, cfg)
            if r == Case2Result.SUCCESS:
                if PROFILING:
                    HITS_CASE_2 += 1
                if target is not None and target not in targets:
                    targets.append(target)
            elif r == Case2Result.RESUME:
                # The current block sets t9 from its incoming t9, so we use the value that the first block leaves in t9
                resumed_t9_value = target if t9_from_predecessor else t9_value
                if resumed_t9_value not in t9_values:
                    t9_values.append(resumed_t9_value)

        for value in t9_values:
            target = self._resolve_case_1(addr, block, value, gp_value, cfg)
            if target is not None:
                if PROFILING:
                    HITS_CASE_1 += 1
                if target not in targets:
                    targets.append(target)
        if targets:
            return True, targets

        # no luck
        return False, []

    def _initial_regs(self, t9_value: int | None, gp_value: int | None) -> list[tuple[int, int, int]]:
        regs = []
        if t9_value is not None:
            t9_offset, t9_size = self.project.arch.registers["t9"]
            regs.append((t9_offset, t9_size, t9_value))
        if gp_value is not None:
            gp_offset, gp_size = self.project.arch.registers["gp"]
            regs.append((gp_offset, gp_size, gp_value))
        return regs

    def _resolve_case_1(
        self, addr: int, block: pyvex.IRSB, t9_value: int | None, gp_value: int | None, cfg
    ) -> int | None:
        # lift the block again with the correct setting
        first_irsb = self.project.factory.block(
            addr,
            size=block.size,
            collect_data_refs=False,
            const_prop=True,
            cross_insn_opt=False,
            load_from_ro_regions=True,
            initial_regs=self._initial_regs(t9_value, gp_value),
        ).vex_nostmt

        if not isinstance(first_irsb.next, pyvex.IRExpr.RdTmp):
            return None
        target_tmp = first_irsb.next.tmp
        if first_irsb.const_vals is None:
            return None

        # find the value of the next tmp
        for cv in first_irsb.const_vals:
            if cv.tmp == target_tmp:
                target = cv.value
                if self._is_target_valid(cfg, target):
                    return target
                break

        return None

    def _resolve_case_2(
        self, first_block_addr: int, second_block: pyvex.IRSB, t9_value: int | None, gp_value: int | None, cfg
    ) -> tuple[Case2Result, int | None]:
        """
        :return: SUCCESS and the call target. RESUME and the value of t9 at the end of the first block if the second
                 block sets t9 itself. The value is None if we do not know it. FAILURE otherwise.
        """
        jump_target_reg = self.jump_target_reg(second_block)
        if jump_target_reg is None:
            return Case2Result.FAILURE, None
        resume = self._get_last_reg_setting_tmp(second_block, jump_target_reg) is not None
        if resume and jump_target_reg != self.project.arch.registers["t9"][0]:
            return Case2Result.RESUME, None
        failure = (Case2Result.RESUME if resume else Case2Result.FAILURE), None

        # lift the first block again with the correct setting
        first_irsb = self.project.factory.block(
            first_block_addr,
            cross_insn_opt=False,
            collect_data_refs=False,
            const_prop=True,
            load_from_ro_regions=True,
            initial_regs=self._initial_regs(t9_value, gp_value),
        ).vex_nostmt

        if first_irsb.jumpkind == "Ijk_Call":
            # t9 does not survive the call at the end of the first block
            return failure

        # A branch-likely instruction does not run its delay slot when the branch is not taken, so we only use the
        # statements before the exit to the second block
        end = None
        for idx, stmt in enumerate(first_irsb.statements):
            if isinstance(stmt, pyvex.IRStmt.Exit) and stmt.dst.value == second_block.addr:
                end = idx
                break
        last_reg_setting_tmp = self._get_last_reg_setting_tmp(first_irsb, jump_target_reg, end)
        if last_reg_setting_tmp is None:
            return failure

        # find the value of the next tmp
        if first_irsb.const_vals is None:
            return failure
        for cv in first_irsb.const_vals:
            if cv.tmp == last_reg_setting_tmp:
                target = cv.value
                if resume:
                    return Case2Result.RESUME, target
                if self._is_target_valid(cfg, target):
                    return Case2Result.SUCCESS, target
                break

        return failure

    @staticmethod
    def jump_target_reg(block: pyvex.IRSB) -> int | None:
        """
        :return: The offset of the register that holds the target of the call or the jump at the end of a block. None if
                 the target does not come from a register.
        """
        # A tail call is a jump. For example, sub_50b038 in mips/busybox ends with `jr $t9` at 0x50b08c.
        if block.jumpkind not in {"Ijk_Call", "Ijk_Boring"}:
            return None
        if not isinstance(block.next, pyvex.IRExpr.RdTmp):
            return None
        next_tmp = block.next.tmp

        for stmt in reversed(block.statements):
            if (
                isinstance(stmt, pyvex.IRStmt.Put)
                and isinstance(stmt.data, pyvex.IRExpr.RdTmp)
                and stmt.data.tmp == next_tmp
            ):
                return stmt.offset
            if (
                isinstance(stmt, pyvex.IRStmt.WrTmp)
                and stmt.tmp == next_tmp
                and isinstance(stmt.data, pyvex.IRExpr.Get)
            ):
                return stmt.data.offset

        return None

    @staticmethod
    def _get_last_reg_setting_tmp(block: pyvex.IRSB, target_reg: int, end: int | None = None) -> int | None:
        for stmt in reversed(block.statements[:end]):
            if isinstance(stmt, pyvex.IRStmt.Put) and stmt.offset == target_reg:
                if isinstance(stmt.data, pyvex.IRExpr.RdTmp):
                    return stmt.data.tmp
                return None

        return None

    def _t9_from_incoming_t9(self, addr: int, size: int | None = None) -> bool:
        """
        Test if the value of t9 at the end of a block is derived from the value of t9 at the start of the block.
        We do not follow gp, so a PIC prologue that derives gp from t9 does not count.

        :return: True if the value of t9 at the end of the block is derived from its value at the start of the
                 block. False otherwise.
        """
        t9_offset = self.project.arch.registers["t9"][0]
        irsb = self.project.factory.block(addr, size=size, cross_insn_opt=False).vex
        derived_tmps: set[int] = set()
        t9_derived = True
        for stmt in irsb.statements:
            if isinstance(stmt, pyvex.IRStmt.WrTmp):
                data = stmt.data
                if isinstance(data, pyvex.IRExpr.Get):
                    if data.offset == t9_offset and t9_derived:
                        derived_tmps.add(stmt.tmp)
                elif any(
                    isinstance(e, pyvex.IRExpr.RdTmp) and e.tmp in derived_tmps for e in (data, *data.child_expressions)
                ):
                    derived_tmps.add(stmt.tmp)
            elif isinstance(stmt, pyvex.IRStmt.Put) and stmt.offset == t9_offset:
                t9_derived = isinstance(stmt.data, pyvex.IRExpr.RdTmp) and stmt.data.tmp in derived_tmps
        return t9_derived

    @staticmethod
    def _is_gp_used_on_slice(project, b: Blade) -> bool:
        gp_offset = project.arch.registers["gp"][0]
        blocks_on_slice: dict[int, Block] = {}
        for block_addr, block_stmt_idx in b.slice.nodes():
            if block_addr not in blocks_on_slice:
                blocks_on_slice[block_addr] = project.factory.block(block_addr, cross_insn_opt=False)
            block = blocks_on_slice[block_addr]
            if block_stmt_idx == DEFAULT_STATEMENT:
                if isinstance(block.vex.next, pyvex.IRExpr.Get) and block.vex.next.offset == gp_offset:
                    gp_used = True
                    break
            else:
                stmt = block.vex.statements[block_stmt_idx]
                if (
                    isinstance(stmt, pyvex.IRStmt.WrTmp)
                    and isinstance(stmt.data, pyvex.IRExpr.Get)
                    and stmt.data.offset == gp_offset
                ):
                    gp_used = True
                    break
        else:
            gp_used = False

        return gp_used
