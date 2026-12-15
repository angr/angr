from __future__ import annotations

import logging

from angr import claripy
from angr import sim_options as o
from angr.errors import SimMissingTempError, SimValueError
from angr.rustylib import SegmentList
from angr.sim_state import SimState

from .inspect import BP_AFTER, BP_BEFORE
from .plugin import SimStatePlugin, SupportsMerge
from .sim_action import SimActionData, SimActionObject

l = logging.getLogger(name=__name__)

_MAX_ADDR = (1 << 64) - 1


class SimStateScratch(SimStatePlugin, SupportsMerge):
    """
    Implements the scratch state plugin.
    """

    def __init__(self, scratch=None):
        super().__init__()

        # info on the current run
        self.irsb = None
        self.bbl_addr = None
        self.stmt_idx = None
        self.last_ins_addr = None
        self.ins_addr = None
        self.sim_procedure = None
        self.bbl_addr_list = None
        self.stack_pointer_list = None
        self.executed_pages_set = None

        # information on exits *from* this state
        self.jumpkind = None
        self.guard = claripy.true()
        self.target = None
        self.source = None
        self.exit_stmt_idx = None
        self.exit_ins_addr = None
        self.executed_block_count = 0  # the number of blocks that was executed here
        self.executed_syscall_count = 0  # the number of system calls that was executed here
        self.executed_instruction_count = -1  # the number of instructions that was executed
        self.avoidable = True

        # information on VEX temps of this IRSB
        self.temps = []
        self.tyenv = None

        # dirtied addresses, for dealing with self-modifying code
        self.clear_dirty_addrs()
        self.num_insns = 0

        # pcode IR-relative jumps
        self.statement_offset = 0

        # AIL block index — use the property setter externally to mark a state as AIL
        self._is_ail = False
        self._ail_block_idx = 0

        if scratch is not None:
            self.temps = list(scratch.temps)
            self.tyenv = scratch.tyenv
            self.jumpkind = scratch.jumpkind
            self.guard = scratch.guard
            self.target = scratch.target
            self.source = scratch.source
            self.exit_stmt_idx = scratch.exit_stmt_idx
            self.exit_ins_addr = scratch.exit_ins_addr
            self.executed_block_count = scratch.executed_block_count
            self.executed_syscall_count = scratch.executed_syscall_count
            self.executed_instruction_count = scratch.executed_instruction_count
            self.executed_pages_set = scratch.executed_pages_set

            self.irsb = scratch.irsb
            self.bbl_addr = scratch.bbl_addr
            self.stmt_idx = scratch.stmt_idx
            self.last_ins_addr = scratch.last_ins_addr
            self.ins_addr = scratch.ins_addr
            self.sim_procedure = scratch.sim_procedure
            self.bbl_addr_list = scratch.bbl_addr_list
            self.stack_pointer_list = scratch.stack_pointer_list

            self.statement_offset = scratch.statement_offset

            self._is_ail = scratch._is_ail
            self._ail_block_idx = scratch._ail_block_idx

        # privileges
        self._priv_stack = [False]

    def clear_dirty_addrs(self) -> None:
        self.dirty_addrs = SegmentList()
        self._dirty_last_byte = False

    def mark_dirty(self, addr: int, size: int) -> None:
        """Record the bytes written since the last lift."""
        if size <= 0 or not 0 <= addr <= _MAX_ADDR:
            return
        if addr + size > _MAX_ADDR:
            # SegmentList uses an exclusive u64 end. Remember the last byte separately.
            self._dirty_last_byte = True
            size = _MAX_ADDR - addr
        self.dirty_addrs.occupy(addr, size, None)

    def is_dirty(self, addr: int, size: int) -> bool:
        """Whether any byte of the instruction overlaps a write since the last lift."""
        if size <= 0 or not 0 <= addr <= _MAX_ADDR:
            return False
        if self._dirty_last_byte and addr + size > _MAX_ADDR:
            return True
        if not self.dirty_addrs:
            return False
        return self.dirty_addrs.next_pos_with_sort_not_in(addr, sorts=set(), max_distance=size) is not None

    @property
    def ail_block_idx(self):
        return self._ail_block_idx

    @ail_block_idx.setter
    def ail_block_idx(self, value):
        self._ail_block_idx = value
        self._is_ail = True

    @property
    def is_ail(self):
        return self._is_ail

    @property
    def priv(self):
        return self._priv_stack[-1]

    def push_priv(self, priv):
        self._priv_stack.append(priv)

    def pop_priv(self):
        self._priv_stack.pop()
        if len(self._priv_stack) == 0:
            raise SimValueError("Priv stack is empty")

    def set_tyenv(self, tyenv):
        self.tyenv = tyenv
        self.temps = [None] * len(tyenv.types)

    def tmp_expr(self, tmp):
        """
        Returns the Claripy expression of a VEX temp value.

        :param tmp: the number of the tmp
        :param simplify: simplify the tmp before returning it
        :returns: a Claripy expression of the tmp
        """
        if self.state.supports_inspect:
            self.state._inspect("tmp_read", BP_BEFORE, tmp_read_num=tmp)
        try:
            v = self.temps[tmp]
            if v is None:
                raise SimMissingTempError(
                    f"VEX temp variable {tmp} does not exist. This is usually the result of an incorrect slicing."
                )
        except IndexError as err:
            raise SimMissingTempError("Accessing a temp that is illegal in this tyenv") from err
        if self.state.supports_inspect:
            self.state._inspect("tmp_read", BP_AFTER, tmp_read_expr=v)
        return v

    # pylint:disable=unused-argument
    def store_tmp(self, tmp, content, reg_deps=frozenset(), tmp_deps=frozenset(), deps=None, **kwargs):
        """
        Stores a Claripy expression in a VEX temp value.
        If in symbolic mode, this involves adding a constraint for the tmp's symbolic variable.

        :param tmp: the number of the tmp
        :param content: a Claripy expression of the content
        :param reg_deps: the register dependencies of the content
        :param tmp_deps: the temporary value dependencies of the content
        """
        if self.state.supports_inspect:
            self.state._inspect("tmp_write", BP_BEFORE, tmp_write_num=tmp, tmp_write_expr=content)
            tmp = self.state._inspect_getattr("tmp_write_num", tmp)
            content = self.state._inspect_getattr("tmp_write_expr", content)

        if o.SYMBOLIC_TEMPS not in self.state.options:
            # Non-symbolic
            self.temps[tmp] = content
        else:
            # Symbolic
            self.state.add_constraints(self.temps[tmp] == content)

        # get the size, and record the write
        if o.TRACK_TMP_ACTIONS in self.state.options:
            data_ao = SimActionObject(content, reg_deps=reg_deps, tmp_deps=tmp_deps, deps=deps, state=self.state)
            r = SimActionData(
                self.state, SimActionData.TMP, SimActionData.WRITE, tmp=tmp, data=data_ao, size=content.length
            )
            self.state.history.add_action(r)

        self.state._inspect("tmp_write", BP_AFTER)

    @SimStatePlugin.memo
    def copy(self, memo):  # pylint: disable=unused-argument
        return SimStateScratch(scratch=self)

    def merge(self, others, merge_conditions, common_ancestor=None):  # pylint: disable=unused-argument
        return False

    def clear(self):
        s = self.state
        j = self.jumpkind
        self.__init__()
        self.state = s
        self.jumpkind = j  # preserve jumpkind - "what is the previous jumpkind" is an important question sometimes


SimState.register_default("scratch", SimStateScratch)
