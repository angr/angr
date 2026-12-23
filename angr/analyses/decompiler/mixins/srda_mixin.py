from __future__ import annotations

from typing import TYPE_CHECKING

from angr.ailment import Assignment, Expression
from angr.ailment.expression import Call, FunctionLikeMacro, Phi, VirtualVariable
from angr.analyses.s_reaching_definitions import SRDAView, SReachingDefinitions
from angr.knowledge_plugins.key_definitions.constants import OP_BEFORE
from angr.sim_type import SimType, SimTypeFunction

if TYPE_CHECKING:
    from angr.analyses.decompiler.variable_map import VariableMap


class SRDAMixin:
    """Mixin providing SSA reaching definitions analysis access."""

    def __init__(self, subject, graph, project, variable_map: VariableMap):
        self._graph = graph
        self.srda = SReachingDefinitions(project, subject=subject, func_graph=graph, variable_map=variable_map)
        self.srda_view = SRDAView(self.srda.model)
        self._gtv_cache = {}  # varid -> terminal VirtualVariable

    def get_vvar_value(self, vvar: VirtualVariable) -> Expression | None:
        if not vvar:
            return None
        # Fix the vvar value not found issue caused by unmatched expr idx
        key = self.srda.model.get_vvar(vvar.varid)
        if key is not None and key.likes(vvar):
            vvar = key
        return self.srda_view.get_vvar_value(vvar)

    def get_terminal_vvar_values(self, vvar, visited=None):
        visited = visited or set()
        value = vvar
        visited.add(value)
        while (value := self.get_vvar_value(value)) and value not in visited:
            visited.add(value)
            if isinstance(value, VirtualVariable):
                continue
            if isinstance(value, Phi):
                result = set()
                for _, phi_vvar in value.src_and_vvars:
                    result |= self.get_terminal_vvar_values(phi_vvar, visited)
                return result
            return {value}
        return set()

    def get_terminal_vvar_value(self, vvar, visited=None):
        return self.get_vvar_value(self.get_terminal_vvar(vvar, visited))

    def get_terminal_vvar(self, vvar, visited=None):
        visited = visited or set()  # set of varid ints
        if isinstance(vvar, VirtualVariable) and vvar.varid in self._gtv_cache:
            return self._gtv_cache[vvar.varid]
        cur_vvar = vvar
        while isinstance(cur_vvar, VirtualVariable) and cur_vvar.varid not in visited:
            if cur_vvar.varid in self._gtv_cache:
                cur_vvar = self._gtv_cache[cur_vvar.varid]
                break
            visited.add(cur_vvar.varid)
            value = self.get_vvar_value(cur_vvar)
            if isinstance(value, VirtualVariable):
                cur_vvar = value
                continue
            if isinstance(value, Phi):
                result = {}  # varid -> VirtualVariable
                for _, phi_vvar in value.src_and_vvars:
                    terminal = self.get_terminal_vvar(phi_vvar, set(visited))
                    if isinstance(terminal, VirtualVariable) and terminal.varid not in visited:
                        result[terminal.varid] = terminal
                if len(result) == 1:
                    cur_vvar = next(iter(result.values()))
                else:
                    break
            else:
                break
        else:
            # Loop ended due to cycle (varid in visited) or non-VV — don't cache
            return cur_vvar
        # Reached here via break — successful resolution, cache it
        if isinstance(vvar, VirtualVariable):
            self._gtv_cache[vvar.varid] = cur_vvar
        return cur_vvar

    def get_stack_vvar_by_insn(
        self, stack_offset: int, addr: int, block_idx: int = 0, size=None, op_type=OP_BEFORE
    ) -> VirtualVariable | None:
        vvars = self.get_stack_vvars_by_insn(stack_offset, addr, block_idx=block_idx, size=size, op_type=op_type)
        # several defs reaching without a phi: the value is path-dependent and no single vvar holds it
        return vvars[0] if len(vvars) == 1 else None

    def get_stack_vvars_by_insn(
        self, stack_offset: int, addr: int, block_idx: int = 0, size=None, op_type=OP_BEFORE
    ) -> list[VirtualVariable]:
        """
        All definitions of the stack slot that reach the instruction, one per varid.
        """
        vvars: dict[int, VirtualVariable] = {}

        def _predicate(stmt) -> bool:
            if (
                isinstance(stmt, Assignment)
                and isinstance(stmt.dst, VirtualVariable)
                and stmt.dst.was_stack
                and stmt.dst.stack_offset == stack_offset
                and (size is None or stmt.dst.size == size)
            ):
                vvars.setdefault(stmt.dst.varid, stmt.dst)
                return True
            # a statement that passes &slot to a callee redefines the slot through an extra_def Reference
            for varid in stmt.tags.get("extra_defs", ()):
                vvar = self.srda.model.get_vvar(varid)
                if (
                    vvar is not None
                    and vvar.was_stack
                    and vvar.stack_offset == stack_offset
                    and (size is None or vvar.size == size)
                ):
                    vvars.setdefault(varid, vvar)
                    return True
            return False

        self.srda_view._get_vvar_by_insn(addr, op_type, _predicate, block_idx=block_idx)
        return list(vvars.values())

    def get_stack_vvar_and_offset_by_insn(
        self, stack_offset: int, addr: int, block_idx: int = 0, op_type=OP_BEFORE
    ) -> tuple[VirtualVariable, int] | tuple[None, None]:
        vvars: dict[int, tuple[VirtualVariable, int]] = {}

        def _predicate(stmt) -> bool:
            if (
                isinstance(stmt, Assignment)
                and isinstance(stmt.dst, VirtualVariable)
                and stmt.dst.was_stack
                and stmt.dst.stack_offset <= stack_offset < stmt.dst.stack_offset + stmt.dst.size
            ):
                vvars.setdefault(stmt.dst.varid, (stmt.dst, stack_offset - stmt.dst.stack_offset))
                return True
            return False

        self.srda_view._get_vvar_by_insn(addr, op_type, _predicate, block_idx=block_idx)

        return next(iter(vvars.values())) if len(vvars) == 1 else (None, None)

    def get_vvar_type(self, vvar) -> SimType | None:
        value = self.get_terminal_vvar_value(vvar)
        variable_map = self.srda.model.variable_map
        if variable_map is None:
            return None
        if isinstance(value, Call):
            proto = variable_map.prototype(value)
            if isinstance(proto, SimTypeFunction):
                return proto.returnty
        if isinstance(value, FunctionLikeMacro):
            # a macro's result type lives in the variable map, not on the expression
            return variable_map.returnty(value)
        return None

    def get_def_by_vvar(self, vvar):
        return self.srda.model.get_definition_by_varid(vvar.varid)
