from __future__ import annotations

import contextlib
from collections import defaultdict
from collections.abc import Mapping
from typing import TYPE_CHECKING

import networkx

from angr.ailment.block import Block
from angr.ailment.expression import Expression, VirtualVariable
from angr.ailment.manager import Manager
from angr.analyses.analysis import Analysis, register_analysis
from angr.code_location import AILCodeLocation
from angr.knowledge_plugins.functions import Function
from angr.rustylib.ailment import spropagator_run  # pylint:disable=import-error

if TYPE_CHECKING:
    from archinfo import Arch

    from angr.project import Project


StackInfo = tuple[int | None, int | None, int | None, int | None, int]
# The architecture of the last run and its stack pointer information
_stack_info_cache: tuple[Arch, StackInfo] | None = None


def _stack_info(arch: Arch) -> StackInfo:
    """
    Returns (sp_offset, bp_offset, the bits of sp, the bits of bp, arch.bits) of an architecture.
    """
    global _stack_info_cache  # pylint:disable=global-statement
    cached = _stack_info_cache
    if cached is not None and cached[0] is arch:
        return cached[1]
    sp_bits = (arch.registers["sp"][1] * arch.byte_width) if "sp" in arch.registers else None
    bp_bits = (arch.registers["bp"][1] * arch.byte_width) if "bp" in arch.registers else None
    info = (arch.sp_offset, arch.bp_offset, sp_bits, bp_bits, arch.bits)
    _stack_info_cache = (arch, info)
    return info


class SPropagatorModel:
    """
    The SPropagator model that stores replacements for virtual variables.
    """

    def __init__(self):
        self.replacements: Mapping[AILCodeLocation, Mapping[Expression, Expression]] = {}
        # store vvars that are definitely dead (but usually not removed by default because they are stack variables)
        self.dead_vvar_ids: set[int] = set()


class SPropagator:
    """
    Constant and expression propagation that only supports SSA AIL graphs.

    Deliberately not an :class:`Analysis` for better speed.

    `spropagator_run` in `native/angr/src/ailment/spropagator.rs` implements the analysis.
    """

    def __init__(  # pylint: disable=too-many-positional-arguments
        self,
        project: Project,
        subject: Block | Function,
        *,
        ail_manager: Manager,
        func_graph: networkx.DiGraph | None = None,
        only_consts: bool = True,
        stack_pointer_tracker=None,
        func_args: set[VirtualVariable] | None = None,
        func_addr: int | None = None,
        stack_arg_offsets: set[int] | None = None,
    ):
        self.project = project
        self.kb = project.kb

        if isinstance(subject, Block):
            self.block = subject
            self.func = None
            self.mode = "block"
        elif isinstance(subject, Function):
            self.block = None
            self.func = subject
            self.mode = "function"
        else:
            raise TypeError(f"Unsupported subject type {type(subject)}")

        self.func_graph = func_graph
        self.func_addr = func_addr
        self.func_args = func_args
        self.only_consts = only_consts
        self._sp_tracker = stack_pointer_tracker
        self._ail_manager = ail_manager
        self.stack_arg_offsets = stack_arg_offsets

        # output
        self.model = SPropagatorModel()

        self._analyze()

    def _get_bp_as_gpr(self) -> bool:
        the_func = None
        if self.func is not None:
            the_func = self.func
        else:
            if self.func_addr is not None:
                with contextlib.suppress(KeyError):
                    the_func = self.kb.functions.get_by_addr(self.func_addr)
        if the_func is not None:
            return the_func.info.get("bp_as_gpr", False)
        return False

    @property
    def replacements(self):
        return self.model.replacements

    @property
    def dead_vvar_ids(self):
        return self.model.dead_vvar_ids

    def _analyze(self):
        if self.mode == "block":
            assert self.block is not None
            blocks = (self.block,)
        else:
            assert self.func_graph is not None
            blocks = self.func_graph

        replacements = defaultdict(dict)
        self.model.dead_vvar_ids = spropagator_run(
            blocks,
            self.func_graph if self.mode == "function" else None,
            self.func_args,
            self.only_consts,
            self.stack_arg_offsets,
            self._sp_tracker,
            _stack_info(self.project.arch) if self._sp_tracker is not None else None,
            self._get_bp_as_gpr,
            self.func_addr,
            self._ail_manager,
            replacements,
        )
        self.model.replacements = replacements

    @staticmethod
    def _nonphi_src_varids(
        src_varids: set[int | None], phivar_to_srcvarids: dict[int, set[int | None]]
    ) -> set[int | None]:
        """
        Expand source var IDs to non-phi var IDs.

        :param src_varids:          The source var IDs.
        :param phivar_to_srcvarids: The mapping from phi var IDs to their source var IDs.
        :return:                    The expanded non-phi var IDs.
        """

        # fast path
        if all(varid not in phivar_to_srcvarids for varid in src_varids):
            return src_varids

        result: set[int | None] = set()
        seen: set[int] = set()  # sufficient if we only store phi var IDs here
        queue: list[int | None] = list(src_varids)
        while queue:
            varid = queue.pop()
            if varid is None:
                result.add(None)
                continue
            if varid in seen:
                continue
            if varid not in phivar_to_srcvarids:
                result.add(varid)
                continue
            seen.add(varid)
            queue.extend(vid for vid in phivar_to_srcvarids[varid] if vid is not None and vid not in seen)
        return result


class SPropagatorAnalysis(Analysis, SPropagator):
    """
    A wrapper around SPropagator to make it an Analysis.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


register_analysis(SPropagatorAnalysis, "SPropagator")
