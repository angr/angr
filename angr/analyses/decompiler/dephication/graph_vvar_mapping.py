from __future__ import annotations

import logging
from collections import defaultdict
from typing import TYPE_CHECKING

from angr.ailment import Address, AILBlockRewriter, AILBlockViewer
from angr.ailment.block import Block
from angr.ailment.expression import Const, Extract, Phi, UnaryOpKind, VirtualVariable, VirtualVariableCategory
from angr.ailment.statement import Assignment, ConditionalJump, Jump, Label
from angr.analyses.analysis import Analysis, register_analysis
from angr.analyses.s_reaching_definitions import SRDAModel, SReachingDefinitions
from angr.knowledge_plugins.functions import Function
from angr.utils.ssa import is_phi_assignment

if TYPE_CHECKING:
    from angr.ailment import Manager

l = logging.getLogger(name=__name__)


class GraphDephicationVVarMapping(Analysis):  # pylint:disable=abstract-method
    """
    GraphDephicationVVarMapping collects information from an AIL graph regarding how virtual variables should be mapped
    to each other in order to remove phi variables. This mapping will later be used to transform a partial-SSA form of
    AIL graph to a conventional AIL graph.

    This class largely implements "Translating Out of Static Single Assignment Form" by Sreedhar et al.
    """

    def __init__(
        self,
        func: Function | str,
        ail_graph,
        ail_manager: Manager,
        entry=None,
        vvar_id_start: int = 0,
        arg_vvars: list[VirtualVariable] | None = None,
        slot_bound_vvars: set[int] | None = None,
        sized_copies: bool = False,
    ):
        """
        :param func:                            The subject of the analysis: a function, or a single basic block
        :param ail_graph:                       The AIL graph to transform.
        :param slot_bound_vvars:                Vvars that stay in their own location like address-taken vvars. We
                                                insert a copy and do not coalesce them with another location.
        """

        if isinstance(func, str):
            self._function = self.kb.functions[func]
        else:
            self._function = func
        self._graph = ail_graph
        self._entry = (
            entry
            if entry is not None
            else next(iter(bb for bb in self._graph if bb.addr == self._function.addr and bb.idx == 0))
        )
        self._vvar_defloc: dict[int, tuple[Address, int]] = {}
        # the location of each phi-related vvar, and the vvars whose address is taken
        self._vvar_slot: dict[int, tuple] = {}
        self._referenced_vvars: set[int] = set()
        self._slot_bound_vvars: set[int] = slot_bound_vvars or set()
        # when slot-bound vvars are given, a copy that takes a value out of a bound slot is a temporary
        self._off_slot_copies = slot_bound_vvars is not None
        # for VM code, we copy only the slot of the phi out of a phi source that is a wider stack version
        self._sized_copies = sized_copies
        self.vvar_id_start = vvar_id_start
        self.ail_manager = ail_manager
        self._stmts_to_prepend = defaultdict(list)
        self._arg_vvars = arg_vvars or []

        self.vvar_to_vvar_mapping = None
        self.copied_vvar_ids: set[int] = set()
        self._rd: SRDAModel = SReachingDefinitions(self.project, subject=self._function, func_graph=self._graph).model
        self._blocks: dict[tuple[int, int], Block] = {(block.addr, block.idx): block for block in self._graph}

        self._analyze()

    def _analyze(self):
        self.vvar_to_vvar_mapping = self._collect_and_remap()

    def _collect_and_remap(self) -> dict[int, int]:
        # collect phi assignments
        phi_to_srcvarid = self._collect_phi_assignments()
        if not phi_to_srcvarid:
            # nothing to coalesce; skip liveness and the interference graph
            return {}

        # compute liveness
        # an address names the slot and not one version of the slot, so we do not count a reference as a use
        liveness = self.project.analyses.SLiveness(
            self._function,
            func_graph=self._graph,
            entry=self._entry,
            arg_vvars=self._arg_vvars,
            references_are_uses=False,
        )

        live_ins = liveness.model.live_ins
        live_outs = liveness.model.live_outs
        phi_related_vvars = set(phi_to_srcvarid)
        for src_and_varids in phi_to_srcvarid.values():
            phi_related_vvars.update(varid for _, varid in src_and_varids)
        interference = liveness.interference_graph(vvar_ids=phi_related_vvars)

        # A phi congruence class is the transitive closure over phi statements. This means two vvars that never appear
        # together in a single phi statement can still land in the same phi congruence class through a chain of phi
        # statements.
        #
        # The following code maintains phi congruence classes in a union-find structure.
        # Each congruence class records its members and the set of vvars interfering with any of its members.
        parent: dict[int, int] = {}
        members: dict[int, set[int]] = {}
        interferes_with: dict[int, set[int]] = {}

        def _make(v: int) -> None:
            if v not in parent:
                parent[v] = v
                members[v] = {v}
                nbrs = set(interference[v]) if interference.has_node(v) else set()
                nbrs.discard(v)  # a self-loop carries no information for coalescing
                interferes_with[v] = nbrs

        def _find(v: int) -> int:
            _make(v)
            root = v
            while parent[root] != root:
                root = parent[root]
            while parent[v] != root:
                parent[v], v = root, parent[v]
            return root

        def _classes_interfere(v0: int, v1: int) -> bool:
            r0, r1 = _find(v0), _find(v1)
            if r0 == r1:
                return False
            if len(members[r0]) > len(members[r1]):
                r0, r1 = r1, r0
            return not interferes_with[r1].isdisjoint(members[r0])

        def _union(v0: int, v1: int) -> None:
            r0, r1 = _find(v0), _find(v1)
            if r0 == r1:
                return
            if len(members[r0]) < len(members[r1]):
                r0, r1 = r1, r0
            parent[r1] = r0
            members[r0] |= members[r1]
            interferes_with[r0] |= interferes_with[r1]
            del members[r1]
            del interferes_with[r1]

        def _note_interference(v0: int, v1: int) -> None:
            if v0 == v1:
                return
            interference.add_edge(v0, v1)
            interferes_with[_find(v0)].add(v1)
            interferes_with[_find(v1)].add(v0)

        self._referenced_vvars = self._collect_referenced_vvars() | self._slot_bound_vvars

        def _slot_conflict(v0: int, v1: int) -> set[int]:
            # An address-taken vvar is accessed through its own stack slot, so we do not coalesce it with a vvar of
            # another location. This function returns the vvars whose classes hold an address-taken vvar.
            c0, c1 = members[_find(v0)], members[_find(v1)]
            out = set()
            for v, mine, other in ((v0, c0, c1), (v1, c1, c0)):
                for a in mine & self._referenced_vvars:
                    slot = self._vvar_slot.get(a)
                    if any(self._vvar_slot.get(b) != slot for b in other):
                        out.add(v)
                        break
            return out

        # process phi statements in a deterministic order
        phi_ids = sorted(
            phi_to_srcvarid,
            key=lambda vid: (self._vvar_defloc[vid], vid),
        )

        for phi_id in phi_ids:
            src_and_varids = sorted(phi_to_srcvarid[phi_id], key=lambda k: (k[0] is None, k[0], k[1]))
            # a candidate is (is_source, vvar ID): the phi destination may also be one of its own sources (a loop
            # variable that one back edge leaves untouched), and the two roles need separate copies
            candidate_vvar_set: set[tuple[bool, int]] = set()
            slot_candidates: set[tuple[bool, int]] = set()
            unresolved_neighbor_map: defaultdict[tuple[bool, int], set[tuple[bool, int]]] = defaultdict(set)

            for i in range(-1, len(src_and_varids)):
                for j in range(i + 1, len(src_and_varids)):
                    if i == -1:
                        src1 = self._vvar_defloc[phi_id][0]
                        var1 = phi_id
                    else:
                        src1, var1 = src_and_varids[i]
                    src2, var2 = src_and_varids[j]

                    if var1 == var2:
                        continue

                    cand1, cand2 = (i != -1, var1), (True, var2)
                    conflicting = _slot_conflict(var1, var2)
                    if conflicting:
                        slot_conflicting = {cand for cand in (cand1, cand2) if cand[1] in conflicting}
                        candidate_vvar_set |= slot_conflicting
                        slot_candidates |= slot_conflicting
                    elif _classes_interfere(var1, var2):
                        # the intersection considers both liveouts and the vvars used in the last statement of the
                        # block if it is a jump or a conditional jump because we cannot insert a vvar copy statement
                        # after the jump. this is a special case that is not covered in Sreedhar et al.'s paper. It is
                        # documented in "Revisiting Out-of-SSA Translation for Correctness, Code Quality, and
                        # Efficiency" (Section II.A) by Boissinot et. al.
                        intersection_1 = members[_find(var1)].intersection(
                            live_outs[src2] | liveness.model.block_end_vvars.get(src2, set())
                            if src2 is not None
                            else [v.varid for v in self._arg_vvars]
                        )
                        intersection_2 = members[_find(var2)].intersection(
                            live_outs[src1] | liveness.model.block_end_vvars.get(src1, set())
                            if src1 is not None
                            else [v.varid for v in self._arg_vvars]
                        )
                        if intersection_1 and not intersection_2:
                            # case 1
                            candidate_vvar_set.add(cand1)
                        elif not intersection_1 and intersection_2:
                            # case 2
                            candidate_vvar_set.add(cand2)
                        elif intersection_1 and intersection_2:
                            # case 3
                            candidate_vvar_set.add(cand1)
                            candidate_vvar_set.add(cand2)
                        else:
                            # case 4
                            unresolved_neighbor_map[cand1].add(cand2)
                            unresolved_neighbor_map[cand2].add(cand1)

            # process unresolved_neighbor_map in a decreasing order of the number of neighbors
            while unresolved_neighbor_map:
                cand, neighbors = max(unresolved_neighbor_map.items(), key=lambda x: (len(x[1]), x[0][1], x[0][0]))
                del unresolved_neighbor_map[cand]

                candidate_vvar_set.add(cand)

                for neighbor in neighbors:
                    if neighbor in unresolved_neighbor_map:
                        unresolved_neighbor_map[neighbor].discard(cand)
                        if not unresolved_neighbor_map[neighbor]:
                            del unresolved_neighbor_map[neighbor]

            if self._sized_copies:
                # a wider stack version that contains the slot of the phi always gets a copy, because we cannot rename
                # the wider version to the variable of the phi
                phi_vvar = self._rd.varid_to_vvar[phi_id]
                for _, src_varid in src_and_varids:
                    if src_varid != phi_id and self._contains_slot(self._rd.varid_to_vvar[src_varid], phi_vvar):
                        candidate_vvar_set.add((True, src_varid))

            # insert copies of variables as needed; the destination goes first
            for is_source, varid in sorted(candidate_vvar_set):
                off_slot = self._off_slot_copies and (is_source, varid) in slot_candidates
                insertion_type, new_vvar_ids = self._insert_vvar_copy(varid, {phi_id}, is_source, off_slot=off_slot)

                if insertion_type == 0:
                    for src, old_vvar_id, new_vvar_id in sorted(new_vvar_ids):
                        self.copied_vvar_ids.add(new_vvar_id)
                        self._vvar_slot[new_vvar_id] = (
                            ("vvar", new_vvar_id) if off_slot else self._vvar_slot.get(old_vvar_id)
                        )
                        _make(new_vvar_id)
                        live_outs[src].add(new_vvar_id)

                        src_block = self._blocks[(src[0], src[1])]
                        for succ in self._graph.successors(src_block):
                            succ_key = succ.addr, succ.idx
                            if old_vvar_id not in live_ins[succ_key] and not self._used_in_phi(
                                succ, src_block, old_vvar_id
                            ):
                                live_outs[src].discard(old_vvar_id)

                        # update interference graph
                        for vvar_id in live_outs[src]:
                            _note_interference(new_vvar_id, vvar_id)

                else:  # insertion_type == 1, i.e. the copy replaces the phi destination
                    for phi_block_loc, old_phi_varid, new_phi_varid in sorted(new_vvar_ids):
                        self.copied_vvar_ids.add(new_phi_varid)
                        self._vvar_slot[new_phi_varid] = (
                            ("vvar", new_phi_varid) if off_slot else self._vvar_slot.get(old_phi_varid)
                        )
                        _make(new_phi_varid)

                        live_ins[phi_block_loc].discard(old_phi_varid)
                        live_ins[phi_block_loc].add(new_phi_varid)

                        # update interference graph
                        for vvar_id in live_ins[phi_block_loc]:
                            _note_interference(new_phi_varid, vvar_id)

            # merge the congruence classes of the phi destination and its (possibly rewritten) sources
            (phidef_block_addr, phidef_block_idx), phidef_stmt_idx = self._vvar_defloc[phi_id]
            phi_block = self._blocks[(phidef_block_addr, phidef_block_idx)]
            # phi_stmt is the newly created phi statement with variables replaced
            phi_stmt = phi_block.statements[phidef_stmt_idx]
            assert isinstance(phi_stmt, Assignment)
            assert isinstance(phi_stmt.src, Phi)
            assert isinstance(phi_stmt.dst, VirtualVariable)
            for _, src_vvar in phi_stmt.src.src_and_vvars:
                if src_vvar is not None:
                    _union(phi_stmt.dst.varid, src_vvar.varid)

        # append statements that were recorded for prepending
        for block, stmts in self._stmts_to_prepend.items():
            for stmt in stmts:
                self._prepend_stmt(block, stmt)

        mapping: dict[int, int] = {}
        for class_members in members.values():
            if len(class_members) <= 1:
                # congruence classes with only one element require no remapping
                continue
            rep = min(class_members)
            for varid in class_members:
                mapping[varid] = rep

        return mapping

    def _insert_vvar_copy(
        self, varid: int, phi_varids: set[int], is_source: bool, off_slot: bool = False
    ) -> tuple[int, set[tuple[tuple[int, int], int, int]]]:
        new_vvar_info: set[tuple[tuple[int, int], int, int]] = set()
        new_vvar_id = self.vvar_id_start
        self.vvar_id_start += 1

        if is_source:
            # it's one of the source vvars

            stmt_appended_locs: dict[tuple[int, int], VirtualVariable] = {}

            # update all phi statements
            for phi_varid in phi_varids:
                (phidef_block_addr, phidef_block_idx), phidef_stmt_idx = self._vvar_defloc[phi_varid]
                phi_block = self._blocks[(phidef_block_addr, phidef_block_idx)]
                phi_stmt = phi_block.statements[phidef_stmt_idx]
                assert isinstance(phi_stmt, Assignment)
                assert isinstance(phi_stmt.src, Phi)
                assert isinstance(phi_stmt.dst, VirtualVariable)

                for src, vvar in list(phi_stmt.src.src_and_vvars):
                    if vvar is None or vvar.varid != varid:
                        continue

                    assignment_created = False
                    if src not in stmt_appended_locs:
                        if src is None:
                            continue
                        # we have not yet appended a statement to this block
                        the_block = self._blocks[src]
                        ins_addr = (
                            the_block.addr + (the_block.original_size if the_block.original_size is not None else 1) - 1
                        )
                        new_category = phi_stmt.dst.category
                        new_oident = phi_stmt.dst.oident
                        if off_slot:
                            new_category, new_oident = VirtualVariableCategory.TMP, new_vvar_id
                        copy_bits = vvar.bits
                        copy_src = vvar
                        sized = self._sized_copies and self._contains_slot(vvar, phi_stmt.dst)
                        if sized:
                            # we copy the part of the wider version that is the slot of the phi
                            copy_src, copy_bits = self._phi_part(vvar, phi_stmt.dst, ins_addr), phi_stmt.dst.bits
                        new_vvar = VirtualVariable(
                            self.ail_manager.next_atom(),
                            new_vvar_id,
                            copy_bits,
                            new_category,
                            oident=new_oident,
                            ins_addr=ins_addr,
                        )
                        assignment = Assignment(
                            self.ail_manager.next_atom(), new_vvar, copy_src, ins_addr=ins_addr, dephi=True
                        )
                        if sized:
                            # the source keeps its own uses in the block's last statement
                            self._append_stmt(the_block, assignment)
                        else:
                            self._append_stmt(the_block, assignment, old_vvarid=varid, new_vvarid=new_vvar_id)

                        stmt_appended_locs[src] = new_vvar
                        assignment_created = True

                    else:
                        new_vvar = stmt_appended_locs[src]

                    # only the phi entry of this predecessor reads the copy
                    phi_stmt = Assignment(
                        phi_stmt.idx,
                        phi_stmt.dst,
                        Phi(
                            phi_stmt.src.idx,
                            phi_stmt.src.bits,
                            [
                                (
                                    src_,
                                    new_vvar if src_ == src and vvar_ is not None and vvar_.varid == varid else vvar_,
                                )
                                for src_, vvar_ in phi_stmt.src.src_and_vvars
                            ],
                            **phi_stmt.src.tags,
                        ),
                        **phi_stmt.tags,
                    )
                    phi_block.statements[phidef_stmt_idx] = phi_stmt

                    new_vvar_info.add((src, varid, new_vvar_id))

                    if assignment_created:
                        # tick new_vvar_id and self.vvar_id_start
                        new_vvar_id += 1
                        self.vvar_id_start += 1

            return 0, new_vvar_info

        # it's the phi assignment destination vvar

        for phi_varid in phi_varids:
            phi_vvar = self._rd.get_vvar(phi_varid)
            assert phi_vvar is not None
            (phidef_block_addr, phidef_block_idx), phidef_stmt_idx = self._vvar_defloc[phi_varid]
            the_block = self._blocks[(phidef_block_addr, phidef_block_idx)]
            ins_addr = the_block.addr
            new_vvar = VirtualVariable(
                self.ail_manager.next_atom(),
                new_vvar_id,
                phi_vvar.bits,
                VirtualVariableCategory.TMP if off_slot else phi_vvar.category,
                oident=new_vvar_id if off_slot else phi_vvar.oident,
                reg_vvars=None if off_slot else phi_vvar.reg_vvars,
                ins_addr=ins_addr,
            )
            assignment = Assignment(self.ail_manager.next_atom(), phi_vvar, new_vvar, ins_addr=ins_addr, dephi=True)

            phi_stmt = the_block.statements[phidef_stmt_idx]
            _replaced, phi_stmt = phi_stmt.replace(phi_vvar, new_vvar)
            the_block.statements[phidef_stmt_idx] = phi_stmt

            self._record_stmt_for_prepending(the_block, assignment)

            new_vvar_info.add(((phidef_block_addr, phidef_block_idx), phi_varid, new_vvar_id))

        return 1, new_vvar_info

    @staticmethod
    def _contains_slot(src: VirtualVariable, dst: VirtualVariable) -> bool:
        # `src` is a stack version wider than the phi, and its bytes include the slot of the phi
        if not (src.was_stack and dst.was_stack) or src.bits <= dst.bits:
            return False
        offset = dst.stack_offset - src.stack_offset
        return offset >= 0 and offset + dst.size <= src.size

    def _phi_part(self, src: VirtualVariable, dst: VirtualVariable, ins_addr):
        """
        Extract the bytes of the stack slot of the phi from a source that is a wider stack version.
        """
        return Extract(
            self.ail_manager.next_atom(),
            dst.bits,
            src,
            Const(self.ail_manager.next_atom(), dst.stack_offset - src.stack_offset, self.project.arch.bits),
            self.project.arch.memory_endness,
            ins_addr=ins_addr,
        )

    def _append_stmt(self, block, stmt, old_vvarid: int | None = None, new_vvarid: int | None = None):
        def _handle_VirtualVariable(  # pylint:disable=unused-argument
            expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt, block: Block | None
        ):
            assert old_vvarid is not None and new_vvarid is not None
            return (
                expr
                if expr.varid != old_vvarid
                else VirtualVariable(
                    self.ail_manager.next_atom(),
                    new_vvarid,
                    expr.bits,
                    expr.category,
                    oident=expr.oident,
                    reg_vvars=expr.reg_vvars,
                    **expr.tags,
                )
            )

        if block.statements and isinstance(block.statements[-1], (Jump, ConditionalJump)):
            block.statements.insert(len(block.statements) - 1, stmt)

            # replace the vvar usage in the last statement if it's used there
            if old_vvarid is not None and new_vvarid is not None:
                replacer = AILBlockRewriter()
                replacer.expr_handlers[VirtualVariable] = _handle_VirtualVariable
                new_stmt = replacer.walk_statement(block.statements[-1])
                if new_stmt is not None and new_stmt is not block.statements[-1]:
                    block.statements[-1] = new_stmt

        else:
            block.statements.append(stmt)

    def _record_stmt_for_prepending(self, block, stmt):
        self._stmts_to_prepend[block].append(stmt)

    @staticmethod
    def _prepend_stmt(block, stmt):
        first_nonlabel_nonphi_idx = len(block.statements)
        for i, s in enumerate(block.statements):
            if not isinstance(s, Label) and not is_phi_assignment(s):
                first_nonlabel_nonphi_idx = i
                break
        block.statements.insert(first_nonlabel_nonphi_idx, stmt)

    @staticmethod
    def _used_in_phi(dst_block, src_block, vvar_id: int) -> bool:
        src = src_block.addr, src_block.idx
        for stmt in dst_block.statements:
            if isinstance(stmt, Label):
                continue
            if is_phi_assignment(stmt):
                for src_, vvar in stmt.src.src_and_vvars:
                    if src_ == src and vvar is not None and vvar.varid == vvar_id:
                        return True
            else:
                # early exit
                return False
        return False

    def _collect_phi_assignments(self) -> dict[int, set[tuple[tuple[int, int] | None, int]]]:
        g = self._graph
        phi_to_src: dict[int, set[tuple[tuple[int, int] | None, int]]] = defaultdict(set)

        for block in g:
            for stmt_idx, stmt in enumerate(block.statements):
                if isinstance(stmt, Assignment) and isinstance(stmt.dst, VirtualVariable):
                    if isinstance(stmt.src, Phi):
                        self._vvar_slot[stmt.dst.varid] = self._stack_slot(stmt.dst)
                        for src, vvar in stmt.src.src_and_vvars:
                            if vvar is None:
                                l.debug("Invalid vvar None found in %r.src.src_and_vvars.", stmt)
                            else:
                                phi_to_src[stmt.dst.varid].add((src, vvar.varid))
                                self._vvar_slot[vvar.varid] = self._stack_slot(vvar)
                    self._vvar_defloc[stmt.dst.varid] = (block.addr, block.idx), stmt_idx

        return phi_to_src

    @staticmethod
    def _stack_slot(vvar: VirtualVariable) -> tuple:
        if vvar.was_stack:
            return "stack", vvar.stack_offset
        if vvar.was_parameter and vvar.parameter_category == VirtualVariableCategory.STACK:
            return "stack_param", vvar.parameter_stack_offset
        return "vvar", vvar.varid

    def _collect_referenced_vvars(self) -> set[int]:
        finder = _ReferencedVVarsFinder()
        for block in self._graph:
            finder.walk(block)
        return finder.referenced


class _ReferencedVVarsFinder(AILBlockViewer):
    """
    Collect the ids of vvars whose address is taken.
    """

    def __init__(self):
        super().__init__()
        self.referenced: set[int] = set()

    def _handle_UnaryOp(self, expr_idx: int, expr, stmt_idx: int, stmt, block):
        if expr.op == UnaryOpKind.Reference and isinstance(expr.operand, VirtualVariable):
            self.referenced.add(expr.operand.varid)
        return super()._handle_UnaryOp(expr_idx, expr, stmt_idx, stmt, block)


register_analysis(GraphDephicationVVarMapping, "GraphDephicationVVarMapping")
