from __future__ import annotations

import heapq
import logging
from collections import OrderedDict, defaultdict
from collections.abc import Callable, Iterator
from copy import copy
from typing import TYPE_CHECKING

from archinfo.arch_soot import SootAddressDescriptor, SootMethodDescriptor
from sortedcontainers import SortedDict

from angr.analyses.analysis import register_analysis
from angr.analyses.forward_analysis import ForwardAnalysis
from angr.codenode import HookNode, SootBlockNode
from angr.errors import AngrCFGError, SimEngineError, SimMemoryError
from angr.knowledge_plugins.cfg import CFGNode
from angr.utils.constants import DEFAULT_STATEMENT

from .cfg_base import CFGBase

if TYPE_CHECKING:
    from angr.knowledge_plugins.cfg import CFGModel
    from angr.knowledge_plugins.cfg.spilling_cfg import SpillingCFG

l = logging.getLogger(name=__name__)

try:
    from pysoot.sootir.soot_expr import (
        SootInvokeExpr,
        SootStaticInvokeExpr,
    )
    from pysoot.sootir.soot_statement import AssignStmt, GotoStmt, IfStmt, InvokeStmt
    from pysoot.sootir.soot_value import SootLocal

    PYSOOT_INSTALLED = True
except ImportError:
    PYSOOT_INSTALLED = False


class FunctionReturn:
    """
    FunctionReturn describes a function call in a specific location and its return location. Hashable and equatable
    """

    __slots__ = (
        "call_site_addr",
        "callee_func_addr",
        "caller_func_addr",
        "return_to",
    )

    def __init__(self, callee_func_addr, caller_func_addr, call_site_addr, return_to):
        self.callee_func_addr = callee_func_addr
        self.caller_func_addr = caller_func_addr
        self.call_site_addr = call_site_addr
        self.return_to = return_to

    def __eq__(self, other):
        return (
            isinstance(other, FunctionReturn)
            and self.callee_func_addr == other.callee_func_addr
            and self.caller_func_addr == other.caller_func_addr
            and self.call_site_addr == other.call_site_addr
            and self.return_to == other.return_to
        )

    def __hash__(self):
        return hash((self.callee_func_addr, self.caller_func_addr, self.call_site_addr, self.return_to))


class FunctionReturns:
    """
    FunctionReturn records per callee.
    """

    __slots__ = ("_frs",)

    def __init__(self):
        self._frs: defaultdict[object, set[FunctionReturn]] = defaultdict(set)

    def add_function_return(self, callee_func_addr, caller_func_addr, call_site_addr, return_to) -> None:
        self._frs[callee_func_addr].add(FunctionReturn(callee_func_addr, caller_func_addr, call_site_addr, return_to))

    def has_function_returns(self, callee_func_addr) -> bool:
        return callee_func_addr in self._frs

    def take_function_returns(self, callee_func_addr) -> list[tuple] | None:
        frs = self._frs.pop(callee_func_addr, None)
        if frs is None:
            return None
        return [(fr.callee_func_addr, fr.caller_func_addr, fr.call_site_addr, fr.return_to) for fr in frs]


class PendingJobs:
    """
    A collection of pending jobs during CFG recovery.
    """

    def __init__(self, kb, deregister_job_callback: Callable):
        self._jobs = OrderedDict()  # A mapping between function addresses and lists of pending jobs
        self._job_order: dict = {}  # The order in which the function addresses were added to `self._jobs`
        # A heap of returning functions with pending jobs. The function that was added last comes first.
        self._returning_function_queue: list[tuple] = []
        self._next_order = 0
        self._kb = kb
        self._deregister_job_callback = deregister_job_callback

        self._returning_functions = set()
        self._updated_functions = set()  # Addresses of functions whose returning status have changed between two
        # consecutive calls to cleanup().
        self._job_count = 0

    @property
    def _functions(self):
        return self._kb.functions

    def __len__(self):
        return self._job_count

    def __bool__(self):
        return self._job_count > 0

    def _pop_job(self, func_addr):
        jobs = self._jobs[func_addr]
        j = jobs.pop(-1)
        if not jobs:
            del self._jobs[func_addr]
        self._job_count -= 1
        return j

    def add_job(self, job):
        func_addr = job.returning_source
        if func_addr not in self._jobs:
            self._jobs[func_addr] = []
            self._job_order[func_addr] = self._next_order
            self._next_order += 1
            if func_addr in self._returning_functions:
                self._enqueue_returning_function(func_addr)
        self._jobs[func_addr].append(job)
        self._job_count += 1

    def _enqueue_returning_function(self, func_addr):
        heapq.heappush(self._returning_function_queue, (-self._job_order[func_addr], func_addr))

    def all_jobs(self) -> Iterator:
        """
        Iterate over all pending jobs.
        """
        for jobs in self._jobs.values():
            yield from jobs

    def pop_job(self, returning=True):
        """
        Pop a job from the pending jobs list.

        When returning == True, we only pop the jobs whose functions are known to be returning (function.returning is
        True).

        :param bool returning: Only pop a pending job if the corresponding function returns.
        :return: A pending job if we can find one, or None if we cannot find any that satisfies the requirement.
        """

        if not self:
            return None

        if not returning:
            if None in self._jobs:
                # return sites for indirect calls are all put under the None key. in the majority of cases, indirect
                # calls are returning.
                return self._pop_job(None)
            return self._pop_job(next(reversed(self._jobs.keys())))

        while self._returning_function_queue:
            order, func_addr = self._returning_function_queue[0]
            if func_addr in self._jobs and self._job_order[func_addr] == -order:
                return self._pop_job(func_addr)
            # All pending jobs of this function have been popped or removed
            heapq.heappop(self._returning_function_queue)

        return None

    def cleanup(self):
        """
        Remove those pending exits if:
        a) they are the return exits of non-returning SimProcedures
        b) they are the return exits of non-returning syscalls
        b) they are the return exits of non-returning functions

        :return: None
        """

        pending_exits_to_remove = defaultdict(list)

        for func_addr in self._updated_functions:
            if func_addr not in self._jobs:
                continue
            jobs = self._jobs[func_addr]
            for i, pe in enumerate(jobs):
                if pe.returning_source is None:
                    # The original call failed. This pending exit must be followed.
                    continue

                func = self._functions.function(pe.returning_source)
                if func is None:
                    # Why does it happen?
                    l.warning(
                        "An expected function at %s is not found. Please report it to Fish.",
                        pe.returning_source if pe.returning_source is not None else "None",
                    )
                    continue

                if func.returning is False:
                    # Oops, it's not returning
                    # Remove this pending exit
                    pending_exits_to_remove[pe.returning_source].append(i)

        for func_addr, indices in pending_exits_to_remove.items():
            jobs = self._jobs[func_addr]
            for index in reversed(indices):
                job = jobs[index]
                self._deregister_job_callback(job.func_addr, job)
                del jobs[index]
                self._job_count -= 1
            if not jobs:
                del self._jobs[func_addr]

        self.clear_updated_functions()

    def add_returning_function(self, func_addr):
        """
        Mark a function as returning.

        :param func_addr: Address of the function that returns.
        """

        if func_addr not in self._returning_functions:
            self._returning_functions.add(func_addr)
            if func_addr in self._jobs:
                self._enqueue_returning_function(func_addr)
        self._updated_functions.add(func_addr)

    def add_nonreturning_function(self, func_addr):
        """
        Mark a function as not returning.

        :param func_addr:   Address of the function that does not return.
        """

        self._updated_functions.add(func_addr)

    def clear_updated_functions(self):
        """
        Clear the updated_functions set.
        """

        self._updated_functions.clear()


#
# Descriptors of edges in individual function graphs
#


class FunctionEdge:
    """
    Describes an edge in functions' transition graphs. Base class for all types of edges.
    """

    __slots__ = (
        "ins_addr",
        "src_func_addr",
        "stmt_idx",
    )

    def apply(self, cfg: CFGFastSoot) -> None:
        raise NotImplementedError


class FunctionTransitionEdge(FunctionEdge):
    """
    Describes a transition edge in functions' transition graphs.
    """

    __slots__ = (
        "dst_addr",
        "dst_func_addr",
        "src_node",
        "to_outside",
    )

    def __init__(
        self,
        src_node: CFGNode,
        dst_addr: SootAddressDescriptor,
        src_func_addr: SootMethodDescriptor,
        to_outside: bool = False,
        dst_func_addr: SootMethodDescriptor | None = None,
        stmt_idx=None,
        ins_addr: SootAddressDescriptor | None = None,
    ):
        self.src_node = src_node
        self.dst_addr = dst_addr
        self.src_func_addr = src_func_addr
        self.to_outside = to_outside
        self.dst_func_addr = dst_func_addr
        self.stmt_idx = stmt_idx
        self.ins_addr = ins_addr

    def apply(self, cfg: CFGFastSoot) -> None:
        to_outside = self.to_outside
        if not to_outside:
            # is it jumping to outside? Maybe we are seeing more functions now.
            dst_node = cfg.model.get_any_node(self.dst_addr, force_fastpath=True)
            if dst_node is not None and dst_node.function_address != self.src_func_addr:
                to_outside = True
        cfg._function_add_transition_edge(
            self.dst_addr,
            self.src_node,
            self.src_func_addr,
            to_outside=to_outside,
            dst_func_addr=self.dst_func_addr,
            stmt_idx=self.stmt_idx,
            ins_addr=self.ins_addr,
        )


class FunctionCallEdge(FunctionEdge):
    """
    Describes a call edge in functions' transition graphs.
    """

    __slots__ = ("dst_addr", "ret_addr", "src_node")

    def __init__(
        self,
        src_node: CFGNode,
        dst_addr: SootMethodDescriptor,
        ret_addr: SootAddressDescriptor | None,
        src_func_addr: SootMethodDescriptor,
        stmt_idx=None,
        ins_addr: SootAddressDescriptor | None = None,
    ):
        self.src_node = src_node
        self.dst_addr = dst_addr
        self.ret_addr = ret_addr
        self.src_func_addr = src_func_addr
        self.stmt_idx = stmt_idx
        self.ins_addr = ins_addr

    def apply(self, cfg: CFGFastSoot) -> None:
        cfg._function_add_call_edge(
            self.dst_addr,
            self.src_node,
            self.src_func_addr,
            stmt_idx=self.stmt_idx,
            ins_addr=self.ins_addr,
        )


class FunctionFakeRetEdge(FunctionEdge):
    """
    Describes a FakeReturn (also called fall-through) edge in functions' transition graphs.
    """

    __slots__ = ("confirmed", "dst_addr", "src_node")

    def __init__(
        self,
        src_node: CFGNode,
        dst_addr: SootAddressDescriptor,
        src_func_addr: SootMethodDescriptor,
        confirmed: bool | None = None,
    ):
        self.src_node = src_node
        self.dst_addr = dst_addr
        self.src_func_addr = src_func_addr
        self.confirmed = confirmed

    def apply(self, cfg: CFGFastSoot) -> None:
        cfg._function_add_fakeret_edge(
            self.dst_addr,
            self.src_node,
            self.src_func_addr,
            confirmed=self.confirmed,
        )


class FunctionReturnEdge(FunctionEdge):
    """
    Describes a return (from a function call) edge in functions' transition graphs.
    """

    __slots__ = ("dst_func_addr", "ret_from_addr", "ret_to_addr")

    def __init__(
        self,
        ret_from_addr: SootMethodDescriptor,
        ret_to_addr: SootAddressDescriptor,
        dst_func_addr: SootMethodDescriptor,
    ):
        self.ret_from_addr = ret_from_addr
        self.ret_to_addr = ret_to_addr
        self.dst_func_addr = dst_func_addr

    def apply(self, cfg: CFGFastSoot) -> None:
        cfg._function_add_return_edge(self.ret_from_addr, self.ret_to_addr, self.dst_func_addr)


#
# CFGJob
#


class CFGJob:
    """
    Defines a job to work on during the CFG recovery.
    """

    __slots__ = (
        "_func_edges",
        "addr",
        "func_addr",
        "jumpkind",
        "last_addr",
        "returning_source",
        "src_ins_addr",
        "src_node",
        "src_stmt_idx",
    )

    def __init__(
        self,
        addr: SootAddressDescriptor,
        func_addr: SootMethodDescriptor,
        jumpkind: str,
        last_addr: SootAddressDescriptor | None = None,
        src_node: CFGNode | None = None,
        src_ins_addr: SootAddressDescriptor | None = None,
        src_stmt_idx=None,
        returning_source: SootMethodDescriptor | None = None,
        func_edges: list[FunctionEdge] | None = None,
    ):
        self.addr = addr
        self.func_addr = func_addr
        self.jumpkind = jumpkind
        self.last_addr = last_addr
        self.src_node = src_node
        self.src_ins_addr = src_ins_addr
        self.src_stmt_idx = src_stmt_idx
        self.returning_source = returning_source

        self._func_edges = func_edges

    def apply_function_edges(self, cfg: CFGFastSoot, clear: bool = False) -> None:
        if not self._func_edges:
            return
        for edge in self._func_edges:
            edge.apply(cfg)
        if clear:
            self._func_edges = None

    def __repr__(self):
        return f"<CFGJob {self.addr}>"

    def __eq__(self, other):
        return (
            isinstance(other, CFGJob)
            and self.addr == other.addr
            and self.func_addr == other.func_addr
            and self.jumpkind == other.jumpkind
            and self.last_addr == other.last_addr
            and self.src_node == other.src_node
            and self.src_stmt_idx == other.src_stmt_idx
            and self.src_ins_addr == other.src_ins_addr
            and self.returning_source == other.returning_source
        )

    def __hash__(self):
        return hash(
            (
                self.addr,
                self.func_addr,
                self.jumpkind,
                self.last_addr,
                self.src_node,
                self.src_stmt_idx,
                self.src_ins_addr,
                self.returning_source,
            )
        )


class CFGFastSoot(ForwardAnalysis[CFGNode, CFGNode, CFGJob, SootAddressDescriptor, CFGJob], CFGBase):  # pylint:disable=abstract-method
    """
    Recover the control flow graph and the functions of a Java or Android program from its Shimple IR.
    """

    # We store the model under the tag of CFGFast so that `kb.cfgs.get_most_accurate()` finds it
    tag = "CFGFast"
    addr_type = "soot"

    def __init__(self, support_jni: bool = False, normalize: bool = False, model: CFGModel | None = None):
        """
        :param support_jni: Create successors for JNI library loading, class initializers, thread starts and native
                            methods. Functions are not rebuilt after the recovery when it is enabled.
        :param normalize:   Accepted for compatibility with other CFG analyses. The Shimple CFG is already normalized.
        :param model:       The CFGModel instance to write to. A new CFGModel instance is created if it is None.
        """
        if not PYSOOT_INSTALLED:
            raise ImportError("Please install PySoot before analyzing Java byte code.")

        if self.project.arch.name != "Soot":
            raise AngrCFGError("CFGFastSoot only supports analyzing Soot programs.")

        ForwardAnalysis.__init__(self, allow_merging=False)
        CFGBase.__init__(
            self, "fast", 0, normalize=normalize, regions=SortedDict({}), resolve_indirect_jumps=False, model=model
        )

        self._soot_class_hierarchy = self.project.analyses.SootClassHierarchy()
        self.support_jni = support_jni

        self._pending_jobs: PendingJobs = None  # type: ignore
        self._traced_addresses: set[SootAddressDescriptor] = None  # type: ignore
        self._function_returns: FunctionReturns = None  # type: ignore
        self._total_methods = 0

        self._analyze()

    @property
    def graph(self) -> SpillingCFG:
        return self._model.graph

    def _pre_analysis(self):
        # Call _initialize_cfg() before self.functions is used.
        self._initialize_cfg()

        # Initialize variables used during analysis
        self._pending_jobs = PendingJobs(self.kb, self._deregister_analysis_job)
        self._traced_addresses = set()
        self._updated_nonreturning_functions = set()

        self._function_returns = FunctionReturns()

        # A jar without a Main-Class manifest attribute (i.e. a library jar) has no entry method, in which case
        # the loader leaves Project.entry as the default 0 instead of a SootAddressDescriptor.
        entry = self.project.entry
        entry_func = entry.method if isinstance(entry, SootAddressDescriptor) else None

        obj = self.project.loader.main_object

        if entry_func is not None:
            method_inst = obj.get_soot_method(
                entry_func.name, class_name=entry_func.class_name, params=entry_func.params
            )
        else:
            l.warning("The entry method is unknown. Try to find a main method.")
            method_inst = next(obj.main_methods, None)
            if method_inst is not None:
                entry_func = SootMethodDescriptor(method_inst.class_name, method_inst.name, method_inst.params)
            else:
                l.warning("Cannot find any main methods. Start from the first method of the first class.")
                for cls in obj.classes.values():
                    method_inst = next(iter(cls.methods), None)
                    if method_inst is not None:
                        break
                if method_inst is not None:
                    entry_func = SootMethodDescriptor(method_inst.class_name, method_inst.name, method_inst.params)
                else:
                    raise AngrCFGError("There is no method in the Jar file.")

        # project.entry is a method
        # we should get the first block
        if method_inst.blocks:
            block_idx = method_inst.blocks[0].idx
            self._insert_job(CFGJob(SootAddressDescriptor(entry_func, block_idx, 0), entry_func, "Ijk_Boring"))

        total_methods = 0

        # add all other methods as well
        for cls in self.project.loader.main_object.classes.values():
            for method in cls.methods:
                total_methods += 1
                if method.blocks:
                    method_des = SootMethodDescriptor(cls.name, method.name, method.params)
                    # TODO shouldn't this be idx?
                    block_idx = method.blocks[0].label
                    self._insert_job(CFGJob(SootAddressDescriptor(method_des, block_idx, 0), method_des, "Ijk_Boring"))

        self._total_methods = total_methods

    def _job_key(self, job: CFGJob) -> SootAddressDescriptor:
        return job.addr

    def _pre_job_handling(self, job: CFGJob) -> None:
        if (self._show_progressbar or self._progress_callback) and self._total_methods:
            percentage = len(self.functions) * 100.0 / self._total_methods
            self._update_progress(percentage)

    def _get_successors(self, job: CFGJob) -> list[CFGJob]:
        jobs = self._scan_block(job)
        for job_ in jobs:
            self._register_analysis_job(job_.func_addr, job_)
        return jobs

    def _handle_successor(self, job: CFGJob, successor: CFGJob, successors: list[CFGJob]) -> list[CFGJob]:
        return [successor]

    def _post_job_handling(self, job: CFGJob, new_jobs: list[CFGJob], successors: list[CFGJob]) -> None:
        pass

    def _intra_analysis(self) -> None:
        pass

    def _job_queue_empty(self) -> None:
        if self._pending_jobs:
            # look for a job that comes from a function that must return
            job = self._pop_pending_job()
            if job is not None:
                self._insert_job(job)
                return

            self._pending_jobs.cleanup()

        # did we finish analyzing any function?
        self._make_completed_functions()

        # analyze function features, most importantly, whether each function returns or not
        self._analyze_all_function_features()

        self._updated_nonreturning_functions = set()

        if self._pending_jobs:
            self._pending_jobs.cleanup()

            job = self._pop_pending_job()
            if job is not None:
                self._insert_job(job)

    def _post_analysis(self) -> None:
        # The functions of an aborted analysis may be truncated
        model_is_partial = self.should_abort

        if model_is_partial:
            # A function may look non-returning only because its callees were never processed, so we reset it to
            # undetermined
            for func_addr in list(self.functions.nonreturning_func_addrs()):
                if not self.functions.contains_addr(func_addr):
                    continue
                func = self.functions.get_by_addr(func_addr)
                if not func.is_simprocedure:
                    func.returning = None

        self._make_completed_functions()
        self._updated_nonreturning_functions = set()
        self._traced_addresses = None  # type: ignore

        # Revisit all edges and rebuild all functions to correctly handle returning/non-returning functions.
        self.make_functions()

        if not model_is_partial:
            self._analyze_all_function_features(all_funcs_completed=True)

        # Scan all functions, and make sure all fake ret edges are either confirmed or removed
        for nonreturning_func_addr in sorted(self.functions.nonreturning_func_addrs()):
            callers = {
                pred
                for pred in self.functions.callgraph.predecessors(nonreturning_func_addr)
                if pred != nonreturning_func_addr
            }

            for caller_addr in callers:
                if not self.functions.contains_addr(caller_addr):
                    continue
                f = self.functions.get_by_addr(caller_addr)

                callsites_to_functions = defaultdict(list)  # callsites to functions mapping
                for src_addr, dst_addr in f.call_edge_addrs():
                    callsites_to_functions[src_addr].append(dst_addr)

                edges_to_remove = []
                for src, dst in f.unconfirmed_fakeret_edges():
                    # Get all possible functions being called here
                    target_funcs = set(callsites_to_functions[src.addr])
                    if target_funcs and all(
                        self.functions.contains_addr(t) and self.functions.is_func_nonreturning(t) for t in target_funcs
                    ):
                        # Remove this edge
                        edges_to_remove.append((src, dst))
                    else:
                        # Mark this edge as confirmed
                        f.confirm_fakeret(src, dst)

                for src, dst in edges_to_remove:
                    f.remove_fakeret(src, dst)

                # Finally, mark endpoints of every single function
                f.mark_nonreturning_calls_endpoints()

        if not model_is_partial:
            for func_addr in sorted(self.functions.unknown_returning_func_addrs()):
                f = self.functions.get_by_addr(func_addr)
                # Scan all functions, and make sure .returning for all functions are either True or False
                if f.returning is None:
                    f.returning = f.has_endpoints()

        CFGBase._post_analysis(self)

        self.kb.rtdb.release_mapped_pages()
        # paged graph store: write dirty segments back so that the runtime db holds a complete copy
        self.model.graph.flush()

        self._pending_jobs = None  # type: ignore
        self._function_returns = None  # type: ignore

        self._finish_progress()

    def normalize(self):
        # The Shimple CFG is already normalized.
        pass

    def _pop_pending_job(self) -> CFGJob | None:
        # We are assuming all functions must return
        return self._pending_jobs.pop_job(returning=True)

    def _analyze_all_function_features(self, all_funcs_completed: bool = False) -> None:
        """
        Iteratively analyze all changed functions, update their returning attribute, until a fix-point is reached (i.e.
        no new returning/not-returning functions are found).
        """

        updated_functions = self._updated_nonreturning_functions
        assert updated_functions is not None

        while True:
            new_changes = self._iteratively_analyze_function_features(all_funcs_completed=all_funcs_completed)
            new_returning_functions = new_changes["functions_return"]
            new_not_returning_functions = new_changes["functions_do_not_return"]

            if not new_returning_functions and not new_not_returning_functions:
                break

            for returning_function_addr in new_returning_functions:
                self._pending_jobs.add_returning_function(returning_function_addr)
                frs = self._function_returns.take_function_returns(returning_function_addr)
                if frs is not None:
                    for callee_func_addr, caller_func_addr, _, return_to in frs:
                        # Confirm them all
                        if not self.kb.functions.contains_addr(caller_func_addr):
                            continue

                        if self.kb.functions.get_by_addr(caller_func_addr, meta_only=True).returning is not True:
                            updated_functions.add(caller_func_addr)

                        return_to_node = next(self.model.nodes_by_addr(return_to), None)
                        if return_to_node is None:
                            return_to_snippet = self._to_snippet(addr=return_to)
                        else:
                            return_to_snippet = self._to_snippet(cfg_node=return_to_node)

                        self.kb.functions.add_return_from_call(caller_func_addr, callee_func_addr, return_to_snippet)

            for nonreturning_function_addr in new_not_returning_functions:
                self._pending_jobs.add_nonreturning_function(nonreturning_function_addr)
                frs = self._function_returns.take_function_returns(nonreturning_function_addr)
                if frs is not None:
                    for _, caller_func_addr, _, _ in frs:
                        if (
                            self.kb.functions.contains_addr(caller_func_addr)
                            and self.kb.functions.get_by_addr(caller_func_addr).returning is not True
                        ):
                            updated_functions.add(caller_func_addr)

    #
    # Graph utils
    #

    def _graph_add_edge(
        self,
        cfg_node: CFGNode,
        src_node: CFGNode | None,
        src_jumpkind: str,
        src_ins_addr: SootAddressDescriptor | None,
        src_stmt_idx,
    ) -> None:
        """
        Add an edge from `src_node` to `cfg_node`, or add `cfg_node` alone if there is no source node.
        """

        if src_node is None:
            self.graph.add_node(cfg_node)
        else:
            self.graph.add_edge(src_node, cfg_node, jumpkind=src_jumpkind, ins_addr=src_ins_addr, stmt_idx=src_stmt_idx)

    #
    # Function utils
    #

    def _function_add_node(self, cfg_node: CFGNode, function_addr: SootMethodDescriptor) -> None:
        self.kb.functions.add_node(function_addr, self._to_snippet(cfg_node=cfg_node))

    def _function_add_transition_edge(
        self,
        dst_addr: SootAddressDescriptor,
        src_node: CFGNode,
        src_func_addr: SootMethodDescriptor,
        to_outside: bool = False,
        dst_func_addr: SootMethodDescriptor | None = None,
        stmt_idx=None,
        ins_addr: SootAddressDescriptor | None = None,
    ) -> None:
        try:
            target_node = next(self.model.nodes_by_addr(dst_addr), None)
            if target_node is None:
                target_snippet = self._to_snippet(addr=dst_addr)
            else:
                target_snippet = self._to_snippet(cfg_node=target_node)

            src_snippet = self._to_snippet(cfg_node=src_node)
            if not to_outside:
                self.kb.functions.add_transition_to(
                    src_func_addr, src_snippet, target_snippet, stmt_idx=stmt_idx, ins_addr=ins_addr
                )
            else:
                self.kb.functions.add_outside_transition_to(
                    src_func_addr,
                    src_snippet,
                    target_snippet,
                    to_function_addr=dst_func_addr,
                    stmt_idx=stmt_idx,
                    ins_addr=ins_addr,
                )
        except (SimMemoryError, SimEngineError):
            # the target block does not exist
            pass

    def _function_add_call_edge(
        self,
        addr: SootMethodDescriptor,
        src_node: CFGNode,
        function_addr: SootMethodDescriptor,
        stmt_idx=None,
        ins_addr: SootAddressDescriptor | None = None,
    ) -> None:
        self.kb.functions.add_call_to(
            function_addr, self._to_snippet(cfg_node=src_node), addr, None, stmt_idx=stmt_idx, ins_addr=ins_addr
        )

    def _function_add_fakeret_edge(
        self,
        addr: SootAddressDescriptor,
        src_node: CFGNode,
        src_func_addr: SootMethodDescriptor,
        confirmed: bool | None = None,
    ) -> None:
        target_snippet = self._to_snippet(cfg_node=next(self.model.nodes_by_addr(addr)))
        src_snippet = self._to_snippet(cfg_node=src_node)
        self.kb.functions.add_fakeret_to(src_func_addr, src_snippet, target_snippet, confirmed=confirmed)

    def _function_add_return_edge(
        self,
        return_from_addr: SootMethodDescriptor,
        return_to_addr: SootAddressDescriptor,
        function_addr: SootMethodDescriptor,
    ) -> None:
        return_to_node = next(self.model.nodes_by_addr(return_to_addr), None)
        if return_to_node is None:
            return_to_snippet = self._to_snippet(addr=return_to_addr)
            to_outside = False
        else:
            return_to_snippet = self._to_snippet(cfg_node=return_to_node)
            to_outside = return_to_node.function_address != function_addr

        self.kb.functions.add_return_from_call(
            function_addr, return_from_addr, return_to_snippet, to_outside=to_outside
        )

    def _generate_cfgnode(self, cfg_job, current_function_addr):
        addr = cfg_job.addr

        try:
            cfg_node = self.model.get_node(addr)
            if cfg_node is not None:
                soot_block = cfg_node.soot_block
            else:
                soot_block = self.project.factory.block(addr).soot

                soot_block_size = self._soot_block_size(soot_block, addr.stmt_idx)

                cfg_node = CFGNode(
                    addr,
                    soot_block_size,
                    self.model,
                    function_address=current_function_addr,
                    block_id=addr,
                    soot_block=soot_block,
                )

                # add it to the model
                self._model.add_node(addr, cfg_node)

            return addr, current_function_addr, cfg_node, soot_block

        except (SimMemoryError, SimEngineError):
            return None, None, None, None

    def _soot_get_successors(self, addr, function_id, block, cfg_node):  # pylint:disable=unused-argument
        # soot method
        method = self.project.loader.main_object.get_soot_method(function_id)

        # native method has no soot block
        if self.support_jni and block is None:
            return self._native_method_successors(addr, method)

        block_id = block.idx

        if addr.stmt_idx is None:
            addr = SootAddressDescriptor(addr.method, block_id, 0)

        successors = []

        has_default_exit = True

        next_stmt_id = block.label + len(block.statements)
        last_stmt_id = method.blocks[-1].label + len(method.blocks[-1].statements) - 1

        if next_stmt_id >= last_stmt_id:
            # there should not be a default exit going to the next block
            has_default_exit = False

        # scan through block statements, looking for those that generate new exits
        for stmt in block.statements[addr.stmt_idx - block.label :]:
            if isinstance(stmt, IfStmt):
                succ = (
                    stmt.label,
                    addr,
                    SootAddressDescriptor(function_id, method.block_by_label[stmt.target].idx, stmt.target),
                    "Ijk_Boring",
                )
                successors.append(succ)

            elif isinstance(stmt, InvokeStmt):
                invoke_expr = stmt.invoke_expr

                # add special successors
                if self.support_jni:
                    succs = self._special_invoke_successors(stmt, addr, block)
                    if succs:
                        successors.extend(succs)

                succs = self._soot_create_invoke_successors(stmt, addr, invoke_expr)
                if succs:
                    successors.extend(succs)
                    has_default_exit = False
                    break

            elif isinstance(stmt, GotoStmt):
                target = stmt.target
                succ = (
                    stmt.label,
                    addr,
                    SootAddressDescriptor(function_id, method.block_by_label[target].idx, target),
                    "Ijk_Boring",
                )
                successors.append(succ)

                # blocks ending with a GoTo should not have a default exit
                has_default_exit = False
                break

            elif isinstance(stmt, AssignStmt):
                expr = stmt.right_op

                if isinstance(expr, SootInvokeExpr):
                    succs = self._special_invoke_successors(stmt, addr, block)
                    if succs:
                        successors.extend(succs)

                    succs = self._soot_create_invoke_successors(stmt, addr, expr)
                    if succs:
                        successors.extend(succs)
                        has_default_exit = False
                        break

        if has_default_exit:
            successors.append(
                (
                    DEFAULT_STATEMENT,
                    addr,
                    SootAddressDescriptor(function_id, method.block_by_label[next_stmt_id].idx, next_stmt_id),
                    "Ijk_Boring",
                )
            )

        return successors

    def _native_method_successors(self, addr, method):
        class_name = "nativemethod"
        # e.g., Java_com_example_nativemedia_NativeMedia_shutdown
        method_name = "Java_" + method.class_name.replace(".", "_") + "_" + method.name
        params = method.params
        dummy_expr = SootStaticInvokeExpr("void", class_name, method_name, params, {"jni"})
        dummy_stmt = InvokeStmt(0, 0, dummy_expr)
        return self._soot_create_invoke_successors(dummy_stmt, addr, dummy_expr)

    def _special_invoke_successors(self, stmt, addr, block):
        invoke_expr = stmt.invoke_expr if isinstance(stmt, InvokeStmt) else stmt.right_op
        succs = None

        # add <clinit>
        # many class using jni are loading the library in static method
        if invoke_expr.method_name == "<init>":
            clinit_invoke_expr = copy(invoke_expr)
            clinit_invoke_expr.method_name = "<clinit>"
            succs = self._soot_create_invoke_successors(stmt, addr, clinit_invoke_expr)

        # convert 'System.loadLibrary' to JNI_OnLoad of library name
        # format: <libname>.JNI_OnLoad(java.lang.String)
        elif invoke_expr.class_name == "System" and invoke_expr.method_name == "loadLibrary":
            # Todo: restrictly set condition System.loadlibrary
            try:
                native_lib_name = invoke_expr.args[0].value.replace('"', "").replace("'", "")
                invoke_expr.class_name = native_lib_name
            except AttributeError:
                pass
            invoke_expr.method_name = "JNI_OnLoad"
            succs = self._soot_create_invoke_successors(stmt, addr, invoke_expr)

        # add thread.start()
        # it may occur that block is NoneType when thread call native method.
        # so only use on support_jni condition
        # format: <classname>.run()
        elif invoke_expr.class_name == "java.lang.Thread" and invoke_expr.method_name == "start":
            # Runnable arg case
            if invoke_expr.base.type == "java.lang.Thread":
                thread_class_name = None
                args = []
                for before_stmt in block.statements[: block.statements.index(stmt)]:
                    if isinstance(before_stmt, InvokeStmt):
                        args.extend(before_stmt.invoke_expr.args)

                # match arg.name == base.name
                for name in [arg.name for arg in args if isinstance(arg, SootLocal)]:
                    thread_class_name = name if name == invoke_expr.base.name else None

            # Basic case
            else:
                thread_class_name = invoke_expr.base.type

            if thread_class_name is not None:
                thread_invoke_expr = copy(invoke_expr)
                thread_invoke_expr.class_name = thread_class_name
                thread_invoke_expr.method_name = "run"
                succs = self._soot_create_invoke_successors(stmt, addr, thread_invoke_expr)

        return succs

    def _soot_create_invoke_successors(self, stmt, addr, invoke_expr):
        method_class = invoke_expr.class_name
        method_name = invoke_expr.method_name
        method_params = invoke_expr.method_params
        method_desc = SootMethodDescriptor(method_class, method_name, method_params)

        callee_soot_method = self.project.loader.main_object.get_soot_method(method_desc, none_if_missing=True)
        caller_soot_method = self.project.loader.main_object.get_soot_method(addr.method)

        if callee_soot_method is None:
            # this means the called method is external
            return [(stmt.label, addr, SootAddressDescriptor(method_desc, 0, 0), "Ijk_Call")]

        targets = self._soot_class_hierarchy.resolve_invoke(invoke_expr, callee_soot_method, caller_soot_method)

        successors = []
        for target in targets:
            target_desc = SootMethodDescriptor(target.class_name, target.name, target.params)
            successors.append((stmt.label, addr, SootAddressDescriptor(target_desc, 0, 0), "Ijk_Call"))

        return successors

    @staticmethod
    def _loc_to_funcloc(location):
        if isinstance(location, SootAddressDescriptor):
            return location.method
        return location

    def _to_snippet(
        self, cfg_node=None, addr=None, size=None, thumb=False, jumpkind=None, base_state=None, byte_string=None
    ):
        assert thumb is False and byte_string is None

        if cfg_node is not None:
            addr = cfg_node.addr
            stmts_count = cfg_node.size
        else:
            stmts_count = size

        if addr is None:
            raise ValueError("_to_snippet(): Either cfg_node or addr must be provided.")

        if self.project.is_hooked(addr) and jumpkind != "Ijk_NoHook":
            hooker = self.project._sim_procedures[addr]
            size = hooker.kwargs.get("length", 0)
            return HookNode(addr, size, hooker)

        soot_block = cfg_node.soot_block if cfg_node is not None else self.project.factory.block(addr).soot

        if soot_block is not None:
            stmts = soot_block.statements
            if stmts_count is None:
                stmts_count = self._soot_block_size(soot_block, addr.stmt_idx)
            stmts = stmts[addr.stmt_idx - soot_block.label : addr.stmt_idx - soot_block.label + stmts_count]
        else:
            stmts = None
            stmts_count = 0

        return SootBlockNode(addr, stmts_count, stmts)

    @staticmethod
    def _soot_block_size(soot_block, start_stmt_idx):
        if soot_block is None:
            return 0

        stmts_count = 0

        for stmt in soot_block.statements[start_stmt_idx - soot_block.label :]:
            stmts_count += 1
            if isinstance(stmt, (InvokeStmt, GotoStmt)):
                break
            if isinstance(stmt, AssignStmt) and isinstance(stmt.right_op, SootInvokeExpr):
                break

        return stmts_count

    def _scan_block(self, cfg_job: CFGJob) -> list[CFGJob]:
        """
        Scan a basic block starting at a specific address

        :param cfg_job: The CFGJob instance.
        :return: a list of successors
        """

        addr = cfg_job.addr
        current_func_addr = cfg_job.func_addr

        if self._addr_hooked_or_syscall(addr):
            entries = self._scan_procedure(cfg_job, current_func_addr)

        else:
            entries = self._scan_soot_block(cfg_job, current_func_addr)

        return entries

    def _scan_procedure(self, cfg_job: CFGJob, current_func_addr: SootMethodDescriptor) -> list[CFGJob]:
        """
        Create the node of a hooked address and update its function. A SimProcedure does not have successors.

        :param cfg_job:             The CFGJob instance.
        :param current_func_addr:   Address of the current function.
        :return: a list of successors
        """

        addr = cfg_job.addr
        procedure = self.project.hooked_by(addr)
        assert procedure is not None

        cfg_node = next(self.model.nodes_by_addr(addr), None)
        if cfg_node is None:
            cfg_node = CFGNode(
                addr,
                0,
                self.model,
                function_address=current_func_addr,
                simprocedure_name=procedure.display_name,
                no_ret=procedure.NO_RET,
                block_id=addr,
            )
            self._model.add_node(addr, cfg_node)

        self._graph_add_edge(cfg_node, cfg_job.src_node, cfg_job.jumpkind, cfg_job.src_ins_addr, cfg_job.src_stmt_idx)
        self._function_add_node(cfg_node, current_func_addr)

        # Add edges going to this node in function graphs
        cfg_job.apply_function_edges(self, clear=True)

        # If we have traced it before, don't trace it anymore
        if addr in self._traced_addresses:
            return []
        self._traced_addresses.add(addr)

        if procedure.DYNAMIC_RET or not procedure.NO_RET:
            self.model.mark_node_addr_has_return(addr)
            self.kb.functions.add_return_from(current_func_addr, self._to_snippet(cfg_node=cfg_node))
        else:
            assert self._updated_nonreturning_functions is not None
            self._updated_nonreturning_functions.add(current_func_addr)
            cfg_node.no_ret = True
            self.kb.functions.get_by_addr(current_func_addr).returning = False

        return []

    def _scan_soot_block(self, cfg_job, current_func_addr):
        """
        Generate a list of successors (generating them each as entries) to IRSB.
        Updates previous CFG nodes with edges.

        :param CFGJob cfg_job: The CFGJob instance.
        :param int current_func_addr: Address of the current function
        :return: a list of successors
        :rtype: list
        """

        addr, function_addr, cfg_node, soot_block = self._generate_cfgnode(cfg_job, current_func_addr)

        # Add edges going to this node in function graphs
        cfg_job.apply_function_edges(self, clear=True)

        # function_addr and current_function_addr can be different. e.g. when tracing an optimized tail-call that jumps
        # into another function that has been identified before.

        if cfg_node is None:
            # exceptions occurred, or we cannot get a CFGNode for other reasons
            return []
        assert addr is not None and function_addr is not None

        self._graph_add_edge(cfg_node, cfg_job.src_node, cfg_job.jumpkind, cfg_job.src_ins_addr, cfg_job.src_stmt_idx)
        self._function_add_node(cfg_node, function_addr)

        # If we have traced it before, don't trace it anymore
        if addr in self._traced_addresses:
            # the address has been traced before
            return []
        # Mark the address as traced
        self._traced_addresses.add(addr)

        # soot_block is only used once per CFGNode. We should be able to clean up the CFGNode here in order to save
        # memory
        cfg_node.soot_block = None

        successors = self._soot_get_successors(addr, current_func_addr, soot_block, cfg_node)

        entries = []

        for suc in successors:
            stmt_idx, stmt_addr, target, jumpkind = suc

            entries += self._create_jobs(
                target, jumpkind, function_addr, soot_block, addr, cfg_node, stmt_addr, stmt_idx
            )

        return entries

    def _create_jobs(
        self,
        target: SootAddressDescriptor,
        jumpkind: str,
        current_function_addr: SootMethodDescriptor,
        soot_block,
        addr: SootAddressDescriptor,
        cfg_node: CFGNode,
        stmt_addr: SootAddressDescriptor,
        stmt_idx,
    ) -> list[CFGJob]:
        """
        Given a node and details of a successor, makes a list of CFGJobs
        and if it is a call marks it appropriately so in the CFG

        :param target:          Destination of the resultant job
        :param jumpkind:        The jumpkind of the edge going to this node
        :param current_function_addr: Address of the current function
        :param soot_block:      Soot block of the predecessor node
        :param addr:            The predecessor address
        :param cfg_node:        The CFGNode of the predecessor node
        :param stmt_addr:       Address of the source statement.
        :param stmt_idx:        ID of the source statement.
        :return:                a list of CFGJobs
        """

        jobs = []

        if jumpkind in ("Ijk_Boring", "Ijk_InvalICache"):
            # it might be a jumpout
            target_func_addr = None
            if target in self._traced_addresses:
                node = self.model.get_any_node(target)
                if node is not None:
                    target_func_addr = node.function_address
            if target_func_addr is None:
                target_func_addr = current_function_addr

            to_outside = target_func_addr != current_function_addr

            edge = FunctionTransitionEdge(
                cfg_node,
                target,
                current_function_addr,
                to_outside=to_outside,
                dst_func_addr=target_func_addr,
                ins_addr=stmt_addr,
                stmt_idx=stmt_idx,
            )

            ce = CFGJob(
                target,
                target_func_addr,
                jumpkind,
                last_addr=addr,
                src_node=cfg_node,
                src_ins_addr=stmt_addr,
                src_stmt_idx=stmt_idx,
                func_edges=[edge],
            )
            jobs.append(ce)

        elif jumpkind == "Ijk_Call" or jumpkind.startswith("Ijk_Sys"):
            jobs += self._create_job_call(
                addr, soot_block, cfg_node, stmt_idx, stmt_addr, current_function_addr, target, jumpkind
            )
            self._pending_jobs.add_returning_function(target.method)

        else:
            # TODO: Support more jumpkinds
            l.debug("Unsupported jumpkind %s", jumpkind)

        return jobs

    def _create_job_call(
        self,
        addr: SootAddressDescriptor,
        soot_block,
        cfg_node: CFGNode,
        stmt_idx,
        stmt_addr: SootAddressDescriptor,
        current_function_addr: SootMethodDescriptor,
        target: SootAddressDescriptor,
        jumpkind: str,
    ) -> list[CFGJob]:
        """
        Generate a CFGJob for the call target, and add a pending job for the return site if the call may return.

        :param addr:            Address of the predecessor node
        :param soot_block:      Soot block of the predecessor node. None if the predecessor is a native method.
        :param cfg_node:        The CFGNode instance of the predecessor node
        :param stmt_idx:        ID of the source statement
        :param stmt_addr:       Address of the source statement
        :param current_function_addr: Address of the current function
        :param target:          Destination of the call
        :param jumpkind:        The jumpkind of the edge going to this node
        :return:                A list of CFGJobs
        """

        callee_addr = target.method

        if soot_block is None:
            return_site = None
        else:
            # We return to the next statement, which is not necessarily the next block, because Shimple does not
            # break blocks at calls
            return_block_idx = stmt_addr.block_idx
            if stmt_idx + 1 >= soot_block.label + len(soot_block.statements):
                # tick the block ID
                return_block_idx += 1
            return_site = SootAddressDescriptor(stmt_addr.method, return_block_idx, stmt_idx + 1)

        edge = FunctionCallEdge(
            cfg_node, callee_addr, return_site, current_function_addr, ins_addr=stmt_addr, stmt_idx=stmt_idx
        )
        # Keep tracing from the call
        jobs = [
            CFGJob(
                target,
                callee_addr,
                jumpkind,
                last_addr=addr,
                src_node=cfg_node,
                src_stmt_idx=stmt_idx,
                src_ins_addr=stmt_addr,
                func_edges=[edge],
            )
        ]

        # we can create the function if it is a SimProcedure and it does not exist yet
        callee_function = self.kb.functions.function(addr=callee_addr, create=self.project.is_hooked(callee_addr))
        if return_site is None or (callee_function is not None and callee_function.returning is False):
            return jobs

        func_edges: list[FunctionEdge]
        if callee_function is not None and callee_function.returning is True:
            func_edges = [
                FunctionFakeRetEdge(cfg_node, return_site, current_function_addr, confirmed=True),
                FunctionReturnEdge(callee_addr, return_site, current_function_addr),
            ]
            # since the callee must return, we should let the pending_jobs be aware of it
            self._pending_jobs.add_returning_function(callee_addr)
        else:
            # We do not know whether the callee returns
            func_edges = [FunctionFakeRetEdge(cfg_node, return_site, current_function_addr, confirmed=None)]
            self._function_returns.add_function_return(callee_addr, current_function_addr, addr, return_site)

        # Also, keep tracing from the return site
        ce = CFGJob(
            return_site,
            current_function_addr,
            "Ijk_FakeRet",
            last_addr=addr,
            src_node=cfg_node,
            src_stmt_idx=stmt_idx,
            src_ins_addr=stmt_addr,
            returning_source=callee_addr,
            func_edges=func_edges,
        )
        self._pending_jobs.add_job(ce)
        # register this job to this function
        self._register_analysis_job(current_function_addr, ce)

        return jobs

    def make_functions(self):
        """
        Revisit the entire control flow graph, create Function instances accordingly, and correctly put blocks into
        each function.

        Although Function objects are crated during the CFG recovery, they are neither sound nor accurate. With a
        pre-constructed CFG, this method rebuilds all functions bearing the following rules:

            - A block may only belong to one function.
            - Small functions lying inside the startpoint and the endpoint of another function will be merged with the
              other function
            - Tail call optimizations are detected.
            - PLT stubs are aligned by 16.

        :return: None
        """

        # There are some issues in support_jni environment(e.g. _graph_bfs_custom looping)
        # It handled as passing over for quick fix.
        if self.support_jni:
            return

        tmp_functions = self.kb.functions.copy()

        for function in tmp_functions.values():
            function.mark_nonreturning_calls_endpoints()

        # Clear old functions dict
        self.kb.functions.clear()

        blockaddr_to_funcaddr: dict[SootAddressDescriptor, SootMethodDescriptor] = {}
        traversed_cfg_nodes = set()

        function_nodes = set()

        # Find nodes for beginnings of all functions
        for _, dst, data in self.graph.edges(data=True):
            jumpkind = data.get("jumpkind", "")
            if jumpkind == "Ijk_Call" or jumpkind.startswith("Ijk_Sys"):
                function_nodes.add(dst)

        entry_node = self.model.get_any_node(self._binary.entry)
        if entry_node is not None:
            function_nodes.add(entry_node)

        for n in self.graph.nodes():
            funcloc = self._loc_to_funcloc(n.addr)
            if funcloc in tmp_functions:
                function_nodes.add(n)

        # traverse the graph starting from each node, not following call edges
        # it's important that we traverse all functions in order so that we have a greater chance to come across
        # rational functions before its irrational counterparts (e.g. due to failed jump table resolution)

        min_stage_2_progress = 50.0
        max_stage_2_progress = 90.0
        nodes_count = len(function_nodes)
        for i, fn in enumerate(function_nodes):
            if self._show_progressbar or self._progress_callback:
                progress = min_stage_2_progress + (max_stage_2_progress - min_stage_2_progress) * (
                    i * 1.0 / nodes_count
                )
                self._update_progress(progress)

            self._graph_bfs_custom(
                self.graph,
                [fn.addr],
                self._graph_traversal_handler,
                blockaddr_to_funcaddr,
                tmp_functions,
                traversed_cfg_nodes,
            )

        # Don't forget those small function chunks that are not called by anything.
        # There might be references to them from data, or simply references that we cannot find via static analysis

        secondary_function_nodes = set()
        # add all function chunks ("functions" that are not called from anywhere)
        for func_addr in tmp_functions:
            node = self.model.get_any_node(func_addr)
            if node is None:
                continue
            if node.addr not in blockaddr_to_funcaddr:
                secondary_function_nodes.add(node)

        missing_cfg_nodes = set(self.graph.nodes()) - traversed_cfg_nodes
        missing_cfg_nodes = {node for node in missing_cfg_nodes if node.function_address is not None}
        if missing_cfg_nodes:
            l.debug("%d CFGNodes are missing in the first traversal.", len(missing_cfg_nodes))
            secondary_function_nodes |= missing_cfg_nodes

        min_stage_3_progress = 90.0
        max_stage_3_progress = 99.9

        nodes_count = len(secondary_function_nodes)
        for i, fn in enumerate(secondary_function_nodes):
            if self._show_progressbar or self._progress_callback:
                progress = min_stage_3_progress + (max_stage_3_progress - min_stage_3_progress) * (
                    i * 1.0 / nodes_count
                )
                self._update_progress(progress)

            self._graph_bfs_custom(
                self.graph, [fn.addr], self._graph_traversal_handler, blockaddr_to_funcaddr, tmp_functions
            )

        to_remove = set()

        # remove empty functions
        for function in self.kb.functions.values():
            if function.startpoint is None:
                to_remove.add(function.addr)

        for addr in to_remove:
            del self.kb.functions[addr]

        # Update CFGNode.function_address
        for node in self.model.nodes():
            if node.addr in blockaddr_to_funcaddr:
                node.function_address = blockaddr_to_funcaddr[node.addr]


register_analysis(CFGFastSoot, "CFGFastSoot")
