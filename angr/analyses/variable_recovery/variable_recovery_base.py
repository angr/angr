from __future__ import annotations

import logging
import weakref
from collections import defaultdict
from collections.abc import Generator, Iterable
from typing import TYPE_CHECKING, Any, cast

import archinfo
import networkx
from archinfo import Arch

from angr import ailment, claripy
from angr.ailment.expression import BinaryOp, StackBaseOffset
from angr.analyses.analysis import Analysis
from angr.analyses.dominance_frontier import DominanceFrontier
from angr.analyses.typehoon.typeconsts import (
    BottomType,
    Float,
    Int,
    SInt8,
    SInt16,
    SInt32,
    SInt64,
    TopType,
    TypeConstant,
    UInt8,
    UInt16,
    UInt32,
    UInt64,
)
from angr.analyses.typehoon.typevars import (
    DerivedTypeVariable,
    Equivalence,
    Subtype,
    TypeVariable,
    TypeVariableManager,
    TypeVariables,
)
from angr.claripy.annotation import Annotation
from angr.codenode import CodeNode
from angr.errors import AngrMissingTypeError, AngrRuntimeError, SimMemoryMissingError
from angr.go.typehoon.hints import collect_call_result_hints, collect_closure_context_hints
from angr.knowledge_plugins.functions.function import Function
from angr.knowledge_plugins.key_definitions import atoms
from angr.procedures import SIM_TYPE_COLLECTIONS
from angr.sim_variable import (
    SimComboRegisterVariable,
    SimMemoryVariable,
    SimRegisterVariable,
    SimStackVariable,
    SimVariable,
)
from angr.storage.memory_mixins import MultiValuedMemory
from angr.storage.memory_mixins.paged_memory.pages.multi_values import MultiValues
from angr.utils.cowdict import DefaultChainMapCOW

if TYPE_CHECKING:
    from angr.analyses.decompiler.variable_map import VariableMap
    from angr.analyses.typehoon.translator import TypeTranslator
    from angr.analyses.typehoon.typevars import TypeConstraint
    from angr.knowledge_plugins.variables.variable_manager import VariableManagerInternal
    from angr.project import Project
    from angr.storage import SimMemoryObject


l = logging.getLogger(name=__name__)

# integer bounds that carry a signedness; the default bounds added at assignments are the unqualified IntN
_QUALIFIED_INT_TYPES = (SInt8, UInt8, SInt16, UInt16, SInt32, UInt32, SInt64, UInt64)


def parse_stack_pointer(sp):
    """
    Convert multiple supported forms of stack pointer representations into stack offsets.

    :param sp:  A stack pointer representation.
    :return:    A stack pointer offset.
    :rtype:     int
    """
    if isinstance(sp, int):
        return sp

    if isinstance(sp, StackBaseOffset):
        return sp.offset

    if isinstance(sp, BinaryOp):
        op0, op1 = sp.operands
        off0 = parse_stack_pointer(op0)
        off1 = parse_stack_pointer(op1)
        if sp.op == "Sub":
            return off0 - off1
        if sp.op == "Add":
            return off0 + off1

    raise NotImplementedError(f"Unsupported stack pointer representation type {type(sp)}.")


class VariableAnnotation(Annotation):
    __slots__ = ("addr_and_variables",)

    relocatable = True
    eliminatable = False

    def __init__(self, addr_and_variables: list[tuple[int, SimVariable]]):
        self.addr_and_variables = addr_and_variables

    def __eq__(self, other):
        if type(other) is VariableAnnotation:
            return self.addr_and_variables == other.addr_and_variables
        return False

    def __hash__(self):
        return hash(("Va", tuple(self.addr_and_variables)))

    def __repr__(self):
        return f"<VariableAnnotation: {self.addr_and_variables}>"


class VariableRecoveryBase(Analysis):
    """
    The base class for VariableRecovery, VariableRecoveryFast and VariableRecoverySSA.
    """

    # Subclasses that recover variables on AIL set these attributes
    type_lifter: TypeTranslator
    vvar_type_hints: dict[int, TypeConstant]
    _variable_map: VariableMap | None

    def __init__(
        self,
        func: Function,
        max_iterations,
        store_live_variables: bool,
        vvar_to_vvar: dict[int, int] | None = None,
        func_graph: networkx.DiGraph[CodeNode] | networkx.DiGraph[ailment.Block] | None = None,
        entry_node_addr: int | ailment.Address | None = None,
        flavor: str | None = None,
    ):
        self.function = func
        self.func_graph = func_graph
        self.entry_node_addr = entry_node_addr
        self.variable_manager = self.kb.variables
        # decompilation flavor on whose behalf variables are recovered; None (no decompilation) uses the C globals
        self.flavor = flavor

        self._max_iterations = max_iterations
        self._store_live_variables = store_live_variables

        self._outstates = {}
        self._instates: dict[Any, VariableRecoveryStateBase] = {}
        self._dominance_frontiers = None
        self.vvar_to_vvar = vvar_to_vvar
        # The pointer arguments that are observed at call sites. The key is the type variable of the argument expression
        # in the caller. Each entry has the address of the callee, the argument index, the argument type in the
        # prototype of the callee, and the SSA ID of the argument value. The SSA ID is None when the argument is not a
        # virtual variable. Cross-function type inference uses these observations.
        self.arg_struct_observations: defaultdict[TypeVariable, list[tuple[int, int, Any, int | None]]] = defaultdict(
            list
        )
        # The type variables of values that are passed to a typed pointer parameter of a callee with a fixed prototype.
        # A `void *` parameter is not a typed pointer parameter.
        self.arg_typed_sink_typevars: set[TypeVariable] = set()

    #
    # Public methods
    #

    @property
    def global_variable_manager(self) -> VariableManagerInternal:
        return self.variable_manager.get_global_manager(self.flavor)

    def get_variable_definitions(self, block_addr):
        """
        Get variables that are defined at the specified block.

        :param int block_addr:  Address of the block.
        :return:                A set of variables.
        """

        if block_addr in self._outstates:
            return self._outstates[block_addr].variables
        return set()

    #
    # Private methods
    #

    def initialize_dominance_frontiers(self):
        # Computer the dominance frontier for each node in the graph
        func_entry = None
        if self.func_graph is not None:
            entry_node_addr = self.entry_node_addr if self.entry_node_addr is not None else self.function.addr
            assert entry_node_addr is not None
            if isinstance(entry_node_addr, int):
                # assert T is CodeNode
                func_entry = next(iter(node for node in self.func_graph if node.addr == entry_node_addr))
            elif isinstance(entry_node_addr, tuple):
                # assert T is ailment.Block
                func_entry = next(
                    iter(
                        node
                        for node in self.func_graph
                        if node.addr == entry_node_addr[0] and node.idx == entry_node_addr[1]  # type: ignore
                    )
                )
            else:
                raise TypeError(f"Unsupported entry node address type: {type(entry_node_addr)}")
            df: DominanceFrontier[CodeNode] | DominanceFrontier[ailment.Block] = DominanceFrontier(
                self.function,
                func_graph=cast("networkx.DiGraph[CodeNode | ailment.Block]", self.func_graph),
                entry=func_entry,
            )  # type: ignore
        else:
            df = DominanceFrontier(self.function)
        self._dominance_frontiers = defaultdict(set)
        for b0, domfront in df.frontiers.items():
            if isinstance(b0, CodeNode):
                for d in domfront:
                    self._dominance_frontiers[d.addr].add(b0.addr)
            elif isinstance(b0, ailment.Block):
                for d in cast("Iterable[ailment.Block]", domfront):
                    self._dominance_frontiers[(d.addr, d.idx)].add((b0.addr, b0.idx))

    def _post_analysis(self):
        # remove temporary variables (stack variables created by _ensure_variable_existence() that are 1-byte long,
        # never accessed, and overlap with other stack variables at the same offset)
        varman = self.variable_manager[self.function.addr]
        stack_vars = varman.get_variables("stack")
        stack_vars_by_offset = defaultdict(list)
        for sv in stack_vars:
            stack_vars_by_offset[sv.offset].append(sv)
        for var_list in stack_vars_by_offset.values():
            if len(var_list) < 2:
                continue
            single_byte_vars = [v for v in var_list if v.size == 1]
            if len(single_byte_vars) != 1:
                continue
            single_byte_var = single_byte_vars[0]

            if not varman.get_variable_accesses(single_byte_var):
                # remove this variable; atoms linked to it (e.g. an earlier &var) now refer to an overlapping one
                replacement = min((v for v in var_list if v is not single_byte_var), key=lambda v: v.ident or "")
                varman.rebind_variable_records(single_byte_var, replacement)
                varman._variables.discard(single_byte_var)

    def _return_address_variable(self) -> SimStackVariable:
        """
        Get the stack variable of the return address. We create the variable if it does not exist.
        """
        internal_manager = self.variable_manager[self.function.addr]
        ret_addr_offset = self.project.arch.bytes
        # find existing variable
        ret_addr_var = next(
            iter(
                v
                for v in internal_manager.find_variables_by_stack_offset(ret_addr_offset)
                if isinstance(v, SimStackVariable) and v.category == "return_address"
            ),
            None,
        )
        if ret_addr_var is None:
            ret_addr_var = SimStackVariable(
                ret_addr_offset,
                self.project.arch.bytes,
                base="bp",
                name="ret_addr",
                region=self.function.addr,
                category="return_address",
                ident=internal_manager.next_variable_ident("stack"),
            )
        return ret_addr_var

    def _seed_argument_vvars(
        self,
        state: VariableRecoveryStateCore,
        vvar_region: dict[int, Any],
        func_arg_vvars: dict[int, tuple[ailment.Expr.VirtualVariable, SimVariable]],
    ) -> None:
        """
        Map each argument virtual variable to its argument variable.
        """
        internal_manager = self.variable_manager[self.function.addr]
        for arg_vvar, arg in func_arg_vvars.values():
            if isinstance(arg, SimRegisterVariable):
                v = claripy.BVS("reg_arg", arg.bits)
                v = state.annotate_with_variables(v, [(0, arg)])
                arg_vvar_id = arg_vvar.varid
                if self.vvar_to_vvar:
                    arg_vvar_id = self.vvar_to_vvar.get(arg_vvar_id, arg_vvar_id)
                vvar_region[arg_vvar_id] = v
                internal_manager.add_variable("register", arg.reg, arg)
            elif isinstance(arg, SimStackVariable):
                v = claripy.BVS("stack_arg", arg.bits)
                v = state.annotate_with_variables(v, [(0, arg)])
                arg_vvar_id = arg_vvar.varid
                if self.vvar_to_vvar:
                    arg_vvar_id = self.vvar_to_vvar.get(arg_vvar_id, arg_vvar_id)
                vvar_region[arg_vvar_id] = v
                internal_manager.add_variable("stack", arg.offset, arg)
            elif isinstance(arg, SimComboRegisterVariable):
                v = claripy.BVS("combo_reg_arg", arg.bits)
                v = state.annotate_with_variables(v, [(0, arg)])
                arg_vvar_id = arg_vvar.varid
                if self.vvar_to_vvar:
                    arg_vvar_id = self.vvar_to_vvar.get(arg_vvar_id, arg_vvar_id)
                vvar_region[arg_vvar_id] = v
                internal_manager.add_variable("register", arg.reg_offsets[0], arg)
            else:
                raise TypeError(f"Unsupported function argument type {type(arg)}")

    def _parse_type_hints(self, type_hints: list[tuple[atoms.VirtualVariable | atoms.MemoryLocation, str]]) -> None:
        self.vvar_type_hints = {}
        for loc, type_hint_str in type_hints:
            if isinstance(loc, atoms.VirtualVariable):
                type_hint = self._parse_type_hint(type_hint_str)
                if type_hint is not None:
                    self.vvar_type_hints[loc.varid] = type_hint
            # TODO: Handle other types of locations

    def _parse_type_hint(self, type_hint_str: str) -> TypeConstant | None:
        try:
            ty = SIM_TYPE_COLLECTIONS["cpp::std"].get(type_hint_str)
        except AngrMissingTypeError:
            return None
        ty = ty.with_arch(self.project.arch)
        lifted = self.type_lifter.lift(ty)
        return None if isinstance(lifted, (BottomType, TopType)) else lifted

    def _collect_rust_type_hints(self, graph):
        self.project.analyses.RustTypeHints(self.function, graph, variable_map=self._variable_map)
        self.vvar_type_hints.update(self.project.kb.type_hints.get_type_hints(self.function.addr))

    def _collect_go_type_hints(self, graph):
        self.vvar_type_hints.update(
            collect_call_result_hints(self.project, graph, self._variable_map, self.type_lifter)
        )
        self.vvar_type_hints.update(collect_closure_context_hints(self.project, self.function, graph, self.type_lifter))

    @staticmethod
    def _finalize_type_constraints(
        var_to_typevars: dict[SimVariable, set[TypeVariable]],
        type_constraints: dict[TypeVariable, set[TypeConstraint]],
        func_typevar: TypeVariable,
    ) -> None:
        """
        Unify the type variables of each global variable, and remove the default integer bounds that conflict with
        other type constraints.
        """
        # unify type variables for global variables
        for var, typevars in var_to_typevars.items():
            if len(typevars) > 1 and isinstance(var, SimMemoryVariable) and not isinstance(var, SimStackVariable):
                sorted_typevars = sorted(typevars, key=lambda x: str(x))  # pylint:disable=unnecessary-lambda
                for tv in sorted_typevars[1:]:
                    type_constraints[func_typevar].add(Equivalence(sorted_typevars[0], tv))

        # remove default constraints with size conflicts
        for func_constraints in type_constraints.values():
            var_to_subtyping: dict[TypeVariable, list[Subtype]] = defaultdict(list)
            for constraint in func_constraints:
                if isinstance(constraint, Subtype) and isinstance(constraint.sub_type, TypeVariable):
                    var_to_subtyping[constraint.sub_type].append(constraint)

            for constraints in var_to_subtyping.values():
                if len(constraints) <= 1:
                    continue
                default_subtyping_constraints = set()
                has_nondefault_subtyping_constraints = False
                for constraint in constraints:
                    if isinstance(constraint.super_type, Int):
                        default_subtyping_constraints.add(constraint)
                    elif isinstance(constraint.super_type, DerivedTypeVariable) and constraint.super_type.labels:
                        has_nondefault_subtyping_constraints = True
                if has_nondefault_subtyping_constraints:
                    func_constraints.difference_update(default_subtyping_constraints)

            # Remove default Int upper bounds that conflict with Float lower bounds or Float equivalences.
            # Collect variables that have Float lower bounds (Float <: tv) or are equivalent to Float (Float == tv).
            float_vars: set[TypeVariable] = set()
            for constraint in func_constraints:
                if isinstance(constraint, Subtype) and isinstance(constraint.sub_type, Float):
                    if isinstance(constraint.super_type, TypeVariable):
                        float_vars.add(constraint.super_type)
                elif isinstance(constraint, Equivalence):
                    if isinstance(constraint.type_a, Float) and isinstance(constraint.type_b, TypeVariable):
                        float_vars.add(constraint.type_b)
                    elif isinstance(constraint.type_b, Float) and isinstance(constraint.type_a, TypeVariable):
                        float_vars.add(constraint.type_a)

            if float_vars:
                # A signed/unsigned integer upper bound only comes from an integer operation (a signed compare, a
                # shift, a sign extension); the default bounds are unqualified. Such a variable reads the bits of any
                # FP value copied into it, so it neither joins the float class through copies nor extends it.
                int_evidence_vars: set[TypeVariable] = {
                    tv
                    for tv, cs in var_to_subtyping.items()
                    if any(isinstance(c.super_type, _QUALIFIED_INT_TYPES) for c in cs)
                }
                # Expand float_vars through equivalence chains
                changed = True
                while changed:
                    changed = False
                    for constraint in func_constraints:
                        if isinstance(constraint, Equivalence):
                            t1 = constraint.type_a if isinstance(constraint.type_a, TypeVariable) else None
                            t2 = constraint.type_b if isinstance(constraint.type_b, TypeVariable) else None
                            if t1 in float_vars and t2 is not None and t2 not in float_vars:
                                float_vars.add(t2)
                                changed = True
                            elif t2 in float_vars and t1 is not None and t1 not in float_vars:
                                float_vars.add(t1)
                                changed = True
                        elif isinstance(constraint, Subtype):
                            # Propagate through subtype chains bidirectionally:
                            # if a value in a subtype chain is float, all connected values are too.
                            sub = constraint.sub_type if isinstance(constraint.sub_type, TypeVariable) else None
                            sup = constraint.super_type if isinstance(constraint.super_type, TypeVariable) else None
                            if sub in int_evidence_vars or sup in int_evidence_vars:
                                continue
                            if sub in float_vars and sup is not None and sup not in float_vars:
                                float_vars.add(sup)
                                changed = True
                            elif sup in float_vars and sub is not None and sub not in float_vars:
                                float_vars.add(sub)
                                changed = True

                # Remove tv <: Int_X for any tv in the float equivalence class
                to_remove = set()
                for tv in float_vars:
                    for constraint in var_to_subtyping.get(tv, []):
                        if isinstance(constraint.super_type, Int):
                            to_remove.add(constraint)
                # A copy between a float variable and an integer-evidenced one is a bit reinterpretation, not a
                # subtyping relation (a value conversion would be a Convert); its edge must not flow float into the
                # integer side.
                if int_evidence_vars:
                    for constraint in func_constraints:
                        if (
                            isinstance(constraint, Subtype)
                            and isinstance(constraint.sub_type, TypeVariable)
                            and isinstance(constraint.super_type, TypeVariable)
                            and (
                                (constraint.sub_type in float_vars and constraint.super_type in int_evidence_vars)
                                or (constraint.super_type in float_vars and constraint.sub_type in int_evidence_vars)
                            )
                        ):
                            to_remove.add(constraint)
                if to_remove:
                    func_constraints.difference_update(to_remove)


class VariableRecoveryStateCore:
    """
    The base abstract state for variable recovery analysis.

    This class handles stack addresses, variable annotations and type constraints.
    Subclasses implement the stack store, the register store and the global store.
    """

    _tops = {}

    def __init__(
        self,
        block_addr: int,
        analysis: VariableRecoveryBase,
        arch: archinfo.Arch,
        func: Function,
        project: Project,
        *,
        tv_manager: TypeVariableManager,
        typevars=None,
        type_constraints=None,
        func_typevar=None,
        stack_offset_typevars=None,
    ):
        self.block_addr = block_addr
        self._analysis = analysis
        self.arch: Arch = arch
        self.function = func
        self.project = project
        self.tv_manager = tv_manager

        self.typevars = TypeVariables() if typevars is None else typevars
        self.type_constraints = defaultdict(set) if type_constraints is None else type_constraints
        self.func_typevar = func_typevar
        self.stack_offset_typevars: dict[int, TypeVariable] = (
            {} if stack_offset_typevars is None else stack_offset_typevars
        )

    #
    # Stores
    #

    def stack_variables_at(
        self, stack_offset: int, size: int, endness: str | None = None
    ) -> list[tuple[int, SimVariable]] | None:
        """
        :return:    The variables and their offsets that are stored in `size` bytes at a stack offset, or None if
                    stored values do not cover all bytes.
        """
        raise NotImplementedError

    def stack_store(self, stack_offset: int, data: claripy.ast.BV | claripy.ast.FP, endness: str | None = None) -> None:
        """
        Store a value with variable annotations at a stack offset.
        """
        raise NotImplementedError

    def stack_pin(self, stack_offset: int, variable: SimVariable, keep_existing: bool) -> None:
        """
        Store a variable at the byte of a stack offset.

        :param keep_existing:   True to keep the value that is already stored at the byte.
        """
        raise NotImplementedError

    def register_load(self, offset: int, size: int, endness: str | None = None) -> MultiValues | None:
        """
        :return:    The values that are stored in a register, or None if the register does not have any.
        """
        raise NotImplementedError

    def register_store(self, offset: int, data: claripy.ast.BV | MultiValues) -> None:
        raise NotImplementedError

    def global_variables_at(
        self, addr: int, size: int, endness: str | None = None
    ) -> list[tuple[int, SimVariable]] | None:
        """
        :return:    The variables and their offsets that are stored in `size` bytes at a global address, or None if
                    stored values do not cover all bytes.
        """
        raise NotImplementedError

    def global_store(self, addr: int, data: claripy.ast.BV | claripy.ast.FP, endness: str | None = None) -> None:
        raise NotImplementedError

    def release_delayed_type_constraints(self, variable: SimVariable) -> None:
        """
        Add the type constraints that were delayed until `variable` is used.
        """

    #
    # Utils
    #

    @staticmethod
    def top(bits) -> claripy.ast.BV:
        if bits in VariableRecoveryStateCore._tops:
            return VariableRecoveryStateCore._tops[bits]
        r = claripy.BVS("top", bits, explicit_name=True)
        VariableRecoveryStateCore._tops[bits] = r
        return r

    @staticmethod
    def is_top(thing) -> bool:
        return bool(isinstance(thing, claripy.ast.BV) and thing.op == "BVS" and thing.args[0] == "top")

    @staticmethod
    def extract_variables(expr: claripy.ast.Base) -> Generator[tuple[int, SimVariable]]:
        for anno in expr.annotations:
            if isinstance(anno, VariableAnnotation):
                yield from anno.addr_and_variables

    @staticmethod
    def annotate_with_variables[T: claripy.ast.Base](
        expr: T, addr_and_variables: Iterable[tuple[int, SimVariable]]
    ) -> T:
        return expr.replace_annotations((VariableAnnotation(list(addr_and_variables)),))

    def stack_address(self, offset: int) -> claripy.ast.BV:
        base = claripy.BVS("stack_base", self.arch.bits, explicit_name=True)
        if offset:
            return base + offset
        return base

    @staticmethod
    def is_stack_address(addr: claripy.ast.Base) -> bool:
        return "stack_base" in addr.variables

    def is_global_variable_address(self, addr: claripy.ast.Bits) -> bool:
        if addr.op == "BVV":
            addr_v = cast(claripy.ast.BV, addr).concrete_value
            # make sure it is within a mapped region
            obj = self.project.loader.find_object_containing(addr_v)
            if obj is not None:
                return True
        return False

    @staticmethod
    def _get_stack_offset(addr: claripy.ast.Bits) -> int | None:
        # recursive function that returns a python int without really trying to handle bitvector arithmetic wrapping
        r = None
        if addr.op == "BVS":
            if addr.args[0] == "stack_base":
                return 0
            return None
        if addr.op == "BVV":
            r = cast(int, addr.concrete_value)
        elif addr.op == "__add__":
            arg_offsets = []
            for arg in cast(list[claripy.ast.BV], addr.args):
                arg_offset = VariableRecoveryStateCore._get_stack_offset(arg)
                if arg_offset is None:
                    return None
                arg_offsets.append(arg_offset)
            r = sum(arg_offsets)
        elif addr.op == "__sub__":
            r1 = VariableRecoveryStateCore._get_stack_offset(cast(claripy.ast.BV, addr.args[0]))
            r2 = VariableRecoveryStateCore._get_stack_offset(cast(claripy.ast.BV, addr.args[1]))
            if r1 is None or r2 is None:
                return None
            r = r1 - r2
        return r

    def get_stack_offset(self, addr: claripy.ast.Bits) -> int | None:
        if "stack_base" in addr.variables:
            val = VariableRecoveryStateCore._get_stack_offset(addr)
            if val is None:
                return None

            # convert it to a signed integer
            while val >= 2 ** (self.arch.bits - 1):
                val -= 2**self.arch.bits
            while val < -(2 ** (self.arch.bits - 1)):
                val += 2**self.arch.bits
            return val

        return None

    def stack_addr_from_offset(self, offset: int) -> int:
        if self.arch.bits == 16:
            # 0x7F00 is the 16-bit stack base angr already uses, in
            # LiveDefinitions.INITIAL_SP_16BIT.
            base = 0x7F00
            mask = 0xFFFF
        elif self.arch.bits == 32:
            base = 0x7FFF_FE00
            mask = 0xFFFF_FFFF
        elif self.arch.bits == 64:
            base = 0x7F_FFFF_FFFE_0000
            mask = 0xFFFF_FFFF_FFFF_FFFF
        else:
            raise AngrRuntimeError(f"Unsupported bits {self.arch.bits}")
        return (offset + base) & mask

    @property
    def func_addr(self):
        return self.function.addr

    @property
    def variable_manager(self):
        return self._analysis.variable_manager

    @property
    def global_variable_manager(self) -> VariableManagerInternal:
        return self._analysis.global_variable_manager

    def add_type_constraint(self, constraint):
        """
        Add a new type constraint.

        :param constraint:
        :return:
        """

        self.type_constraints[self.func_typevar].add(constraint)

    def add_type_constraint_for_function(self, func_typevar, constraint):
        """
        Add a new type constraint for a specified function.

        :param func_typevar:
        :param constraint:
        :return:
        """

        self.type_constraints[func_typevar].add(constraint)


class VariableRecoveryStateBase(VariableRecoveryStateCore):
    """
    The base abstract state for flow-sensitive variable recovery analyses. This state stores values in multi-valued
    memory regions. We copy the regions for each block and merge the regions where paths merge.
    """

    def __init__(
        self,
        block_addr: int,
        analysis: VariableRecoveryBase,
        arch: archinfo.Arch,
        func: Function,
        project: Project,
        *,
        tv_manager: TypeVariableManager,
        stack_region=None,
        register_region=None,
        global_region=None,
        typevars=None,
        type_constraints=None,
        func_typevar=None,
        delayed_type_constraints=None,
        stack_offset_typevars=None,
    ):
        super().__init__(
            block_addr,
            analysis,
            arch,
            func,
            project,
            tv_manager=tv_manager,
            typevars=typevars,
            type_constraints=type_constraints,
            func_typevar=func_typevar,
            stack_offset_typevars=stack_offset_typevars,
        )

        if stack_region is not None:
            self.stack_region: MultiValuedMemory = stack_region
            self.stack_region._phi_maker = self._make_phi_variable
        else:
            self.stack_region: MultiValuedMemory = MultiValuedMemory(
                memory_id="mem",
                top_func=self.top,
                is_top_func=self.is_top,
                phi_maker=self._make_phi_variable,
                skip_missing_values_during_merging=True,
                page_kwargs={"mo_cmp": self._mo_cmp},
            )
        self.stack_region.set_state(self)

        if register_region is not None:
            self.register_region: MultiValuedMemory = register_region
            self.register_region._phi_maker = self._make_phi_variable
        else:
            self.register_region: MultiValuedMemory = MultiValuedMemory(
                memory_id="reg",
                top_func=self.top,
                is_top_func=self.is_top,
                phi_maker=self._make_phi_variable,
                skip_missing_values_during_merging=True,
                page_kwargs={"mo_cmp": self._mo_cmp},
            )
        self.register_region.set_state(self)

        if global_region is not None:
            self.global_region: MultiValuedMemory = global_region
            self.global_region._phi_maker = self._make_phi_variable
        else:
            self.global_region: MultiValuedMemory = MultiValuedMemory(
                memory_id="mem",
                top_func=self.top,
                is_top_func=self.is_top,
                phi_maker=self._make_phi_variable,
                skip_missing_values_during_merging=True,
                page_kwargs={"mo_cmp": self._mo_cmp},
            )
        self.global_region.set_state(self)

        # Used during merging
        self.successor_block_addr: int | None = None
        self.phi_variables: dict[SimVariable, SimVariable] = {}

        self.delayed_type_constraints = (
            DefaultChainMapCOW(default_factory=set, collapse_threshold=25)
            if delayed_type_constraints is None
            else delayed_type_constraints
        )

    def _get_weakref(self):
        return weakref.proxy(self)

    #
    # Stores
    #

    def _variables_in(self, values: MultiValues) -> list[tuple[int, SimVariable]]:
        return [av for vs in values.values() for v in vs for av in self.extract_variables(v)]

    def stack_variables_at(
        self, stack_offset: int, size: int, endness: str | None = None
    ) -> list[tuple[int, SimVariable]] | None:
        try:
            values = self.stack_region.load(self.stack_addr_from_offset(stack_offset), size=size, endness=endness)
        except SimMemoryMissingError:
            return None
        return self._variables_in(values)

    def stack_store(self, stack_offset: int, data: claripy.ast.BV | claripy.ast.FP, endness: str | None = None) -> None:
        self.stack_region.store(self.stack_addr_from_offset(stack_offset), data, endness=endness)

    def stack_pin(self, stack_offset: int, variable: SimVariable, keep_existing: bool) -> None:
        stack_addr = self.stack_addr_from_offset(stack_offset)
        values: MultiValues | None = None
        if keep_existing:
            try:
                values = self.stack_region.load(stack_addr, size=1)
            except SimMemoryMissingError:
                values = None
        if values is None:
            top = self.annotate_with_variables(self.top(self.arch.byte_width), [(0, variable)])
            values = MultiValues(top)
        self.stack_region.store(stack_addr, values)

    def register_load(self, offset: int, size: int, endness: str | None = None) -> MultiValues | None:
        try:
            return self.register_region.load(offset, size=size, endness=endness)
        except SimMemoryMissingError:
            return None

    def register_store(self, offset: int, data: claripy.ast.BV | MultiValues) -> None:
        self.register_region.store(offset, data)

    def global_variables_at(
        self, addr: int, size: int, endness: str | None = None
    ) -> list[tuple[int, SimVariable]] | None:
        try:
            values = self.global_region.load(addr, size=size, endness=endness)
        except SimMemoryMissingError:
            return None
        return self._variables_in(values)

    def global_store(self, addr: int, data: claripy.ast.BV | claripy.ast.FP, endness: str | None = None) -> None:
        self.global_region.store(addr, data, endness=endness)

    def release_delayed_type_constraints(self, variable: SimVariable) -> None:
        if variable in self.delayed_type_constraints:
            for constraint in self.delayed_type_constraints[variable]:
                self.add_type_constraint(constraint)
            self.delayed_type_constraints.pop(variable)

    #
    # Properties
    #

    @property
    def dominance_frontiers(self):
        return self._analysis._dominance_frontiers

    @property
    def variables(self):
        for ro in self.stack_region:
            yield from ro.internal_objects
        for ro in self.register_region:
            yield from ro.internal_objects

    def get_variable_definitions(self, block_addr):
        """
        Get variables that are defined at the specified block.

        :param int block_addr:  Address of the block.
        :return:                A set of variables.
        """

        return self._analysis.get_variable_definitions(block_addr)

    def downsize(self) -> None:
        """
        Remove unnecessary members.

        :return:    None
        """
        self.type_constraints = defaultdict(set)

    @staticmethod
    def downsize_region(region: MultiValuedMemory) -> MultiValuedMemory:
        """
        Get rid of unnecessary references in region so that it won't avoid garbage collection on those referenced
        objects.

        :param region:  A MultiValuedMemory region.
        :return:        None
        """
        region._phi_maker = None
        return region

    #
    # Private methods
    #

    @staticmethod
    def _mo_cmp(mos_self: set[SimMemoryObject], mos_other: set[SimMemoryObject], addr: int, size: int):  # pylint:disable=unused-argument
        # comparing bytes from two sets of memory objects
        # we don't need to resort to byte-level comparison. object-level is good enough.

        return mos_self == mos_other

    def _make_phi_variable(self, values: set[claripy.ast.BV | claripy.ast.FP]) -> claripy.ast.Base | None:
        # we create a new phi variable if:
        # - there are at least two variables
        # - all variables are of the same size
        # - all variables and all values are of the same size
        variables = set()
        bits: int | None = None
        for v in values:
            if bits is None:
                bits = v.size()
            elif bits != v.size():
                # multiple variable sizes are found; give up
                return None
            for _, var in self.extract_variables(v):
                if var.bits != bits:
                    # variable size does not match the value size; give up
                    return None
                variables.add(var)

        if len(variables) <= 1:
            # only one variable is found; we do not need to create a phi variable
            return None

        assert self.successor_block_addr is not None

        # find existing phi variables
        phi_var = self.variable_manager[self.function.addr].make_phi_node(self.successor_block_addr, *variables)
        for var in variables:
            if var is not phi_var:
                self.phi_variables[var] = phi_var

        r = self.top(bits)
        return self.annotate_with_variables(r, [(0, phi_var)])

    def _phi_node_contains(self, phi_variable, variable):
        """
        Checks if `phi_variable` is a phi variable, and if it contains `variable` as a sub-variable.

        :param phi_variable:
        :param variable:
        :return:
        """

        if self.variable_manager[self.function.addr].is_phi_variable(phi_variable):
            return variable in self.variable_manager[self.function.addr].get_phi_subvariables(phi_variable)
        return False
