# pylint:disable=missing-class-docstring,too-many-boolean-expressions
from __future__ import annotations

import enum
import logging
from bisect import bisect_right
from collections import defaultdict, deque
from collections.abc import Callable, Collection, Iterable, Sequence
from contextlib import suppress
from heapq import heapify, heappop, heappush
from typing import TYPE_CHECKING, Any

import networkx
from sortedcontainers import SortedDict

import angr
from angr.utils.constants import MAX_POINTSTO_BITS, MAX_TYPE_NESTING

from ._typehash import type_tag
from .dfa import DFAConstraintSolver, EmptyEpsilonNFAError
from .typeconsts import (
    Array,
    BottomType,
    Enum,
    Fd,
    Float,
    Float32,
    Float64,
    Float80,
    Float128,
    Function,
    Int,
    Int8,
    Int16,
    Int32,
    Int64,
    Int128,
    Int256,
    Int512,
    Pointer,
    Pointer32,
    Pointer64,
    RustEnum,
    SInt8,
    SInt16,
    SInt32,
    SInt64,
    Struct,
    TopType,
    TypeConstant,
    UInt8,
    UInt16,
    UInt32,
    UInt64,
    int_type,
)
from .typevars import (
    Add,
    AddN,
    BaseLabel,
    ConvertTo,
    DerivedTypeVariable,
    Equivalence,
    Existence,
    FuncIn,
    FuncOut,
    HasField,
    IsArray,
    Load,
    Store,
    Sub,
    SubN,
    Subtype,
    TypeConstraint,
    TypeVariable,
    TypeVariableManager,
)
from .variance import Variance

if TYPE_CHECKING:
    import archinfo

    from angr.sim_type import SimType

_l = logging.getLogger(__name__)


Top_ = TopType()
Int_ = Int()
Int512_ = Int512()
Int256_ = Int256()
Int128_ = Int128()
Int64_ = Int64()
Int32_ = Int32()
Int16_ = Int16()
Int8_ = Int8()
Bottom_ = BottomType()
Pointer64_ = Pointer64()
Pointer32_ = Pointer32()
Struct_ = Struct()
Array_ = Array()
Float_ = Float()
Float32_ = Float32()
Float64_ = Float64()
Float80_ = Float80()
Float128_ = Float128()
Enum_ = Enum()
Fd_ = Fd()
SInt8_ = SInt8()
UInt8_ = UInt8()
SInt16_ = SInt16()
UInt16_ = UInt16()
SInt32_ = SInt32()
UInt32_ = UInt32()
SInt64_ = SInt64()
UInt64_ = UInt64()
RustEnum_ = RustEnum()


PRIMITIVE_TYPES = {
    Top_,
    Int_,
    Int8_,
    Int16_,
    Int32_,
    Int64_,
    Int128_,
    Int256_,
    Int512_,
    SInt8_,
    UInt8_,
    SInt16_,
    UInt16_,
    SInt32_,
    UInt32_,
    SInt64_,
    UInt64_,
    Pointer32_,
    Pointer64_,
    Bottom_,
    Struct_,
    Array_,
    Float_,
    Float32_,
    Float64_,
    Float80_,
    Float128_,
    Enum_,
    Fd_,
    RustEnum_,
}


class TypeLattice:
    """
    A lattice of type constants with a lowest-common-ancestor table for caching purposes.

    The lattice graph (`self.g`) should be treated as read-only, otherwise the cached LCA table will be invalidated
    once the lattice graph changes.
    """

    __slots__ = ("_lca_table", "g")

    def __init__(self, g: networkx.DiGraph):
        self.g: networkx.DiGraph = g
        self._lca_table: dict[tuple, Any] | None = None

    def __contains__(self, node) -> bool:
        return node in self.g

    def inverted(self) -> TypeLattice:
        """
        Return a new lattice with every edge reversed, i.e. ordered from the most specific to the most general.
        """

        inverted_g = networkx.DiGraph()
        for src, dst in self.g.edges:
            inverted_g.add_edge(dst, src)
        return TypeLattice(inverted_g)

    def lca(self, node_a, node_b):
        """
        Return the lowest common ancestor of ``node_a`` and ``node_b``, or None if they have none. Initialize the LCA
        table on the first query and memoize it for subsequent queries. This is critical for performance when the
        lattice is relatively small (< 100 nodes) and the number of queries is large.

        Reconsider this implementation when the type lattice is large.
        """

        if self._lca_table is None:
            table: dict[tuple, Any] = {}
            for (a, b), ancestor in networkx.all_pairs_lowest_common_ancestor(self.g):
                # LCA is symmetric; all_pairs_lowest_common_ancestor only yields one direction of each pair
                table[(a, b)] = ancestor
                table[(b, a)] = ancestor
            self._lca_table = table
        return self._lca_table.get((node_a, node_b))


# lattice for 64-bit binaries
BASE_LATTICE_64_g = networkx.DiGraph()
BASE_LATTICE_64_g.add_edge(Top_, Int_)
BASE_LATTICE_64_g.add_edge(Int_, Int512_)
BASE_LATTICE_64_g.add_edge(Int_, Int256_)
BASE_LATTICE_64_g.add_edge(Int_, Int128_)
BASE_LATTICE_64_g.add_edge(Int_, Int64_)
BASE_LATTICE_64_g.add_edge(Int_, Int32_)
BASE_LATTICE_64_g.add_edge(Int_, Int16_)
BASE_LATTICE_64_g.add_edge(Int_, Int8_)
BASE_LATTICE_64_g.add_edge(Int512_, Bottom_)
BASE_LATTICE_64_g.add_edge(Int256_, Bottom_)
BASE_LATTICE_64_g.add_edge(Int128_, Bottom_)
# Int8: signed/unsigned children
BASE_LATTICE_64_g.add_edge(Int8_, SInt8_)
BASE_LATTICE_64_g.add_edge(Int8_, UInt8_)
BASE_LATTICE_64_g.add_edge(SInt8_, Bottom_)
BASE_LATTICE_64_g.add_edge(UInt8_, Bottom_)
# Int16: signed/unsigned children
BASE_LATTICE_64_g.add_edge(Int16_, SInt16_)
BASE_LATTICE_64_g.add_edge(Int16_, UInt16_)
BASE_LATTICE_64_g.add_edge(SInt16_, Bottom_)
BASE_LATTICE_64_g.add_edge(UInt16_, Bottom_)
# Int32: signed/unsigned children + Enum, Fd
BASE_LATTICE_64_g.add_edge(Int32_, SInt32_)
BASE_LATTICE_64_g.add_edge(Int32_, UInt32_)
BASE_LATTICE_64_g.add_edge(SInt32_, Bottom_)
BASE_LATTICE_64_g.add_edge(UInt32_, Bottom_)
BASE_LATTICE_64_g.add_edge(Int32_, Enum_)
BASE_LATTICE_64_g.add_edge(Enum_, Bottom_)
BASE_LATTICE_64_g.add_edge(Int32_, Fd_)
BASE_LATTICE_64_g.add_edge(Fd_, Bottom_)
# Int64: signed/unsigned children + Pointer64
BASE_LATTICE_64_g.add_edge(Int64_, SInt64_)
BASE_LATTICE_64_g.add_edge(Int64_, UInt64_)
BASE_LATTICE_64_g.add_edge(SInt64_, Bottom_)
BASE_LATTICE_64_g.add_edge(UInt64_, Bottom_)
BASE_LATTICE_64_g.add_edge(Int64_, Pointer64_)
BASE_LATTICE_64_g.add_edge(Pointer64_, Bottom_)
BASE_LATTICE_64 = TypeLattice(BASE_LATTICE_64_g)

# lattice for 32-bit binaries
BASE_LATTICE_32_g = networkx.DiGraph()
BASE_LATTICE_32_g.add_edge(Top_, Int_)
BASE_LATTICE_32_g.add_edge(Int_, Int512_)
BASE_LATTICE_32_g.add_edge(Int_, Int256_)
BASE_LATTICE_32_g.add_edge(Int_, Int128_)
BASE_LATTICE_32_g.add_edge(Int_, Int64_)
BASE_LATTICE_32_g.add_edge(Int_, Int32_)
BASE_LATTICE_32_g.add_edge(Int_, Int16_)
BASE_LATTICE_32_g.add_edge(Int_, Int8_)
BASE_LATTICE_32_g.add_edge(Int512_, Bottom_)
BASE_LATTICE_32_g.add_edge(Int256_, Bottom_)
BASE_LATTICE_32_g.add_edge(Int128_, Bottom_)
# Int8: signed/unsigned children
BASE_LATTICE_32_g.add_edge(Int8_, SInt8_)
BASE_LATTICE_32_g.add_edge(Int8_, UInt8_)
BASE_LATTICE_32_g.add_edge(SInt8_, Bottom_)
BASE_LATTICE_32_g.add_edge(UInt8_, Bottom_)
# Int16: signed/unsigned children
BASE_LATTICE_32_g.add_edge(Int16_, SInt16_)
BASE_LATTICE_32_g.add_edge(Int16_, UInt16_)
BASE_LATTICE_32_g.add_edge(SInt16_, Bottom_)
BASE_LATTICE_32_g.add_edge(UInt16_, Bottom_)
# Int32: signed/unsigned children + Pointer32, Enum, Fd
BASE_LATTICE_32_g.add_edge(Int32_, SInt32_)
BASE_LATTICE_32_g.add_edge(Int32_, UInt32_)
BASE_LATTICE_32_g.add_edge(SInt32_, Bottom_)
BASE_LATTICE_32_g.add_edge(UInt32_, Bottom_)
BASE_LATTICE_32_g.add_edge(Int32_, Pointer32_)
BASE_LATTICE_32_g.add_edge(Pointer32_, Bottom_)
BASE_LATTICE_32_g.add_edge(Int32_, Enum_)
BASE_LATTICE_32_g.add_edge(Enum_, Bottom_)
BASE_LATTICE_32_g.add_edge(Int32_, Fd_)
BASE_LATTICE_32_g.add_edge(Fd_, Bottom_)
# Int64: signed/unsigned children
BASE_LATTICE_32_g.add_edge(Int64_, SInt64_)
BASE_LATTICE_32_g.add_edge(Int64_, UInt64_)
BASE_LATTICE_32_g.add_edge(SInt64_, Bottom_)
BASE_LATTICE_32_g.add_edge(UInt64_, Bottom_)
BASE_LATTICE_32 = TypeLattice(BASE_LATTICE_32_g)

BASE_LATTICES = {
    32: BASE_LATTICE_32,
    64: BASE_LATTICE_64,
}


BASE_LATTICES_INVERTED = {bits: lattice.inverted() for bits, lattice in BASE_LATTICES.items()}


#
# Sketch
#


class SketchNodeBase:
    """
    The base class for nodes in a sketch.
    """

    __slots__ = ()


class SketchNode(SketchNodeBase):
    """
    Represents a node in a sketch graph.
    """

    __slots__ = ("_hash", "lower_bound", "typevar", "upper_bound")

    def __init__(self, typevar: TypeVariable | DerivedTypeVariable):
        self.typevar: TypeVariable | DerivedTypeVariable = typevar
        self.upper_bound: TypeConstant = TopType()
        self.lower_bound: TypeConstant = BottomType()
        self._hash = hash((_SKETCH_NODE_TAG, typevar))

    def __repr__(self):
        return f"{self.lower_bound} <: {self.typevar} <: {self.upper_bound}"

    def __eq__(self, other):
        return isinstance(other, SketchNode) and self.typevar == other.typevar

    def __hash__(self):
        return self._hash

    @property
    def size(self) -> int | None:
        """
        Best-effort estimation of the size of the typevar (in bits). Returns None if we cannot determine.
        """

        if isinstance(self.typevar, DerivedTypeVariable):
            last_label = self.typevar.labels[-1]
            if isinstance(last_label, HasField) and last_label.bits != MAX_POINTSTO_BITS:
                return last_label.bits
        if isinstance(self.lower_bound, TypeConstant) and not isinstance(self.lower_bound, (TopType, BottomType)):
            with suppress(NotImplementedError):
                return self.lower_bound.size * 8
        if isinstance(self.upper_bound, TypeConstant) and not isinstance(self.upper_bound, (TopType, BottomType)):
            with suppress(NotImplementedError):
                return self.upper_bound.size * 8
        return None


_SKETCH_NODE_TAG = type_tag(SketchNode)


class RecursiveRefNode(SketchNodeBase):
    """
    Represents a cycle in a sketch graph.

    This is equivalent to sketches.LabelNode in the reference implementation of retypd.
    """

    def __init__(self, target: TypeVariable | DerivedTypeVariable):
        self.target: TypeVariable | DerivedTypeVariable = target

    def __repr__(self):
        return f"Ref({self.target})"

    def __hash__(self):
        return hash((type_tag(RecursiveRefNode), self.target))

    def __eq__(self, other):
        return type(other) is RecursiveRefNode and other.target == self.target


def _is_nonptr_integer(labels: Sequence[BaseLabel], narrow_bits: int) -> bool:
    """
    Determine if the integer type represented by the given labels must be a non-pointer integer type.
    """
    for label in reversed(labels):
        if isinstance(label, ConvertTo):
            if label.to_bits < narrow_bits:
                return True
            continue
        return isinstance(label, HasField) and label.bits < narrow_bits
    return False


def _is_whole_pointee_field(label: BaseLabel) -> bool:
    return isinstance(label, HasField) and label.offset == 0 and label.bits == MAX_POINTSTO_BITS


def _is_pointee_label_prefix(labels: Sequence[BaseLabel]) -> bool:
    """
    Whether labels is a prefix of load.<MAX_POINTSTO_BITS>@0: the only label chain on a pointer constant that
    Sketch.flatten_typevar folds into the pointee.
    """
    if len(labels) > 2:
        return False
    if labels and not isinstance(labels[0], Load):
        return False
    return len(labels) < 2 or _is_whole_pointee_field(labels[1])


def _is_pointee_label_suffix(labels: Sequence[BaseLabel]) -> bool:
    """
    Whether labels is a suffix of load.<MAX_POINTSTO_BITS>@0.
    """
    if len(labels) == 1:
        return _is_whole_pointee_field(labels[0])
    # the empty chain or the whole chain
    return _is_pointee_label_prefix(labels)


_ParentChain = tuple[tuple[SketchNode, BaseLabel], ...]


class Sketch:
    """
    Describes the sketch of a type variable.
    """

    __slots__ = (
        "graph",
        "node_mapping",
        "root",
        "solver",
    )

    def __init__(self, solver: SimpleSolver, root: TypeVariable):
        self.root: SketchNode = SketchNode(root)
        self.graph = networkx.MultiDiGraph()
        self.node_mapping: dict[TypeVariable | DerivedTypeVariable, SketchNodeBase] = {}
        self.solver = solver

        # add the root node
        self.graph.add_node(self.root)
        self.node_mapping[root] = self.root

    def lookup(self, typevar: TypeVariable | DerivedTypeVariable) -> SketchNodeBase | None:
        if typevar in self.node_mapping:
            return self.node_mapping[typevar]
        node: SketchNodeBase | None = None
        if isinstance(typevar, DerivedTypeVariable):
            t = SimpleSolver.to_typevar_or_typeconst(typevar.type_var)
            assert isinstance(t, TypeVariable)
            node = self.node_mapping[t]
            for label in typevar.labels:
                succs = []
                for _, dst, data in self.graph.out_edges(node, data=True):
                    if "label" in data and data["label"] == label and dst not in succs:
                        succs.append(dst)
                if len(succs) > 1:
                    _l.warning(
                        "Multiple successors found for node %s with label %s. Picking the first one.", node, label
                    )
                    succs = succs[:1]
                if not succs:
                    return None
                node = succs[0]
                if isinstance(node, RecursiveRefNode):
                    node = self.lookup(node.target)
        return node

    def add_edge(self, src: SketchNodeBase, dst: SketchNodeBase, label) -> None:
        # ensure the label does not already exist in existing edges
        if self.graph.has_edge(src, dst):
            for data in self.graph.get_edge_data(src, dst).values():
                if "label" in data and data["label"] == label:
                    return
        if isinstance(src, SketchNode) and src.typevar not in self.node_mapping:
            self.node_mapping[src.typevar] = src
        if isinstance(dst, SketchNode) and dst.typevar not in self.node_mapping:
            self.node_mapping[dst.typevar] = dst
        self.graph.add_edge(src, dst, label=label)

    def add_constraint(self, constraint: TypeConstraint) -> None:
        # sub <: super
        if not isinstance(constraint, Subtype):
            return
        subtype, _ = self.flatten_typevar(constraint.sub_type)
        supertype, try_maxsize = self.flatten_typevar(constraint.super_type)

        if (
            try_maxsize
            and isinstance(subtype, TypeVariable)
            and (max_size := self.solver.get_tv_max_stack_size(subtype)) is not None
            and isinstance(supertype, TypeConstant)
            and not isinstance(supertype, BottomType)
        ):
            basetype = supertype
            if not isinstance(basetype, (TopType, BottomType)):
                assert basetype.size is not None
                if (
                    max_size not in {0, None}
                    and basetype.size > 0
                    and max_size // basetype.size > 1
                    and basetype.size <= 8
                ):  # type: ignore
                    supertype = Array(element=basetype, count=max_size // basetype.size)  # type: ignore

        if SimpleSolver._typevar_inside_set(subtype, PRIMITIVE_TYPES) and not SimpleSolver._typevar_inside_set(
            supertype, PRIMITIVE_TYPES
        ):
            assert isinstance(supertype, (TypeVariable, DerivedTypeVariable))
            super_node = self.lookup(supertype)
            assert super_node is None or isinstance(super_node, SketchNode)
            if super_node is not None:
                super_node.lower_bound = self.solver.join(super_node.lower_bound, subtype)
        elif SimpleSolver._typevar_inside_set(supertype, PRIMITIVE_TYPES) and not SimpleSolver._typevar_inside_set(
            subtype, PRIMITIVE_TYPES
        ):
            assert isinstance(subtype, (TypeVariable, DerivedTypeVariable))
            sub_node = self.lookup(subtype)
            assert sub_node is None or isinstance(sub_node, SketchNode)
            # assert sub_node is not None
            if sub_node is not None:
                sub_node.upper_bound = self.solver.meet(sub_node.upper_bound, supertype)

    @staticmethod
    def flatten_typevar(
        derived_typevar: TypeVariable | TypeConstant | DerivedTypeVariable,
    ) -> tuple[DerivedTypeVariable | TypeVariable | TypeConstant, bool]:
        # pylint:disable=too-many-boolean-expressions
        if (
            isinstance(derived_typevar, DerivedTypeVariable)
            and isinstance(derived_typevar.type_var, Pointer)
            and (
                SimpleSolver._typevar_inside_set(derived_typevar.type_var.basetype, PRIMITIVE_TYPES)
                # a pointer already solved as pointing to an array of a primitive (char buf[N])
                or (
                    isinstance(derived_typevar.type_var.basetype, Array)
                    and SimpleSolver._typevar_inside_set(derived_typevar.type_var.basetype.element, PRIMITIVE_TYPES)
                )
            )
            and len(derived_typevar.labels) == 2
            and _is_pointee_label_prefix(derived_typevar.labels)
        ):
            bt = derived_typevar.type_var.basetype
            assert bt is not None
            if bt != Bottom_:
                # can't flatten to BOT!
                return bt, True
        return derived_typevar, False


#
# Constraint graph
#


class ConstraintGraphTag(enum.Enum):
    def __init__(self, n):
        self._hash = hash(("ConstraintGraphTag", n))

    def __hash__(self):
        return self._hash

    LEFT = 0
    RIGHT = 1
    UNKNOWN = 2


class FORGOTTEN(enum.Enum):
    def __init__(self, n):
        self._hash = hash(("FORGOTTEN", n))

    def __hash__(self):
        return self._hash

    PRE_FORGOTTEN = 0
    POST_FORGOTTEN = 1


class ConstraintGraphNode:
    __slots__ = ("_hash", "_repr", "forgotten", "tag", "typevar", "variance")

    def __init__(
        self,
        typevar: TypeVariable | DerivedTypeVariable | TypeConstant,
        variance: Variance,
        tag: ConstraintGraphTag,
        forgotten: FORGOTTEN,
    ):
        self.typevar = typevar
        self.variance = variance
        self.tag = tag
        self.forgotten = forgotten
        self._hash = hash(("ConstraintGraphNode", typevar, variance, tag, forgotten))
        self._repr: str | None = None

    def __repr__(self):
        # the automaton keys its states by (hash, repr); every edge repr's both endpoints
        if self._repr is None:
            self._repr = self._compute_repr()
        return self._repr

    def _compute_repr(self):
        variance_str = "CO" if self.variance == Variance.COVARIANT else "CONTRA"
        if self.tag == ConstraintGraphTag.LEFT:
            tag_str = "L"
        elif self.tag == ConstraintGraphTag.RIGHT:
            tag_str = "R"
        else:
            tag_str = "U"
        forgotten_str = "PRE" if self.forgotten == FORGOTTEN.PRE_FORGOTTEN else "POST"
        s = f"{self.typevar}#{variance_str}.{tag_str}.{forgotten_str}"
        if ":" in s:
            return '"' + s + '"'
        return s

    def __eq__(self, other):
        if not isinstance(other, ConstraintGraphNode):
            return False
        return (
            self.typevar == other.typevar
            and self.variance == other.variance
            and self.tag == other.tag
            and self.forgotten == other.forgotten
        )

    def __hash__(self):
        return self._hash

    def forget_last_label(self) -> tuple[ConstraintGraphNode, BaseLabel] | None:
        if isinstance(self.typevar, DerivedTypeVariable) and self.typevar.labels:
            last_label = self.typevar.labels[-1]
            if len(self.typevar.labels) == 1:
                prefix = self.typevar.type_var
            else:
                prefix = DerivedTypeVariable(self.typevar.type_var, None, labels=self.typevar.labels[:-1])
            variance = Variance.COVARIANT if self.variance == last_label.variance else Variance.CONTRAVARIANT
            if not isinstance(prefix, (TypeVariable, DerivedTypeVariable)):
                # we may see incorrectly generated type constraints that attempt to load from an int:
                #   int64.load
                # we don't want to entertain such constraints
                return None
            return (
                ConstraintGraphNode(prefix, variance, self.tag, FORGOTTEN.PRE_FORGOTTEN),
                self.typevar.labels[-1],
            )
        return None

    def recall(self, label: BaseLabel) -> ConstraintGraphNode:
        return self.recall_many((label,))

    def recall_many(self, new_labels: Sequence[BaseLabel]) -> ConstraintGraphNode:
        """
        Recall all labels at once. Recalling them one by one builds (and hashes) a DerivedTypeVariable per label,
        which is quadratic in the length of the label chain.
        """
        if not new_labels:
            return self
        if isinstance(self.typevar, DerivedTypeVariable):
            labels = (*self.typevar.labels, *new_labels)
            typevar = self.typevar.type_var
        elif isinstance(self.typevar, (TypeVariable, TypeConstant)):
            labels = tuple(new_labels)
            typevar = self.typevar
        else:
            raise TypeError(f"Unsupported type {type(self.typevar)}")
        variance = self.variance
        for label in new_labels:
            variance = Variance.COVARIANT if variance == label.variance else Variance.CONTRAVARIANT
        var = DerivedTypeVariable(typevar, None, labels=labels)
        return ConstraintGraphNode(var, variance, self.tag, FORGOTTEN.PRE_FORGOTTEN)

    def inverse(self) -> ConstraintGraphNode:
        if self.tag == ConstraintGraphTag.LEFT:
            tag = ConstraintGraphTag.RIGHT
        elif self.tag == ConstraintGraphTag.RIGHT:
            tag = ConstraintGraphTag.LEFT
        else:
            tag = ConstraintGraphTag.UNKNOWN

        variance = Variance.CONTRAVARIANT if self.variance == Variance.COVARIANT else Variance.COVARIANT

        return ConstraintGraphNode(self.typevar, variance, tag, self.forgotten)

    def inverse_wo_tag(self) -> ConstraintGraphNode:
        """
        Invert the variance only.
        """
        variance = Variance.CONTRAVARIANT if self.variance == Variance.COVARIANT else Variance.COVARIANT

        return ConstraintGraphNode(self.typevar, variance, self.tag, self.forgotten)


def map_offsets_to_bases(candidate_bases: SortedDict) -> SortedDict:
    """
    Map each candidate field offset to the offset of the lowest field that covers it.

    ``candidate_bases`` maps a field offset to the set of sizes that this field is accessed with; a field at offset
    ``o`` covers the bytes in ``[o, o + max(sizes))``. Fields may overlap, in which case the lowest one wins.

    We only ever need the bases of offsets that are candidate bases themselves, so the covered ranges are compared
    directly instead of being expanded byte by byte -- a single field can be hundreds of megabytes wide.
    """
    offset_to_base = SortedDict()
    # offsets that cover the farthest, in ascending order; their reaches are strictly increasing, so the first entry
    # reaching beyond an offset is also the lowest one covering it
    farthest_offsets: list[int] = []
    farthest_reaches: list[int] = []

    for offset, sizes in candidate_bases.items():
        idx = bisect_right(farthest_reaches, offset)
        offset_to_base[offset] = farthest_offsets[idx] if idx < len(farthest_offsets) else offset

        reach = offset + max(sizes)
        if not farthest_reaches or reach > farthest_reaches[-1]:
            farthest_offsets.append(offset)
            farthest_reaches.append(reach)

    return offset_to_base


#
# The solver
#


def _is_float_bound(constraint: TypeConstraint) -> bool:
    return isinstance(constraint, Subtype) and (
        isinstance(constraint.sub_type, Float) or isinstance(constraint.super_type, Float)
    )


class _QuotientUnifier:
    """
    Unification of type variables for SimpleSolver.compute_quotient_graph (MakeEquiv in Algorithm E.1 of the retypd
    paper, following the retypd reference implementation).

    Classes are kept in a union-find structure instead of being recovered by scanning a node -> representative dict on
    every merge, which was quadratic in the number of nodes. The order of recursive unifications, the representatives,
    and therefore the resulting classes are the same as with the dict-scanning implementation: element sets are still
    built in node order before iterating over their edges, but only when the two classes have matching edge labels.
    """

    __slots__ = (
        "_labels",
        "_loads",
        "_members",
        "_nodes",
        "_nonkey_root",
        "_out",
        "_parent",
        "_plain",
        "_pos",
        "_rep",
        "_stores",
    )

    def __init__(self, graph: networkx.DiGraph):
        self._nodes = list(graph)
        self._pos = {node: i for i, node in enumerate(self._nodes)}
        # out-edges per node as (destination index, destination, label), in adjacency order
        self._out = {
            node: [(self._pos[dst], dst, data.get("label")) for dst, data in graph.succ[node].items()]
            for node in self._nodes
        }
        self._parent = list(range(len(self._nodes)))
        # per root: sorted node indices, representative, number of non-derived type variables, and edge label counts
        self._members = [[i] for i in range(len(self._nodes))]
        self._rep: list = list(self._nodes)
        self._plain = [int(not isinstance(node, (DerivedTypeVariable, TypeConstant))) for node in self._nodes]
        self._labels: list[dict] = []
        self._loads: list[int] = []
        self._stores: list[int] = []
        for node in self._nodes:
            labels = {}
            loads = stores = 0
            for _, _, label in self._out[node]:
                if label is not None:
                    labels[label] = labels.get(label, 0) + 1
                    if isinstance(label, Load):
                        loads += 1
                    elif isinstance(label, Store):
                        stores += 1
            self._labels.append(labels)
            self._loads.append(loads)
            self._stores.append(stores)
        # representatives that are not graph nodes, keyed by identity
        self._nonkey_root: dict[int, int] = {}

    def _find(self, i: int) -> int:
        parent = self._parent
        root = i
        while parent[root] != root:
            root = parent[root]
        while parent[i] != root:
            parent[i], i = root, parent[i]
        return root

    def _resolve(self, obj) -> tuple[Any, int | None]:
        """
        Return the class representative of obj (obj itself if it is not a node) and the class root, if any.
        """
        idx = self._pos.get(obj)
        if idx is not None:
            root = self._find(idx)
            return self._rep[root], root
        return obj, self._nonkey_root.get(id(obj))

    def _elems(self, root: int | None) -> set:
        if root is None:
            return set()
        nodes = self._nodes
        return {nodes[i] for i in self._members[root]}

    def _labels_match(self, r0: int, r1: int) -> bool:
        """
        Whether any labeled out-edge of class r0 matches (same label, or load vs. store) an out-edge of class r1.
        """
        if self._loads[r0] and self._stores[r1]:
            return True
        l0, l1 = self._labels[r0], self._labels[r1]
        if len(l0) > len(l1):
            l0, l1 = l1, l0
        return any(label in l1 for label in l0)

    def _set_rep(self, root: int, rep) -> None:
        old = self._rep[root]
        if old is not rep:
            if old not in self._pos:
                self._nonkey_root.pop(id(old), None)
            if rep not in self._pos:
                self._nonkey_root[id(rep)] = root
            self._rep[root] = rep

    def _union(self, r0: int, r1: int) -> int:
        if len(self._members[r0]) < len(self._members[r1]):
            r0, r1 = r1, r0
        self._parent[r1] = r0
        self._members[r0] = sorted(self._members[r0] + self._members[r1])
        self._members[r1] = []
        self._plain[r0] += self._plain[r1]
        labels0 = self._labels[r0]
        for label, count in self._labels[r1].items():
            labels0[label] = labels0.get(label, 0) + count
        self._labels[r1] = {}
        self._loads[r0] += self._loads[r1]
        self._stores[r0] += self._stores[r1]
        rep1 = self._rep[r1]
        if rep1 not in self._pos:
            self._nonkey_root.pop(id(rep1), None)
        return r0

    def unify(self, cls0, cls1) -> None:
        # first convert cls0 and cls1 to their equivalence classes
        cls0, r0 = self._resolve(cls0)
        cls1, r1 = self._resolve(cls1)
        if cls0 == cls1:
            return

        # MakeEquiv
        # pick a representative type variable and prioritize non-derived type variables
        if not isinstance(cls0, (DerivedTypeVariable, TypeConstant)):
            rep_cls = cls0
        elif not isinstance(cls1, (DerivedTypeVariable, TypeConstant)):
            rep_cls = cls1
        else:
            plain = (self._plain[r0] if r0 is not None else 0) + (self._plain[r1] if r1 is not None else 0)
            candidates = (
                sorted(
                    (
                        elem
                        for elem in self._elems(r0) | self._elems(r1)
                        if not isinstance(elem, (DerivedTypeVariable, TypeConstant))
                    ),
                    key=repr,
                )
                if plain
                else []
            )
            rep_cls = candidates[0] if candidates else cls0

        need_edges = r0 is not None and r1 is not None and self._labels_match(r0, r1)
        cls0_elems, cls1_elems = set(), set()
        if need_edges:
            cls0_elems = self._elems(r0)
            cls1_elems = self._elems(r1)

        root = r0 if r1 is None else r1 if r0 is None else self._union(r0, r1)
        if root is not None:
            self._set_rep(root, rep_cls)

        if not need_edges:
            return

        # the logic below refers to the retypd reference implementation. it is different from Algorithm E.1
        out = self._out
        find = self._find
        edges1 = []
        by_label: dict = defaultdict(list)
        stores: list[int] = []
        for node in cls1_elems:
            for edge in out[node]:
                label1 = edge[2]
                by_label[label1].append(len(edges1))
                if isinstance(label1, Store):
                    stores.append(len(edges1))
                edges1.append(edge)
        for node in cls0_elems:
            for i0, dst0, label0 in out[node]:
                if label0 is None:
                    continue
                matches = by_label.get(label0, [])
                if isinstance(label0, Load) and stores:
                    matches = sorted(matches + stores)
                for idx in matches:
                    i1, dst1, _ = edges1[idx]
                    # skip no-op unifications of nodes that are already in the same class
                    if find(i0) != find(i1):
                        self.unify(dst0, dst1)

    def equivalence_classes(self) -> dict:
        return {node: self._rep[self._find(i)] for i, node in enumerate(self._nodes)}


class SimpleSolver:
    """
    SimpleSolver is, by its name, a simple solver. Most of this solver is based on the (complex) simplification logic
    that the retypd paper describes and the retypd re-implementation (https://github.com/GrammaTech/retypd) implements.
    Additionally, we add some improvements to allow type propagation of known struct names, among a few other
    improvements.
    """

    # rounds of offset mirroring in shape inference; each round can only add fields reached through a further offset
    OFFSET_MIRROR_ROUNDS = 4
    # most sketch nodes unrolled for one type variable before its sketch is built as a DAG instead (see infer_shapes)
    SKETCH_UNROLL_LIMIT = 10_000

    def __init__(
        self,
        bits: int,
        constraints,
        typevars: dict[TypeVariable, set[TypeVariable]],
        constraint_set_degradation_threshold: int = 150,
        stackvar_max_sizes: dict[TypeVariable, int] | None = None,
        tv_manager: TypeVariableManager | None = None,
        global_object_sizes: dict[TypeVariable, int] | None = None,
        variable_sizes: dict[TypeVariable, set[int]] | None = None,
    ):
        """
        :param global_object_sizes: Bytes of the global objects to which the type variables are related.
        :param variable_sizes:      Bytes of the variables each type variable stands for.
        """
        if bits not in (32, 64):
            raise ValueError(f"Pointer size {bits} is not supported. Expect 32 or 64.")

        self.bits = bits
        self._constraints: dict[TypeVariable, set[TypeConstraint]] = constraints
        self._typevars: dict[TypeVariable, set[TypeVariable]] = typevars
        self.tv_manager = tv_manager if tv_manager is not None else TypeVariableManager(0x1337)
        self.stackvar_max_sizes = stackvar_max_sizes if stackvar_max_sizes is not None else {}
        self.global_object_sizes = global_object_sizes if global_object_sizes is not None else {}
        self.variable_sizes = variable_sizes if variable_sizes is not None else {}
        self._constraint_set_degradation_threshold = constraint_set_degradation_threshold
        self._base_lattice = BASE_LATTICES[bits]
        self._base_lattice_inverted = BASE_LATTICES_INVERTED[bits]

        # statistics
        self.processed_constraints_count: int = 0
        self.simplified_constraints_count: int = 0
        self.eqclass_constraints_count: list[int] = []

        #
        # Solving state
        #
        self._equivalence: dict[TypeVariable | TypeConstant, TypeVariable | TypeConstant] = {}
        self._aliases: dict[TypeVariable | TypeConstant, list[tuple[int, TypeVariable | TypeConstant]]] | None = None
        for func_tv in list(self._constraints):
            if self._constraints[func_tv]:
                self.processed_constraints_count += len(self._constraints[func_tv])
                self.preprocess(func_tv)
                self.simplified_constraints_count += len(self._constraints[func_tv])

        self._repr_tv_to_tvs = defaultdict(set)
        for tv, repr_tv in self._equivalence.items():
            self._repr_tv_to_tvs[repr_tv].add(tv)

        self.solution = {}
        for tv, sol in self._equivalence.items():
            if isinstance(tv, TypeVariable) and isinstance(sol, TypeConstant):
                self.solution[tv] = sol

        self._solution_cache = {}
        self._mirrored_node_groups_cache: dict[Sketch, list[list[tuple[SketchNode, _ParentChain]]]] = {}
        self.solve()
        for func_tv in list(self._constraints):
            self._convert_arrays(self._constraints[func_tv])

        for tv, tv_eq in self._equivalence.items():
            if tv not in self.solution and tv_eq in self.solution:
                self.solution[tv] = self.solution[tv_eq]
        # The sketches refer to this solver.
        self._mirrored_node_groups_cache.clear()

    def _member_solution(self, reptv: TypeVariable, solution: TypeConstant, tv) -> TypeConstant | None:
        """
        The solution of `tv`, a member of the shape class whose representative `reptv` was solved to `solution`, or
        None for no solution. A stack object can be typed as an array that fills its stack slot. A member that has no
        stack slot size of its own holds one value of the object, so it takes the element when the element is as wide
        as that value. A member that is a variable of another width (a register or a parameter) keeps the class
        solution, because the element does not describe it either. A member with no variable of its own (the return
        value) is as wide as the object; when the element is not, it gets no solution rather than an array. An element
        with no width of its own (the join of element types of different widths) counts as another width.
        """
        if (
            isinstance(solution, Array)
            and (elem := solution.element) is not None
            and type(tv) is TypeVariable
            and self.get_tv_max_stack_size(reptv) is not None
            and self.get_tv_max_stack_size(tv) is None
        ):
            own = self.variable_sizes.get(tv)
            widths = own or self.variable_sizes.get(reptv)
            if not widths:
                return elem
            try:
                elem_size = elem.size
            except NotImplementedError:
                elem_size = None
            if elem_size in widths:
                return elem
            return solution if own else None
        return solution

    def get_tv_max_stack_size(self, tv: TypeVariable) -> int | None:
        """
        Get the potential maximum stack variable size of a given type variable, if any. Also considers other type
        variables that are equivalent to the given type variable.
        """

        if tv in self.stackvar_max_sizes:
            return self.stackvar_max_sizes[tv]
        if tv in self._repr_tv_to_tvs:
            for eq_tv in self._repr_tv_to_tvs[tv]:
                if eq_tv in self.stackvar_max_sizes:
                    return self.stackvar_max_sizes[eq_tv]
        return None

    def preprocess(self, func_tv: TypeVariable):
        self._constraints[func_tv], opaque_sums = self._replace_nonptr_narrow_offsets(self._constraints[func_tv])
        ptr_tvs = self._ptr_tvs_from_constraints(self._constraints[func_tv])
        self._constraints[func_tv] |= self._eq_constraints_from_scalar_offsets(self._constraints[func_tv], ptr_tvs)
        self._constraints[func_tv] = self._remove_alignment_int_ptr_subtyping_constraints(
            self._constraints[func_tv], ptr_tvs
        )
        self._constraints[func_tv] |= self._eq_constraints_from_add(func_tv, ptr_tvs)
        self._constraints[func_tv] |= self._eq_constraints_from_sub(func_tv, ptr_tvs)
        # Re-compute ptr_tvs after Add/Sub propagation discovers new pointer TVs,
        # then re-run removal to eliminate spurious constraints on newly-identified
        # pointers (e.g. ptr_tv <: float64 from FP address computations).
        ptr_tvs = self._ptr_tvs_from_constraints(self._constraints[func_tv])
        self._constraints[func_tv] = self._remove_alignment_int_ptr_subtyping_constraints(
            self._constraints[func_tv], ptr_tvs
        )
        self._constraints[func_tv] |= self._discover_equivalence(self._constraints[func_tv])
        new_constraints, replacements = self._handle_equivalence(self._constraints[func_tv])
        self._aliases = None
        self._equivalence |= replacements
        for tv, opaque in opaque_sums.items():
            self._equivalence[tv] = replacements.get(opaque, opaque)
        self._constraints[func_tv] = new_constraints
        self._constraints[func_tv] = self._filter_constraints(self._constraints[func_tv])

    def _replace_nonptr_narrow_offsets(
        self, constraints: set[TypeConstraint]
    ) -> tuple[set[TypeConstraint], dict[TypeVariable, TypeVariable]]:
        """
        Replace each x.+N with a fresh type variable if x cannot be a pointer. This prevents the solver from treating
        `x` as a pointer later.

        :return: The rewritten constraints, and a dict that maps each rewritten type variable to its replacement.
        """
        ptr_bits = min(32, self.bits)
        fresh_tvs: dict[tuple, TypeVariable] = {}
        rewritten: dict[TypeVariable, TypeVariable] = {}

        def rewrite(t):
            if not isinstance(t, DerivedTypeVariable):
                return t
            labels = t.labels
            for i in range(1, len(labels)):
                if isinstance(labels[i], (AddN, SubN)) and _is_nonptr_integer(labels[:i], ptr_bits):
                    key = (t.type_var, tuple(labels[: i + 1]))
                    sum_tv = fresh_tvs.get(key)
                    if sum_tv is None:
                        sum_tv = fresh_tvs[key] = TypeVariable()
                    rest = labels[i + 1 :]
                    r = rewrite(DerivedTypeVariable(sum_tv, None, labels=list(rest))) if rest else sum_tv
                    rewritten[t] = r
                    return r
            return t

        new_constraints: set[TypeConstraint] = set()
        for c in constraints:
            if isinstance(c, Subtype):
                c = Subtype(rewrite(c.sub_type), rewrite(c.super_type))
            elif isinstance(c, Equivalence):
                c = Equivalence(rewrite(c.type_a), rewrite(c.type_b))
            elif isinstance(c, (Add, Sub)):
                c = type(c)(rewrite(c.type_0), rewrite(c.type_1), rewrite(c.type_r))
            new_constraints.add(c)
        return new_constraints, rewritten

    def solve(self):
        """
        Steps:

        For each type variable,
        - Infer the shape in its sketch
        - Build the constraint graph
        - Collect all constraints
        - Apply constraints to derive the lower and upper bounds
        - Determine a solution for type variables with constraints
        - Rewrite the constraint graph by replacing determined type variables with their solutions
        - Solve repeatedly until all interesting type variables have solutions

        By repeatedly solving until exhausting interesting type variables, we ensure the S-Trans rule is applied.
        """

        prem_typevars = set(self._constraints) | next(iter(self._typevars.values()))
        typevars = set()
        # a variable's derived type variable whose base was replaced (p.load@0 with p -> q) lives on in the
        # constraints as q.load@0; solve that term and copy its solution back
        rebased: dict[DerivedTypeVariable, DerivedTypeVariable] = {}
        for tv in prem_typevars:
            if tv not in self._equivalence:
                if isinstance(tv, DerivedTypeVariable) and tv.type_var in self._equivalence:
                    base = self._equivalence[tv.type_var]
                    if isinstance(base, TypeVariable) and not isinstance(base, DerivedTypeVariable):
                        rebased[tv] = DerivedTypeVariable(base, None, labels=tv.labels)
                        typevars.add(rebased[tv])
                        continue
                typevars.add(tv)
            else:
                repl = self._equivalence[tv]
                if isinstance(repl, TypeVariable):
                    typevars.add(repl)

        constraints = set()

        for tv in typevars:
            if tv in self._constraints:
                constraints |= self._constraints[tv]

        # a variable that is the entire pointee of a pointer (x <: p.load@0 over the whole object) is typed by what
        # the pointer's other fields say about it; solve the pointer so that its layout reaches the variable
        for c in constraints:
            if (
                isinstance(c, Subtype)
                and c.sub_type in typevars
                and isinstance(c.super_type, DerivedTypeVariable)
                and isinstance(c.super_type.type_var, TypeVariable)
                and not isinstance(c.super_type.type_var, DerivedTypeVariable)
                and len(c.super_type.labels) == 2
                and isinstance(c.super_type.labels[0], Load)
                and isinstance(c.super_type.labels[1], HasField)
                and c.super_type.labels[1].bits == MAX_POINTSTO_BITS
                and c.super_type.labels[1].offset == 0
            ):
                typevars.add(c.super_type.type_var)

        equiv_classes, prelim_sketches, constraints = self.infer_shapes(typevars, constraints)

        # only create sketches for the type variables representing their equivalence classes
        tv_to_reptvs = {}
        for tv_or_dtv, reptv in equiv_classes.items():
            if not isinstance(tv_or_dtv, DerivedTypeVariable) and tv_or_dtv is not reptv:
                tv_to_reptvs[tv_or_dtv] = reptv
        # rewrite constraints to only use representative type variables
        constraints = self._rewrite_constraints_with_replacements(constraints, tv_to_reptvs)
        # update sketches
        sketches = {tv_to_reptvs.get(tv, tv): sketch for tv, sketch in prelim_sketches.items()}
        # rewrite typevars as well...
        typevars = {tv_to_reptvs.get(tv, tv) for tv in typevars}

        # collect typevars used in the constraint set
        constrained_typevars = set()
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                for t in (constraint.sub_type, constraint.super_type):
                    if isinstance(t, DerivedTypeVariable):
                        if t.type_var in typevars:
                            constrained_typevars.add(t.type_var)
                    elif isinstance(t, TypeVariable) and t in typevars:
                        constrained_typevars.add(t)

        constraintset2tvs = defaultdict(set)
        # build a mapping from type variable to constraints for faster lookups during constraint subset generation
        tv_to_constraints = self._index_subtype_constraints(constraints) if constrained_typevars else {}
        tvs_seen = set()
        for idx, tv in enumerate(sorted(constrained_typevars, key=lambda x: x.idx)):
            _l.debug("Collecting constraints for type variable %r (%d/%d)", tv, idx + 1, len(constrained_typevars))
            if tv in tvs_seen:
                continue
            # build a sub constraint set for the type variable
            constraint_subset, related_tvs = self._generate_constraint_subset(
                constraints, {tv}, tv_to_constraints=tv_to_constraints
            )
            # drop all type vars outside constrained_typevars
            related_tvs = related_tvs.intersection(constrained_typevars)
            tvs_seen |= related_tvs
            frozen_constraint_subset = frozenset(constraint_subset)
            constraintset2tvs[frozen_constraint_subset] = related_tvs
        del tv_to_constraints

        for idx, (constraint_subset, tvs) in enumerate(constraintset2tvs.items()):
            _l.debug(
                "Solving %d constraints for %d type variables %r (%d/%d)",
                len(constraint_subset),
                len(tvs),
                tvs,
                idx + 1,
                len(constraintset2tvs),
            )
            self.eqclass_constraints_count.append(len(constraint_subset))

            constraint_subset = self._drop_missized_constraints(tvs, constraint_subset)

            if len(constraint_subset) > self._constraint_set_degradation_threshold:
                _l.debug(
                    "Constraint subset contains %d constraints, which is over the limit of %d. Enter degradation.",
                    len(constraint_subset),
                    self._constraint_set_degradation_threshold,
                )
                constraint_subset = self._degrade_constraint_set(constraint_subset)
                _l.debug("Degraded constraint subset to %d constraints.", len(constraint_subset))

            while constraint_subset:
                _l.debug("Working with %d constraints.", len(constraint_subset))

                # remove constraints that are a <: b where a only appears once; in this case, the solution to a is
                # entirely determined by the solution of b (which is the upper bound of a)
                filtered_constraint_subset, ub_subtypes = self._filter_leaf_typevars(constraint_subset, tvs)
                _l.debug(
                    "Filtered %d leaf typevars; %d constraints remain.",
                    len(ub_subtypes),
                    len(filtered_constraint_subset),
                )

                primitive_constraints = (
                    self._constant_bounds_as_primitive_constraints(filtered_constraint_subset, next(iter(tvs)))
                    if len(tvs) == 1
                    else None
                )
                if primitive_constraints is None:
                    base_constraint_graph = self._generate_constraint_graph(
                        filtered_constraint_subset, tvs | PRIMITIVE_TYPES
                    )
                    primitive_constraints = self._generate_primitive_constraints(tvs, base_constraint_graph)
                    if len(tvs) > 1:
                        primitive_constraints |= self._generate_transitive_subtype_constraints(
                            tvs, filtered_constraint_subset, primitive_constraints
                        )
                tvs_with_primitive_constraints = set()
                for primitive_constraint in sorted(primitive_constraints, key=repr):
                    tv = self._typevar_from_primitive_constraint(primitive_constraint)
                    tvs_with_primitive_constraints.add(tv)
                    assert tv is not None, f"Cannot find type variable in primitive constraint {primitive_constraint}"
                    sketches[tv].add_constraint(primitive_constraint)
                for tv in tvs_with_primitive_constraints:
                    self._share_mirrored_bounds(sketches[tv])
                solutions = {}
                self.determine(
                    sketches, sorted(tvs_with_primitive_constraints, key=lambda x: x.idx), equiv_classes, solutions
                )
                _l.debug("Determined solutions for %d type variable(s).", len(tvs_with_primitive_constraints))

                leaf_solutions = 0
                for tv_, ub_tv in ub_subtypes.items():
                    if ub_tv in solutions:
                        solutions[tv_] = solutions[ub_tv]
                        leaf_solutions += 1
                    elif isinstance(ub_tv, TypeConstant):
                        solutions[tv_] = ub_tv
                        leaf_solutions += 1
                _l.debug("Determined solutions for %d leaf type variable(s).", leaf_solutions)

                if not solutions:
                    break
                self.solution |= solutions

                tvs = {tv for tv in tvs if tv not in solutions}
                if not tvs:
                    break
                # rewrite existing constraints
                new_constraint_subset = set()
                for constraint in constraint_subset:
                    rewritten = self._rewrite_constraint(constraint, solutions)
                    new_constraint_subset.add(rewritten)
                constraint_subset = self._filter_constraints(new_constraint_subset)

        # set the solution for missing type vars to TOP
        pending = sorted(set(sketches).difference(set(self.solution)), key=repr)
        for tv in pending:
            self._share_mirrored_bounds(sketches[tv])
        self.determine(sketches, pending, equiv_classes, self.solution)

        # set solutions for non-representative type variables
        for tv, reptv in equiv_classes.items():
            if reptv in self.solution and tv not in self.solution:
                sol = self._member_solution(reptv, self.solution[reptv], tv)
                if sol is not None:
                    self.solution[tv] = sol
        for tv, rebuilt in rebased.items():
            if rebuilt in self.solution:
                self.solution[tv] = self.solution[rebuilt]

    def infer_shapes(
        self, typevars: set[TypeVariable], constraints: set[TypeConstraint]
    ) -> tuple[dict, dict[TypeVariable, Sketch]]:
        """
        Computing sketches from constraint sets. Implements Algorithm E.1 in the retypd paper.
        """

        all_mirrored: set[TypeConstraint] = set()
        for _ in range(self.OFFSET_MIRROR_ROUNDS):
            equivalence_classes, quotient_graph = self.compute_quotient_graph(constraints, typevars)
            mirrored = self._offset_mirror_constraints(quotient_graph) - constraints
            if not mirrored:
                break
            all_mirrored |= mirrored
            constraints = constraints | mirrored
        var_classes = {equivalence_classes.get(tv, tv) for tv in typevars}
        pointees = self._offset_pointee_constraints(quotient_graph, var_classes) - constraints
        if pointees:
            all_mirrored |= pointees
            constraints = constraints | pointees
            equivalence_classes, quotient_graph = self.compute_quotient_graph(constraints, typevars)

        sketches: dict[TypeVariable, Sketch] = {}
        for tv in typevars:
            rep_tv = equivalence_classes.get(tv, tv)
            if rep_tv not in sketches:
                sketches[rep_tv] = Sketch(self, rep_tv)

        sorted_out_edges = {}
        scc_ids: dict | None = None
        for tv, sketch in sketches.items():
            sketch_node = sketch.lookup(tv)
            graph_node = equivalence_classes.get(tv, None)
            # assert graph_node is not None
            if graph_node is None or sketch_node is None or graph_node not in quotient_graph:
                continue
            assert isinstance(graph_node, TypeVariable)
            assert isinstance(sketch_node, SketchNode)
            if scc_ids is None:
                scc_ids = {
                    node: i
                    for i, scc in enumerate(networkx.strongly_connected_components(quotient_graph))
                    for node in scc
                }
            if (
                self._unrolled_sketch_size(quotient_graph, graph_node, scc_ids, sorted_out_edges)
                > self.SKETCH_UNROLL_LIMIT
            ):
                # one sketch node per simple path is exponential in the quotient graph (a struct whose fields point
                # into its own later fields gives 8e8 paths from 36 classes); share one node per class instead
                self._build_shared_sketch(quotient_graph, sketch, graph_node, sketch_node, sorted_out_edges)
            else:
                visited = {graph_node: sketch_node}
                self._get_all_paths(quotient_graph, sketch, graph_node, visited, sorted_out_edges)
        # mirrored and pointee fields only shape the sketches. As two-way subtyping between field type variables they put
        # large cycles into the constraint graph, and enumerating its paths for primitive constraints becomes exponential
        # (#7729); _share_mirrored_bounds equates the bounds of the mirrored sketch nodes instead.
        return equivalence_classes, sketches, constraints - all_mirrored

    def _mirrored_node_groups(self, sketch: Sketch) -> list[list[SketchNode]]:
        """
        Group the sketch nodes that offset mirroring equates: for x -+n-> y, y.access.@k is x.access.@(k + n), and so
        are their descendants under the same labels.
        """
        graph = sketch.graph

        def resolve(node: SketchNodeBase) -> SketchNode | None:
            if isinstance(node, RecursiveRefNode):
                node = sketch.lookup(node.target)
            return node if isinstance(node, SketchNode) else None

        children_cache: dict[SketchNode, dict] = {}

        def children(node: SketchNode) -> dict:
            kids = children_cache.get(node)
            if kids is None:
                kids = children_cache[node] = {}
                for dst, keyed in graph.succ[node].items():
                    for data in keyed.values():
                        kids.setdefault(data.get("label"), dst)
            return kids

        def child(node: SketchNode, label) -> SketchNode | None:
            dst = children(node).get(label)
            return resolve(dst) if dst is not None else None

        pending: list[tuple[SketchNode, SketchNode]] = []
        for x in graph.nodes:
            if not isinstance(x, SketchNode):
                continue
            for label, y in children(x).items():
                if isinstance(label, AddN):
                    n = label.n
                elif isinstance(label, SubN):
                    n = -label.n
                else:
                    continue
                y = resolve(y)
                if n == 0 or y is None or y is x:
                    continue
                for access, y_access in children(y).items():
                    if not isinstance(access, (Load, Store)):
                        continue
                    y_access = resolve(y_access)
                    x_access = child(x, access)
                    if y_access is None or x_access is None:
                        continue
                    for field, end in children(y_access).items():
                        if not isinstance(field, HasField) or field.offset + n < 0:
                            continue
                        end = resolve(end)
                        mirrored = child(x_access, HasField(field.bits, field.offset + n, elem_count=field.elem_count))
                        if end is not None and mirrored is not None and end is not mirrored:
                            pending.append((mirrored, end))

        # each node object occurs once in the sketch graph, so nodes are compared by identity
        parent: dict[SketchNode, SketchNode] = {}

        def find(node: SketchNode) -> SketchNode:
            root = parent.setdefault(node, node)
            while parent[root] is not root:
                root = parent[root]
            while parent[node] is not root:
                parent[node], node = root, parent[node]
            return root

        while pending:
            a, b = pending.pop()
            root_a, root_b = find(a), find(b)
            if root_a is root_b:
                # the fields of a and b were paired when their groups were merged
                continue
            parent[root_a] = root_b
            # equal type variables have equal fields
            for label, a_child in children(a).items():
                a_child = resolve(a_child)
                b_child = child(b, label)
                if a_child is not None and b_child is not None and a_child is not b_child:
                    pending.append((a_child, b_child))

        groups: dict[SketchNode, list[SketchNode]] = defaultdict(list)
        for node in parent:
            groups[find(node)].append(node)
        return [group for group in groups.values() if len(group) > 1]

    def _share_mirrored_bounds(self, sketch: Sketch) -> None:
        """
        Give the sketch nodes that offset mirroring equates the same bounds, as two-way subtyping between them would,
        including what composite bounds of their ancestors (a solved struct pointer bounding x, for x.load.@k) say.
        """
        groups = self._mirrored_node_groups_cache.get(sketch)
        if groups is None:
            node_groups = self._mirrored_node_groups(sketch)
            chains = self._covariant_parent_chains(sketch, [node for group in node_groups for node in group])
            groups = self._mirrored_node_groups_cache[sketch] = [
                [(node, chains[node]) for node in group] for group in node_groups
            ]
        for group in groups:
            lower_bounds, upper_bounds = [], []
            for node, chain in group:
                if not isinstance(node.lower_bound, BottomType):
                    lower_bounds.append(node.lower_bound)
                if not isinstance(node.upper_bound, TopType):
                    upper_bounds.append(node.upper_bound)
                labels: list[BaseLabel] = []
                for ancestor, label in chain:
                    labels.append(label)
                    lower_composite = isinstance(ancestor.lower_bound, (Pointer, Struct))
                    upper_composite = isinstance(ancestor.upper_bound, (Pointer, Struct))
                    if not lower_composite and not upper_composite:
                        continue
                    suffix = labels[::-1]
                    if lower_composite and (t := self._type_at(ancestor.lower_bound, suffix)) is not None:
                        lower_bounds.append(t)
                    if upper_composite and (t := self._type_at(ancestor.upper_bound, suffix)) is not None:
                        upper_bounds.append(t)
            if not lower_bounds and not upper_bounds:
                continue
            lower, upper = BottomType(), TopType()
            for t in lower_bounds:
                lower = self.join(lower, t)
            for t in upper_bounds:
                upper = self.meet(upper, t)
            for node, _ in group:
                node.lower_bound = lower
                node.upper_bound = upper

    @staticmethod
    def _covariant_parent_chains(sketch: Sketch, nodes: Iterable[SketchNode]) -> dict[SketchNode, _ParentChain]:
        """
        For each node, its ancestors (nearest first) that reach it through load and field labels only, each with the
        label of the edge to the next node down.
        """
        pred = sketch.graph.pred
        chains: dict[SketchNode, _ParentChain] = {}

        def parent_link(node: SketchNode) -> tuple[SketchNode, BaseLabel] | None:
            parents = pred[node]
            if len(parents) != 1:
                return None
            ((parent, keyed),) = parents.items()
            if len(keyed) != 1:
                return None
            (data,) = keyed.values()
            label = data.get("label")
            if not isinstance(label, (Load, HasField)) or not isinstance(parent, SketchNode):
                return None
            return parent, label

        for node in nodes:
            path: list[tuple[SketchNode, tuple[SketchNode, BaseLabel] | None]] = []
            curr = node
            tail: _ParentChain = ()
            while True:
                if curr in chains:
                    tail = chains[curr]
                    break
                link = parent_link(curr)
                path.append((curr, link))
                if link is None:
                    break
                curr = link[0]
            for n, link in reversed(path):
                tail = () if link is None else (link, *tail)
                chains[n] = tail
        return chains

    @staticmethod
    def _type_at(tc: TypeConstant, labels: Sequence[BaseLabel]) -> TypeConstant | None:
        """
        The part of a composite type constant that a chain of load and field labels reaches, or None.
        """
        t: TypeConstant | None = tc
        for label in labels:
            if isinstance(label, Load) and isinstance(t, Pointer):
                t = t.basetype
            elif isinstance(label, HasField) and isinstance(t, Struct):
                t = t.fields.get(label.offset)
            else:
                return None
            if t is None:
                return None
        return t

    @staticmethod
    def _offset_mirror_constraints(quotient_graph: networkx.MultiDiGraph) -> set[TypeConstraint]:
        """
        q = p.+N points into p's pointee at offset N, so a field of q at k is the field of p at k + N. Mirror the field
        accesses of every offset class onto its base as two-way subtyping between the field type variables, so that a
        struct gets the fields accessed through its interior pointers. The other direction (every interior pointer
        getting all of the base's fields) is not taken: a class reached under several offsets would feed them back at
        each offset, growing quadratically.
        """
        fields_of = SimpleSolver._quotient_fields(quotient_graph)

        def dtv(cls, access, field):
            if isinstance(cls, TypeConstant):
                return None
            return DerivedTypeVariable(cls, None, labels=[access, field])

        new_constraints: set[TypeConstraint] = set()
        for src, dst, data in quotient_graph.edges(data=True):
            label = data["label"]
            if isinstance(label, AddN):
                n = label.n
            elif isinstance(label, SubN):
                n = -label.n
            else:
                continue
            if n == 0 or src == dst:
                continue
            src_fields = set(fields_of(src))
            # fields of dst (= src.+n) at k are fields of src at k + n
            for access, field, end in fields_of(dst):
                if field.offset + n < 0:
                    continue
                mirrored_field = HasField(field.bits, field.offset + n, elem_count=field.elem_count)
                if (access, mirrored_field, end) in src_fields:
                    # the quotient graph has this field already; restating it under another representative of src's
                    # class only kept the mirroring rounds from converging
                    continue
                mirrored = dtv(src, access, mirrored_field)
                if mirrored is not None and not isinstance(end, TypeConstant):
                    new_constraints.add(Subtype(mirrored, end))
                    new_constraints.add(Subtype(end, mirrored))
        return new_constraints

    @staticmethod
    def _offset_pointee_constraints(
        quotient_graph: networkx.MultiDiGraph, var_classes: set[TypeVariable]
    ) -> set[TypeConstraint]:
        """
        A program variable q = p.+N without accesses of its own points into p's pointee at N. Bind p's fields from N up
        to the next offset another interior pointer of p lands on (the sub-object q points at) to q at (field offset -
        N), so that q is typed as a pointer; if that range has no field, bind the nearest field after N. A class reached
        under several offsets is an element pointer into an array, and gets only the first field it points at. A class
        reached from several bases is left alone: binding it to fields of both would unify the two bases' fields
        through it.
        """
        fields = SimpleSolver._quotient_fields(quotient_graph)
        offsets_into: dict = defaultdict(set)
        for src, dst, data in quotient_graph.edges(data=True):
            label = data["label"]
            if isinstance(label, AddN):
                n = label.n
            elif isinstance(label, SubN):
                n = -label.n
            else:
                continue
            if n != 0 and src != dst:
                offsets_into[dst].add((src, n))
        offsets_from: dict = defaultdict(set)
        for dst, edges in offsets_into.items():
            for src, n in edges:
                offsets_from[src].add(n)
        new_constraints: set[TypeConstraint] = set()
        for dst, edges in offsets_into.items():
            if dst not in var_classes or fields(dst):
                continue
            # a whole-object access (MAX_POINTSTO_BITS at 0) does not indicate what the pointer points at
            typed_fields = {
                src: [(access, field, end) for access, field, end in fields(src) if field.bits != MAX_POINTSTO_BITS]
                for src, _ in edges
                if not isinstance(src, TypeConstant)
            }
            srcs = {src for src, flds in typed_fields.items() if flds}
            if len(srcs) != 1:
                continue
            src = next(iter(srcs))
            src_fields = typed_fields[src]
            offsets = sorted(n for s_, n in edges if s_ == src)
            if len(offsets) == 1:
                n = offsets[0]
                bound = [(access, field, end) for access, field, end in src_fields if field.offset >= n]
                # find the next pointer after n if any, and only bind fields before the next pointer.
                limit = min((m for m in offsets_from[src] if m > n), default=None)
                if limit is not None:
                    in_range = [(access, field, end) for access, field, end in bound if field.offset < limit]
                    if in_range:
                        bound = in_range
                    else:
                        nearest = min((field.offset for _, field, _ in bound), default=None)
                        bound = [(access, field, end) for access, field, end in bound if field.offset == nearest]
            else:
                # the element the pointer lands on: the field closest after the nearest of the offsets
                nearest = min(
                    ((field.offset - n, n) for n in offsets for _, field, _ in src_fields if field.offset >= n),
                    default=None,
                )
                if nearest is None:
                    continue
                distance, n = nearest
                bound = [(access, field, end) for access, field, end in src_fields if field.offset == n + distance]
            for access, field, end in bound:
                if isinstance(end, TypeConstant):
                    continue
                mirrored = DerivedTypeVariable(
                    dst, None, labels=[access, HasField(field.bits, field.offset - n, elem_count=field.elem_count)]
                )
                new_constraints.add(Subtype(mirrored, end))
                new_constraints.add(Subtype(end, mirrored))
        return new_constraints

    @staticmethod
    def _quotient_fields(quotient_graph: networkx.MultiDiGraph):
        """
        Return a memoized lookup: class -> list of (access label, field label, field class) over the paths
        class -load/store-> mid -HasField-> field class.
        """
        field_paths: dict = {}

        def fields_of(cls):
            if cls in field_paths:
                return field_paths[cls]
            paths = []
            for _, mid, data in quotient_graph.out_edges(cls, data=True):
                access = data["label"]
                if not isinstance(access, (Load, Store)):
                    continue
                for _, end, data2 in quotient_graph.out_edges(mid, data=True):
                    field = data2["label"]
                    if isinstance(field, HasField):
                        paths.append((access, field, end))
            field_paths[cls] = paths
            return paths

        return fields_of

    def compute_quotient_graph(self, constraints: set[TypeConstraint], extra_typevars: set[TypeVariable] | None = None):
        """
        Compute the quotient graph (the constraint graph modulo ~ in Algorithm E.1 in the retypd paper) with respect to
        a given set of type constraints. extra_typevars are the program variables' type variables: an offset term
        (p.+N) holding a variable belongs in the graph even when no constraint mentions it.
        """

        g = networkx.DiGraph()
        # collect all derived type variables
        typevars = self._typevars_from_constraints(constraints)
        if extra_typevars:
            typevars |= {tv for tv in extra_typevars if isinstance(tv, DerivedTypeVariable)}
        g.add_nodes_from(typevars)
        # add paths for each derived type variable into the graph
        for tv in typevars:
            last_node = tv
            prefix = tv
            while isinstance(prefix, DerivedTypeVariable) and prefix.labels:
                assert isinstance(last_node, DerivedTypeVariable)
                prefix = prefix.longest_prefix()
                if prefix is None:
                    continue
                g.add_edge(prefix, last_node, label=last_node.labels[-1])
                last_node = prefix

        # compute the constraint graph modulo ~
        unifier = _QuotientUnifier(g)

        load = Load()
        store = Store()
        for node in g.nodes:
            lbl_to_node = {}
            for succ in g.successors(node):
                lbl_to_node[succ.labels[-1]] = succ
                if load in lbl_to_node and store in lbl_to_node:
                    unifier.unify(lbl_to_node[load], lbl_to_node[store])

        for constraint in constraints:
            if isinstance(constraint, Subtype):
                if self._typevar_inside_set(constraint.super_type, PRIMITIVE_TYPES) or self._typevar_inside_set(
                    constraint.sub_type, PRIMITIVE_TYPES
                ):
                    continue
                if (
                    isinstance(constraint.sub_type, TypeVariable)
                    and isinstance(constraint.super_type, TypeVariable)
                    and self._should_skip_unification(constraint.sub_type, constraint.super_type)
                ):
                    continue
                unifier.unify(constraint.super_type, constraint.sub_type)

        equivalence_classes = unifier.equivalence_classes()

        out_graph = networkx.MultiDiGraph()  # there can be multiple edges between two nodes, each edge is associated
        # with a different label
        edge_labels: dict[tuple, set] = defaultdict(set)
        for src, dst, data in g.edges(data=True):
            src_cls = equivalence_classes.get(src, src)
            dst_cls = equivalence_classes.get(dst, dst)
            label = None if not data else data["label"]
            labels = edge_labels[(src_cls, dst_cls)]
            if label is not None and label in labels:
                # do not add the same edge twice
                continue
            labels.add(label)
            out_graph.add_edge(src_cls, dst_cls, label=label)

        return equivalence_classes, out_graph

    def _generate_primitive_constraints(
        self,
        non_primitive_endpoints: set[TypeVariable | DerivedTypeVariable],
        constraint_graph,
    ) -> set[TypeConstraint]:
        endpoints: set[TypeConstant | TypeVariable | DerivedTypeVariable] = set(non_primitive_endpoints)
        # a primitive with labels is useless to Sketch.add_constraint unless flatten_typevar folds it into a pointee;
        # enumerating such constraints is exponential when the constraint graph has large cycles (issue #7729)
        constraints_0 = self._solve_constraints_between(
            constraint_graph, endpoints, PRIMITIVE_TYPES, rhs_labels_ok=_is_pointee_label_suffix
        )
        constraints_1 = self._solve_constraints_between(
            constraint_graph, PRIMITIVE_TYPES, endpoints, lhs_labels_ok=_is_pointee_label_prefix
        )
        return constraints_0 | constraints_1

    @staticmethod
    def _constant_bounds_as_primitive_constraints(
        constraints: set[TypeConstraint], tv: TypeVariable
    ) -> set[TypeConstraint] | None:
        """
        Get all constraints where a type variable is _only_ bounded by a primitive type constant (a <: type_constant or
        type_constant <: a).
        """
        primitive_constraints: set[TypeConstraint] = set()
        for constraint in constraints:
            if not isinstance(constraint, Subtype):
                return None
            if constraint.sub_type == tv:
                bound = constraint.super_type
            elif constraint.super_type == tv:
                bound = constraint.sub_type
            else:
                # constraint does not involve the type variable; abort
                return None
            if not isinstance(bound, TypeConstant):
                return None
            if SimpleSolver._typevar_inside_set(bound, PRIMITIVE_TYPES):
                primitive_constraints.add(constraint)
        return primitive_constraints

    @staticmethod
    def _generate_transitive_subtype_constraints(
        typevars: set[TypeVariable | DerivedTypeVariable],
        constraints: set[TypeConstraint],
        primitive_constraints: set[TypeConstraint],
    ) -> set[TypeConstraint]:
        """
        Handling multiple type variables at once means we may miss some subtyping relationships between a type variable
        and a primitive type (e.g., tv_1 <: tv_2 and tv_2 <: int, we may not see tv_1 <: int). This method attempts to
        recover some of these missing constraints.
        """

        tv_supertype = defaultdict(set)
        for constraint in primitive_constraints:
            if isinstance(constraint, Subtype) and SimpleSolver._typevar_inside_set(
                constraint.super_type, PRIMITIVE_TYPES
            ):
                tv_supertype[constraint.sub_type].add(constraint.super_type)

        additional_constraints = set()
        for constraint in constraints:
            if (
                isinstance(constraint, Subtype)
                and isinstance(constraint.sub_type, TypeVariable)
                and (
                    (isinstance(constraint.sub_type, DerivedTypeVariable) and constraint.sub_type.type_var in typevars)
                    or (not isinstance(constraint.sub_type, DerivedTypeVariable) and constraint.sub_type in typevars)
                )
                and constraint.super_type in tv_supertype
            ):
                for supertype in tv_supertype[constraint.super_type]:
                    additional_constraints.add(Subtype(constraint.sub_type, supertype))

        return additional_constraints

    @staticmethod
    def _typevars_from_constraints(constraints: set[TypeConstraint]) -> set[TypeVariable | DerivedTypeVariable]:
        """
        Collect derived type variables from a set of constraints.
        """

        typevars: set[TypeVariable | DerivedTypeVariable] = set()
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                if isinstance(constraint.sub_type, TypeVariable) and not (
                    isinstance(constraint.sub_type, DerivedTypeVariable)
                    and isinstance(constraint.sub_type.type_var, TypeConstant)
                ):
                    typevars.add(constraint.sub_type)
                if isinstance(constraint.super_type, TypeVariable) and not (
                    isinstance(constraint.super_type, DerivedTypeVariable)
                    and isinstance(constraint.super_type.type_var, TypeConstant)
                ):
                    typevars.add(constraint.super_type)
            # TODO: Other types of constraints?
        return typevars

    @staticmethod
    def _typevar_from_primitive_constraint(constraint: TypeConstraint) -> TypeVariable | None:
        if isinstance(constraint, Subtype):
            if (
                isinstance(constraint.sub_type, DerivedTypeVariable)
                and type(constraint.sub_type.type_var) is TypeVariable
            ):
                return constraint.sub_type.type_var
            if type(constraint.sub_type) is TypeVariable:
                return constraint.sub_type
            if (
                isinstance(constraint.super_type, DerivedTypeVariable)
                and type(constraint.super_type.type_var) is TypeVariable
            ):
                return constraint.super_type.type_var
            if type(constraint.super_type) is TypeVariable:
                return constraint.super_type
        return None

    @staticmethod
    def _sorted_out_edges(graph: networkx.DiGraph, node, sorted_out_edges: dict) -> list:
        out_edges = sorted_out_edges.get(node)
        if out_edges is None:
            # the graph does not change; sort each node's out-edges only once
            out_edges = sorted_out_edges[node] = sorted(graph.out_edges(node, data=True), key=lambda x: str(x[1]))
        return out_edges

    def _sketch_child(self, curr_node: SketchNode, label: BaseLabel) -> SketchNode:
        if isinstance(curr_node.typevar, DerivedTypeVariable):
            base_typevar = curr_node.typevar.type_var
            labels = curr_node.typevar.labels
        elif isinstance(curr_node.typevar, TypeVariable):
            base_typevar = curr_node.typevar
            labels = ()
        else:
            raise TypeError("Unexpected")
        labels += (label,)
        succ_derived_typevar = self.tv_manager.new_dtv_with_merged_labels(
            base_typevar,
            labels=labels,
        )
        assert not isinstance(succ_derived_typevar, TypeConstant)
        return SketchNode(succ_derived_typevar)

    def _get_all_paths(
        self,
        graph: networkx.DiGraph[TypeVariable | DerivedTypeVariable],
        sketch: Sketch,
        node: TypeVariable,
        visited: dict[TypeVariable | DerivedTypeVariable, SketchNode],
        sorted_out_edges: dict | None = None,
    ):
        """
        Unroll the sketch as a tree with one node per simple path from the root.
        """
        if node not in graph:
            return
        if sorted_out_edges is None:
            sorted_out_edges = {}
        out_edges = self._sorted_out_edges(graph, node, sorted_out_edges)
        curr_node = visited[node]
        for _, succ, data in out_edges:
            label = data["label"]
            if succ not in visited:
                succ_node = self._sketch_child(curr_node, label)
                sketch.add_edge(curr_node, succ_node, label)
                visited[succ] = succ_node
                self._get_all_paths(graph, sketch, succ, visited, sorted_out_edges)
                del visited[succ]
            else:
                # a cycle exists
                ref_node = RecursiveRefNode(visited[succ].typevar)
                sketch.add_edge(curr_node, ref_node, label)

    def _unrolled_sketch_size(
        self,
        graph: networkx.DiGraph[TypeVariable | DerivedTypeVariable],
        root: TypeVariable,
        scc_ids: dict,
        sorted_out_edges: dict,
    ) -> int:
        """
        The number of sketch nodes _get_all_paths would create from root, or SKETCH_UNROLL_LIMIT + 1 if it is larger.
        A path can only return to nodes of the strongly connected component it is in, so the subtree below a node
        depends only on the node and the members of its component on the path, which is what is memoized.
        """
        return self._unrolled_subtree_size(graph, root, frozenset((root,)), scc_ids, sorted_out_edges, {})

    def _unrolled_subtree_size(
        self,
        graph: networkx.DiGraph[TypeVariable | DerivedTypeVariable],
        node: TypeVariable | DerivedTypeVariable,
        on_path: frozenset,
        scc_ids: dict,
        sorted_out_edges: dict,
        memo: dict[tuple, int],
    ) -> int:
        key = node, on_path
        if key in memo:
            return memo[key]
        limit = self.SKETCH_UNROLL_LIMIT
        total = 0
        for _, succ, _ in self._sorted_out_edges(graph, node, sorted_out_edges):
            if succ in on_path:
                continue
            succ_path = on_path | {succ} if scc_ids[succ] == scc_ids[node] else frozenset((succ,))
            total += 1 + self._unrolled_subtree_size(graph, succ, succ_path, scc_ids, sorted_out_edges, memo)
            if total > limit:
                total = limit + 1
                break
        memo[key] = total
        return total

    def _build_shared_sketch(
        self,
        graph: networkx.DiGraph[TypeVariable | DerivedTypeVariable],
        sketch: Sketch,
        root: TypeVariable,
        root_node: SketchNode,
        sorted_out_edges: dict,
    ) -> None:
        """
        Build the sketch as a DAG with one node per class reachable from the root, in the same depth-first order as
        _get_all_paths. Edges that close a cycle on the DFS stack become RecursiveRefNodes, and edges to a finished
        class point to its existing node, so the sketch unfolds into the same regular tree within acyclic regions.
        """
        nodes: dict[TypeVariable | DerivedTypeVariable, SketchNode] = {root: root_node}
        on_stack = {root}
        stack = [(root, iter(self._sorted_out_edges(graph, root, sorted_out_edges)))]
        while stack:
            node, edges = stack[-1]
            edge = next(edges, None)
            if edge is None:
                stack.pop()
                on_stack.discard(node)
                continue
            _, succ, data = edge
            label = data["label"]
            curr_node = nodes[node]
            if succ in on_stack:
                sketch.add_edge(curr_node, RecursiveRefNode(nodes[succ].typevar), label)
            elif succ in nodes:
                sketch.add_edge(curr_node, nodes[succ], label)
            else:
                succ_node = nodes[succ] = self._sketch_child(curr_node, label)
                sketch.add_edge(curr_node, succ_node, label)
                on_stack.add(succ)
                stack.append((succ, iter(self._sorted_out_edges(graph, succ, sorted_out_edges))))

    @staticmethod
    def _get_base_and_indirection_level(
        t: TypeVariable | DerivedTypeVariable,
    ) -> tuple[TypeVariable, int]:
        """
        Get the base type variable and indirection level.

        Indirection level is the number of Load/Store operations in the labels.
        AddN/SubN (pointer arithmetic) does NOT increase indirection level.

        Examples:
            tv                      -> (tv, 0)
            tv.+1                   -> (tv, 0)   # pointer arithmetic, same level
            tv.store                -> (tv, 1)   # through pointer
            tv.store.<32 bits>@0    -> (tv, 1)   # field access at level 1
            tv.load.store.field     -> (tv, 2)   # two dereferences
        """
        if isinstance(t, DerivedTypeVariable):
            base = t.type_var
            level = sum(1 for lbl in t.labels if isinstance(lbl, (Load, Store)))
            return base, level  # pyright: ignore[reportReturnType]
        return t, 0

    @staticmethod
    def _should_skip_unification(
        sub_type: TypeVariable | DerivedTypeVariable,
        super_type: TypeVariable | DerivedTypeVariable,
    ) -> bool:
        """
        Check if unification should be skipped for a constraint sub_type <: super_type.

        Returns True to skip unification, False to proceed with unification.

        We skip unification in two cases:

        1. Same base, different indirection levels:
            tv <: tv.store.field         -> skip (preserve self-referential)

        2. Different bases, TypeVariable unified with Store-derived (no Load):
            tvA <: tvB.store.field       -> skip if tvB has Store but no Load
            This prevents false struct creation when assigning between global variables.
            e.g., `*(&c) = b` should not make `c` a struct pointer.

        Do not skip (returns False):
            tv1 <: tv2                   -> different bases, no Store
            tv.store.f1 <: tv.store.f2   -> same base, same level
            tv.store.field <: tv         -> derived <: base (self-referential struct)
            tvA <: tvB.load.store.field  -> has Load (pointer dereference)
        """
        base_sub, level_sub = SimpleSolver._get_base_and_indirection_level(sub_type)
        base_super, level_super = SimpleSolver._get_base_and_indirection_level(super_type)

        # Case 1: Same base, different levels
        if base_sub == base_super and level_sub != level_super:
            return level_sub < level_super

        # Case 2: Different bases
        if (
            base_sub != base_super
            and isinstance(sub_type, TypeVariable)
            and isinstance(super_type, DerivedTypeVariable)
        ):
            has_store = any(isinstance(lbl, Store) for lbl in super_type.labels)
            has_load = any(isinstance(lbl, Load) for lbl in super_type.labels)
            if has_store and not has_load:
                return True

        return False

    @staticmethod
    def _ptr_tvs_through_offsets(constraints: set[TypeConstraint]) -> set[TypeVariable]:
        """
        Type variables dereferenced after pointer arithmetic (p.+8.load, p.-1.store): p is a pointer.
        """
        ptr_tvs = set()
        for constraint in constraints:
            if not isinstance(constraint, Subtype):
                continue
            for t in (constraint.sub_type, constraint.super_type):
                if not isinstance(t, DerivedTypeVariable) or not isinstance(t.first_label(), (AddN, SubN)):
                    continue
                for lbl in t.labels:
                    if isinstance(lbl, (Store, Load)):
                        ptr_tvs.add(t.type_var)
                        break
                    if not isinstance(lbl, (AddN, SubN)):
                        break
        return ptr_tvs

    @staticmethod
    def _eq_constraints_from_scalar_offsets(
        constraints: set[TypeConstraint], ptr_tvs: set[TypeVariable]
    ) -> set[TypeConstraint]:
        """
        x and x.+N have the same type when x is an integer. A pointer and a pointer plus an offset do not: the offset
        may point into the middle of the pointee; shape inference mirrors the field accesses across the offset instead.
        """
        ptr_tvs = ptr_tvs | SimpleSolver._ptr_tvs_through_offsets(constraints)
        new_constraints = set()
        for c in constraints:
            if isinstance(c, Subtype):
                types = (c.sub_type, c.super_type)
            elif isinstance(c, Equivalence):
                types = (c.type_a, c.type_b)
            else:
                continue
            for t in types:
                if (
                    isinstance(t, DerivedTypeVariable)
                    and isinstance(t.one_label(), (AddN, SubN))
                    and t.type_var not in ptr_tvs
                ):
                    new_constraints.add(Equivalence(t.type_var, t))
        return new_constraints

    @staticmethod
    def _ptr_tvs_from_constraints(constraints: set[TypeConstraint]) -> set[TypeVariable]:
        """
        Find TypeVariables that must be pointers (because they are dereferenced).

        :param constraints:     Type constraints.
        :return:                A set of TypeVariables that must be pointers.
        """

        ptr_tvs = set()
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                for t in (constraint.sub_type, constraint.super_type):
                    if isinstance(t, DerivedTypeVariable) and isinstance(t.first_label(), (Store, Load)):
                        ptr_tvs.add(t.type_var)

        # Propagate pointer status through Equivalence constraints.
        # When tv_X is a known pointer and Equivalence(tv_X, tv_Y) exists,
        # tv_Y is also a pointer.  Also handle AddN/SubN labels.
        changed = True
        while changed:
            changed = False
            for constraint in constraints:
                if isinstance(constraint, Equivalence):
                    t0, t1 = constraint.type_a, constraint.type_b
                    # Plain equivalence between base TVs (not DTVs): share pointer status
                    if (
                        isinstance(t0, TypeVariable)
                        and not isinstance(t0, DerivedTypeVariable)
                        and isinstance(t1, TypeVariable)
                        and not isinstance(t1, DerivedTypeVariable)
                    ):
                        if t0 in ptr_tvs and t1 not in ptr_tvs:
                            ptr_tvs.add(t1)
                            changed = True
                        elif t1 in ptr_tvs and t0 not in ptr_tvs:
                            ptr_tvs.add(t0)
                            changed = True
                    # AddN/SubN: base is also a pointer
                    if (
                        isinstance(t1, DerivedTypeVariable)
                        and isinstance(t1.one_label(), (AddN, SubN))
                        and t0 in ptr_tvs
                        and t1.type_var not in ptr_tvs
                    ):
                        ptr_tvs.add(t1.type_var)
                        changed = True
                    if (
                        isinstance(t0, DerivedTypeVariable)
                        and isinstance(t0.one_label(), (AddN, SubN))
                        and t1 in ptr_tvs
                        and t0.type_var not in ptr_tvs
                    ):
                        ptr_tvs.add(t0.type_var)
                        changed = True

        return ptr_tvs

    @staticmethod
    def _remove_alignment_int_ptr_subtyping_constraints(
        constraints: set[TypeConstraint], ptr_tvs: set[TypeVariable]
    ) -> set[TypeConstraint]:
        """
        Eliminate incorrect subtyping constraints between int and pointer type variables. Such constraints are usually
        the result of pointer alignment.

        For example:

        ; msvcr120.dll, memmove, 0x18003C5FA
        void* a1;
        char* v21 = (char *)a1 + 32;
        ((char*)(&v21))[last_byte] = (uint8_t)v21 & 0xF0;

        Rules:
        - tv_int <: tv_ptr  ==>  remove
        """

        if not ptr_tvs:
            return constraints

        # Collect ptr_tvs that also have Store constraints.  When a pointer tv has
        # stores (i.e. the pointed-to value is written), integer and float data may
        # coexist (bit-pattern reinterpretation).  In that case we still want to
        # strip Float alignment constraints.  But when a pointer tv has only Load
        # constraints (read-only access, e.g. a ``float *`` parameter), or when every
        # store writes a Float-bounded value of its width, Float constraints describe
        # the genuine pointee type and should be kept.
        ptr_tvs_with_stores: set[TypeVariable | TypeConstant] = set()
        # pointers with a store whose value lacks a Float lower bound of the store's width
        ptr_tvs_with_nonfloat_stores: set[TypeVariable | TypeConstant] = set()
        float_lbs: dict[TypeVariable, set[int | None]] = defaultdict(set)
        for constraint in constraints:
            if (
                isinstance(constraint, Subtype)
                and isinstance(constraint.sub_type, Float)
                and isinstance(constraint.super_type, TypeVariable)
                and not isinstance(constraint.super_type, DerivedTypeVariable)
            ):
                float_lbs[constraint.super_type].add(constraint.sub_type.size)
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                for t in (constraint.sub_type, constraint.super_type):
                    if (
                        isinstance(t, DerivedTypeVariable)
                        and isinstance(t.first_label(), Store)
                        and t.type_var in ptr_tvs
                    ):
                        ptr_tvs_with_stores.add(t.type_var)
                        data = constraint.super_type if t is constraint.sub_type else constraint.sub_type
                        last_label = t.labels[-1]
                        store_size = last_label.bits // 8 if isinstance(last_label, HasField) else None
                        if not (
                            isinstance(data, TypeVariable)
                            and not isinstance(data, DerivedTypeVariable)
                            and float_lbs.get(data) == {store_size}
                        ):
                            ptr_tvs_with_nonfloat_stores.add(t.type_var)

        new_constraints = set()
        for constraint in constraints:
            if isinstance(constraint, Subtype) and isinstance(constraint.sub_type, TypeConstant):
                if isinstance(constraint.super_type, DerivedTypeVariable):
                    if constraint.super_type.type_var in ptr_tvs:
                        # Keep Float <: ptr.Load constraints for read-only float pointers.
                        if isinstance(constraint.sub_type, Float) and (
                            constraint.super_type.type_var not in ptr_tvs_with_stores
                            or constraint.super_type.type_var not in ptr_tvs_with_nonfloat_stores
                        ):
                            new_constraints.add(constraint)
                            continue
                        # tv_int <: tv_ptr
                        continue
                elif isinstance(constraint.super_type, TypeVariable) and constraint.super_type in ptr_tvs:
                    # tv_int <: tv_ptr
                    continue
            # Also remove ptr_tv <: non-pointer-constant constraints.
            # These arise when a pointer variable is used in a context that
            # generates spurious int/float upper bounds (e.g. address
            # computation inside an FP Add expression).
            if (
                isinstance(constraint, Subtype)
                and isinstance(constraint.sub_type, TypeVariable)
                and not isinstance(constraint.sub_type, DerivedTypeVariable)
                and constraint.sub_type in ptr_tvs
                and isinstance(constraint.super_type, TypeConstant)
                and not isinstance(constraint.super_type, (Pointer, TopType, BottomType))
            ):
                continue
            new_constraints.add(constraint)
        return new_constraints

    def _eq_constraints_from_add(self, typevar: TypeVariable, ptr_tvs: set[TypeVariable]) -> set[TypeConstraint]:
        """
        Handle Add constraints.

        Rules:
        - tv_0 + tv_1 == tv_r ^ tv_0 is ptr ==> tv_r is ptr
        - tv_0 + tv_1 == tv_r ^ tv_1 is ptr ==> tv_r is ptr
        - tv_0 + tv_1.conv... == tv_r ^ tv_r is ptr ==> tv_0 is ptr
        """
        if not ptr_tvs:
            return set()

        new_constraints = set()
        for constraint in self._constraints[typevar]:
            if isinstance(constraint, Add):
                t0, t1, tr = constraint.type_0, constraint.type_1, constraint.type_r
                if not isinstance(t0, TypeConstant) and not isinstance(tr, TypeConstant) and t0 in ptr_tvs:
                    new_constraints.add(Equivalence(t0, tr))
                elif not isinstance(t1, TypeConstant) and not isinstance(tr, TypeConstant) and t1 in ptr_tvs:
                    new_constraints.add(Equivalence(t1, tr))
                elif not isinstance(tr, TypeConstant) and tr in ptr_tvs:
                    # tv_r is a pointer; propagate to the non-constant operand
                    if not isinstance(t0, TypeConstant):
                        new_constraints.add(Equivalence(t0, tr))
                    elif not isinstance(t1, TypeConstant):
                        new_constraints.add(Equivalence(t1, tr))
        return new_constraints

    def _eq_constraints_from_sub(self, typevar: TypeVariable, ptr_tvs: set[TypeVariable]) -> set[TypeConstraint]:
        """
        Handle Sub constraints.

        Rules:
        - tv_0 - tv_1 == tv_r ^ tv_0 is ptr ==> tv_r is ptr
        - tv_0 - tv_1 == tv_r ^ tv_r is ptr ==> tv_0 is ptr
        """
        if not ptr_tvs:
            return set()

        new_constraints = set()
        for constraint in self._constraints[typevar]:
            if (
                isinstance(constraint, Sub)
                and not isinstance(constraint.type_0, TypeConstant)
                and not isinstance(constraint.type_r, TypeConstant)
                and (constraint.type_0 in ptr_tvs or constraint.type_r in ptr_tvs)
            ):
                eq = Equivalence(constraint.type_0, constraint.type_r)
                new_constraints.add(eq)
        return new_constraints

    @staticmethod
    def _discover_equivalence(constraints: set[TypeConstraint]) -> set[Equivalence]:
        """
        a <:b && b <: a  ==>  a == b
        """

        new_eq_constraints: set[Equivalence] = set()
        subtypes = defaultdict(set)
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                sub_type = constraint.sub_type
                super_type = constraint.super_type
                subtypes[sub_type].add(super_type)

        # check everything
        seen = set()
        for tv, tv_supers in subtypes.items():
            for tv_super in tv_supers:
                if tv_super in subtypes and tv in subtypes[tv_super]:  # noqa: SIM102
                    # we have a pair of subtypes that are equivalent
                    if (tv, tv_super) not in seen and (tv_super, tv) not in seen:
                        new_eq_constraints.add(Equivalence(tv, tv_super))
                        seen.add((tv, tv_super))

        _l.debug(
            "Discovered %d equivalence constraints from %d constraints.", len(new_eq_constraints), len(constraints)
        )
        return new_eq_constraints

    @staticmethod
    def _handle_equivalence(
        constraint_set: set[TypeConstraint],
    ) -> tuple[set[TypeConstraint], dict[TypeVariable, TypeVariable | TypeConstant]]:
        graph = networkx.Graph()

        replacements: dict[TypeVariable, TypeVariable | TypeConstant] = {}

        # collect equivalence relations
        for constraint in constraint_set:
            if isinstance(constraint, Equivalence):
                # | type_a == type_b
                # we apply unification and removes one of them
                ta, tb = constraint.type_a, constraint.type_b
                if isinstance(ta, TypeConstant) and isinstance(tb, TypeVariable):
                    # replace tb with ta
                    replacements[tb] = ta
                elif isinstance(ta, TypeVariable) and isinstance(tb, TypeConstant):
                    # replace ta with tb
                    replacements[ta] = tb
                else:
                    # they are both type variables. we will determine a representative later
                    graph.add_edge(ta, tb)

        for components in networkx.connected_components(graph):
            components_lst = sorted(components, key=str)

            tc = None
            for tv in components_lst:
                if tv in replacements and isinstance(replacements[tv], TypeConstant):
                    tc = replacements[tv]
                    break
            representative = tc if tc is not None else components_lst[0]
            for tv in components_lst[1:]:
                replacements[tv] = representative

        # If a sandwich Subtype(constant, dtv) + Subtype(dtv, constant) collapsed a
        # DTV to a TypeConstant in `replacements`, and that DTV's BASE typevar is
        # *also* being replaced (e.g. tv_r -> tv_0 by Add-equivalence
        # propagation), the constant mapping by itself drops the load/store
        # structure -- every reference to tv_r.load.@0 just becomes Float64,
        # which kills pointer recovery on tv_0.  Rebuild the DTV with the new
        # base so the post-rewrite constraints retain the load chain (e.g.
        # Float64 <: tv_0.load.@0), letting the solver type tv_0 as a pointer
        # to the constant.  Restricted to the DTV->TypeConstant case so we
        # don't perturb integer struct layouts.
        dtv_updates: dict[DerivedTypeVariable | TypeVariable, TypeVariable | TypeConstant] = {}
        for old_tv in list(replacements):
            if isinstance(old_tv, DerivedTypeVariable) and isinstance(replacements[old_tv], TypeConstant):
                base_tv = old_tv.type_var
                if isinstance(base_tv, TypeVariable) and base_tv in replacements:
                    new_base = replacements[base_tv]
                    if isinstance(new_base, TypeVariable) and not isinstance(new_base, DerivedTypeVariable):
                        rebuilt = DerivedTypeVariable(new_base, None, labels=old_tv.labels)
                        dtv_updates[old_tv] = rebuilt
        replacements.update(dtv_updates)

        # a representative that is a derived type variable over a replaced base (tv_1 -> tv_2.load@28 while
        # tv_2 -> tv_0) would leave tv_2 dangling in the rewritten constraints: rebase it
        for old_tv, new_tv in list(replacements.items()):
            if isinstance(new_tv, DerivedTypeVariable) and new_tv.type_var in replacements:
                new_base = replacements[new_tv.type_var]
                if isinstance(new_base, TypeVariable) and not isinstance(new_base, DerivedTypeVariable):
                    replacements[old_tv] = DerivedTypeVariable(new_base, None, labels=new_tv.labels)

        constraints = SimpleSolver._rewrite_constraints_with_replacements(constraint_set, replacements)

        # a derived type variable is a term over its base, not a variable: substituting it erases the base's
        # load/store/field/offset structure, which only the consumed equivalence carried. bind the derived type
        # variable (with its base rewritten) to its replacement again.
        for old_tv, new_tv in replacements.items():
            if isinstance(old_tv, DerivedTypeVariable) and isinstance(new_tv, (TypeVariable, TypeConstant)):
                new_base = replacements.get(old_tv.type_var, old_tv.type_var)
                if not isinstance(new_base, TypeVariable):
                    continue
                dtv = (
                    old_tv if new_base is old_tv.type_var else DerivedTypeVariable(new_base, None, labels=old_tv.labels)
                )
                if dtv == new_tv:
                    continue
                constraints.add(Subtype(dtv, new_tv))
                constraints.add(Subtype(new_tv, dtv))

        # import pprint
        # print("Replacements")
        # pprint.pprint(replacements)
        # print("Constraints (after replacement)")
        # pprint.pprint(constraints)

        return constraints, replacements

    @staticmethod
    def _rewrite_typeconstant_with_replacements(
        tc: TypeConstant, replacements: dict[int, TypeConstant]
    ) -> TypeConstant:
        if isinstance(tc, (Pointer, Struct)):
            if id(tc) in replacements:
                return replacements[id(tc)]
            return tc.replace(replacements)
        return tc

    @staticmethod
    def _rewrite_constraints_with_replacements(
        constraints: set[TypeConstraint], replacements: dict[TypeVariable, TypeVariable | TypeConstant]
    ) -> set[TypeConstraint]:
        # replace constraints according to a dictionary of type variable replacements
        if not replacements:
            return constraints

        replaced_constraints = set()
        for constraint in constraints:
            if isinstance(constraint, Existence):
                replaced, new_constraint = constraint.replace(replacements)

                if replaced:
                    replaced_constraints.add(new_constraint)
                else:
                    replaced_constraints.add(constraint)

            elif isinstance(constraint, Subtype):
                # subtype <: supertype
                # replace type variables
                replaced, new_constraint = constraint.replace(replacements)

                if replaced:
                    replaced_constraints.add(new_constraint)
                else:
                    replaced_constraints.add(constraint)
        return replaced_constraints

    @staticmethod
    def _filter_constraints(constraints: set[TypeConstraint]) -> set[TypeConstraint]:
        """
        Filter out constraints that we don't yet support.
        """

        filtered_constraints = set()
        for constraint in constraints:
            dropped = False
            if isinstance(constraint, Subtype) and (
                (isinstance(constraint.sub_type, TypeConstant) and isinstance(constraint.super_type, TypeConstant))
                or (
                    isinstance(constraint.sub_type, DerivedTypeVariable)
                    and isinstance(constraint.sub_type.labels[-1], ConvertTo)
                )
                or (
                    isinstance(constraint.sub_type, TypeVariable)
                    and isinstance(constraint.super_type, TypeVariable)
                    and constraint.sub_type == constraint.super_type
                )
            ):
                dropped = True

            if not dropped:
                filtered_constraints.add(constraint)

        return filtered_constraints

    @staticmethod
    def _filter_leaf_typevars(
        constraints: set[TypeConstraint], tvs_to_solve: set[TypeVariable]
    ) -> tuple[set[TypeConstraint], dict[TypeVariable, TypeVariable]]:
        """
        Filter out leaf type variables that only appear once in the constraints. These type variables are not
        interesting and can be removed from the constraints.
        """

        sub_typevars = defaultdict(set)
        tv_to_dtvs: dict[TypeVariable, set[TypeVariable | DerivedTypeVariable]] = defaultdict(set)
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                if isinstance(constraint.sub_type, TypeVariable):
                    sub_typevars[constraint.sub_type].add(constraint.super_type)
                for tv in [constraint.sub_type, constraint.super_type]:
                    if isinstance(tv, DerivedTypeVariable) and not isinstance(constraint.sub_type, TypeConstant):
                        tv_to_dtvs[tv.type_var].add(constraint.sub_type)
                    elif isinstance(tv, TypeVariable) and not isinstance(constraint.sub_type, TypeConstant):
                        tv_to_dtvs[tv].add(constraint.sub_type)

        ub_subtypes: dict[TypeVariable, TypeVariable] = {}
        for tv, dtvs in tv_to_dtvs.items():
            if len(dtvs) == 1 and tv in sub_typevars and len(sub_typevars[tv]) == 1:
                ub = next(iter(sub_typevars[tv]))
                if ub in tvs_to_solve:
                    ub_subtypes[tv] = ub

        filtered_constraints = set()
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                if constraint.sub_type in ub_subtypes:
                    continue
                if constraint.sub_type == constraint.super_type:
                    continue
            filtered_constraints.add(constraint)

        return filtered_constraints, ub_subtypes

    def _degrade_constraint_set(self, constraints: set[TypeConstraint]) -> set[TypeConstraint]:
        """
        Degrade the constraint set to a smaller set of constraints to speed up the DFA generation process.
        """

        tv_with_ls = defaultdict(set)  # tv_with_ls are type variables with Loads or Stores
        graph = networkx.Graph()

        for constraint in constraints:
            if isinstance(constraint, Subtype):
                if isinstance(constraint.sub_type, DerivedTypeVariable) and isinstance(
                    constraint.sub_type.labels[0], (Load, Store)
                ):
                    tv_with_ls[constraint.sub_type.type_var].add(constraint.sub_type)
                if type(constraint.sub_type) is TypeVariable and type(constraint.super_type) is TypeVariable:
                    graph.add_edge(constraint.sub_type, constraint.super_type)

        tv_to_degrade = set()
        for tv, dtvs in tv_with_ls.items():
            if len(dtvs) > 5:
                # degrade all subtype relationships involving this type variable to equivalence
                tv_to_degrade.add(tv)

        replacements = {}
        for components in networkx.connected_components(graph):
            if len(components) == 1:
                continue
            if any(tv in tv_to_degrade for tv in components):
                components_lst = sorted(components, key=str)
                representative = components_lst[0]
                for tv in components_lst[1:]:
                    replacements[tv] = representative

        degraded_constraints = self._rewrite_constraints_with_replacements(constraints, replacements)

        # discover more equivalence relations
        eq_constraints = self._discover_equivalence(degraded_constraints)
        _l.debug("Discovered %d equivalence constraints from degraded constraints.", len(eq_constraints))
        if eq_constraints:
            degraded_constraints, eq_replacements = self._handle_equivalence(degraded_constraints | eq_constraints)
            self._equivalence |= eq_replacements
            self._aliases = None

        # filter them
        degraded_constraints = self._filter_constraints(degraded_constraints)

        if replacements:
            self._equivalence |= replacements
            self._aliases = None
        return degraded_constraints

    @staticmethod
    def _drop_missized_constraints(tvs: set[TypeVariable], constraints: set[TypeConstraint]) -> set[TypeConstraint]:
        """
        This is very much a hack - sometimes we get constraints about a type variable with conflicting sizes. We drop
        the ones with determined, smaller sizes.
        """

        # only constraints whose sub_type or super_type is one of the tvs can be relevant to them
        tv_lookup = {tv: tv for tv in tvs}
        sizes_by_tv: dict[TypeVariable, defaultdict[int, set[TypeConstraint]]] = {}
        for constraint in constraints:
            if not isinstance(constraint, Subtype):
                continue
            for tv in (tv_lookup.get(constraint.sub_type), tv_lookup.get(constraint.super_type)):
                if tv is None:
                    continue
                tv_sizes = sizes_by_tv.get(tv)
                if tv_sizes is None:
                    tv_sizes = sizes_by_tv[tv] = defaultdict(set)  # bytes -> set[TypeConstraint]
                if constraint.sub_type == tv and isinstance(constraint.super_type, DerivedTypeVariable):
                    last_field = constraint.super_type.labels[-1]
                    if isinstance(last_field, HasField):
                        sz = last_field.bits if last_field.bits == MAX_POINTSTO_BITS else last_field.bits // 8
                        tv_sizes[sz].add(constraint)
                elif isinstance(constraint.sub_type, (Int, Float)) and constraint.super_type == tv:
                    if constraint.sub_type.SIZE is not None:
                        tv_sizes[constraint.sub_type.SIZE].add(constraint)
                elif (
                    isinstance(constraint.super_type, (Int, Float))
                    and constraint.sub_type == tv
                    and constraint.super_type.SIZE is not None
                ):
                    tv_sizes[constraint.super_type.SIZE].add(constraint)

        to_drop = set()
        for tv_sizes in sizes_by_tv.values():
            if not tv_sizes:
                continue

            max_size = MAX_POINTSTO_BITS if MAX_POINTSTO_BITS in tv_sizes else max(tv_sizes)
            for size, cs in tv_sizes.items():
                if size != max_size:
                    if max_size == MAX_POINTSTO_BITS:
                        # a referenced variable may be the base of an aggregate, which overrides integer accesses to
                        # its first element; a float bound, however, is the only type evidence for a slot that is
                        # written with a float and read back through a pointer of unknown access size
                        cs = {c for c in cs if not _is_float_bound(c)}
                    to_drop |= cs

        return constraints.difference(to_drop)

    def _convert_arrays(self, constraints):
        """
        Solve the pointee of each array-marked type variable as an array of its first element. The count
        is derived from the size of the global object.
        """
        for constraint in constraints:
            if not isinstance(constraint, Existence):
                continue
            inner = constraint.type_
            if not (
                isinstance(inner, DerivedTypeVariable)
                and isinstance(inner.one_label(), IsArray)
                and inner.type_var in self.solution
            ):
                continue
            curr_type = self.solution[inner.type_var]
            if not isinstance(curr_type, Pointer):
                continue
            elem = curr_type.basetype
            if isinstance(elem, Struct):
                if 0 not in elem.fields:
                    continue
                elem = elem.fields[0]
            if elem is None or isinstance(elem, (TopType, BottomType, Array)):
                continue
            try:
                elem_size = elem.size
            except NotImplementedError:
                continue
            if elem_size <= 0:
                continue
            object_size = self.global_object_sizes.get(inner.type_var)
            count = object_size // elem_size if object_size and object_size % elem_size == 0 else None
            self.solution[inner.type_var] = curr_type.new(Array(elem, count=count))

    #
    # Constraint graph
    #

    @staticmethod
    def _index_subtype_constraints(
        constraints: Collection[TypeConstraint],
    ) -> dict[TypeVariable | TypeConstant, set[Subtype]]:
        tv_to_constraints: dict[TypeVariable | TypeConstant, set[Subtype]] = defaultdict(set)
        for constraint in constraints:
            if not isinstance(constraint, Subtype):
                continue
            for type_ in (constraint.sub_type, constraint.super_type):
                tv = (
                    type_.type_var
                    if isinstance(type_, DerivedTypeVariable)
                    else type_
                    if isinstance(type_, TypeVariable)
                    else None
                )
                if tv is not None:
                    tv_to_constraints[tv].add(constraint)
        return tv_to_constraints

    @staticmethod
    def _generate_constraint_subset(
        constraints: Collection[TypeConstraint],
        typevars: Collection[TypeVariable | TypeConstant],
        *,
        tv_to_constraints: dict[TypeVariable | TypeConstant, set[Subtype]] | None = None,
    ) -> tuple[set[TypeConstraint], set[TypeVariable | TypeConstant]]:
        if tv_to_constraints is None:
            tv_to_constraints = SimpleSolver._index_subtype_constraints(constraints)

        subset: set[TypeConstraint] = set()
        related_typevars = set(typevars)
        pending_typevars = deque(typevars)
        while pending_typevars:
            typevar = pending_typevars.pop()
            for constraint in tv_to_constraints.get(typevar, ()):
                if constraint in subset:
                    continue
                subset.add(constraint)
                for type_ in (constraint.sub_type, constraint.super_type):
                    tv = (
                        type_.type_var
                        if isinstance(type_, DerivedTypeVariable)
                        else type_
                        if isinstance(type_, TypeVariable)
                        else None
                    )
                    if tv is not None and tv not in related_typevars:
                        related_typevars.add(tv)
                        pending_typevars.append(tv)
        return subset, related_typevars

    def _generate_constraint_graph(
        self, constraints: set[TypeConstraint], interesting_variables: set[DerivedTypeVariable]
    ) -> networkx.DiGraph:
        """
        A constraint graph is the same as the finite state transducer that is presented in Appendix D in the retypd
        paper.
        """

        graph = networkx.DiGraph()
        interesting: set[TypeVariable | DerivedTypeVariable | TypeConstant] = set(interesting_variables)
        for constraint in constraints:
            if isinstance(constraint, Subtype):
                self._constraint_graph_add_edges(graph, constraint.sub_type, constraint.super_type, interesting)
        self._constraint_graph_saturate(graph)
        self._constraint_graph_remove_self_loops(graph)
        self._constraint_graph_recall_forget_split(graph)
        return graph

    @staticmethod
    def _constraint_graph_add_recall_edges(graph: networkx.DiGraph, node: ConstraintGraphNode) -> None:
        while True:
            r = node.forget_last_label()
            if r is None:
                break
            prefix, last_label = r
            graph.add_edge(prefix, node, label=(last_label, "recall"))
            node = prefix

    @staticmethod
    def _constraint_graph_add_forget_edges(graph: networkx.DiGraph, node: ConstraintGraphNode) -> None:
        while True:
            r = node.forget_last_label()
            if r is None:
                break
            prefix, last_label = r
            graph.add_edge(node, prefix, label=(last_label, "forget"))
            node = prefix

    def _constraint_graph_add_edges(
        self,
        graph: networkx.DiGraph,
        subtype: TypeVariable | DerivedTypeVariable | TypeConstant,
        supertype: TypeVariable | DerivedTypeVariable | TypeConstant,
        interesting_variables: set[TypeVariable | DerivedTypeVariable | TypeConstant],
    ):
        # left and right tags
        if self._typevar_inside_set(self.to_typevar_or_typeconst(subtype), interesting_variables):
            left_tag = ConstraintGraphTag.LEFT
        else:
            left_tag = ConstraintGraphTag.UNKNOWN
        if self._typevar_inside_set(self.to_typevar_or_typeconst(supertype), interesting_variables):
            right_tag = ConstraintGraphTag.RIGHT
        else:
            right_tag = ConstraintGraphTag.UNKNOWN
        # nodes
        forward_src = ConstraintGraphNode(subtype, Variance.COVARIANT, left_tag, FORGOTTEN.PRE_FORGOTTEN)
        forward_dst = ConstraintGraphNode(supertype, Variance.COVARIANT, right_tag, FORGOTTEN.PRE_FORGOTTEN)
        graph.add_edge(forward_src, forward_dst)
        # add recall edges and forget edges
        self._constraint_graph_add_recall_edges(graph, forward_src)
        self._constraint_graph_add_forget_edges(graph, forward_dst)

        # backward edges
        backward_src = forward_dst.inverse()
        backward_dst = forward_src.inverse()
        graph.add_edge(backward_src, backward_dst)
        self._constraint_graph_add_recall_edges(graph, backward_src)
        self._constraint_graph_add_forget_edges(graph, backward_dst)

    @staticmethod
    def _constraint_graph_saturate(graph: networkx.DiGraph) -> None:
        """
        The saturation algorithm D.2 as described in Appendix of the retypd paper.
        """
        R: defaultdict[ConstraintGraphNode, set[tuple[BaseLabel, ConstraintGraphNode]]] = defaultdict(set)

        # initialize the reaching-push sets R(x)
        for x, y, data in graph.edges(data=True):
            if "label" in data and data.get("label")[1] == "forget":  # type: ignore
                d = data["label"][0], x
                R[y].add(d)

        # repeat ... until fixed point
        changed = True
        while changed:
            changed = False
            for x, y, data in graph.edges(data=True):
                if "label" not in data:
                    if R[y].issuperset(R[x]):
                        continue
                    changed = True
                    R[y] |= R[x]
            for x, y, data in graph.edges(data=True):
                lbl = data.get("label")
                if lbl and lbl[1] == "recall":
                    for _label, z in R[x]:
                        if lbl[0] == _label and not graph.has_edge(z, y):
                            changed = True
                            graph.add_edge(z, y)
            v_contravariant = []
            for node in graph.nodes:
                node: ConstraintGraphNode
                if node.variance == Variance.CONTRAVARIANT:
                    v_contravariant.append(node)
            # lazily apply saturation rules corresponding to S-Pointer
            for x in v_contravariant:
                for z_label, z in R[x]:
                    label = None
                    if isinstance(z_label, Store):
                        label = Load()
                    elif isinstance(z_label, Load):
                        label = Store()
                    if label is not None:
                        x_inverse = x.inverse_wo_tag()
                        d = label, z
                        if d not in R[x_inverse]:
                            changed = True
                            R[x_inverse].add(d)

    @staticmethod
    def _constraint_graph_remove_self_loops(graph: networkx.DiGraph):
        for node in list(graph.nodes):
            if graph.has_edge(node, node):
                graph.remove_edge(node, node)

    @staticmethod
    def _constraint_graph_recall_forget_split(graph: networkx.DiGraph):
        """
        Ensure that recall edges are not reachable after traversing a forget node.
        """
        for src, dst, data in list(graph.edges(data=True)):
            src: ConstraintGraphNode
            dst: ConstraintGraphNode
            if "label" in data and data["label"][1] == "recall":
                continue
            forget_src = ConstraintGraphNode(src.typevar, src.variance, src.tag, FORGOTTEN.POST_FORGOTTEN)
            forget_dst = ConstraintGraphNode(dst.typevar, dst.variance, dst.tag, FORGOTTEN.POST_FORGOTTEN)
            if "label" in data and data["label"][1] == "forget":
                graph.remove_edge(src, dst)
                graph.add_edge(src, forget_dst, **data)
            graph.add_edge(forget_src, forget_dst, **data)

    @staticmethod
    def to_typevar_or_typeconst(obj: TypeVariable | DerivedTypeVariable | TypeConstant) -> TypeVariable | TypeConstant:
        if isinstance(obj, DerivedTypeVariable):
            return SimpleSolver.to_typevar_or_typeconst(obj.type_var)
        if isinstance(obj, (TypeVariable, TypeConstant)):
            return obj
        raise TypeError(f"Unsupported type {type(obj)}")

    #
    # Graph solver
    #

    @staticmethod
    def _typevar_inside_set(typevar, typevar_set: set[TypeConstant | TypeVariable | DerivedTypeVariable]) -> bool:
        if typevar in typevar_set:
            return True
        if isinstance(typevar, Struct) and Struct_ in typevar_set:
            return True
        if isinstance(typevar, RustEnum) and RustEnum_ in typevar_set:
            return True
        if isinstance(typevar, Enum) and Enum_ in typevar_set:
            return True
        if isinstance(typevar, Array) and Array_ in typevar_set:
            return SimpleSolver._typevar_inside_set(typevar.element, typevar_set)
        if isinstance(typevar, Pointer) and (Pointer32_ in typevar_set or Pointer64_ in typevar_set):
            return SimpleSolver._typevar_inside_set(typevar.basetype, typevar_set)
        return False

    def _solve_constraints_between(
        self,
        graph: networkx.DiGraph,
        starts: set[TypeConstant | TypeVariable | DerivedTypeVariable],
        ends: set[TypeConstant | TypeVariable | DerivedTypeVariable],
        lhs_labels_ok: Callable[[tuple], bool] | None = None,
        rhs_labels_ok: Callable[[tuple], bool] | None = None,
    ) -> set[TypeConstraint]:
        start_nodes = set()
        end_nodes = set()
        for node in graph.nodes:
            node: ConstraintGraphNode
            if (
                self._typevar_inside_set(self.to_typevar_or_typeconst(node.typevar), starts)
                and node.tag == ConstraintGraphTag.LEFT
            ):
                start_nodes.add(node)
            if (
                self._typevar_inside_set(self.to_typevar_or_typeconst(node.typevar), ends)
                and node.tag == ConstraintGraphTag.RIGHT
            ):
                end_nodes.add(node)

        if not start_nodes or not end_nodes:
            return set()

        dfa_solver = DFAConstraintSolver()
        try:
            return dfa_solver.generate_constraints_between(
                graph, start_nodes, end_nodes, lhs_labels_ok=lhs_labels_ok, rhs_labels_ok=rhs_labels_ok
            )
        except EmptyEpsilonNFAError:
            return set()

    #
    # Type lattice
    #

    @staticmethod
    def _lattice_op(
        t1: TypeConstant,
        t2: TypeConstant,
        lattice: TypeLattice,
        unit: TypeConstant,
    ) -> TypeConstant:
        """
        The shared core of :meth:`join` and :meth:`meet`. Walk ``lattice`` to find the lowest common ancestor of the
        two (abstracted) type constants.

        :param lattice: The lattice to walk: the base lattice for join, or the inverted base lattice for meet.
        :param unit:    The unit element of the operation: ``BottomType`` for join and ``TopType`` for meet. It acts as
                        the identity element and is returned when the two types have no common ancestor in the lattice.
        """

        abstract_t1 = SimpleSolver.abstract(t1)
        abstract_t2 = SimpleSolver.abstract(t2)
        if abstract_t1 in lattice and abstract_t2 in lattice:
            ancestor = lattice.lca(abstract_t1, abstract_t2)

            if (
                isinstance(ancestor, Pointer)
                and isinstance(abstract_t1, Pointer)
                and isinstance(abstract_t2, Pointer)
                and isinstance(t1, Pointer)
                and isinstance(t2, Pointer)
            ):
                return ancestor.__class__(SimpleSolver._lattice_op(t1.basetype, t2.basetype, lattice, unit))  # type: ignore

            if ancestor == abstract_t1:
                return t1
            if ancestor == abstract_t2:
                return t2
            return ancestor
        if isinstance(abstract_t1, Struct) and isinstance(abstract_t2, Struct) and abstract_t1 == abstract_t2:
            return t1
        if t1 == unit:
            return t2
        if t2 == unit:
            return t1
        return unit

    def join(self, t1: TypeConstant, t2: TypeConstant) -> TypeConstant:
        arrays = self._array_op(t1, t2, self.join, Bottom_)
        if arrays is not None:
            return arrays
        return self._lattice_op(t1, t2, self._base_lattice, Bottom_)

    def meet(self, t1: TypeConstant, t2: TypeConstant) -> TypeConstant:
        arrays = self._array_op(t1, t2, self.meet, Top_)
        if arrays is not None:
            return arrays
        # a value used both as a signed and as an unsigned integer is an integer of that width, not a contradiction
        signed, unsigned = (SInt8, SInt16, SInt32, SInt64), (UInt8, UInt16, UInt32, UInt64)
        if (
            (isinstance(t1, signed) and isinstance(t2, unsigned))
            or (isinstance(t1, unsigned) and isinstance(t2, signed))
        ) and t1.size == t2.size:
            return int_type(t1.size * 8)
        return self._lattice_op(t1, t2, self._base_lattice_inverted, Top_)

    @staticmethod
    def _array_op(
        t1: TypeConstant, t2: TypeConstant, op: Callable[[TypeConstant, TypeConstant], TypeConstant], unit: TypeConstant
    ) -> TypeConstant | None:
        """
        Two arrays of one length combine element-wise, and an array combines with a scalar of its element size (a
        buffer also written through a pointer to one element) at the element; arrays are not members of the base
        lattice.
        """
        if isinstance(t1, Array) and isinstance(t2, Array):
            if t1.element is None or t2.element is None:
                return None
            if t1.count != t2.count:
                same_size = SimpleSolver._array_size(t1)
                if same_size is None or same_size != SimpleSolver._array_size(t2):
                    return None
                # Both arrays cover the same bytes, so we keep the array with the wider elements
                return t1 if t1.element.size > t2.element.size else t2
            element = op(t1.element, t2.element)
            return unit if element == unit else Array(element, count=t1.count)
        if isinstance(t2, Array):
            t1, t2 = t2, t1
        if (
            isinstance(t1, Array)
            and t1.element is not None
            and SimpleSolver._is_scalar(t2)
            and SimpleSolver._is_scalar(t1.element)
            and t2.size == t1.element.size
        ):
            element = op(t1.element, t2)
            return unit if element == unit else Array(element, count=t1.count)
        return None

    @classmethod
    def join_simtypes(cls, t1: SimType, t2: SimType, arch: archinfo.Arch) -> SimType:
        """
        Compute the join (the least general common supertype) of two SimTypes on the type lattice.

        The two types are lifted to internal type constants, joined on the base lattice for ``arch.bits``, and the
        result is translated back into a SimType. When the two types have no meaningful common supertype, the result is
        a ``SimTypeBottom``.

        :param t1:      The first SimType.
        :param t2:      The second SimType.
        :param arch:    The architecture, used to determine the pointer size and to build the resulting SimType.
        :return:        The join of ``t1`` and ``t2`` as a SimType.
        """

        return cls._simtype_lattice_op(t1, t2, arch, BASE_LATTICES, Bottom_)

    @classmethod
    def meet_simtypes(cls, t1: SimType, t2: SimType, arch: archinfo.Arch) -> SimType:
        """
        Compute the meet (the greatest common subtype) of two SimTypes on the type lattice.

        See :meth:`join_simtypes` for details. When the two types have no meaningful common subtype, the result is a
        ``SimTypeBottom``.
        """

        return cls._simtype_lattice_op(t1, t2, arch, BASE_LATTICES_INVERTED, Top_)

    @classmethod
    def _simtype_lattice_op(
        cls, t1: SimType, t2: SimType, arch: archinfo.Arch, lattices: dict[int, TypeLattice], unit: TypeConstant
    ) -> SimType:
        if arch.bits not in lattices:
            raise ValueError(f"Pointer size {arch.bits} is not supported. Expect 32 or 64.")

        translator = angr.analyses.typehoon.TypeTranslator(arch)
        tc1 = translator.simtype2tc(t1)
        tc2 = translator.simtype2tc(t2)
        result_tc = cls._lattice_op(tc1, tc2, lattices[arch.bits], unit)
        result_simtype, _ = translator.tc2simtype(result_tc)
        return result_simtype

    @staticmethod
    def abstract(t: TypeConstant | TypeVariable) -> TypeConstant | TypeVariable:
        if isinstance(t, Pointer32):
            return Pointer32()
        if isinstance(t, Pointer64):
            return Pointer64()
        if isinstance(t, Enum):
            return Enum_
        return t

    @staticmethod
    def _rewrite_constraint(constraint: TypeConstraint, solutions: dict) -> TypeConstraint:
        if isinstance(constraint, Subtype):
            replaced = False
            if isinstance(constraint.sub_type, TypeVariable) and constraint.sub_type in solutions:
                sub_type = solutions[constraint.sub_type]
                replaced = True
            else:
                sub_type = constraint.sub_type
            if isinstance(constraint.super_type, TypeVariable) and constraint.super_type in solutions:
                super_type = solutions[constraint.super_type]
                replaced = True
            else:
                super_type = constraint.super_type
            return Subtype(sub_type, super_type) if replaced else constraint
        return constraint

    def determine(
        self,
        sketches,
        tvs,
        equivalence_classes: dict[TypeVariable, TypeVariable],
        solution: dict,
        nodes: set[SketchNode] | None = None,
    ) -> None:
        """
        Determine C-like types from sketches.

        :param sketches:            A dictionary storing sketches for each type variable.
        :param solution:            The dictionary storing C-like types for each type variable. Output.
        :param nodes:               Optional. Nodes that should be considered in the sketch.
        :return:                    None
        """

        for typevar in tvs:
            self._solution_cache = {}
            # Recursive placeholder fixups only need to visit results from this sketch. A freshly
            # allocated placeholder cannot already occur in solutions from an earlier traversal.
            current = {}
            self._determine(typevar, sketches[typevar], equivalence_classes, current, nodes=nodes)
            solution.update(current)

        self._propagate_equivalences(solution)

    def _propagate_equivalences(self, solution: dict) -> None:
        # Most calls solve a small, independent constraint subset. Avoid scanning every alias in
        # the function for each subset. The final solution is usually large enough to scan directly.
        if not solution:
            return
        if len(solution) >= len(self._equivalence):
            for tv, representative in self._equivalence.items():
                if tv not in solution and representative in solution:
                    solution[tv] = solution[representative]
            return

        if self._aliases is None:
            self._aliases = defaultdict(list)
            for i, (tv, representative) in enumerate(self._equivalence.items()):
                self._aliases[representative].append((i, tv))

        # Preserve the original single pass in insertion order, including chains. A newly solved
        # variable only supplies aliases that occur later in the pass.
        pending = [item for tv in solution for item in self._aliases.get(tv, ())]
        heapify(pending)
        while pending:
            i, tv = heappop(pending)
            if tv in solution:
                continue
            solution[tv] = solution[self._equivalence[tv]]
            for item in self._aliases.get(tv, ()):
                if item[0] > i:
                    heappush(pending, item)

    def _determine(
        self,
        the_typevar,
        sketch,
        equivalence_classes: dict[TypeVariable, TypeVariable],
        solution: dict,
        nodes: set[SketchNode] | None = None,
    ):
        """
        Return the solution from sketches
        """

        if not nodes:
            # TODO: resolve references
            node = sketch.lookup(the_typevar)
            assert node is not None
            nodes = {node}

        # consult the cache
        cached_results = set()
        for node in nodes:
            repr_tv = equivalence_classes.get(node.typevar, node.typevar)
            if repr_tv in self._solution_cache:
                cached_results.add(self._solution_cache[repr_tv])
        if len(cached_results) == 1:
            return next(iter(cached_results))
        if len(cached_results) > 1:
            # too many results; return TOP
            _l.warning("Getting multiple results when consulting the solution cache. Returning TOP.")
            return Top_

        # collect all successors and the paths (labels) of this type variable
        path_and_successors = []
        last_labels = []
        for node in nodes:
            path_and_successors += self._collect_sketchnode_successors_and_paths(node, sketch)
        for labels, _ in path_and_successors:
            if labels:
                last_labels.append(labels[-1])

        # now, what is this variable?
        result = None

        if last_labels and all(isinstance(label, (FuncIn, FuncOut)) for label in last_labels):
            # create a dummy result and dump it to the cache
            func_type = Function([], [])
            result = self._pointer_class()(basetype=func_type)
            for node in nodes:
                repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                self._solution_cache[repr_tv] = result

            # this is a function variable
            func_inputs = defaultdict(set)
            func_outputs = defaultdict(set)

            for labels, succ in path_and_successors:
                last_label = labels[-1] if labels else None

                if isinstance(last_label, FuncIn):
                    func_inputs[last_label.loc].add(succ)
                elif isinstance(last_label, FuncOut):
                    func_outputs[last_label.loc].add(succ)
                else:
                    raise TypeError("Unreachable")

            input_args = []
            output_values = []
            for vals, out in [(func_inputs, input_args), (func_outputs, output_values)]:
                for idx in range(max(vals) + 1):
                    if idx in vals:
                        sol = self._determine(the_typevar, sketch, equivalence_classes, solution, nodes=vals[idx])
                        out.append(self._bounded(sol))
                    else:
                        out.append(None)

            # back patch
            func_type.params = input_args
            func_type.outputs = output_values

            for node in nodes:
                solution[node.typevar] = result

        elif path_and_successors:
            # maybe this is a pointer to a struct?
            if len(nodes) == 1:
                the_node = next(iter(nodes))
                if (
                    isinstance(the_node.upper_bound, self._pointer_class())
                    and isinstance(the_node.upper_bound.basetype, Struct)
                    and the_node.upper_bound.basetype.name
                ):
                    # handle pointers to known struct types
                    result = (
                        the_node.lower_bound
                        if not isinstance(the_node.lower_bound, BottomType)
                        else the_node.upper_bound
                    )
                    for node in nodes:
                        repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                        self._solution_cache[repr_tv] = result
                        solution[node.typevar] = result
                    return result

            # create a dummy result and shove it into the cache
            struct_type = Struct(fields={})
            ori_result = result = self._pointer_class()(struct_type)
            # print(f"Creating a struct type: {struct_type} for {the_typevar}")
            for node in nodes:
                # print(f"... assigned it to {node.typevar}")
                repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                self._solution_cache[repr_tv] = result

            # this might be a struct
            fields = {}

            candidate_bases = SortedDict()
            off_has_max_pointsto_bits: set[int] = set()
            off_has_non_max_pointsto_bits: set[int] = set()
            ptr_offs: set[int] = set()
            # what the pointer's offset terms say about the pointee: p.+n <: ptr(T) is a T at offset n
            offset_bounds: dict[int, TypeConstant] = {}

            for labels, _succ in path_and_successors:
                last_label = labels[-1] if labels else None
                if isinstance(last_label, (AddN, SubN)):
                    bound = self._pointee_bound([_succ])
                    if bound is not None:
                        offset_bounds[last_label.n if isinstance(last_label, AddN) else -last_label.n] = bound
                if isinstance(last_label, HasField):
                    # TODO: Really determine the maximum possible size of the field when MAX_POINTSTO_BITS is in use
                    if last_label.bits == MAX_POINTSTO_BITS:
                        off_has_max_pointsto_bits.add(last_label.offset)
                    else:
                        if last_label.offset not in candidate_bases:
                            candidate_bases[last_label.offset] = set()
                        candidate_bases[last_label.offset].add(last_label.bits // 8)
                        off_has_non_max_pointsto_bits.add(last_label.offset)
                elif isinstance(last_label, AddN):
                    ptr_offs.add(last_label.n)
                elif isinstance(last_label, SubN):
                    ptr_offs.add(-last_label.n)

            for off in off_has_max_pointsto_bits:
                if off not in candidate_bases:
                    candidate_bases[off] = {1}

            # determine possible bases and map each offset to its base
            offset_to_base = map_offsets_to_bases(candidate_bases)
            bases = sorted(set(offset_to_base.values()))

            # determine again the maximum size of each field (at each offset)
            offset_to_maxsize = defaultdict(int)
            offset_to_sizes = defaultdict(set)  # we do not consider offsets to each base offset
            for labels, _succ in path_and_successors:
                last_label = labels[-1] if labels else None
                if isinstance(last_label, HasField):
                    base = offset_to_base[last_label.offset]
                    if last_label.bits == MAX_POINTSTO_BITS and last_label.offset in off_has_non_max_pointsto_bits:
                        # there are non-MAX_POINTSTO_BITS accesses to this field, which will provide a more accurate
                        # access size
                        next_base_idx = bisect_right(bases, last_label.offset)
                        if next_base_idx < len(bases):
                            next_base = bases[next_base_idx]
                            offset_to_maxsize[base] = max(offset_to_maxsize[base], next_base - base)
                    else:
                        access_size = 1 if last_label.bits == MAX_POINTSTO_BITS else (last_label.bits // 8)
                        offset_to_maxsize[base] = max(offset_to_maxsize[base], (last_label.offset - base) + access_size)
                        offset_to_sizes[base].add(access_size)

            array_idx_to_base = {}

            for idx, (labels, _) in enumerate(path_and_successors):
                last_label = labels[-1] if labels else None
                if isinstance(last_label, HasField) and last_label.elem_count > 1:
                    prev_offset = next(offset_to_base.irange(maximum=last_label.offset, reverse=True))
                    array_idx_to_base[idx] = offset_to_base[prev_offset]

            node_by_offset = defaultdict(set)

            for idx, (labels, succ) in enumerate(path_and_successors):
                last_label = labels[-1] if labels else None
                if isinstance(last_label, HasField):
                    if idx in array_idx_to_base:
                        node_by_offset[array_idx_to_base[idx]].add(succ)
                    else:
                        node_by_offset[last_label.offset].add(succ)

            sorted_offsets: list[int] = sorted(node_by_offset)
            whole_nodes: set[SketchNodeBase] | None = None
            for i in range(len(sorted_offsets)):  # pylint:disable=consider-using-enumerate
                offset = sorted_offsets[i]

                child_nodes = node_by_offset[offset]
                sol = self._bounded(
                    self._determine(the_typevar, sketch, equivalence_classes, solution, nodes=child_nodes)
                )
                if offset == 0 and 0 in off_has_max_pointsto_bits and 0 not in off_has_non_max_pointsto_bits:
                    # the class of the entire pointee: a primitive pointee bound on the pointer (p <: ptr(T)) types
                    # it, sized by its stack slot; otherwise it inherits the layout the other fields describe
                    pointee = self._pointee_bound(nodes)
                    if pointee is not None:
                        layout = self._sized_scalar(pointee, child_nodes, equivalence_classes)
                        if isinstance(sol, TopType):
                            sol = layout
                        elif isinstance(sol, Array) or self._is_scalar(sol):
                            sol = self.meet(sol, layout)
                        for node in child_nodes:
                            repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                            self._solution_cache[repr_tv] = sol
                            solution[node.typevar] = sol
                    elif isinstance(sol, TopType):
                        whole_nodes = child_nodes
                if isinstance(sol, TopType) and offset in offset_to_sizes:
                    # make it an array if possible
                    elem_size = min(offset_to_sizes[offset])
                    array_size = offset_to_maxsize[offset]
                    if array_size % elem_size != 0:
                        # fall back to byte_t
                        elem_size = 1
                    elem_type = int_type(elem_size * 8)
                    sol = elem_type if array_size == elem_size else Array(elem_type, array_size // elem_size)
                fields[offset] = sol

            if len(fields) >= 2:
                # we only trigger this logic when there are at least two identified fields, which means it's going to
                # be either a struct or an array
                # see TestDecompiler.test_simple_strcpy for an example with only one member in fields and a +1 access,
                # due to ptr arithmetic
                if any(self._is_negative_offset(off) for off in ptr_offs):
                    # we see references to negative offsets
                    # we resolve this guy as a pointer to an Int8 type
                    result = self._pointer_class()(Int8_)
                else:
                    # an offset at or past the end of the last field is a stride to the next element, not a field
                    struct_end = max(base + size for base, size in offset_to_maxsize.items())
                    for off in ptr_offs:
                        if off not in fields and off < struct_end:
                            # missing field at this offset
                            fields[off] = Int8_  # not sure how it's accessed

            element = self._uniform_element_type(fields, ptr_offs)
            if whole_nodes is not None:
                layout = self._whole_object_layout({**offset_bounds, **fields}, whole_nodes, equivalence_classes)
                if layout is not None:
                    element = layout
                    for node in whole_nodes:
                        repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                        self._solution_cache[repr_tv] = layout
                        solution[node.typevar] = layout
            if not fields or any(field is None for field in fields.values()):
                result = Top_
                for node in nodes:
                    repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                    self._solution_cache[repr_tv] = result
                    solution[node.typevar] = result
            elif (
                element is not None
                or any(self._is_negative_offset(off) for off in fields)
                or any(fld is Bottom_ for fld in fields.values())
            ):
                result = self._pointer_class()(element if element is not None else Bottom_)
                for node in nodes:
                    repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                    self._solution_cache[repr_tv] = result
                    solution[node.typevar] = result

                # the placeholder struct pointer may already sit inside solutions determined on the way here
                for tv in list(solution):
                    solution[tv] = self._rewrite_typeconstant_with_replacements(solution[tv], {id(ori_result): result})
                for tv in list(self._solution_cache):
                    self._solution_cache[tv] = self._rewrite_typeconstant_with_replacements(
                        self._solution_cache[tv], {id(ori_result): result}
                    )
            else:
                # back-patch
                struct_type.fields = fields
                for node in nodes:
                    solution[node.typevar] = result

        # A set membership test hashes the entire reachable structure of a resolved pointer.
        if not path_and_successors or result is None or isinstance(result, TopType):
            # this is probably a primitive variable
            lower_bound = Bottom_
            upper_bound = Top_

            node_sizes = set()
            for node in nodes:
                node_size = node.size
                if node_size is not None:
                    node_sizes.add(node_size)
            if len(node_sizes) > 1:
                # multi-sized reads - cannot converge to a reasonable type
                result = Bottom_
            else:
                for node in nodes:
                    lower_bound = self.join(lower_bound, node.lower_bound)
                    upper_bound = self.meet(upper_bound, node.upper_bound)
                result = lower_bound if not isinstance(lower_bound, BottomType) else upper_bound

            for node in nodes:
                repr_tv = equivalence_classes.get(node.typevar, node.typevar)
                self._solution_cache[repr_tv] = result
                solution[node.typevar] = result

        # import pprint

        # print("Solution")
        # pprint.pprint(result)
        return result

    @staticmethod
    def _collect_sketchnode_successors_and_paths(
        node: SketchNodeBase, sketch: Sketch
    ) -> list[tuple[list[BaseLabel], SketchNodeBase]]:
        """
        Collect all paths that go from `node` to its immediate next successors, following Load/Store labels.
        """
        paths = []
        visited: set[SketchNodeBase] = set()
        queue: list[tuple[list[BaseLabel], SketchNodeBase]] = [([], node)]

        while queue:
            curr_labels, curr_node = queue.pop(0)
            if curr_node in visited:
                continue
            visited.add(curr_node)

            out_edges = sketch.graph.out_edges(curr_node, data=True)
            for _, succ, data in sorted(out_edges, key=lambda x: str(x[1])):
                if isinstance(succ, RecursiveRefNode):
                    ref = succ
                    succ: SketchNode | None = sketch.lookup(succ.target)  # type: ignore
                    if succ is None:
                        # failed to resolve...
                        _l.warning(
                            "Failed to resolve reference node to a real sketch node for type variable %s", ref.target
                        )
                        continue
                label = data["label"]
                if isinstance(label, ConvertTo):
                    # drop conv labels for now
                    continue
                if isinstance(label, IsArray):
                    continue
                new_labels = [*curr_labels, label]
                succ: SketchNode
                if isinstance(succ.typevar, DerivedTypeVariable) and isinstance(succ.typevar.labels[-1], (Load, Store)):
                    queue.append((new_labels, succ))
                else:
                    paths.append((new_labels, succ))

        return paths

    def _uniform_element_type(self, fields: dict[int, TypeConstant], ptr_offs: set[int]) -> TypeConstant | None:
        """
        The element type when the fields are the same primitive type accessed through a stepping pointer (a cursor
        walking an array, forwards or backwards); None when they look like a struct.
        """
        typed = [fld for fld in fields.values() if not isinstance(fld, TopType)]
        if not typed or not self._is_scalar(typed[0]):
            return None
        elem = typed[0]
        size = elem.size
        for fld in typed[1:]:
            if not self._is_scalar(fld) or fld.size != size:
                return None
            if fld != elem:
                # int8 and sint8 are the same element seen with and without a signedness clue
                elem = self.meet(elem, fld)
                if not isinstance(elem, (Int, Float)) or elem.size != size:
                    return None
        if any(off % size != 0 for off in fields) or any(off % size != 0 for off in ptr_offs):
            return None
        if any(self._is_negative_offset(off) for off in fields):
            return elem
        offsets = sorted(fields)
        consecutive = len(offsets) >= 2 and offsets[0] == 0 and all(b - a == size for a, b in zip(offsets, offsets[1:]))
        if consecutive and any(0 < off <= offsets[-1] + size for off in ptr_offs):
            return elem
        return None

    def _pointee_bound(self, nodes: Collection[SketchNodeBase]) -> TypeConstant | None:
        """The type the pointer nodes' own bounds (p <: ptr(T), ptr(T) <: p) say the pointee has."""
        bound: TypeConstant | None = None
        for node in nodes:
            if not isinstance(node, SketchNode):
                continue
            for tc, op in ((node.upper_bound, self.meet), (node.lower_bound, self.join)):
                if (
                    isinstance(tc, Pointer)
                    and tc.basetype is not None
                    and not isinstance(tc.basetype, (TopType, BottomType))
                ):
                    bound = tc.basetype if bound is None else op(bound, tc.basetype)
        return bound if bound is not None and not isinstance(bound, (TopType, BottomType)) else None

    def _sized_scalar(
        self, elem: TypeConstant, nodes: Collection[SketchNodeBase], equivalence_classes: dict
    ) -> TypeConstant:
        """``elem``, or an array of it filling the stack slot of the object the nodes stand for."""
        max_size = max(
            (self.get_tv_max_stack_size(equivalence_classes.get(node.typevar, node.typevar)) or 0 for node in nodes),
            default=0,
        )
        size = elem.size
        if self._is_scalar(elem) and max_size and size and 0 < size <= 8 and max_size // size > 1:
            return Array(elem, count=max_size // size)
        return elem

    def _whole_object_layout(
        self, fields: dict[int, TypeConstant], whole_nodes: set[SketchNodeBase], equivalence_classes: dict
    ) -> TypeConstant | None:
        """
        The type of an object that is only known as the entire pointee of a pointer (a whole-object load at offset 0)
        whose other fields are typed: an array of those fields' scalar type sized by the object's stack slot, or a
        struct of them.
        """
        typed = {off: fld for off, fld in fields.items() if off != 0 and not isinstance(fld, TopType)}
        if not typed:
            return None
        scalars = all(self._is_scalar(fld) for fld in typed.values())
        size = next(iter(typed.values())).size
        if scalars and all(fld.size == size for fld in typed.values()) and all(off % size == 0 for off in typed):
            elem = next(iter(typed.values()))
            for fld in typed.values():
                elem = self.meet(elem, fld)
            if not self._is_scalar(elem) or elem.size != size:
                return None
            max_size = max(
                (
                    self.get_tv_max_stack_size(equivalence_classes.get(node.typevar, node.typevar)) or 0
                    for node in whole_nodes
                ),
                default=0,
            )
            count = max_size // size if max_size else max(typed) // size + 1
            return Array(elem, count=count) if count > 1 else elem
        return Struct(fields=dict(sorted(typed.items())))

    @staticmethod
    def _is_scalar(tc: TypeConstant) -> bool:
        # pointers are word-sized integers in the lattice but not array elements interchangeable with them
        return isinstance(tc, (Int, Float)) and not isinstance(tc, Pointer)

    @staticmethod
    def _array_size(tc: Array) -> int | None:
        """
        The size of an array of scalars in bytes. None for other elements or an unknown count.
        """
        if not SimpleSolver._is_scalar(tc.element) or not isinstance(tc.count, int):
            return None
        return tc.count * tc.element.size

    def _is_negative_offset(self, offset: int) -> bool:
        # offsets that wrapped around into the unsigned range are negative offsets in disguise
        return offset < 0 or offset >= 1 << (self.bits - 1)

    def _bounded(self, tc: TypeConstant | None) -> TypeConstant | None:
        """
        ``tc``, or a pointer to an unknown type when it nests deeper than :data:`MAX_TYPE_NESTING`. ``None``,
        which is how :meth:`_determine` says it has no solution, passes through unchanged.

        Every solution this solver inlines into another one goes through here. A type variable dereferenced
        through a chain of loads solves to a pointer to a struct whose field is the next link, so inlining one
        into the next makes a type as deep as the chain is long: 535 nodes, alternating pointer and struct, on
        one x86 PE sample. Nothing downstream survives that -- hashing such a type recurses four Python frames
        per link and printing it five, so the first traversal of it exhausts the interpreter's stack and Clinic
        drops every variable type in the function.
        """
        if tc is not None and self._nests_deeper_than(tc, MAX_TYPE_NESTING):
            return self._pointer_class()(Bottom_)
        return tc

    @staticmethod
    def _nests_deeper_than(tc: TypeConstant, limit: int) -> bool:
        """
        Whether ``tc`` nests more than ``limit`` levels deep.

        Walked level by level and abandoned as soon as the answer is known, so asking the question is never itself
        a deep recursion -- which is the whole point, because the types this is asked about are the ones no
        recursive traversal survives.

        It measures the shortest path to a node: a subtype reached twice is expanded the first time only. A
        type that named one subtype both beside its root and at the end of a long chain would therefore pass
        this bound while hashing it still exhausted the stack.
        """
        frontier = [tc]
        seen = {id(tc)}
        for _ in range(limit):
            children = []
            for node in frontier:
                if isinstance(node, Pointer):
                    nested = (node.basetype,)
                elif isinstance(node, Struct):
                    nested = tuple(node.fields.values())
                elif isinstance(node, Array):
                    nested = (node.element,)
                elif isinstance(node, Function):
                    nested = (*node.params, *node.outputs)
                else:
                    continue
                for child in nested:
                    if child is not None and id(child) not in seen:
                        seen.add(id(child))
                        children.append(child)
            if not children:
                return False
            frontier = children
        return True

    def _pointer_class(self) -> type[Pointer32 | Pointer64]:
        if self.bits == 32:
            return Pointer32
        if self.bits == 64:
            return Pointer64
        raise NotImplementedError(f"Unsupported bits {self.bits}")

    @staticmethod
    def dump_constraint_graph(graph: networkx.DiGraph, filename: str) -> None:
        """
        Dump the constraint graph to a file.
        """
        from networkx.drawing.nx_agraph import write_dot  # pylint:disable=import-outside-toplevel

        write_dot(graph, filename)
