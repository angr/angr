"""
Protobuf serialization helpers for the C AST defined in :mod:`c`.

The AST is serialized as a flat indexed table of :class:`CConstructNode` cmessages: every :class:`CConstruct` instance
is assigned a non-zero ``uint32`` node_id at serialize time, and child CConstructs are referenced by id. This avoids
unbounded recursion in protobuf encoding and lets :class:`PositionMapping`, ``cexterns``, and ``map_addr_to_label``
reference into the AST without duplicating subtrees.
"""
# pylint:disable=no-member,protected-access

from __future__ import annotations

import inspect
import json
import logging
import zlib
from collections import defaultdict
from collections.abc import Callable
from typing import Any

from angr import sim_variable
from angr.ailment import Block as AilBlock
from angr.ailment import Expression as AilExpression
from angr.ailment import Statement as AilStatement
from angr.ailment.expression import Convert as AilConvert
from angr.analyses.decompiler.notes import DecompilationNote
from angr.knowledge_plugins.cfg.memory_data import MemoryData
from angr.knowledge_plugins.functions import Function
from angr.protos import codegen_pb2
from angr.sim_type import SimType, SimTypeFunction
from angr.sim_variable import SimVariable

from .base import FunctionRef, InstructionMapping, PositionMapping
from .c import (
    CITE,
    CAILBlock,
    CAssignment,
    CBinaryOp,
    CBreak,
    CConstant,
    CConstruct,
    CContinue,
    CDirtyExpression,
    CDirtyStatement,
    CDoWhileLoop,
    CExpression,
    CExpressionStatement,
    CFakeVariable,
    CForLoop,
    CFunction,
    CFunctionCall,
    CGoto,
    CIfBreak,
    CIfElse,
    CIncompleteSwitchCase,
    CIndexedVariable,
    CKeptCast,
    CLabel,
    CMultiStatementExpression,
    CRegister,
    CReinterpret,
    CReturn,
    CStatements,
    CStructField,
    CStructuredCodeGenerator,
    CSwitchCase,
    CTypeCast,
    CUnaryOp,
    CUnsupportedStatement,
    CVariable,
    CVariableField,
    CVectorConvert,
    CVEXCCallExpression,
    CWhileLoop,
    cextern_sort_key,
)

_l = logging.getLogger(name=__name__)


#: (node type name, address is None) pairs already warned about; statement lists without an address are common
_WARNED_ADDRS: set[tuple[str, bool]] = set()


def _serializable_addr(node) -> int | None:
    """
    Return node.addr if it fits the unsigned proto field; otherwise warn and return None so the field is skipped.
    """
    addr = node.addr
    if addr is not None and addr >= 0:
        return addr
    key = type(node).__name__, addr is None
    if key not in _WARNED_ADDRS:
        _WARNED_ADDRS.add(key)
        reason = "no address" if addr is None else f"a negative address ({addr})"
        _l.warning(
            "%s has %s. Serializing it without the address. Further occurrences will not be logged.", key[0], reason
        )
    return None


# ---------------------------------------------------------------------------------------------------------------------
# Tag sanitization
# ---------------------------------------------------------------------------------------------------------------------


# The four dominant tag keys get typed proto fields; (key, required type) pairs.
_TYPED_TAGS = (
    ("ins_addr", int),
    ("vex_block_addr", int),
    ("vex_stmt_idx", int),
    ("is_prototype_guessed", bool),
)


def _sanitize_tags(tags: dict | None) -> tuple[tuple, codegen_pb2.CConstructTags | None]:
    """Split a tags dict into a CConstructTags message (typed fields for the dominant keys, JSON for the rest;
    entries we can't JSON-encode are dropped) plus a hashable canonical key for interning. Returns
    ``(key, None)`` for empty tag dicts."""
    if not tags:
        return (), None
    out = codegen_pb2.CConstructTags()
    key_parts = []
    any_set = False
    for k, v in tags.items():
        if not isinstance(k, str):
            continue
        typed = next((t for name, t in _TYPED_TAGS if name == k), None)
        if typed is not None and type(v) is typed:
            try:
                setattr(out, k, v)
            except ValueError:
                pass  # out of range for the proto field; fall through to the JSON encoding
            else:
                key_parts.append((k, v))
                any_set = True
                continue
        try:
            out.json_values[k] = json.dumps(v)
        except (TypeError, ValueError):
            continue  # silently drop non-JSON-serializable values; they will be missing after round-trip
        key_parts.append((k, out.json_values[k]))
        any_set = True
    if not any_set:
        return (), None
    if out.HasField("ins_addr") and out.HasField("vex_block_addr"):
        # store ins_addr as a small delta from vex_block_addr instead of a second absolute address
        out.ins_offset = out.ins_addr - out.vex_block_addr
        out.ClearField("ins_addr")
    return tuple(sorted(key_parts)), out


def _parse_tags(cmsg: codegen_pb2.CConstructTags) -> dict:
    out = {k: json.loads(v) for k, v in cmsg.json_values.items()}
    for name, _ in _TYPED_TAGS:
        if cmsg.HasField(name):
            out[name] = getattr(cmsg, name)
    if cmsg.HasField("ins_offset"):
        # ins_offset is only ever produced alongside vex_block_addr
        out["ins_addr"] = cmsg.vex_block_addr + cmsg.ins_offset
    return out


# ---------------------------------------------------------------------------------------------------------------------
# SimType / SimVariable plumbing
# ---------------------------------------------------------------------------------------------------------------------


def _simvar_to_bytes(v: SimVariable | None) -> bytes:
    """Encode a SimVariable as ``b"<ClassName>\\0<protobuf>"`` so the dispatch type tag round-trips with the payload.
    SimVariable subclasses each define their own _pb2 message; we need the type tag to know which Serializable.parse
    classmethod to dispatch through."""
    if v is None:
        return b""
    return type(v).__name__.encode("ascii") + b"\0" + v.serialize()


def _simvar_from_bytes(b: bytes) -> SimVariable | None:
    if not b:
        return None
    sep = b.index(b"\0")
    cls_name = b[:sep].decode("ascii")
    payload = b[sep + 1 :]
    cls = getattr(sim_variable, cls_name)
    return cls.parse(payload)


# ---------------------------------------------------------------------------------------------------------------------
# Serialize / parse contexts
# ---------------------------------------------------------------------------------------------------------------------


class SerializeContext:
    """
    Tracks which nodes have been serialized while walking the C AST.
    """

    __slots__ = ("_node_config", "_seen", "_simvar_pool", "_tag_pool", "_tag_pool_msgs", "_type_pool", "nodes")

    def __init__(self) -> None:
        self._seen: set[int] = set()  # stores CConstruct.idx for serialized nodes
        self.nodes: list[codegen_pb2.CConstructNode] = []
        # SimType JSON interning: json string -> ref (index+1 into Codegen.type_pool; 0 means absent)
        self._type_pool: dict[str, int] = {}
        # tag-dict interning: canonical key -> ref (index+1 into Codegen.tag_pool; 0 means no tags)
        self._tag_pool: dict[tuple, int] = {}
        self._tag_pool_msgs: list[codegen_pb2.CConstructTags] = []
        # SimVariable payload interning: payload bytes -> ref (index+1 into Codegen.simvar_pool; 0 means absent)
        self._simvar_pool: dict[bytes, int] = {}
        # out-of-line per-node display config: only nodes deviating from the defaults are recorded here
        self._node_config: list[codegen_pb2.NodeConfigEntry] = []

    def type_json_memo(self, t: SimType) -> dict | None:  # pylint:disable=unused-argument,no-self-use
        """The ``memo`` a type is encoded with; a flavor may pre-seed it so some named types are written by name."""
        return None

    def intern_type(self, t: SimType | None) -> int:
        """Intern a SimType's JSON encoding and return its ref (index+1 into the type pool); 0 for None."""
        if t is None:
            return 0
        key = json.dumps(t.to_json(memo=self.type_json_memo(t)))
        ref = self._type_pool.get(key)
        if ref is None:
            ref = len(self._type_pool) + 1
            self._type_pool[key] = ref
        return ref

    @property
    def type_pool(self) -> list[str]:
        return list(self._type_pool)  # insertion-ordered: pool[i] has ref i+1

    def intern_tags(self, tags: dict | None) -> int:
        """Intern a sanitized tags dict and return its ref (index+1 into the tag pool); 0 for no tags."""
        key, msg = _sanitize_tags(tags)
        if msg is None:
            return 0
        ref = self._tag_pool.get(key)
        if ref is None:
            ref = len(self._tag_pool) + 1
            self._tag_pool[key] = ref
            self._tag_pool_msgs.append(msg)
        return ref

    @property
    def tag_pool(self) -> list[codegen_pb2.CConstructTags]:
        return self._tag_pool_msgs

    def intern_simvar(self, v: SimVariable | None) -> int:
        """Intern a SimVariable's polymorphic payload and return its ref (index+1 into the pool); 0 for None."""
        if v is None:
            return 0
        payload = _simvar_to_bytes(v)
        ref = self._simvar_pool.get(payload)
        if ref is None:
            ref = len(self._simvar_pool) + 1
            self._simvar_pool[payload] = ref
        return ref

    @property
    def simvar_pool(self) -> list[bytes]:
        return list(self._simvar_pool)

    def add_cfuncall_config(self, node_id: int, show_demangled_name: bool, show_disambiguated_name: bool) -> None:
        entry = codegen_pb2.NodeConfigEntry(node_id=node_id)
        entry.cfuncall.show_demangled_name = show_demangled_name
        entry.cfuncall.show_disambiguated_name = show_disambiguated_name
        self._node_config.append(entry)

    @property
    def node_config(self) -> list[codegen_pb2.NodeConfigEntry]:
        return self._node_config

    def node_id(self, node) -> int:  # pylint:disable=no-self-use
        """The id a node is stored under. C nodes carry their own (CConstruct.idx)."""
        return node.idx

    def write_base_fields(self, node, pb) -> None:
        """Write the family-dependent base fields of a node."""
        # ident is always "<ClassName>_<n>" (allocated by BaseStructuredCodeGenerator.next_ident); the class name is
        # recoverable from ``kind``, so only the numeric suffix is stored.
        cls_name, _, ident_no = node.ident.rpartition("_")
        if cls_name != type(node).__name__ or not ident_no.isdigit():
            raise TypeError(f"Cannot serialize non-canonical CConstruct.ident {node.ident!r} on {type(node).__name__}")
        pb.ident_no = int(ident_no)
        pb.tags_ref = self.intern_tags(node.tags)
        if isinstance(node, CExpression):
            pb.collapsed = bool(node.collapsed)
            if node._type is not None:
                pb.expr_type_ref = self.intern_type(node._type)

    def serialize(self, node: CConstruct | None) -> int:
        """Serialize ``node`` (recursively) and return its node_id. 0 indicates absent."""
        if node is None:
            return 0
        nid = self.node_id(node)
        if nid in self._seen:
            return nid
        self._seen.add(nid)

        pb = codegen_pb2.CConstructNode()
        pb.node_id = nid
        pb.kind = _SERIALIZE_KIND_BY_CLASS[type(node)]
        self.write_base_fields(node, pb)
        _SERIALIZERS[type(node)](node, pb, self)
        self.nodes.append(pb)
        return nid


class ParseContext:
    """
    Tracks and resolves node.idx to the corresponding C AST.
    """

    __slots__ = (
        "_cfuncall_config",
        "_msg_by_id",
        "_parsed",
        "_simvar_pool",
        "_tag_pool",
        "_type_json_cache",
        "_type_pool",
        "kb",
        "project",
    )

    def __init__(
        self, nodes_msg, project=None, kb=None, type_pool=(), tag_pool=(), simvar_pool=(), node_config=None
    ) -> None:
        self._msg_by_id: dict[int, codegen_pb2.CConstructNode] = {n.node_id: n for n in nodes_msg}
        self._parsed: dict[int, Any] = {}
        # Project / KB are used to resolve Function references and similar by-address pointers at parse time.
        self.project = project
        self.kb = kb
        self._type_pool: list[str] = list(type_pool)
        self._type_json_cache: dict[int, Any] = {}
        self._tag_pool = list(tag_pool)
        self._simvar_pool = list(simvar_pool)
        # node_id -> (show_demangled_name, show_disambiguated_name); nodes not listed use the (True, True) default
        self._cfuncall_config: dict[int, tuple[bool, bool]] = {}
        for entry in node_config.config_entries if node_config is not None else ():
            if entry.WhichOneof("config") == "cfuncall":
                self._cfuncall_config[entry.node_id] = (
                    entry.cfuncall.show_demangled_name,
                    entry.cfuncall.show_disambiguated_name,
                )

    def cfuncall_config(self, node_id: int) -> tuple[bool, bool]:
        """(show_demangled_name, show_disambiguated_name) for a CFunctionCall node; defaults to (True, True)."""
        return self._cfuncall_config.get(node_id, (True, True))

    def resolve_function(self, addr: int) -> Function | FunctionRef | None:
        return self.kb.functions.function(addr) if self.kb is not None else None

    def resolve_type(self, ref: int) -> SimType | None:
        """Resolve a type-pool ref (index+1; 0 means absent) into a fresh SimType instance, arch-bound so it can
        report its size when re-rendered."""
        if ref == 0:
            return None
        loaded = self._type_json_cache.get(ref)
        if loaded is None:
            loaded = json.loads(self._type_pool[ref - 1])
            self._type_json_cache[ref] = loaded
        ty = SimType.from_json(loaded)
        if self.project is not None:
            ty = ty.with_arch(self.project.arch)
        return ty

    def resolve_simvar(self, ref: int) -> SimVariable | None:
        """Resolve a simvar-pool ref (index+1; 0 means absent) into a fresh SimVariable instance."""
        if ref == 0:
            return None
        return _simvar_from_bytes(self._simvar_pool[ref - 1])

    def resolve_tags(self, ref: int) -> dict:
        """Resolve a tag-pool ref (index+1; 0 means no tags) into a fresh tags dict."""
        if ref == 0:
            return {}
        return _parse_tags(self._tag_pool[ref - 1])

    def parser_for(self, kind: int):  # pylint:disable=no-self-use
        return _PARSERS[kind]

    def apply_base_state(self, obj, pb) -> None:
        """Restore the family-dependent base state of a parsed node."""
        obj.idx = pb.node_id
        obj.ident = f"{_CLASS_BY_KIND[pb.kind].__name__}_{pb.ident_no}"
        obj.tags = self.resolve_tags(pb.tags_ref)
        if isinstance(obj, CExpression):
            obj.collapsed = bool(pb.collapsed) if pb.HasField("collapsed") else False
            obj._type = self.resolve_type(pb.expr_type_ref)

    def resolve(self, node_id: int):
        if node_id == 0:
            return None
        if node_id in self._parsed:
            return self._parsed[node_id]
        pb = self._msg_by_id[node_id]
        obj = self.parser_for(pb.kind)(pb, self)
        self.apply_base_state(obj, pb)
        obj.codegen = None  # back-reference re-attached by set_codegen()
        self._parsed[node_id] = obj
        return obj

    def set_codegen(self, codegen) -> None:
        for node in self._parsed.values():
            node.codegen = codegen
            # CBinaryOp caches this display flag per-instance at __init__ (bypassed by parse); rebuild it here
            if isinstance(node, CBinaryOp):
                node._cstyle_null_cmp = codegen.cstyle_null_cmp


#
# Dispatch tables (populated by register_subclass at the bottom of c.py / by this module)
#

_SERIALIZE_KIND_BY_CLASS: dict[type, int] = {}
_CLASS_BY_KIND: dict[int, type] = {}
_SERIALIZERS: dict[type, Callable[[Any, codegen_pb2.CConstructNode, SerializeContext], None]] = {}
_PARSERS: dict[int, Callable[[codegen_pb2.CConstructNode, ParseContext], Any]] = {}


def _register(cls: type, kind: int, serializer: Callable, parser: Callable) -> None:
    _SERIALIZE_KIND_BY_CLASS[cls] = kind
    _CLASS_BY_KIND[kind] = cls
    _SERIALIZERS[cls] = serializer
    _PARSERS[kind] = parser


#
# Subtree parsing/serialization
#


def serialize_subtree(root: CConstruct) -> bytes:
    """Serialize an AST subtree as a Codegen envelope carrying only the indexed table + root_id. For testing and any
    caller that wants to round-trip a CConstruct without a full codegen object."""
    ctx = SerializeContext()
    root_id = ctx.serialize(root)
    msg = codegen_pb2.Codegen()
    msg.root_id = root_id
    msg.nodes.extend(ctx.nodes)
    msg.type_pool.extend(ctx.type_pool)
    msg.tag_pool.extend(ctx.tag_pool)
    msg.simvar_pool.extend(ctx.simvar_pool)
    msg.node_config.config_entries.extend(ctx.node_config)
    return msg.SerializeToString()


def parse_subtree(data: bytes, project=None, kb=None) -> CConstruct | None:
    msg = codegen_pb2.Codegen()
    msg.ParseFromString(data)
    ctx = ParseContext(
        msg.nodes,
        project=project,
        kb=kb,
        type_pool=msg.type_pool,
        tag_pool=msg.tag_pool,
        simvar_pool=msg.simvar_pool,
        node_config=msg.node_config,
    )
    return ctx.resolve(msg.root_id)


#
# Position mapping serialization
#


def _serialize_position_mappings(pos_to_node, pos_to_addr, ctx: SerializeContext, out_msg) -> None:
    """Serialize map_pos_to_node and map_pos_to_addr into one merged entry table: the two maps mostly contain
    identical (start, length, node) entries, so each merged entry carries membership flags instead."""
    merged: dict[tuple[int, int, int], list[bool]] = {}  # (start, length, node_id) -> [in_node, in_addr]
    for pm, slot in ((pos_to_node, 0), (pos_to_addr, 1)):
        if pm is None:
            continue
        for elem in pm.values():
            obj = elem.obj
            if obj is None or type(obj) not in _SERIALIZE_KIND_BY_CLASS:
                continue
            flags = merged.setdefault((elem.start, elem.length, ctx.serialize(obj)), [False, False])
            flags[slot] = True
    for (start, length, node_id), (in_node, in_addr) in merged.items():
        entry = out_msg.entries.add()
        entry.start = start
        entry.length = length
        entry.node_id = node_id
        entry.in_pos_to_node = in_node
        entry.in_pos_to_addr = in_addr


def _parse_position_mappings(pm_msg, ctx: ParseContext):
    pos_to_node = PositionMapping()
    pos_to_addr = PositionMapping()
    for entry in pm_msg.entries:
        obj = ctx.resolve(entry.node_id) if entry.node_id != 0 else None
        if entry.in_pos_to_node:
            pos_to_node.add_mapping(entry.start, entry.length, obj)
        if entry.in_pos_to_addr:
            pos_to_addr.add_mapping(entry.start, entry.length, obj)
    return pos_to_node, pos_to_addr


def _serialize_instruction_mapping(im, out_msg) -> None:
    if im is None:
        return
    for elem in im.values():
        entry = out_msg.entries.add()
        entry.ins_addr = elem.ins_addr
        entry.posmap_pos = elem.posmap_pos


def _parse_instruction_mapping(im_msg):
    im = InstructionMapping()
    for entry in im_msg.entries:
        im.add_mapping(entry.ins_addr, entry.posmap_pos)
    return im


#
# Codegen serialization
#


def _serialize_notes(notes: dict | None, out_msg) -> None:
    """notes: dict[str, DecompilationNote]. Each DecompilationNote is serialized to JSON."""
    if not notes:
        return
    for k, note in notes.items():
        out_msg[k] = note.to_json()


def _parse_notes(notes_msg):
    return {k: DecompilationNote.from_json(blob) for k, blob in notes_msg.items()}


def _serialize_const_formats(const_formats: dict | None, out_repeated) -> None:
    """const_formats: dict[IdentType, dict[str, bool]]; IdentType = tuple[int, int, str]."""
    if not const_formats:
        return
    for ident, fmt in const_formats.items():
        entry = out_repeated.add()
        entry.ident_ins_addr = ident[0]
        entry.ident_kind = ident[1]
        entry.ident_value = ident[2]
        for k, v in fmt.items():
            entry.fmt[k] = bool(v)


def _parse_const_formats(entries):
    result = {}
    for entry in entries:
        key = (entry.ident_ins_addr, entry.ident_kind, entry.ident_value)
        result[key] = dict(entry.fmt)
    return result


# Display-option attribute names round-tripped on Codegen, derived from the descriptor so the proto stays the
# single source of truth. Display options are the trailing field block in the Codegen message (see codegen.proto):
# every optional scalar field from ``indent`` onward is a display option (repeated and message-typed fields with
# higher numbers, e.g. vla_dims, are data fields, not display options).
_DISPLAY_OPTION_FIELD_FIRST = codegen_pb2.Codegen.DESCRIPTOR.fields_by_name["indent"].number
_DISPLAY_OPTION_ATTRS = tuple(
    f.name
    for f in codegen_pb2.Codegen.DESCRIPTOR.fields
    if f.number >= _DISPLAY_OPTION_FIELD_FIRST and not f.is_repeated and f.message_type is None
)
# Constructor defaults for the display options, so a deserialized codegen has the same values a fresh one would for
# options that were not serialized (an option whose value is None, e.g. max_str_len, is skipped on serialize).
_CODEGEN_CTOR_DEFAULTS = {
    name: param.default
    for name, param in inspect.signature(CStructuredCodeGenerator.__init__).parameters.items()
    if param.default is not inspect.Parameter.empty
}
_DISPLAY_OPTION_DEFAULTS = {
    attr: _CODEGEN_CTOR_DEFAULTS[attr] for attr in _DISPLAY_OPTION_ATTRS if attr in _CODEGEN_CTOR_DEFAULTS
}


def serialize_codegen(codegen) -> codegen_pb2.Codegen:
    """Build a Codegen cmessage from a live CStructuredCodeGenerator instance."""
    msg = codegen_pb2.Codegen()
    ctx = SerializeContext()

    if codegen.cfunc is not None:
        msg.root_id = ctx.serialize(codegen.cfunc)

    if codegen.text is not None:
        msg.text_z = zlib.compress(codegen.text.encode("utf-8"))
    if getattr(codegen, "flavor", None) is not None:
        msg.flavor = codegen.flavor

    _serialize_position_mappings(codegen.map_pos_to_node, codegen.map_pos_to_addr, ctx, msg.pos_maps)
    _serialize_instruction_mapping(codegen.map_addr_to_pos, msg.map_addr_to_pos)
    # map_ast_to_pos is derivable from map_pos_to_node, so it is rebuilt after parse instead of serialized.
    for (addr, idx), label in (codegen.map_addr_to_label or {}).items():
        entry = msg.map_addr_to_label.add()
        entry.addr = addr
        if idx is not None:
            entry.idx = idx
        entry.label_id = ctx.serialize(label)
    if codegen.cexterns:
        # cexterns is a set, whose iteration order varies from run to run. Emit it in the same rename-independent
        # order the renderer uses, so the same codegen always serializes to the same bytes.
        for v in sorted(codegen.cexterns, key=cextern_sort_key):
            msg.cexterns_ids.append(ctx.serialize(v))

    # VLA runtime dimensions (SimVariable -> CExpression), so ``uint8_t <name>[<dim>];`` re-renders after reload.
    for var, dim_cexpr in (getattr(codegen, "_array_length_cexprs", None) or {}).items():
        entry = msg.vla_dims.add()
        entry.simvar_ref = ctx.intern_simvar(var)
        entry.node_id = ctx.serialize(dim_cexpr)

    if codegen.expr_comments:
        for k, v in codegen.expr_comments.items():
            msg.expr_comments[k] = v
    if codegen.stmt_comments:
        for k, v in codegen.stmt_comments.items():
            msg.stmt_comments[k] = v
    _serialize_notes(codegen.notes, msg.notes_json)
    _serialize_const_formats(codegen.const_formats, msg.const_formats)

    for attr in _DISPLAY_OPTION_ATTRS:
        # ``indent`` is stored on the codegen as ``_indent``; every other display option matches the proto field name.
        cg_attr = "_indent" if attr == "indent" else attr
        if not hasattr(codegen, cg_attr):
            continue
        value = getattr(codegen, cg_attr)
        if value is None:
            continue
        setattr(msg, attr, value)

    # The flat AST node table is filled in by ctx.serialize during the recursive calls above.
    msg.nodes.extend(ctx.nodes)
    msg.type_pool.extend(ctx.type_pool)
    msg.tag_pool.extend(ctx.tag_pool)
    msg.simvar_pool.extend(ctx.simvar_pool)
    msg.node_config.config_entries.extend(ctx.node_config)
    return msg


def _rebuild_ast_to_pos(pos_to_node):
    """Mirror of the logic in :meth:`CStructuredCodeGenerator.render_text` that builds ``map_ast_to_pos`` from
    ``pos_to_node``. Used after parse to restore the cross-reference map."""
    ast_to_pos = defaultdict(set)
    if pos_to_node is None:
        return ast_to_pos
    for elem, node in pos_to_node.items():
        obj = node.obj
        if isinstance(obj, CConstant):
            ast_to_pos[obj.value].add(elem)
        elif isinstance(obj, CVariable):
            ast_to_pos[obj.unified_variable if obj.unified_variable is not None else obj.variable].add(elem)
        elif isinstance(obj, CFunctionCall):
            key = obj.callee_func if obj.callee_func is not None else obj.callee_target
            ast_to_pos[key].add(elem)
        elif isinstance(obj, CStructField):
            ast_to_pos[(obj.struct_type, obj.offset)].add(elem)
        else:
            ast_to_pos[obj].add(elem)
    return ast_to_pos


def parse_codegen(msg, *, project=None, kb=None, func=None):
    """Create a CStructuredCodeGenerator from a Codegen cmessage. Bypasses __init__ (which runs the full
    decompilation pipeline) and populates the attributes directly. The parsed instance is suitable for display,
    navigation, and cache-validity checks; re-rendering and re-running analyses require ``project`` / ``func`` /
    ``kb`` to be reattached. Decompilation variables are read from ``kb.dec_variables``."""
    cg = CStructuredCodeGenerator.__new__(CStructuredCodeGenerator)
    ctx = ParseContext(
        msg.nodes,
        project=project,
        kb=kb,
        type_pool=msg.type_pool,
        tag_pool=msg.tag_pool,
        simvar_pool=msg.simvar_pool,
        node_config=msg.node_config,
    )

    # Create the AST.
    cg.cfunc = ctx.resolve(msg.root_id) if msg.root_id != 0 else None

    # Base / display state.
    cg.text = zlib.decompress(msg.text_z).decode("utf-8") if msg.HasField("text_z") else None
    cg.flavor = msg.flavor if msg.HasField("flavor") else None
    cg.notes = _parse_notes(msg.notes_json)
    cg.expr_comments = dict(msg.expr_comments)
    cg.stmt_comments = dict(msg.stmt_comments)
    cg.const_formats = _parse_const_formats(msg.const_formats)
    cg.ident_counters = {}
    # resume idx allocation past every deserialized node so nodes created later stay unique
    cg._next_node_idx = max((n.node_id for n in msg.nodes), default=0) + 1

    cg.map_pos_to_node, cg.map_pos_to_addr = _parse_position_mappings(msg.pos_maps, ctx)
    cg.map_addr_to_pos = _parse_instruction_mapping(msg.map_addr_to_pos)
    # map_ast_to_pos is not serialized; it is rebuilt below from map_pos_to_node.
    cg.map_ast_to_pos = _rebuild_ast_to_pos(cg.map_pos_to_node)

    cg.map_addr_to_label = {}
    for entry in msg.map_addr_to_label:
        idx = entry.idx
        cg.map_addr_to_label[(entry.addr, idx)] = ctx.resolve(entry.label_id)

    cg.cexterns = {ctx.resolve(i) for i in msg.cexterns_ids} if msg.cexterns_ids else None

    # VLA runtime dimensions; keys are value-equal to the unified variables used at render time.
    cg._array_length_cexprs = {}
    for entry in msg.vla_dims:
        var = ctx.resolve_simvar(entry.simvar_ref)
        if var is not None:
            cg._array_length_cexprs[var] = ctx.resolve(entry.node_id)

    # Display options: those present in the cmessage override the constructor defaults; options that were not
    # serialized (a None value, e.g. max_str_len) fall back to the constructor default so the attribute exists.
    for attr in _DISPLAY_OPTION_ATTRS:
        cg_attr = "_indent" if attr == "indent" else attr
        if msg.HasField(attr):
            setattr(cg, cg_attr, getattr(msg, attr))
        elif attr in _DISPLAY_OPTION_DEFAULTS:
            setattr(cg, cg_attr, _DISPLAY_OPTION_DEFAULTS[attr])

    # Runtime / back-reference state — caller-provided.
    cg.project = project
    cg._func = func
    cg._func_args = None
    cg._cfg = None
    cg._sequence = None
    cg.kb = kb
    cg.externs = set()
    # codegen._variables_in_use is the same {SimVariable: CVariable} dict the CFunction carries (and serializes).
    cg._variables_in_use = cg.cfunc.variables_in_use if cg.cfunc is not None else None
    cg._inlined_strings = set()
    cg._function_pointers = set()
    cg._accessed_data_addrs = None
    cg.ailexpr2cnode = None
    cg.cnode2ailexpr = None
    cg._handlers = None  # callers that want to re-render should construct a fresh CStructuredCodeGenerator
    # indent_delta (from the indent_size option) is not serialized; restore the default so re-rendering works.
    from .c import INDENT_DELTA  # pylint:disable=import-outside-toplevel

    cg.indent_delta = INDENT_DELTA
    # Wire the CFunction's variable manager only when kb.dec_variables already has one; creating an empty manager
    # here would fool the decompiler's fast-path gate.
    if cg.cfunc is not None:
        has_dvars = kb is not None and func is not None and func.addr in kb.dec_variables
        cg.cfunc.variable_manager = kb.dec_variables[func.addr] if has_dvars else None

    # Re-attach codegen back-references on every AST node.
    ctx.set_codegen(cg)
    return cg


# ---------------------------------------------------------------------------------------------------------------------
# Per-class serializers / parsers (registered by register_all()).
# ---------------------------------------------------------------------------------------------------------------------


# -----------------------------------------------------------------------------------------------------------------
# Trivial subclasses (no payload beyond base fields).
# -----------------------------------------------------------------------------------------------------------------
def _ser_cbreak(_node, pb, _ctx):
    pb.cbreak.SetInParent()


def _parse_cbreak(_pb, _ctx):
    return CBreak.__new__(CBreak)


def _ser_ccontinue(_node, pb, _ctx):
    pb.ccontinue.SetInParent()


def _parse_ccontinue(_pb, _ctx):
    return CContinue.__new__(CContinue)


# -----------------------------------------------------------------------------------------------------------------
# Plain-primitive subclasses.
# -----------------------------------------------------------------------------------------------------------------
def _ser_clabel(node, pb, _ctx):
    pb.clabel.name = node.name


def _parse_clabel(pb, _ctx):
    obj = CLabel.__new__(CLabel)
    obj.name = pb.clabel.name
    return obj


def _ser_cregister(node, pb, _ctx):
    pb.creg.reg = node.reg


def _parse_cregister(pb, _ctx):
    obj = CRegister.__new__(CRegister)
    obj.reg = pb.creg.reg
    return obj


# -----------------------------------------------------------------------------------------------------------------
# Simple statements (children-only).
# -----------------------------------------------------------------------------------------------------------------
def _ser_cstatements(node, pb, ctx):
    for stmt in node.statements:
        pb.cstatements.statements_ids.append(ctx.serialize(stmt))
    addr = _serializable_addr(node)
    if addr is not None:
        pb.cstatements.addr = addr


def _parse_cstatements(pb, ctx):
    obj = CStatements.__new__(CStatements)
    obj.statements = [ctx.resolve(i) for i in pb.cstatements.statements_ids]
    obj.addr = pb.cstatements.addr if pb.cstatements.HasField("addr") else None
    return obj


def _ser_cassignment(node, pb, ctx):
    pb.cassignment.lhs_id = ctx.serialize(node.lhs)
    pb.cassignment.rhs_id = ctx.serialize(node.rhs)


def _parse_cassignment(pb, ctx):
    obj = CAssignment.__new__(CAssignment)
    obj.lhs = ctx.resolve(pb.cassignment.lhs_id)
    obj.rhs = ctx.resolve(pb.cassignment.rhs_id)
    return obj


def _ser_cexprstmt(node, pb, ctx):
    pb.cexpression_stmt.expr_id = ctx.serialize(node.expr)
    pb.cexpression_stmt.returning = node.returning


def _parse_cexprstmt(pb, ctx):
    obj = CExpressionStatement.__new__(CExpressionStatement)
    obj.expr = ctx.resolve(pb.cexpression_stmt.expr_id)
    obj.returning = pb.cexpression_stmt.returning
    return obj


def _ser_creturn(node, pb, ctx):
    if node.retval is not None:
        pb.creturn.retval_id = ctx.serialize(node.retval)


def _parse_creturn(pb, ctx):
    obj = CReturn.__new__(CReturn)
    obj.retval = ctx.resolve(pb.creturn.retval_id) if pb.creturn.HasField("retval_id") else None
    return obj


def _ser_cifbreak(node, pb, ctx):
    pb.cifbreak.condition_id = ctx.serialize(node.condition)
    pb.cifbreak.cstyle_ifs = node.cstyle_ifs


def _parse_cifbreak(pb, ctx):
    obj = CIfBreak.__new__(CIfBreak)
    obj.condition = ctx.resolve(pb.cifbreak.condition_id)
    obj.cstyle_ifs = pb.cifbreak.cstyle_ifs
    return obj


def _ser_cdirtystmt(node, pb, ctx):
    pb.cdirty_stmt.dirty_id = ctx.serialize(node.dirty)


def _parse_cdirtystmt(pb, ctx):
    obj = CDirtyStatement.__new__(CDirtyStatement)
    obj.dirty = ctx.resolve(pb.cdirty_stmt.dirty_id)
    return obj


# -----------------------------------------------------------------------------------------------------------------
# Loop family.
# -----------------------------------------------------------------------------------------------------------------
def _ser_cwhile(node, pb, ctx):
    if node.condition is not None:
        pb.cwhile.condition_id = ctx.serialize(node.condition)
    if node.body is not None:
        pb.cwhile.body_id = ctx.serialize(node.body)


def _parse_cwhile(pb, ctx):
    obj = CWhileLoop.__new__(CWhileLoop)
    obj.condition = ctx.resolve(pb.cwhile.condition_id) if pb.cwhile.HasField("condition_id") else None
    obj.body = ctx.resolve(pb.cwhile.body_id) if pb.cwhile.HasField("body_id") else None
    return obj


def _ser_cdowhile(node, pb, ctx):
    if node.condition is not None:
        pb.cdowhile.condition_id = ctx.serialize(node.condition)
    if node.body is not None:
        pb.cdowhile.body_id = ctx.serialize(node.body)


def _parse_cdowhile(pb, ctx):
    obj = CDoWhileLoop.__new__(CDoWhileLoop)
    obj.condition = ctx.resolve(pb.cdowhile.condition_id) if pb.cdowhile.HasField("condition_id") else None
    obj.body = ctx.resolve(pb.cdowhile.body_id) if pb.cdowhile.HasField("body_id") else None
    return obj


def _ser_cfor(node, pb, ctx):
    if node.initializer is not None:
        pb.cfor.initializer_id = ctx.serialize(node.initializer)
    if node.condition is not None:
        pb.cfor.condition_id = ctx.serialize(node.condition)
    if node.iterator is not None:
        pb.cfor.iterator_id = ctx.serialize(node.iterator)
    if node.body is not None:
        pb.cfor.body_id = ctx.serialize(node.body)


def _parse_cfor(pb, ctx):
    obj = CForLoop.__new__(CForLoop)
    body = pb.cfor
    obj.initializer = ctx.resolve(body.initializer_id) if body.HasField("initializer_id") else None
    obj.condition = ctx.resolve(body.condition_id) if body.HasField("condition_id") else None
    obj.iterator = ctx.resolve(body.iterator_id) if body.HasField("iterator_id") else None
    obj.body = ctx.resolve(body.body_id) if body.HasField("body_id") else None
    return obj


# -----------------------------------------------------------------------------------------------------------------
# If / switch / goto / label.
# -----------------------------------------------------------------------------------------------------------------
def _ser_cifelse(node, pb, ctx):
    for cond, stmt in node.condition_and_nodes:
        entry = pb.cifelse.condition_and_nodes.add()
        entry.condition_id = ctx.serialize(cond)
        if stmt is not None:
            entry.statement_id = ctx.serialize(stmt)
    if node.else_node is not None:
        pb.cifelse.else_node_id = ctx.serialize(node.else_node)
    pb.cifelse.simplify_else_scope = node.simplify_else_scope
    pb.cifelse.cstyle_ifs = node.cstyle_ifs


def _parse_cifelse(pb, ctx):
    obj = CIfElse.__new__(CIfElse)
    body = pb.cifelse
    obj.condition_and_nodes = [
        (ctx.resolve(e.condition_id), ctx.resolve(e.statement_id) if e.HasField("statement_id") else None)
        for e in body.condition_and_nodes
    ]
    obj.else_node = ctx.resolve(body.else_node_id) if body.HasField("else_node_id") else None
    obj.simplify_else_scope = body.simplify_else_scope
    obj.cstyle_ifs = body.cstyle_ifs
    return obj


_UINT64_RANGE = 1 << 64


def _ser_cswitch(node, pb, ctx):
    pb.cswitch.switch_id = ctx.serialize(node.switch)
    for case_ids, stmts in node.cases:
        entry = pb.cswitch.cases.add()
        labels = case_ids if isinstance(case_ids, tuple) else (case_ids,)
        # A label taken from a comparison constant is the constant's unsigned value, so `case -2:` on a
        # 64-bit switch arrives as 0xfffffffffffffffe, while a label from elsewhere can be a small negative
        # number. Store the raw 64-bit value either way, and say which labels to read back as negative only
        # when one of them is, so a switch with no negative label writes exactly the bytes it always has.
        signed = [label < 0 for label in labels]
        for label, label_signed in zip(labels, signed):
            entry.case_ids.append(label + _UINT64_RANGE if label_signed else label)
        if any(signed):
            entry.case_ids_signed.extend(signed)
        entry.statements_id = ctx.serialize(stmts)
    if node.default is not None:
        pb.cswitch.default_id = ctx.serialize(node.default)


def _parse_case_ids(entry):
    """One entry's case labels, giving back the sign of the ones ``_ser_cswitch`` stored as raw patterns."""
    signed = entry.case_ids_signed
    case_ids = [
        case_id - _UINT64_RANGE if idx < len(signed) and signed[idx] else case_id
        for idx, case_id in enumerate(entry.case_ids)
    ]
    return tuple(case_ids) if len(case_ids) > 1 else case_ids[0]


def _parse_cswitch(pb, ctx):
    obj = CSwitchCase.__new__(CSwitchCase)
    body = pb.cswitch
    obj.switch = ctx.resolve(body.switch_id)
    obj.cases = [(_parse_case_ids(e), ctx.resolve(e.statements_id)) for e in body.cases]
    obj.default = ctx.resolve(body.default_id) if body.HasField("default_id") else None
    obj.switch_bits = None
    return obj


def _ser_cincomplete_switch(node, pb, ctx):
    pb.cincomplete_switch.head_id = ctx.serialize(node.head)
    for case_addr, stmts in node.cases:
        entry = pb.cincomplete_switch.cases.add()
        entry.case_addr = case_addr
        entry.statements_id = ctx.serialize(stmts)


def _parse_cincomplete_switch(pb, ctx):
    obj = CIncompleteSwitchCase.__new__(CIncompleteSwitchCase)
    body = pb.cincomplete_switch
    obj.head = ctx.resolve(body.head_id)
    obj.cases = [(e.case_addr, ctx.resolve(e.statements_id)) for e in body.cases]
    return obj


def _ser_cgoto(node, pb, ctx):
    if isinstance(node.target, int):
        pb.cgoto.target_int = node.target
    else:
        pb.cgoto.target_expr_id = ctx.serialize(node.target)
    if node.target_idx is not None:
        pb.cgoto.target_idx = node.target_idx


def _parse_cgoto(pb, ctx):
    obj = CGoto.__new__(CGoto)
    which = pb.cgoto.WhichOneof("target")
    if which == "target_int":
        obj.target = pb.cgoto.target_int
    elif which == "target_expr_id":
        obj.target = ctx.resolve(pb.cgoto.target_expr_id)
    else:
        obj.target = 0  # should not happen but be defensive
    obj.target_idx = pb.cgoto.target_idx
    return obj


# -----------------------------------------------------------------------------------------------------------------
# Expressions.
# -----------------------------------------------------------------------------------------------------------------
def _ser_cunop(node, pb, ctx):
    pb.cunop.op = node.op
    pb.cunop.operand_id = ctx.serialize(node.operand)


def _parse_cunop(pb, ctx):
    obj = CUnaryOp.__new__(CUnaryOp)
    obj.op = pb.cunop.op
    obj.operand = ctx.resolve(pb.cunop.operand_id)
    return obj


def _ser_cbinop(node, pb, ctx):
    pb.cbinop.op = node.op
    pb.cbinop.lhs_id = ctx.serialize(node.lhs)
    pb.cbinop.rhs_id = ctx.serialize(node.rhs)
    pb.cbinop.common_type_ref = ctx.intern_type(node.common_type)


def _parse_cbinop(pb, ctx):
    obj = CBinaryOp.__new__(CBinaryOp)
    obj.op = pb.cbinop.op
    obj.lhs = ctx.resolve(pb.cbinop.lhs_id)
    obj.rhs = ctx.resolve(pb.cbinop.rhs_id)
    obj.common_type = ctx.resolve_type(pb.cbinop.common_type_ref)
    obj._cstyle_null_cmp = False  # rebuilt from codegen flags after set_codegen; safe default
    return obj


def _ser_ctypecast(node, pb, ctx):
    pb.ctypecast.src_type_ref = ctx.intern_type(node.src_type)
    pb.ctypecast.dst_type_ref = ctx.intern_type(node.dst_type)
    pb.ctypecast.expr_id = ctx.serialize(node.expr)


def _parse_ctypecast(pb, ctx):
    obj = CTypeCast.__new__(CTypeCast)
    obj.src_type = ctx.resolve_type(pb.ctypecast.src_type_ref)
    obj.dst_type = ctx.resolve_type(pb.ctypecast.dst_type_ref)
    obj.expr = ctx.resolve(pb.ctypecast.expr_id)
    return obj


def _ser_creinterpret(node, pb, ctx):
    pb.creinterpret.src_type_ref = ctx.intern_type(node.src_type)
    pb.creinterpret.dst_type_ref = ctx.intern_type(node.dst_type)
    pb.creinterpret.expr_id = ctx.serialize(node.expr)


def _parse_creinterpret(pb, ctx):
    obj = CReinterpret.__new__(CReinterpret)
    obj.src_type = ctx.resolve_type(pb.creinterpret.src_type_ref)
    obj.dst_type = ctx.resolve_type(pb.creinterpret.dst_type_ref)
    obj.expr = ctx.resolve(pb.creinterpret.expr_id)
    return obj


def _ser_cite(node, pb, ctx):
    pb.cite.cond_id = ctx.serialize(node.cond)
    pb.cite.iftrue_id = ctx.serialize(node.iftrue)
    pb.cite.iffalse_id = ctx.serialize(node.iffalse)


def _parse_cite(pb, ctx):
    obj = CITE.__new__(CITE)
    obj.cond = ctx.resolve(pb.cite.cond_id)
    obj.iftrue = ctx.resolve(pb.cite.iftrue_id)
    obj.iffalse = ctx.resolve(pb.cite.iffalse_id)
    return obj


def _ser_cmulti(node, pb, ctx):
    pb.cmulti_stmt_expr.stmts_id = ctx.serialize(node.stmts)
    pb.cmulti_stmt_expr.expr_id = ctx.serialize(node.expr)


def _parse_cmulti(pb, ctx):
    obj = CMultiStatementExpression.__new__(CMultiStatementExpression)
    obj.stmts = ctx.resolve(pb.cmulti_stmt_expr.stmts_id)
    obj.expr = ctx.resolve(pb.cmulti_stmt_expr.expr_id)
    return obj


def _ser_cvex(node, pb, ctx):
    pb.cvex_ccall.callee = node.callee
    for op in node.operands:
        pb.cvex_ccall.operands_ids.append(ctx.serialize(op))


def _parse_cvex(pb, ctx):
    obj = CVEXCCallExpression.__new__(CVEXCCallExpression)
    obj.callee = pb.cvex_ccall.callee
    obj.operands = [ctx.resolve(i) for i in pb.cvex_ccall.operands_ids]
    return obj


# -----------------------------------------------------------------------------------------------------------------
# Variables and structs.
# -----------------------------------------------------------------------------------------------------------------
def _ser_cstructfield(node, pb, ctx):
    pb.cstruct_field.struct_type_ref = ctx.intern_type(node.struct_type)
    pb.cstruct_field.offset = node.offset
    pb.cstruct_field.field = node.field


def _parse_cstructfield(pb, ctx):
    obj = CStructField.__new__(CStructField)
    obj.struct_type = ctx.resolve_type(pb.cstruct_field.struct_type_ref)
    obj.offset = pb.cstruct_field.offset
    obj.field = pb.cstruct_field.field
    return obj


def _ser_cfakevar(node, pb, ctx):
    pb.cfake_var.name = node.name
    ty = getattr(node, "_type", None)
    if ty is not None:
        pb.cfake_var.type_ref = ctx.intern_type(ty)


def _parse_cfakevar(pb, ctx):
    obj = CFakeVariable.__new__(CFakeVariable)
    obj.name = pb.cfake_var.name
    # _type is restored by ParseContext.resolve via expr_type_ref on the wrapper; CFakeVariable also has _type
    # in __slots__, set there too if present in body.
    if pb.cfake_var.type_ref:
        obj._type = ctx.resolve_type(pb.cfake_var.type_ref)
    return obj


def _ser_cvar(node, pb, ctx):
    pb.cvar.variable_ref = ctx.intern_simvar(node.variable)
    if node.unified_variable is not None:
        pb.cvar.unified_variable_ref = ctx.intern_simvar(node.unified_variable)
    if node.variable_type is not None:
        pb.cvar.variable_type_ref = ctx.intern_type(node.variable_type)
    if node.vvar_id is not None:
        pb.cvar.vvar_id = node.vvar_id


def _parse_cvar(pb, ctx):
    obj = CVariable.__new__(CVariable)
    body = pb.cvar
    obj.variable = ctx.resolve_simvar(body.variable_ref)
    obj.unified_variable = ctx.resolve_simvar(body.unified_variable_ref)
    obj.variable_type = ctx.resolve_type(body.variable_type_ref)
    obj.vvar_id = body.vvar_id if body.HasField("vvar_id") else None
    return obj


def _ser_cidxvar(node, pb, ctx):
    pb.cindexed_var.variable_id = ctx.serialize(node.variable)
    pb.cindexed_var.index_id = ctx.serialize(node.index)
    ty = getattr(node, "_type", None)
    if ty is not None:
        pb.cindexed_var.type_ref = ctx.intern_type(ty)


def _parse_cidxvar(pb, ctx):
    obj = CIndexedVariable.__new__(CIndexedVariable)
    body = pb.cindexed_var
    obj.variable = ctx.resolve(body.variable_id)
    obj.index = ctx.resolve(body.index_id)
    if body.type_ref:
        obj._type = ctx.resolve_type(body.type_ref)
    return obj


def _ser_cvarfield(node, pb, ctx):
    pb.cvar_field.variable_id = ctx.serialize(node.variable)
    pb.cvar_field.field_id = ctx.serialize(node.field)
    pb.cvar_field.var_is_ptr = node.var_is_ptr
    if node.stl_accessor is not None:
        pb.cvar_field.stl_accessor = node.stl_accessor


def _parse_cvarfield(pb, ctx):
    obj = CVariableField.__new__(CVariableField)
    body = pb.cvar_field
    obj.variable = ctx.resolve(body.variable_id)
    obj.field = ctx.resolve(body.field_id)
    obj.var_is_ptr = body.var_is_ptr
    obj.stl_accessor = body.stl_accessor if body.HasField("stl_accessor") else None
    return obj


# -----------------------------------------------------------------------------------------------------------------
# CConstant (heterogeneous value + reference_values).
# -----------------------------------------------------------------------------------------------------------------
def _set_const_int(body, v: int) -> None:
    """Store an int into a message with ``int64 int_value`` / ``bytes big_int_value`` oneof arms. Values outside
    the int64 range (e.g. the u64 page mask 0xfffffffffffff000) go into big_int_value as signed little-endian."""
    if -(1 << 63) <= v < (1 << 63):
        body.int_value = v
    else:
        body.big_int_value = v.to_bytes((v.bit_length() + 8) // 8, "little", signed=True)


def _ser_cconst(node, pb, ctx):
    _write_constant(node, pb.cconst, ctx)


def _write_constant(node, body, ctx, reference_values=None):
    """Write a constant's value, type and reference values (``node.reference_values`` unless given) into a
    CConstantMsg."""
    if isinstance(node.value, bool):
        body.int_value = int(node.value)
    elif isinstance(node.value, int):
        _set_const_int(body, node.value)
    elif isinstance(node.value, float):
        body.float_value = node.value
    elif isinstance(node.value, str):
        body.str_value = node.value
    body.type_ref = ctx.intern_type(node._type)
    if reference_values is None:
        reference_values = node.reference_values
    if reference_values:
        for ty, val in reference_values.items():
            entry = body.reference_values.add()
            entry.type_ref = ctx.intern_type(ty)
            if isinstance(val, bool):
                entry.int_value = int(val)
            elif isinstance(val, int):
                _set_const_int(entry, val)
            elif isinstance(val, bytes):
                entry.raw_bytes = val
            elif isinstance(val, str):
                entry.str_value = val
            elif isinstance(val, MemoryData):
                entry.memory_data = val.serialize()
            elif isinstance(val, (Function, FunctionRef)):
                entry.func_addr = val.addr
            # other types intentionally dropped


def _parse_cconst(pb, ctx):
    obj = CConstant.__new__(CConstant)
    _read_constant(obj, pb.cconst, ctx)
    return obj


def _read_constant(obj, body, ctx) -> None:
    """Restore a constant's value, type and reference values from a CConstantMsg."""
    which = body.WhichOneof("value")
    if which == "int_value":
        obj.value = body.int_value
    elif which == "big_int_value":
        obj.value = int.from_bytes(body.big_int_value, "little", signed=True)
    elif which == "float_value":
        obj.value = body.float_value
    elif which == "str_value":
        obj.value = body.str_value
    else:
        obj.value = None
    obj._type = ctx.resolve_type(body.type_ref)
    if body.reference_values:
        refs = {}
        for entry in body.reference_values:
            key = ctx.resolve_type(entry.type_ref)
            w = entry.WhichOneof("value")
            if w == "int_value":
                refs[key] = entry.int_value
            elif w == "big_int_value":
                refs[key] = int.from_bytes(entry.big_int_value, "little", signed=True)
            elif w == "raw_bytes":
                refs[key] = entry.raw_bytes
            elif w == "str_value":
                refs[key] = entry.str_value
            elif w == "memory_data":
                md = MemoryData.parse(entry.memory_data)
                # MemoryData.content (e.g. the string bytes) is not serialized; re-read it from the loader so string
                # references render as strings rather than raw addresses
                if md.content is None and ctx.project is not None:
                    md.fill_content(ctx.project.loader)
                refs[key] = md
            elif w == "func_addr":
                # A Function is carried by address, as CFunctionCall carries its callee; look it up again so a
                # function-pointer constant renders as the callee's name rather than a raw address.
                func = ctx.resolve_function(entry.func_addr)
                if func is not None:
                    refs[key] = func
        obj.reference_values = refs
    else:
        obj.reference_values = None


# -----------------------------------------------------------------------------------------------------------------
# CFunctionCall (oneof callee_target + callee_func reference).
# -----------------------------------------------------------------------------------------------------------------
def _ser_cfuncall(node, pb, ctx):
    body = pb.cfuncall
    target = node.callee_target
    if isinstance(target, int):
        body.callee_target_int = target
    elif isinstance(target, str):
        body.callee_target_str = target
    else:
        body.callee_target_expr_id = ctx.serialize(target)
    if node.callee_func is not None:
        body.callee_func_addr = node.callee_func.addr
    for a in node.args:
        body.args_ids.append(ctx.serialize(a))
    body.callsite_prototype_type_ref = ctx.intern_type(node.callsite_prototype)
    # show_demangled_name / show_disambiguated_name default to True; only record an override when either is False.
    if not (node.show_demangled_name and node.show_disambiguated_name):
        ctx.add_cfuncall_config(pb.node_id, node.show_demangled_name, node.show_disambiguated_name)


def _parse_cfuncall(pb, ctx):
    obj = CFunctionCall.__new__(CFunctionCall)
    body = pb.cfuncall
    which = body.WhichOneof("callee_target")
    if which == "callee_target_int":
        obj.callee_target = body.callee_target_int
    elif which == "callee_target_str":
        obj.callee_target = body.callee_target_str
    elif which == "callee_target_expr_id":
        obj.callee_target = ctx.resolve(body.callee_target_expr_id)
    else:
        obj.callee_target = None
    if body.HasField("callee_func_addr") and ctx.kb is not None:
        obj.callee_func = ctx.kb.functions.function(body.callee_func_addr)
    else:
        obj.callee_func = None
    obj.args = [ctx.resolve(i) for i in body.args_ids]
    proto = ctx.resolve_type(body.callsite_prototype_type_ref)
    assert proto is None or isinstance(proto, SimTypeFunction)
    obj.callsite_prototype = proto
    obj.show_demangled_name, obj.show_disambiguated_name = ctx.cfuncall_config(pb.node_id)
    return obj


# -----------------------------------------------------------------------------------------------------------------
# CFunction (the AST root).
# -----------------------------------------------------------------------------------------------------------------
def _ser_cfunction(node, pb, ctx):
    body = pb.cfunction
    addr = _serializable_addr(node)
    if addr is not None:
        body.addr = addr
    body.name = node.name
    body.functy_ref = ctx.intern_type(node.functy)
    for arg in node.arg_list:
        body.arg_list_ids.append(ctx.serialize(arg))
    body.statements_id = ctx.serialize(node.statements)
    for simvar, cvar in node.variables_in_use.items():
        entry = body.variables_in_use.add()
        entry.simvariable_ref = ctx.intern_simvar(simvar)
        entry.cvariable_id = ctx.serialize(cvar)
    if node.demangled_name is not None:
        body.demangled_name = node.demangled_name
    body.show_demangled_name = node.show_demangled_name
    body.omit_header = node.omit_header


def _parse_cfunction(pb, ctx):
    obj = CFunction.__new__(CFunction)
    body = pb.cfunction
    obj.addr = body.addr if body.HasField("addr") else None
    obj.name = body.name
    obj.functy = ctx.resolve_type(body.functy_ref)
    obj.arg_list = [ctx.resolve(i) for i in body.arg_list_ids]
    obj.statements = ctx.resolve(body.statements_id)
    obj.variables_in_use = {
        ctx.resolve_simvar(e.simvariable_ref): ctx.resolve(e.cvariable_id) for e in body.variables_in_use
    }
    obj.demangled_name = body.demangled_name if body.HasField("demangled_name") else None
    obj.show_demangled_name = body.show_demangled_name
    obj.omit_header = body.omit_header
    # variable_manager is attached by the codegen wrapper at parse time; unified_local_vars is recomputed via
    # refresh() once codegen + variable_manager are wired up.
    obj.variable_manager = None
    obj.unified_local_vars = {}
    return obj


# -----------------------------------------------------------------------------------------------------------------
# Ailment-coupled subclasses (native AIL to_bytes payloads).
# -----------------------------------------------------------------------------------------------------------------
def _ser_cailblock(node, pb, _ctx):
    pb.cailblock.block = node.block.to_bytes()


def _parse_cailblock(pb, _ctx):
    obj = CAILBlock.__new__(CAILBlock)
    obj.block = AilBlock.from_bytes(pb.cailblock.block)
    return obj


def _ser_cunsupported(node, pb, _ctx):
    pb.cunsupported.stmt = node.stmt.to_bytes()


def _parse_cunsupported(pb, _ctx):
    obj = CUnsupportedStatement.__new__(CUnsupportedStatement)
    obj.stmt = AilStatement.from_bytes(pb.cunsupported.stmt)
    return obj


def _ser_cdirtyexpr(node, pb, ctx):
    pb.cdirty_expr.dirty = node.dirty.to_bytes()
    pb.cdirty_expr.operand_ids.extend(ctx.serialize(operand) for operand in node.operands)


def _parse_cdirtyexpr(pb, ctx):
    obj = CDirtyExpression.__new__(CDirtyExpression)
    obj.dirty = AilExpression.from_bytes(pb.cdirty_expr.dirty)
    obj.operands = [ctx.resolve(operand_id) for operand_id in pb.cdirty_expr.operand_ids]
    return obj


def _ser_cvectorconvert(node, pb, ctx):
    pb.cvector_convert.expr = node.expr.to_bytes()
    pb.cvector_convert.operand_id = ctx.serialize(node.operand)


def _parse_cvectorconvert(pb, ctx):
    obj = CVectorConvert.__new__(CVectorConvert)
    expr = AilExpression.from_bytes(pb.cvector_convert.expr)
    assert isinstance(expr, AilConvert)
    obj.expr = expr
    obj.operand = ctx.resolve(pb.cvector_convert.operand_id)
    return obj


def register_all() -> None:
    """Registers serializer/parser pairs for every concrete CConstruct subclass. Called from c.py at import time."""
    _register(CBreak, codegen_pb2.CCK_BREAK, _ser_cbreak, _parse_cbreak)
    _register(CContinue, codegen_pb2.CCK_CONTINUE, _ser_ccontinue, _parse_ccontinue)
    _register(CLabel, codegen_pb2.CCK_LABEL, _ser_clabel, _parse_clabel)
    _register(CRegister, codegen_pb2.CCK_REGISTER, _ser_cregister, _parse_cregister)
    _register(CStatements, codegen_pb2.CCK_STATEMENTS, _ser_cstatements, _parse_cstatements)
    _register(CAssignment, codegen_pb2.CCK_ASSIGNMENT, _ser_cassignment, _parse_cassignment)
    _register(CExpressionStatement, codegen_pb2.CCK_EXPRESSION_STATEMENT, _ser_cexprstmt, _parse_cexprstmt)
    _register(CReturn, codegen_pb2.CCK_RETURN, _ser_creturn, _parse_creturn)
    _register(CIfBreak, codegen_pb2.CCK_IF_BREAK, _ser_cifbreak, _parse_cifbreak)
    _register(CDirtyStatement, codegen_pb2.CCK_DIRTY_STATEMENT, _ser_cdirtystmt, _parse_cdirtystmt)
    _register(CWhileLoop, codegen_pb2.CCK_WHILE_LOOP, _ser_cwhile, _parse_cwhile)
    _register(CDoWhileLoop, codegen_pb2.CCK_DO_WHILE_LOOP, _ser_cdowhile, _parse_cdowhile)
    _register(CForLoop, codegen_pb2.CCK_FOR_LOOP, _ser_cfor, _parse_cfor)
    _register(CIfElse, codegen_pb2.CCK_IF_ELSE, _ser_cifelse, _parse_cifelse)
    _register(CSwitchCase, codegen_pb2.CCK_SWITCH_CASE, _ser_cswitch, _parse_cswitch)
    _register(
        CIncompleteSwitchCase,
        codegen_pb2.CCK_INCOMPLETE_SWITCH_CASE,
        _ser_cincomplete_switch,
        _parse_cincomplete_switch,
    )
    _register(CGoto, codegen_pb2.CCK_GOTO, _ser_cgoto, _parse_cgoto)
    _register(CUnaryOp, codegen_pb2.CCK_UNARY_OP, _ser_cunop, _parse_cunop)
    _register(CBinaryOp, codegen_pb2.CCK_BINARY_OP, _ser_cbinop, _parse_cbinop)
    _register(CTypeCast, codegen_pb2.CCK_TYPE_CAST, _ser_ctypecast, _parse_ctypecast)
    # Only MakeTypecastsImplicit tells a CKeptCast from a CTypeCast, and it does not run on a parsed codegen, so we
    # store a CKeptCast as a CTypeCast
    _SERIALIZE_KIND_BY_CLASS[CKeptCast] = codegen_pb2.CCK_TYPE_CAST
    _SERIALIZERS[CKeptCast] = _ser_ctypecast
    _register(CReinterpret, codegen_pb2.CCK_REINTERPRET, _ser_creinterpret, _parse_creinterpret)
    _register(CITE, codegen_pb2.CCK_ITE, _ser_cite, _parse_cite)
    _register(CMultiStatementExpression, codegen_pb2.CCK_MULTI_STATEMENT_EXPRESSION, _ser_cmulti, _parse_cmulti)
    _register(CVEXCCallExpression, codegen_pb2.CCK_VEX_CCALL_EXPRESSION, _ser_cvex, _parse_cvex)
    _register(CStructField, codegen_pb2.CCK_STRUCT_FIELD, _ser_cstructfield, _parse_cstructfield)
    _register(CFakeVariable, codegen_pb2.CCK_FAKE_VARIABLE, _ser_cfakevar, _parse_cfakevar)
    _register(CVariable, codegen_pb2.CCK_VARIABLE, _ser_cvar, _parse_cvar)
    _register(CIndexedVariable, codegen_pb2.CCK_INDEXED_VARIABLE, _ser_cidxvar, _parse_cidxvar)
    _register(CVariableField, codegen_pb2.CCK_VARIABLE_FIELD, _ser_cvarfield, _parse_cvarfield)
    _register(CConstant, codegen_pb2.CCK_CONSTANT, _ser_cconst, _parse_cconst)
    _register(CFunctionCall, codegen_pb2.CCK_FUNCTION_CALL, _ser_cfuncall, _parse_cfuncall)
    _register(CFunction, codegen_pb2.CCK_FUNCTION, _ser_cfunction, _parse_cfunction)
    _register(CAILBlock, codegen_pb2.CCK_AIL_BLOCK, _ser_cailblock, _parse_cailblock)
    _register(CUnsupportedStatement, codegen_pb2.CCK_UNSUPPORTED_STATEMENT, _ser_cunsupported, _parse_cunsupported)
    _register(CDirtyExpression, codegen_pb2.CCK_DIRTY_EXPRESSION, _ser_cdirtyexpr, _parse_cdirtyexpr)
    _register(CVectorConvert, codegen_pb2.CCK_VECTOR_CONVERT, _ser_cvectorconvert, _parse_cvectorconvert)
