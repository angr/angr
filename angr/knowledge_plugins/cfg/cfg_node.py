from __future__ import annotations

import copy
import logging
import traceback
from typing import TYPE_CHECKING

import archinfo
from archinfo.arch_soot import SootAddressDescriptor
from pyvex.enums import VEXObject

from angr.codenode import BlockNode, HookNode, SyscallNode
from angr.engines.successors import SimSuccessors
from angr.protos import cfg_pb2
from angr.rustylib.cfg_graph import BYTES_LOADER, BYTES_MANUAL, BYTES_NONE, CfgGraph
from angr.serializable import Serializable
from angr.utils.ins_addr_list import InsAddrList

from .block_id import BlockID

if TYPE_CHECKING:
    from angr.block import Block, SootBlock
    from angr.rustylib.cfg_graph import NodeFieldsTuple

    from .cfg_model import CFGModel

_l = logging.getLogger(__name__)


AddressType = int | SootAddressDescriptor

_IR_SLOTS: dict[type, tuple[str, ...]] = {}


def _ir_slots(cls: type) -> tuple[str, ...]:
    slots = _IR_SLOTS.get(cls)
    if slots is None:
        names: list[str] = []
        for klass in cls.__mro__:
            for name in getattr(klass, "__slots__", ()):
                if name not in ("__dict__", "__weakref__") and name not in names:
                    names.append(name)
        slots = _IR_SLOTS[cls] = tuple(names)
    return slots


def _clone_ir(obj, memo: dict):
    t = type(obj)
    if t is list:
        return [_clone_ir(x, memo) for x in obj]
    if t is tuple:
        return tuple(_clone_ir(x, memo) for x in obj)
    if isinstance(obj, VEXObject):
        new = memo.get(id(obj))
        if new is not None:
            return new
        new = object.__new__(t)
        memo[id(obj)] = new
        for name in _ir_slots(t):
            try:
                value = getattr(obj, name)
            except AttributeError:
                continue
            setattr(new, name, _clone_ir(value, memo))
        attrs = getattr(obj, "__dict__", None)
        if attrs:
            new.__dict__.update({k: _clone_ir(v, memo) for k, v in attrs.items()})
        return new
    if t in (int, str, bytes, bool, float, type(None)) or isinstance(obj, archinfo.Arch):
        return obj
    return copy.deepcopy(obj, memo)


def clone_irsb(irsb):
    """
    Create a deep copy of a VEX IRSB. The copy shares the arch, and we clone the IR objects
    structurally. We still deep-copy anything that is not VEX IR.
    """
    return _clone_ir(irsb, {})


def loader_bytes(model: CFGModel | None, addr: int, size: int, thumb: bool) -> bytes | None:
    """The bytes the loader holds for a block, as `Block.bytes` reads them; None without a project."""
    if model is None:
        return None
    proj = model.project
    if proj is None:
        return None
    loader = proj.loader
    mem = loader.memory_ro_view
    if mem is None:
        mem = loader.memory
    if thumb:
        addr &= ~1
    try:
        return mem.load(addr, size)
    except KeyError:
        return None


def bytes_mode_of(
    model: CFGModel | None, addr: int, size: int, thumb: bool, byte_string: bytes | None
) -> tuple[int, bytes | None]:
    """How a node's byte string is stored: `(mode, manual bytes)`; bytes equal to the loader's are not stored."""
    if byte_string is None:
        return BYTES_NONE, None
    if byte_string == loader_bytes(model, addr, size, thumb):
        return BYTES_LOADER, None
    return BYTES_MANUAL, byte_string


class CFGNodeCreationFailure:
    """
    This class contains additional information for whenever creating a CFGNode failed. It includes a full traceback
    and the exception messages.
    """

    __slots__ = ["long_reason", "short_reason", "traceback"]

    def __init__(self, exc_info=None, to_copy=None):
        if to_copy is None:
            assert exc_info is not None
            e_type, e, e_traceback = exc_info
            self.short_reason = str(e_type)
            self.long_reason = repr(e)
            self.traceback = traceback.format_exception(e_type, e, e_traceback)
        else:
            self.short_reason = to_copy.short_reason
            self.long_reason = to_copy.long_reason
            self.traceback = to_copy.traceback

    def __hash__(self):
        return hash((self.short_reason, self.long_reason, self.traceback))


class CFGNode(Serializable):
    """
    This class stands for each single node in CFG.

    A node is either detached (its fields live on the object) or attached to the packed node store of an integer-keyed
    CFG graph (``_store``, ``_id``): the object is then a view and every field but the identity (address, size,
    SimProcedure name, block ID) is read from and written to the store. The graph attaches a node when it is added and
    detaches it again (copying the fields back) before its record is removed or overwritten.
    """

    __slots__ = (
        "__weakref__",
        "_addr",
        "_block_id",
        "_byte_string",
        "_cfg_model",
        "_dirty",
        "_function_address",
        "_hash",
        "_id",
        "_instruction_addrs",
        "_is_syscall",
        "_name",
        "_no_ret",
        "_size",
        "_store",
        "_thumb",
        "_uses_x87_stack",
        "irsb",
        "simprocedure_name",
        "soot_block",
    )

    def __init__(
        self,
        addr,
        size,
        cfg,
        simprocedure_name=None,
        no_ret: bool | None = False,
        function_address=None,
        block_id: BlockID | int | SootAddressDescriptor | None = None,
        irsb=None,
        soot_block=None,
        instruction_addrs=None,
        thumb=False,
        byte_string=None,
        is_syscall=None,
        name=None,
        uses_x87_stack: bool | None = None,
    ):
        """
        Note: simprocedure_name is not used to recreate the SimProcedure object. It's only there for better
        __repr__.

        :param uses_x87_stack: Whether the block reads or updates the x87 register stack. None means unknown.
                               A node that is split from another node takes the flag of the other node, so True
                               means that the block may use the x87 register stack. False is always exact.
        """

        self._addr: AddressType = addr
        self._size = size
        self.simprocedure_name = simprocedure_name
        self._no_ret = no_ret
        self._cfg_model: CFGModel | None = cfg
        self._function_address = function_address
        self._block_id: BlockID | int | SootAddressDescriptor | None = block_id
        self._thumb = thumb
        self._byte_string: bytes | None = byte_string
        self._uses_x87_stack = uses_x87_stack
        self._store: CfgGraph | None = None
        # The ID of the record in `_store`. -1 for detached nodes.
        self._id: int = -1

        self._name = None
        if name is not None:
            self._name = name
        elif isinstance(addr, SootAddressDescriptor):
            self._name = repr(addr)
        else:
            self._name = simprocedure_name
        if isinstance(instruction_addrs, InsAddrList):
            self._instruction_addrs: InsAddrList | None = instruction_addrs
        elif instruction_addrs is not None:
            self._instruction_addrs = InsAddrList.from_addr_list(list(instruction_addrs))
        else:
            self._instruction_addrs = InsAddrList()

        if is_syscall is not None:
            self._is_syscall = is_syscall
        else:
            proj = None if cfg is None or not simprocedure_name else cfg.project
            self._is_syscall = bool(proj is not None and proj.simos is not None and proj.simos.is_syscall_addr(addr))

        if not instruction_addrs and not self.is_simprocedure and irsb is not None:
            # We have to collect instruction addresses by ourselves
            self._instruction_addrs = InsAddrList.from_addr_list(irsb.instruction_addresses)

        self.irsb = None
        self.soot_block = soot_block
        self._hash = None
        self._dirty = True

        # Sanity check
        if self._block_id is None and type(self) is CFGNode:  # pylint: disable=unidiomatic-typecheck
            _l.warning("block_id is unspecified for %s. Default to its address %#x.", str(self), self._addr)
            self._block_id = self._addr

    #
    # Store attachment
    #

    @classmethod
    def _view(cls, store: CfgGraph, idx: int, addr: int, size: int, simprocedure_name: str | None, cfg_model):
        """A node attached to an existing record; for the owning graph only."""
        node = object.__new__(cls)
        node._addr = addr
        node._size = size
        node.simprocedure_name = simprocedure_name
        node._block_id = addr
        node._store = store
        node._id = idx
        node._uses_x87_stack = None
        node._cfg_model = cfg_model
        node._hash = None
        node._dirty = False
        node.irsb = None
        node.soot_block = None
        node._function_address = None
        node._instruction_addrs = None
        node._thumb = False
        node._byte_string = None
        node._no_ret = False
        node._is_syscall = False
        node._name = None
        return node

    def _record_fields(self, addr: int) -> NodeFieldsTuple:
        """The record fields of this node, as `CfgGraph.add_node_rec` takes them after (addr, size)."""
        store = self._store
        if store is not None:
            return store.node_fields(self._id)
        ins = self._instruction_addrs
        assert ins is not None
        mode, manual = bytes_mode_of(self._cfg_model, addr, self._size, self._thumb, self._byte_string)
        return (
            self._function_address,
            ins.base_addr,
            ins.ins_sizes,
            self._thumb,
            self._is_syscall,
            self._no_ret,
            mode,
            manual,
            self._name,
            self.simprocedure_name,
            self._uses_x87_stack,
        )

    def _attach(self, store: CfgGraph, idx: int) -> None:
        self._store = store
        self._id = idx
        self._function_address = None
        self._instruction_addrs = None
        self._byte_string = None
        self._name = None

    def _detach(self) -> None:
        """Copy the record's fields back onto the object; the record may be removed or overwritten afterwards."""
        store = self._store
        if store is None:
            return
        func, ins_base, ins_sizes, thumb, is_syscall, no_ret, mode, manual, name, _, uses_x87_stack = store.node_fields(
            self._id
        )
        self._store = None
        self._id = -1
        self._function_address = func
        self._instruction_addrs = InsAddrList(ins_base, ins_sizes)
        self._thumb = thumb
        self._is_syscall = is_syscall
        self._no_ret = no_ret
        if mode == BYTES_MANUAL:
            self._byte_string = manual
        elif mode == BYTES_LOADER:
            self._byte_string = self._loader_bytes(thumb)
        else:
            self._byte_string = None
        self._name = name
        self._uses_x87_stack = uses_x87_stack

    def _loader_bytes(self, thumb: bool) -> bytes | None:
        assert isinstance(self._addr, int)
        return loader_bytes(self._cfg_model, self._addr, self._size, thumb)

    @property
    def uses_x87_stack(self) -> bool | None:
        store = self._store
        if store is None:
            return self._uses_x87_stack
        return store.node_uses_x87_stack(self._id)

    @uses_x87_stack.setter
    def uses_x87_stack(self, value: bool | None) -> None:
        store = self._store
        if store is None:
            self._uses_x87_stack = value
        else:
            store.set_node_uses_x87_stack(self._id, value)

    @property
    def dirty(self):
        return self._dirty

    @dirty.setter
    def dirty(self, value: bool):
        self._dirty = value

    @property
    def function_address(self):
        store = self._store
        if store is None:
            return self._function_address
        return store.node_func(self._id)

    @function_address.setter
    def function_address(self, value):
        store = self._store
        if store is None:
            if value == self._function_address:
                return
            self._function_address = value
            self._name = None  # reset the name so that it can be re-resolved with the new function address
        else:
            if value == store.node_func(self._id):
                return
            store.set_node_func(self._id, value)
            store.set_node_name(self._id, None)
        self.dirty = True

    @property
    def addr(self):
        return self._addr

    @property
    def block_id(self):
        return self._block_id

    @property
    def byte_string(self) -> bytes | None:
        store = self._store
        if store is None:
            return self._byte_string
        mode, manual = store.node_bytes(self._id)
        if mode == BYTES_MANUAL:
            return manual
        if mode == BYTES_NONE:
            return None
        return self._loader_bytes(store.node_thumb(self._id))

    @property
    def is_syscall(self) -> bool:
        store = self._store
        if store is None:
            return self._is_syscall
        return store.node_is_syscall(self._id)

    @property
    def thumb(self) -> bool:
        store = self._store
        if store is None:
            return self._thumb
        return store.node_thumb(self._id)

    @property
    def size(self) -> int:
        return self._size

    @property
    def no_ret(self) -> bool | None:
        store = self._store
        if store is None:
            return self._no_ret
        return store.node_no_ret(self._id)

    @no_ret.setter
    def no_ret(self, value: bool | None):
        store = self._store
        if store is None:
            if value == self._no_ret:
                return
            self._no_ret = value
        else:
            if value == store.node_no_ret(self._id):
                return
            store.set_node_no_ret(self._id, value)
        self.dirty = True

    @property
    def instruction_addrs(self) -> InsAddrList:
        store = self._store
        if store is None:
            assert self._instruction_addrs is not None
            return self._instruction_addrs
        return InsAddrList(*store.node_ins(self._id))

    @instruction_addrs.setter
    def instruction_addrs(self, value) -> None:
        if not isinstance(value, InsAddrList):
            value = InsAddrList.from_addr_list(list(value))
        store = self._store
        if store is None:
            self._instruction_addrs = value
        else:
            store.set_node_ins(self._id, value.base_addr, value.ins_sizes)

    @property
    def _raw_name(self) -> str | None:
        """The stored name, without resolving it."""
        store = self._store
        if store is None:
            return self._name
        return store.node_name(self._id)

    @property
    def name(self):
        name = self._raw_name
        model = self._cfg_model
        proj = None if model is None else model.project
        if proj is not None:
            resolved = name
            if resolved is None:
                sym = proj.loader.find_symbol(self.addr)
                if sym is not None:
                    resolved = sym.name
            if resolved is None and isinstance(proj.arch, archinfo.ArchARM) and self.addr & 1:
                sym = proj.loader.find_symbol(self.addr - 1)
                if sym is not None:
                    resolved = sym.name
            if resolved is None:
                function_address = self.function_address
                if function_address:
                    sym = proj.loader.find_symbol(function_address)
                    if sym is not None:
                        offset = self.addr - function_address
                        resolved = f"{sym.name}{offset:+#x}"
            if resolved is not None and resolved != name:
                store = self._store
                if store is None:
                    self._name = resolved
                else:
                    store.set_node_name(self._id, resolved)
                name = resolved

        return name

    @property
    def successors(self):
        assert self._cfg_model is not None
        return self._cfg_model.get_successors(self)

    @property
    def predecessors(self):
        assert self._cfg_model is not None
        return self._cfg_model.get_predecessors(self)

    def successors_and_jumpkinds(self, excluding_fakeret=True):
        assert self._cfg_model is not None
        return self._cfg_model.get_successors_and_jumpkinds(self, excluding_fakeret=excluding_fakeret)

    def predecessors_and_jumpkinds(self, excluding_fakeret=True):
        assert self._cfg_model is not None
        return self._cfg_model.get_predecessors_and_jumpkinds(self, excluding_fakeret=excluding_fakeret)

    def get_data_references(self, kb=None):
        """
        Get the known data references for this CFGNode via the knowledge base.

        :param kb:  Which knowledge base to use; uses the global KB by default if none is provided
        :return:    Generator yielding xrefs to this CFGNode's block.
        :rtype:     iter
        """
        assert self._cfg_model is not None
        if not self._cfg_model.ident.startswith("CFGFast"):
            raise ValueError("Memory data is currently only supported in CFGFast.")
        if not kb and self._cfg_model.project is not None:
            kb = self._cfg_model.project.kb
        if not kb:
            raise ValueError("The Knowledge Base does not exist!")

        for instr_addr in self.instruction_addrs:
            refs = list(kb.xrefs.get_xrefs_by_ins_addr(instr_addr))
            yield from refs

    @property
    def accessed_data_references(self):
        """
        Property providing a view of all the known data references for this CFGNode via the global knowledge base

        :return:    Generator yielding xrefs to this CFGNode's block.
        :rtype:     iter
        """
        return self.get_data_references()

    @property
    def is_simprocedure(self):
        return self.simprocedure_name is not None

    @property
    def callstack_key(self):
        # A dummy stub for the future support of context sensitivity in CFGFast
        return None

    #
    # Serialization
    #

    @classmethod
    def _get_cmsg(cls):
        return cfg_pb2.CFGNode()  # type:ignore

    def serialize_to_cmessage(self):
        obj = self._get_cmsg()
        obj.ea = self.addr
        obj.size = self.size
        instruction_addrs = self.instruction_addrs
        assert isinstance(instruction_addrs, InsAddrList)
        obj.ins_base_addr = instruction_addrs.base_addr
        obj.ins_sizes = instruction_addrs.ins_sizes
        if self.block_id is not None:
            if type(self.block_id) is int:
                obj.block_id.append(self.block_id)  # pylint:disable=no-member
            else:
                raise NotImplementedError("Non-integer block_id serialization is not supported for CFGNode")
        if self.simprocedure_name is not None:
            obj.simprocedure_name = self.simprocedure_name
        no_ret = self.no_ret
        if no_ret is not None:
            obj.no_ret = no_ret
        function_address = self.function_address
        if function_address is not None:
            obj.function_address = function_address
        obj.thumb = self.thumb
        byte_string = self.byte_string
        if byte_string is not None:
            obj.byte_string = byte_string
        name = self._raw_name
        if name is not None:
            obj.name = name
        obj.is_syscall = self.is_syscall
        if self.uses_x87_stack is not None:
            obj.uses_x87_stack = self.uses_x87_stack
        return obj

    @classmethod
    def parse_from_cmessage(cls, cmsg, cfg=None):  # pylint:disable=arguments-differ
        block_id = None if len(cmsg.block_id) == 0 else cmsg.block_id[0]
        instruction_addrs = InsAddrList(cmsg.ins_base_addr, cmsg.ins_sizes)

        node = cls(
            cmsg.ea,
            cmsg.size,
            cfg=cfg,
            block_id=block_id,
            instruction_addrs=instruction_addrs,
            simprocedure_name=cmsg.simprocedure_name if cmsg.HasField("simprocedure_name") else None,
            no_ret=cmsg.no_ret if cmsg.HasField("no_ret") else None,
            function_address=cmsg.function_address if cmsg.HasField("function_address") else None,
            thumb=cmsg.thumb,
            byte_string=cmsg.byte_string if cmsg.HasField("byte_string") else None,
            is_syscall=cmsg.is_syscall,
            name=cmsg.name if cmsg.HasField("name") else None,
            uses_x87_stack=cmsg.uses_x87_stack if cmsg.HasField("uses_x87_stack") else None,
        )
        node._dirty = False
        return node

    #
    # Pickling
    #

    def __getstate__(self):
        return {
            "addr": self.addr,
            "size": self.size,
            "simprocedure_name": self.simprocedure_name,
            "no_ret": self.no_ret,
            "function_address": self.function_address,
            "block_id": self.block_id,
            "thumb": self.thumb,
            "byte_string": self.byte_string,
            "_name": self._raw_name,
            "instruction_addrs": self.instruction_addrs,
            "is_syscall": self.is_syscall,
            "uses_x87_stack": self.uses_x87_stack,
            "irsb": self.irsb,
        }

    def __setstate__(self, state):
        self.__init__(
            state["addr"],
            state["size"],
            None,
            simprocedure_name=state["simprocedure_name"],
            no_ret=state["no_ret"],
            function_address=state["function_address"],
            block_id=state["block_id"],
            thumb=state["thumb"],
            byte_string=state["byte_string"],
            name=state["_name"],
            instruction_addrs=state["instruction_addrs"],
            is_syscall=state["is_syscall"],
            uses_x87_stack=state.get("uses_x87_stack"),
        )

    #
    # Methods
    #

    def copy(self):
        return CFGNode(
            self.addr,
            self.size,
            self._cfg_model,
            simprocedure_name=self.simprocedure_name,
            no_ret=self.no_ret,
            function_address=self.function_address,
            block_id=self.block_id,
            irsb=self.irsb,
            instruction_addrs=self.instruction_addrs,
            thumb=self.thumb,
            byte_string=self.byte_string,
            is_syscall=self.is_syscall,
            name=self._raw_name,
            uses_x87_stack=self.uses_x87_stack,
        )

    def merge(self, other):
        """
        Merges this node with the other, returning a new node that spans the both.
        """
        new_node = self.copy()
        if other.uses_x87_stack is True or (other.uses_x87_stack is None and self.uses_x87_stack is False):
            new_node.uses_x87_stack = other.uses_x87_stack
        new_node._size += other.size
        new_node.instruction_addrs.extend(other.instruction_addrs)
        # FIXME: byte_string should never be none, but it is sometimes
        # like, for example, patcherex test_cfg.py:test_fullcfg_properties
        if new_node.byte_string is None or other.byte_string is None:
            new_node._byte_string = None
        else:
            new_node._byte_string += other.byte_string
        new_node.dirty = True
        return new_node

    def __repr__(self):
        s = "<CFGNode "
        if self.name is not None:
            s += self.name + " "
        elif not isinstance(self.addr, SootAddressDescriptor):
            s += hex(self.addr)
        if self.size is not None:
            s += f"[{self.size}]"
        s += ">"
        return s

    def __eq__(self, other):
        if isinstance(other, SimSuccessors):
            raise TypeError("You do not want to be comparing a SimSuccessors instance to a CFGNode.")
        if type(other) is not CFGNode:
            return False
        return self.addr == other.addr and self.size == other.size and self.simprocedure_name == other.simprocedure_name

    def __hash__(self):
        if self._hash is None:
            self._hash = hash(
                (
                    self.addr,
                    self.simprocedure_name,
                )
            )
        return self._hash

    def to_codenode(self):
        if self.is_syscall:
            if self._cfg_model is not None and self._cfg_model.project is not None:
                hooker = self._cfg_model.project.hooked_by(self.addr)
            else:
                hooker = None
            return SyscallNode(self.addr, self.size, hooker)
        if self.is_simprocedure:
            if self._cfg_model is not None and self._cfg_model.project is not None:
                hooker = self._cfg_model.project.hooked_by(self.addr)
            else:
                hooker = None
            return HookNode(self.addr, self.size, hooker)
        return BlockNode(self.addr, self.size, thumb=self.thumb)

    @property
    def block(self) -> Block | SootBlock | None:
        if self.is_simprocedure or self.is_syscall:
            return None
        assert self._cfg_model is not None
        project = self._cfg_model.project  # everything in angr is connected with everything...
        if project is None:
            return None
        return project.factory.block(self.addr, size=self.size, opt_level=self._cfg_model._iropt_level)


class CFGENode(CFGNode):
    """
    The CFGNode that is used in CFGEmulated.
    """

    __slots__ = [
        "_callstack_key",
        "_syscall_name",
        "creation_failure_info",
        "depth",
        "final_states",
        "input_state",
        "looping_times",
        "return_target",
        "syscall",
        "vm_vpc",
    ]

    def __init__(
        self,
        addr,
        size,
        cfg,
        simprocedure_name=None,
        no_ret: bool | None = False,
        function_address=None,
        block_id=None,
        irsb=None,
        instruction_addrs=None,
        thumb=False,
        byte_string=None,
        is_syscall=None,
        name=None,
        # CFGENode specific
        vm_vpc=None,
        input_state=None,
        final_states=None,
        syscall_name=None,
        looping_times=0,
        depth=None,
        callstack_key=None,
        creation_failure_info=None,
        irsb_owned=False,
    ):
        super().__init__(
            addr,
            size,
            cfg,
            simprocedure_name=simprocedure_name,
            no_ret=no_ret,
            function_address=function_address,
            block_id=block_id,
            irsb=irsb,
            instruction_addrs=instruction_addrs,
            thumb=thumb,
            byte_string=byte_string,
            is_syscall=is_syscall,
            name=name,
        )

        # Each CFGENode owns its IRSB because the VM deobfuscation passes rewrite the statements of each node.
        # Some lifters, such as pcode, hold native objects that cannot be copied, so we share the IRSB.
        # With `irsb_owned`, the caller passes a clone that nobody else holds.
        if irsb_owned:
            self.irsb = irsb
        else:
            try:
                self.irsb = clone_irsb(irsb)
            except (TypeError, ValueError):
                self.irsb = irsb
        self.vm_vpc = vm_vpc
        self.input_state = input_state
        self._syscall_name = syscall_name
        self.looping_times = looping_times
        self.depth = depth

        self.creation_failure_info = None
        if creation_failure_info is not None:
            self.creation_failure_info = CFGNodeCreationFailure(creation_failure_info)

        self._callstack_key = callstack_key

        self.final_states = [] if final_states is None else final_states

        # If this CFG contains an Ijk_Call, `return_target` stores the returning site.
        # Note: this is regardless of whether the call returns or not. You should always check the `no_ret` property if
        # you are using `return_target` to do some serious stuff.
        self.return_target = None

    @property
    def block(self) -> Block | SootBlock | None:
        # The VM deobfuscation passes rewrite the IRSB of each node in place. `CFGNode.block` lifts the
        # bytes at `self.addr` again and loses the rewritten IRSB, so we build the block from the IRSB.
        if self.irsb is not None and not (self.is_simprocedure or self.is_syscall):
            project = self._cfg_model.project if self._cfg_model is not None else None
            if project is not None:
                from angr.block import Block as _Block  # angr.block imports this module

                return _Block(self.irsb.addr, project=project, vex=self.irsb)
        return CFGNode.block.fget(self)

    @property
    def callstack_key(self):
        return self._callstack_key

    @property
    def creation_failed(self):
        return self.creation_failure_info is not None

    @property
    def syscall_name(self) -> str | None:
        return self._syscall_name

    def downsize(self):
        """
        Drop saved states.
        """

        self.input_state = None
        self.final_states = []

    def __repr__(self):
        s = "<CFGENode "
        if self.name is not None:
            s += self.name
        s += hex(self.addr) + " "
        if self.callstack_key is not None:
            s += "("
            for frame in self.callstack_key:
                s += (str(hex(frame)) + " ") if frame is not None else str(frame)
            s += ")"
        s += "vm-vpc:" + str(self.vm_vpc) + " "
        if self.size is not None:
            s += f"[{self.size}]"
        if self.looping_times > 0:
            s += f" - {self.looping_times}"
        if self.creation_failure_info is not None:
            s += f" - creation failed: {self.creation_failure_info.long_reason}"
        s += ">"
        return s

    def __eq__(self, other):
        if isinstance(other, SimSuccessors):
            raise TypeError("You do not want to be comparing a SimSuccessors instance to a CFGNode.")
        if not isinstance(other, CFGENode):
            return False
        return (
            self.callstack_key == other.callstack_key
            and self.vm_vpc == other.vm_vpc
            and self.addr == other.addr
            and self.size == other.size
            and self.looping_times == other.looping_times
            and self.simprocedure_name == other.simprocedure_name
        )

    def __hash__(self):
        return hash(
            (
                self.callstack_key,
                self.vm_vpc,
                self.addr,
                self.looping_times,
                self.simprocedure_name,
                self.creation_failure_info,
            )
        )

    #
    # Serialization
    #

    @classmethod
    def _get_cmsg(cls):
        return cfg_pb2.CFGENode()  # type:ignore

    def serialize_to_cmessage(self):
        obj = self._get_cmsg()

        # Serialize base CFGNode fields into obj.base
        base = obj.base
        base.ea = self.addr
        base.size = self.size
        assert isinstance(self.instruction_addrs, InsAddrList)
        base.ins_base_addr = self.instruction_addrs.base_addr
        base.ins_sizes = self.instruction_addrs.ins_sizes
        if self.simprocedure_name is not None:
            base.simprocedure_name = self.simprocedure_name
        base.no_ret = self.no_ret
        if self.function_address is not None:
            base.function_address = self.function_address
        base.thumb = self.thumb
        if self.byte_string is not None:
            base.byte_string = self.byte_string
        if self._name is not None:
            base.name = self._name
        base.is_syscall = self.is_syscall

        # Handle block_id
        if self.block_id is not None:
            assert isinstance(self.block_id, BlockID)
            block_id_msg = obj.block_id_obj
            block_id_msg.addr = self.block_id.addr
            if self.block_id.callsite_tuples is not None:
                for val in self.block_id.callsite_tuples:
                    entry = block_id_msg.callsite_tuples.add()
                    if val is not None:
                        entry.has_value = True
                        entry.value = val
            block_id_msg.jump_type = self.block_id.jump_type

        # CFGENode-specific fields
        if self.callstack_key is not None:
            for val in self.callstack_key:
                entry = obj.callstack_key.add()
                if val is not None:
                    entry.has_value = True
                    entry.value = val

        if self.syscall_name is not None:
            obj.syscall_name = self.syscall_name

        obj.looping_times = self.looping_times

        if self.depth is not None:
            obj.depth = self.depth

        if self.return_target is not None:
            obj.return_target = self.return_target

        if self.creation_failure_info is not None:
            obj.creation_failure_info = self.creation_failure_info.long_reason

        return obj

    @classmethod
    def parse_from_cmessage(cls, cmsg, cfg=None):  # pylint:disable=arguments-differ
        base = cmsg.base

        # Parse block_id
        block_id = None
        bid = cmsg.block_id_obj
        if bid.callsite_tuples:
            callsite_tuples = tuple(entry.value if entry.has_value else None for entry in bid.callsite_tuples)
        else:
            callsite_tuples = None
        block_id = BlockID(bid.addr, callsite_tuples, bid.jump_type)

        instruction_addrs = InsAddrList(base.ins_base_addr, base.ins_sizes)
        callstack_key = None
        if cmsg.callstack_key:
            callstack_key = tuple(entry.value if entry.has_value else None for entry in cmsg.callstack_key)

        node = cls(
            base.ea,
            base.size,
            cfg,
            simprocedure_name=base.simprocedure_name if base.HasField("simprocedure_name") else None,
            no_ret=base.no_ret,
            function_address=base.function_address if base.HasField("function_address") else None,
            block_id=block_id,
            instruction_addrs=instruction_addrs,
            thumb=base.thumb,
            byte_string=base.byte_string if base.HasField("byte_string") else None,
            is_syscall=base.is_syscall,
            name=base.name if base.HasField("name") else None,
            # CFGENode specific
            syscall_name=cmsg.syscall_name if cmsg.HasField("syscall_name") else None,
            looping_times=cmsg.looping_times,
            depth=cmsg.depth if cmsg.HasField("depth") else None,
            callstack_key=callstack_key,
        )

        # Set fields that need post-init handling
        node._dirty = False

        if cmsg.HasField("return_target"):
            node.return_target = cmsg.return_target

        if cmsg.HasField("creation_failure_info"):
            # creation_failure_info is stored as repr(); reconstruct a stub object
            cfi = object.__new__(CFGNodeCreationFailure)
            cfi.short_reason = cmsg.creation_failure_info
            cfi.long_reason = cmsg.creation_failure_info
            cfi.traceback = []
            node.creation_failure_info = cfi

        return node

    def to_codenode(self):
        # This is the same as `CFGNode.to_codenode`, but the block node has the block ID. The VM CFGs
        # hold one node for each VM program counter context at an address.
        if self.is_syscall or self.is_simprocedure:
            return super().to_codenode()
        return BlockNode(self.addr, self.size, thumb=self.thumb, block_id=self.block_id)

    #
    # Pickeling
    #

    def __getstate__(self):
        s = super().__getstate__()
        s["syscall_name"] = self.syscall_name
        s["looping_times"] = self.looping_times
        s["depth"] = self.depth
        s["creation_failure_info"] = self.creation_failure_info
        s["_callstack_key"] = self.callstack_key
        s["return_target"] = self.return_target
        s["vm_vpc"] = self.vm_vpc
        return s

    def __setstate__(self, state):
        self.__init__(
            state["addr"],
            state["size"],
            None,
            simprocedure_name=state["simprocedure_name"],
            no_ret=state["no_ret"],
            function_address=state["function_address"],
            block_id=state["block_id"],
            instruction_addrs=state["instruction_addrs"],
            thumb=state["thumb"],
            byte_string=state["byte_string"],
            is_syscall=state["is_syscall"],
            name=state["_name"],
            syscall_name=state["syscall_name"],
            looping_times=state["looping_times"],
            depth=state["depth"],
            callstack_key=state["_callstack_key"],
            creation_failure_info=state["creation_failure_info"],
            irsb=state["irsb"],
            vm_vpc=state["vm_vpc"],
        )

    def copy(self):
        return CFGENode(
            self.addr,
            self.size,
            self._cfg_model,
            simprocedure_name=self.simprocedure_name,
            no_ret=self.no_ret,
            function_address=self.function_address,
            block_id=self.block_id,
            irsb=self.irsb,
            instruction_addrs=self.instruction_addrs,
            thumb=self.thumb,
            byte_string=self.byte_string,
            vm_vpc=self.vm_vpc,
            input_state=self.input_state,
            syscall_name=self.syscall_name,
            looping_times=self.looping_times,
            is_syscall=self.is_syscall,
            depth=self.depth,
            final_states=self.final_states[::],
            callstack_key=self.callstack_key,
        )
