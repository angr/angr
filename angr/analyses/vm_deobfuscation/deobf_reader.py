"""
Rebuild a deobfuscated function from a dump that :mod:`deobf_writer` produced, so that
`project.analyses.Decompiler` can run on the function.

This module only imports pyvex, archinfo and a few public classes of angr, so we can copy it into any angr
tree together with :mod:`deobf_schema`.
"""

from __future__ import annotations

import ast
import contextlib
import gzip
import json
import logging
import os
import types

import archinfo
import pyvex

from .deobf_schema import (
    FORMAT_VERSION,
    NON_INT_CONST_TAGS,
    TMP_TYPE_SENTINEL,
    DeobfFormatError,
    dec_bytes,
    dec_float,
    dec_int,
)

try:
    from angr.analyses.cfg.vm_cfg_model import VMCFGModel

    from .data_references import collect_data_references
    from .entry_seeds import apply_seeded_fold, seeded_fold_enabled
except ImportError:  # this angr tree has no VM deobfuscation support
    VMCFGModel = None
    collect_data_references = None
    apply_seeded_fold = seeded_fold_enabled = None

try:
    from angr.engines.vm_deobfuscation.context import vm_context as _vm_state

    _HAS_VM_CONTEXT = True
except ImportError:  # this angr tree keeps the state of VM deobfuscation on the project
    _HAS_VM_CONTEXT = False

    def _vm_state(project):
        return project


def _set_vm_deobfuscation_active(project):
    if _HAS_VM_CONTEXT:
        _vm_state(project).active = True
    elif hasattr(project, "vm_deobfuscation"):
        project.vm_deobfuscation = True


_l = logging.getLogger(__name__)


# The dense synthetic address space that we use when the original encoding is too wide for this angr.
# The layout matches the layout that the VM deobfuscator of angr uses.
SYNTHETIC_ADDR_BASE = 0x7000_0000_0000_0000
SYNTHETIC_BLOCK_STRIDE = 0x1_0000


class _Reader:
    def __init__(
        self,
        project,
        doc,
        rewrite_tmp_sentinel=False,
        renumber_addrs="auto",
        align_first_imark="auto",
        faithful="auto",
        report=None,
        script=None,
    ):
        self.project = project
        self.doc = doc
        self.script = script
        # we replay the exact state of the producer when the dump carries it in the `x_` keys
        self.faithful = ("x_replay" in doc) if faithful == "auto" else bool(faithful)
        self.report = report if report is not None else {}
        self.arch = project.arch
        self.rewrite_tmp_sentinel = rewrite_tmp_sentinel
        self.sentinel = doc.get("tmp_type_sentinel", TMP_TYPE_SENTINEL)
        self._objs = {}
        self.entry_seeds = False  # whether the dump carries entry seeds
        self._addr_map = self._build_addr_map(renumber_addrs)
        self._realigned_imarks = 0
        self._imark_defines_block_addr = (
            _ail_block_addr_comes_from_first_imark(self.arch)
            if align_first_imark == "auto"
            else bool(align_first_imark)
        )

    #
    # address width adaptation
    #

    def _build_addr_map(self, renumber_addrs):
        """
        Decide whether we must renumber the synthetic addresses of the dump, and build the address map.

        PUSHAN encodes a whole BlockID into an address of 90 to 160 bits.
        Newer angr stores AIL addresses as u64 and raises OverflowError on these addresses, so we probe this angr.
        """
        entries = self.doc.get("enc_addr_map") or []
        wide = [e for e in entries if dec_int(e["enc"]) > 0xFFFF_FFFF_FFFF_FFFF]
        if not wide:
            return None
        if renumber_addrs == "auto":
            if not _ail_addresses_are_u64(self.arch):
                return None
        elif not renumber_addrs:
            return None

        # We assign one contiguous range to each `(vm_vpc, original address)` pair, in the order in which PUSHAN
        # first encoded them. The statement index is the offset inside the range.
        mapping = {}
        block_bases = {}
        for entry in entries:
            block_id = entry.get("block_id")
            vm_vpc = block_id.get("vm_vpc") if block_id else None
            key = (vm_vpc, entry["addr"])
            base = block_bases.get(key)
            if base is None:
                base = SYNTHETIC_ADDR_BASE + len(block_bases) * SYNTHETIC_BLOCK_STRIDE
                block_bases[key] = base
            stmt_idx = entry["stmt_idx"] or 0
            if stmt_idx >= SYNTHETIC_BLOCK_STRIDE:
                raise DeobfFormatError(f"statement index {stmt_idx} exceeds the synthetic block stride")
            mapping[dec_int(entry["enc"])] = base + stmt_idx

        _l.info(
            "deobf load: renumbering %d synthetic addresses into %d dense blocks "
            "(this angr stores AIL addresses as u64)",
            len(mapping),
            len(block_bases),
        )
        return mapping

    def _addr(self, value):
        """Map a synthetic address through the renumbering, if one is in effect."""
        if value is None or self._addr_map is None:
            return value
        return self._addr_map.get(value, value)

    def _align_first_imark(self, statements, block_addr):
        """
        Make the first IMark of a block carry the address of the block.

        PUSHAN builds a deobfuscated block from instructions of several original addresses, so the first IMark often
        names a synthetic address that is not the address of the block.
        Newer ailment takes the address of an AIL block from the first IMark, so the AIL graph and the function
        graph would disagree on block addresses.

        We only change the first IMark, and only for the angr versions that need the change.
        """
        if not self._imark_defines_block_addr:
            return
        for idx, stmt in enumerate(statements):
            if not isinstance(stmt, pyvex.stmt.IMark):
                continue
            if stmt.addr != block_addr:
                statements[idx] = pyvex.stmt.IMark(block_addr, stmt.len, stmt.delta)
                self._realigned_imarks += 1
            return

    #
    # constants and expressions
    #

    def _const(self, enc):
        if enc is None:
            return None
        ty = enc["ty"]
        tag = enc.get("tag")
        if tag is None and ty.startswith("Ity_I"):
            # we construct the constant directly and do not use the interning pools, because many of these
            # values are encoded BlockIDs that are far wider than their nominal type
            return pyvex.const.vex_int_class(_bits_of(ty))(self._addr(dec_int(enc["value"])))
        if tag is None:
            # Writers before the "tag" field only emitted `ty`, which cannot tell F32 from F32i or F64 from F64i.
            # We resolve `ty` the way `pyvex.const.ty_to_const_class` does.
            try:
                cls = pyvex.const.ty_to_const_class(ty)
            except ValueError:
                raise DeobfFormatError(f"unsupported constant type {ty}") from None
        else:
            if tag not in NON_INT_CONST_TAGS:
                raise DeobfFormatError(f"unsupported constant tag {tag}")
            cls = pyvex.const.tag_to_const_class(tag)
            if cls.type != ty:
                raise DeobfFormatError(f"constant tag {tag} does not match type {ty}")
        # vector and float values are not addresses, so we do not renumber them
        value = dec_float(enc["fbits"]) if "fbits" in enc else dec_int(enc["value"])
        return cls(value)

    def _expr(self, enc):
        if enc is None:
            return None
        tag = enc["e"]

        if tag == "RdTmp":
            return pyvex.expr.RdTmp.get_instance(enc["tmp"])
        if tag == "Const":
            return pyvex.expr.Const(self._const(enc["con"]))
        if tag == "Get":
            return pyvex.expr.Get(enc["offset"], enc["ty"])
        if tag == "GetI":
            return pyvex.expr.GetI(self._regarray(enc["descr"]), self._expr(enc["ix"]), enc["bias"])
        if tag == "Load":
            addr = self._expr(enc["addr"])
            remap = getattr(_vm_state(self.project), "_vm_marker_remap", None)
            if remap is not None and isinstance(addr, pyvex.expr.Const) and addr.con.value == remap[0]:
                addr = pyvex.expr.Const(pyvex.const.U64(remap[1]))
            return pyvex.expr.Load(enc["end"], enc["ty"], addr)
        if tag == "Unop":
            return pyvex.expr.Unop(enc["op"], [self._expr(a) for a in enc["args"]])
        if tag == "Binop":
            return pyvex.expr.Binop(enc["op"], [self._expr(a) for a in enc["args"]])
        if tag == "Triop":
            return pyvex.expr.Triop(enc["op"], [self._expr(a) for a in enc["args"]])
        if tag == "Qop":
            return pyvex.expr.Qop(enc["op"], [self._expr(a) for a in enc["args"]])
        if tag == "ITE":
            return pyvex.expr.ITE(self._expr(enc["cond"]), self._expr(enc["iffalse"]), self._expr(enc["iftrue"]))
        if tag == "CCall":
            return pyvex.expr.CCall(enc["retty"], _callee(enc["cee"]), [self._expr(a) for a in enc["args"]])
        if tag == "Binder":
            return pyvex.expr.Binder(enc["binder"])
        if tag == "VECRET":
            return pyvex.expr.VECRET()
        if tag == "GSPTR":
            return pyvex.expr.GSPTR()
        raise DeobfFormatError(f"unsupported expression tag {tag}")

    @staticmethod
    def _regarray(enc):
        return pyvex.enums.IRRegArray(enc["base"], enc["elemTy"], enc["nElems"])

    #
    # statements
    #

    def _stmt(self, enc):
        tag = enc["t"]

        if tag == "NoOp":
            return pyvex.stmt.NoOp()
        if tag == "IMark":
            return pyvex.stmt.IMark(self._addr(dec_int(enc["addr"])), enc["len"], enc["delta"])
        if tag == "AbiHint":
            return pyvex.stmt.AbiHint(self._expr(enc["base"]), enc["len"], self._expr(enc["nia"]))
        if tag == "Put":
            return pyvex.stmt.Put(self._expr(enc["data"]), enc["offset"])
        if tag == "PutI":
            return pyvex.stmt.PutI(
                self._regarray(enc["descr"]), self._expr(enc["ix"]), self._expr(enc["data"]), enc["bias"]
            )
        if tag == "WrTmp":
            return pyvex.stmt.WrTmp(enc["tmp"], self._expr(enc["data"]))
        if tag == "Store":
            return pyvex.stmt.Store(self._expr(enc["addr"]), self._expr(enc["data"]), enc["end"])
        if tag == "StoreG":
            return pyvex.stmt.StoreG(
                enc["end"], self._expr(enc["addr"]), self._expr(enc["data"]), self._expr(enc["guard"])
            )
        if tag == "LoadG":
            return pyvex.stmt.LoadG(
                enc["end"],
                enc["cvt"],
                enc["dst"],
                self._expr(enc["addr"]),
                self._expr(enc["alt"]),
                self._expr(enc["guard"]),
            )
        if tag == "CAS":
            return pyvex.stmt.CAS(
                self._expr(enc["addr"]),
                self._expr(enc["dataLo"]),
                self._expr(enc["dataHi"]),
                self._expr(enc["expdLo"]),
                self._expr(enc["expdHi"]),
                enc["oldLo"],
                enc["oldHi"],
                enc["end"],
            )
        if tag == "LLSC":
            return pyvex.stmt.LLSC(self._expr(enc["addr"]), self._expr(enc["storedata"]), enc["result"], enc["end"])
        if tag == "MBE":
            return pyvex.stmt.MBE(enc["event"])
        if tag == "Dirty":
            return pyvex.stmt.Dirty(
                _callee(enc["cee"]),
                self._expr(enc["guard"]),
                [self._expr(a) for a in enc["args"]],
                enc["tmp"],
                enc["mFx"],
                self._expr(enc["mAddr"]),
                enc["mSize"],
                enc["nFxState"],
            )
        if tag == "Exit":
            return pyvex.stmt.Exit(self._expr(enc["guard"]), self._const(enc["dst"]), enc["jumpkind"], enc["offsIP"])
        raise DeobfFormatError(f"unsupported statement tag {tag}")

    #
    # blocks
    #

    def _irsb(self, enc):
        arch = _arch(enc["arch"])
        types = list(enc["tyenv"])
        if self.rewrite_tmp_sentinel:
            types = [t if t != self.sentinel else "Ity_I8" for t in types]

        tyenv = pyvex.block.IRTypeEnv(arch, types=types)

        block_addr = self._addr(dec_int(enc["addr"]))
        statements = [self._stmt(s) for s in enc["statements"]]
        self._align_first_imark(statements, block_addr)

        return pyvex.IRSB.empty_block(
            arch,
            block_addr,
            statements=statements,
            tyenv=tyenv,
            nxt=self._expr(enc["next"]),
            direct_next=enc["direct_next"],
            jumpkind=enc["jumpkind"],
            size=enc["size"],
        )

    def _node(self, enc, cfg_model):
        from angr.analyses.cfg.vm_cfg_node import VMCFGENode  # pylint:disable=import-outside-toplevel

        return VMCFGENode(
            self._addr(dec_int(enc["addr"])),
            enc["size"],
            cfg_model,
            simprocedure_name=enc["simprocedure_name"],
            no_ret=enc["no_ret"],
            function_address=dec_int(enc["function_address"]),
            block_id=self._block_id(enc["block_id"]),
            irsb=self._irsb(enc["irsb"]),
            instruction_addrs=[dec_int(a) for a in enc["instruction_addrs"]],
            thumb=enc["thumb"],
            byte_string=dec_bytes(enc["byte_string"]),
            is_syscall=enc["is_syscall"],
            name=enc["name"],
        )

    def _block_id(self, enc):
        if enc is None:
            return None
        if enc["kind"] == "int":
            return dec_int(enc["value"])

        callsite_tuples = enc["callsite_tuples"]
        if callsite_tuples is not None:
            callsite_tuples = tuple(dec_int(t) for t in callsite_tuples)
        vm_vpc = enc["vm_vpc"]
        if isinstance(vm_vpc, str):
            vm_vpc = dec_int(vm_vpc)

        # BlockID moved from `analyses.cfg.cfg_job_base` to `knowledge_plugins.cfg.block_id` between angr versions.
        # We only use it as a dict key from here on, so we use a plain tuple if neither import works.
        cls = _block_id_class()
        if cls is not None:
            try:
                return cls(dec_int(enc["addr"]), callsite_tuples, enc["jump_type"], vm_vpc=vm_vpc)
            except TypeError:
                return cls(dec_int(enc["addr"]), callsite_tuples, enc["jump_type"])
        return (dec_int(enc["addr"]), callsite_tuples, enc["jump_type"], vm_vpc)

    #
    # types and calling conventions
    #

    @staticmethod
    def _prefer_local_declaration(callee):
        """
        Replace a dumped prototype that has no arguments with the library declaration of this angr.

        The loading angr may know the real signature of an import from `SIM_LIBRARIES`.
        We never replace a dumped prototype that has arguments.
        """
        proto = callee.prototype
        if proto is not None and getattr(proto, "args", None):
            return
        if not hasattr(callee, "find_declaration"):
            return

        from angr.procedures.definitions import SIM_LIBRARIES  # pylint:disable=import-outside-toplevel

        try:
            known_library = callee.binary_name in SIM_LIBRARIES
        except Exception:  # pylint:disable=broad-except
            known_library = False
        if not (callee.is_simprocedure or known_library):
            return

        saved = callee.prototype, callee.calling_convention
        try:
            found = callee.find_declaration()
        except Exception:  # pylint:disable=broad-except
            found = False
        if not found or not getattr(callee.prototype, "args", None):
            # we found nothing better, so we restore what the dump asked for
            callee.prototype, callee.calling_convention = saved

    def _prototype(self, decl, arg_names=None):
        if not decl:
            return None
        from angr.sim_type import parse_signature  # pylint:disable=import-outside-toplevel

        try:
            proto = parse_signature(decl, arch=self.arch).with_arch(self.arch)
        except Exception:  # pylint:disable=broad-except
            _l.warning("deobf load: could not parse prototype %r; ignoring", decl)
            return None
        return _name_prototype_args(proto, arg_names)

    def _cc(self, name):
        if name is None:
            return None
        if name == "default":
            # we prefer the calling convention class that the producer used, because this project may resolve a
            # different default
            dumped = self.doc.get("default_cc")
            if dumped:
                from angr import calling_conventions  # pylint:disable=import-outside-toplevel

                cls = getattr(calling_conventions, dumped, None)
                if cls is not None:
                    return cls(self.arch)
            return _default_cc(self.project, self.arch)
        from angr import calling_conventions  # pylint:disable=import-outside-toplevel

        cls = getattr(calling_conventions, name, None)
        if cls is None:
            _l.warning("deobf load: unknown calling convention %s; using the arch default", name)
            return _default_cc(self.project, self.arch)
        return cls(self.arch)

    #
    # top level
    #

    def load(self):
        from angr.knowledge_plugins.functions.function import Function  # pylint:disable=import-outside-toplevel

        version = self.doc.get("format_version")
        if version != FORMAT_VERSION:
            raise DeobfFormatError(f"unsupported deobf format version {version} (expected {FORMAT_VERSION})")

        dumped_arch = self.doc.get("project", {}).get("arch")
        if dumped_arch and dumped_arch != self.arch.name:
            raise DeobfFormatError(f"dump is for {dumped_arch} but the project is {self.arch.name}")

        if self.faithful:
            self.report["rehooked"] = restore_project_state(self.project, self.doc, script=self.script)

        cfg_model = self.project.kb.cfgs.new_model("deobf_graph")
        if VMCFGModel is not None:
            # VMCFGModel keeps a plain networkx graph and answers the node lookups of the decompiler on this graph
            cfg_model = VMCFGModel.from_model(cfg_model)
        else:
            import networkx  # pylint:disable=import-outside-toplevel

            cfg_model.graph = networkx.DiGraph()

        for enc in self.doc["nodes"]:
            self._objs[enc["key"]] = self._node(enc, cfg_model)
            if enc.get("entry_seeds") and self._objs[enc["key"]].block_id is not None:
                self.entry_seeds = True
                # block id -> {(kind, register offset, size): value}, as the producer's project keeps them
                vm_state = _vm_state(self.project)
                if getattr(vm_state, "vm_entry_seeds", None) is None:
                    vm_state.vm_entry_seeds = {}
                vm_state.vm_entry_seeds[self._objs[enc["key"]].block_id] = {
                    (kind, off, size): dec_int(value) for kind, off, size, value in enc["entry_seeds"]
                }

        # These nodes are at synthetic addresses that have no bytes. Newer angr keeps a registry of synthetic
        # IRSBs, so that analyses that lift a block by address see the deobfuscated code. Newer angr also has a
        # project flag that tells these analyses to skip nodes without a body, such as SimProcedure callees.
        synthetic_irsbs = getattr(_vm_state(self.project), "synthetic_irsbs", None)
        if synthetic_irsbs is not None:
            for key, node in self._objs.items():
                if key.startswith("n") and node.irsb is not None:
                    synthetic_irsbs[node.addr] = node.irsb
            _set_vm_deobfuscation_active(self.project)

        # The dump carries the plain-folded VEX. We fold it from the entry seeds before we collect data references.
        if apply_seeded_fold is not None and self.entry_seeds and seeded_fold_enabled(self.project):
            self.report["entry_seed_folded_nodes"] = apply_seeded_fold(
                self.project,
                [node for key, node in self._objs.items() if key.startswith("n")],
                getattr(_vm_state(self.project), "vm_written_image_pages", None) or (),
            )

        # The dump only carries the VEX. We recompute string and global references from the VEX, so that the
        # decompiler can render string arguments.
        if collect_data_references is not None:
            collect_data_references(
                self.project,
                self.project.kb,
                cfg_model,
                [node for key, node in self._objs.items() if key.startswith("n")],
            )

        for enc in self.doc["callees"]:
            callee = self.project.kb.functions.function(self._addr(dec_int(enc["addr"])), enc["name"], create=True)
            if self.faithful and enc.get("x_state") is not None:
                self._apply_function_state(callee, enc["x_state"])
                self._objs[enc["key"]] = callee
                continue
            callee.is_simprocedure = enc["is_simprocedure"]
            callee.returning = enc["returning"]
            proto = self._prototype(enc["prototype"], enc.get("prototype_arg_names"))
            if proto is not None:
                callee.prototype = proto
            callee.calling_convention = self._cc(enc["calling_convention"])
            self._prefer_local_declaration(callee)
            # both angr versions store the Function object as the callee in a transition graph
            self._objs[enc["key"]] = callee

        fdesc = self.doc["function"]
        func = Function(
            self.project.kb.functions,
            self._addr(dec_int(fdesc["addr"])),
            fdesc["name"],
            None,
            is_simprocedure=False,
        )
        func.calling_convention = self._cc(fdesc["calling_convention"])
        func.prototype = self._prototype(fdesc["prototype"], fdesc.get("prototype_arg_names"))
        self.project.kb.functions[func.addr] = func
        if self.faithful:
            # the producer builds this view before it adds any edge, and this determines the predecessor order
            _ = func.transition_graph

        order = self.doc.get("x_graph_order") if self.faithful else None
        ordered = None
        if order and "error" not in order:
            ordered = self._ordered_edge_ops(order)
            if ordered is None:
                self.report["graph_order_rebuild"] = "failed; dumped edge order used"

        if ordered is not None:
            # We register the nodes in the insertion order of the producer. Then we add the edges in an order that
            # reproduces the successor order and the predecessor order of every node.
            for key in order["store_nodes"]:
                if key.startswith("n"):
                    _register_node(func, self._objs[key])
                else:
                    func._graph_node(self._objs[key])
            edges = ordered
        else:
            # we register every node first, so that we keep isolated nodes such as a single-block function
            for key, obj in self._objs.items():
                if key.startswith("n"):
                    _register_node(func, obj)
            edges = self.doc["edges"]

        for edge in edges:
            etype = edge["type"]
            if etype in ("transition", "exception"):
                func.transit_to(
                    self._objs[edge["src"]],
                    self._objs[edge["dst"]],
                    outside=edge.get("outside", False),
                    ins_addr=dec_int(edge.get("ins_addr")),
                    stmt_idx=edge.get("stmt_idx"),
                    is_exception=etype == "exception",
                )
            elif etype in ("call", "syscall"):
                ret = edge.get("ret")
                func.call_to(
                    self._objs[edge["src"]],
                    self._objs[edge["callee"]],
                    self._objs[ret] if ret is not None else None,
                    stmt_idx=edge.get("stmt_idx"),
                    ins_addr=dec_int(edge.get("ins_addr")),
                    **({"syscall": True} if etype == "syscall" and self.faithful else {}),
                )
            elif etype == "return":
                func.return_from_call(self._objs[edge["callee"]], self._objs[edge["dst"]])
            else:
                raise DeobfFormatError(f"unsupported edge type {etype!r}")

        func.normalized = fdesc["normalized"]
        func.returning = fdesc["returning"]
        if fdesc["startpoint"] is not None:
            func.startpoint = self._objs[fdesc["startpoint"]]
        for key in fdesc["ret_sites"]:
            func.mark_ret_site(self._objs[key])
        # Older dumps carry no endpoints. We cannot rebuild the endpoints because the exit nodes were dropped.
        for key, sort in fdesc.get("endpoints", ()):
            func.add_endpoint(self._objs[key], sort)

        if self.faithful and fdesc.get("x_state") is not None:
            self._apply_function_state(func, fdesc["x_state"])

        if self.faithful:
            self._restore_callsite_prototypes(self.doc["x_replay"].get("callsite_prototypes") or [])
        else:
            for enc in self.doc["callsite_prototypes"]:
                proto = self._prototype(enc["prototype"], enc.get("prototype_arg_names"))
                if proto is None:
                    continue
                self.project.kb.callsite_prototypes.set_prototype(
                    self._addr(dec_int(enc["addr"])), self._cc(enc["cc"]), proto, manual=enc["manual"]
                )

        # Only PUSHAN writes this map. It is the only way to get the real instruction address of a synthetic
        # address, so we set it if this angr version has the attribute.
        enc_addr_map = {}
        for enc in self.doc.get("enc_addr_map", []):
            enc_addr_map[self._addr(dec_int(enc["enc"]))] = (
                dec_int(enc["addr"]),
                enc["stmt_idx"],
                self._block_id(enc["block_id"]),
            )
        with contextlib.suppress(AttributeError):
            _vm_state(self.project).enc_stmt_addr_to_original = enc_addr_map

        if self._realigned_imarks:
            _l.info(
                "deobf load: realigned the first IMark of %d block(s) to the block address "
                "(this angr takes the AIL block address from the first IMark)",
                self._realigned_imarks,
            )

        unrendered = self.doc.get("unrendered_prototypes") or []
        if unrendered:
            _l.warning("deobf load: %d prototype(s) were not serialisable: %s", len(unrendered), unrendered)

        if self.faithful:
            restore_labels(self.project, self.doc)
            if "x_graph_order" in self.doc:
                self.report["graph_order"] = self._check_graph_order(func, self.doc["x_graph_order"])

        kwargs = self._decode_decompiler_kwargs(self.doc["decompiler_kwargs"])
        if VMCFGModel is not None:
            # Decompiler only looks for CFGFast and CFGEmulated models by itself, so we pass this CFG model
            kwargs["cfg"] = cfg_model
        return func, kwargs

    #
    # faithful replay
    #

    def _type_from_json(self, enc):
        return _type_from_json(enc, self.arch)

    def _cc_from_state(self, state):
        return _cc_from_state(state, self.arch)

    def _apply_function_state(self, func, state):
        """Set the fields of a function to the values that the producer held."""
        from angr.knowledge_plugins.functions.function import PrototypeSource  # pylint:disable=import-outside-toplevel

        if state.get("name") and func.name != state["name"]:
            func.name = state["name"]
        for entry in state.get("prototypes") or []:
            source = getattr(PrototypeSource, entry.get("source") or "", None)
            func.set_prototype(entry["flavor"], self._type_from_json(entry["proto"]), source=source)
        func._prototype_libname = state.get("prototype_libname")
        func.calling_convention = self._cc_from_state(state.get("cc"))
        for attr, key in _FUNCTION_SCALARS:
            if key not in state:
                continue
            value = state[key]
            if isinstance(getattr(func, attr, None), tuple) and isinstance(value, list):
                value = tuple(value)
            setattr(func, attr, value)
        info = state.get("info") or {}
        func.info.data.clear()
        func.info.data.update(info)

    def _restore_callsite_prototypes(self, entries):
        from angr.knowledge_plugins.callsite_prototypes import CallsitePrototypeKind  # pylint:disable=import-outside-toplevel

        store = self.project.kb.callsite_prototypes
        for enc in entries:
            proto = self._type_from_json(enc["proto"])
            if proto is None:
                continue
            store.set_prototype(
                self._addr(dec_int(enc["addr"])),
                self._cc_from_state(enc["cc"]),
                proto,
                kind=CallsitePrototypeKind[enc["kind"]],
                flavor=enc["flavor"],
            )

    def _ordered_edge_ops(self, order):
        """
        Sort the dumped edge operations, so that replaying them gives every node the successor order and the
        predecessor order of the producer. Return None if the constraints cannot be met.
        """
        import networkx  # pylint:disable=import-outside-toplevel

        ops = self.doc["edges"]
        op_of = {}
        for i, edge in enumerate(ops):
            etype = edge["type"]
            if etype in ("transition", "exception"):
                op_of[(edge["src"], edge["dst"])] = i
            elif etype in ("call", "syscall"):
                op_of[(edge["src"], edge["callee"])] = i
                if edge.get("ret") is not None and etype == "call":
                    op_of.setdefault((edge["src"], edge["ret"]), i)
            elif etype == "return":
                op_of[(edge["callee"], edge["dst"])] = i

        succs, preds = {}, {}
        for u, v in order["view_edges"]:
            succs.setdefault(u, []).append((u, v))
        for v, ps in order["view_preds"]:
            preds[v] = [(p, v) for p in ps]

        deps = networkx.DiGraph()
        deps.add_nodes_from(range(len(ops)))
        for chain in list(succs.values()) + list(preds.values()):
            seq = [op_of.get(e) for e in chain]
            if any(i is None for i in seq):
                return None
            for a, b in zip(seq, seq[1:]):
                if a != b:
                    deps.add_edge(a, b)
        try:
            sorted_ops = list(networkx.lexicographical_topological_sort(deps))
        except networkx.NetworkXUnfeasible:
            return None
        return [ops[i] for i in sorted_ops]

    def _check_graph_order(self, func, want):
        """
        Compare the node and edge orders of the rebuilt graph with the producer's, and return the mismatching parts.
        """
        if "error" in want:
            return {"unavailable": want["error"]}
        keys = {id(obj): key for key, obj in self._objs.items()}

        def key(obj):
            return keys.get(id(obj), f"?{getattr(obj, 'addr', None)}")

        store = func._graph
        obj = func._node_obj
        tg = func.transition_graph
        got = {
            "store_nodes": [key(obj(i)) for i in store.nodes()],
            "store_edges": [[key(obj(u)), key(obj(v))] for u, v, _ in store.edges_with_data()],
            "store_local": [key(obj(i)) for _, i in store.local_items()],
            "view_edges": [[key(u), key(v)] for u, v in tg.edges()],
            "view_preds": [[key(v), [key(p) for p in tg.predecessors(v)]] for v in tg.nodes() if tg.in_degree(v) > 1],
        }
        return [name for name in got if got[name] != want.get(name)]

    def _decode_decompiler_kwargs(self, enc):
        out = dict(enc)
        x_init = out.pop("x_ail_propagator_init_values", None)
        if x_init:
            out["ail_propagator_init_values"] = _dec_propagator_init_values(x_init)
        if "calls_as_rets" in out:
            # the keys are synthetic instruction addresses, so we renumber them
            out["calls_as_rets"] = {self._addr(dec_int(k)): v for k, v in (out["calls_as_rets"] or {}).items()}
        return out


_FUNCTION_SCALARS = (
    ("_is_simprocedure", "is_simprocedure"),
    ("_is_syscall", "is_syscall"),
    ("_is_plt", "is_plt"),
    ("_is_alignment", "is_alignment"),
    ("_returning", "returning"),
    ("is_default_name", "is_default_name"),
    ("_from_signature", "from_signature"),
    ("bp_on_stack", "bp_on_stack"),
    ("retaddr_on_stack", "retaddr_on_stack"),
    ("sp_delta", "sp_delta"),
    ("normalized", "normalized"),
    ("ran_cca", "ran_cca"),
    ("tags", "tags"),
    ("previous_names", "previous_names"),
)


def _type_from_json(enc, arch):
    if not enc:
        return None
    from angr.sim_type import SimType  # pylint:disable=import-outside-toplevel

    ty = SimType.from_json(enc["json"])
    if "arch_paths" not in enc:
        return ty.with_arch(arch) if enc.get("arch_bound") else ty
    # `from_json` gives fresh objects, so we bind the arch on exactly the types that the producer had bound
    bound = {tuple(p) for p in enc["arch_paths"]}
    for path, node in _iter_simtype_nodes(ty):
        if path in bound:
            node._arch = arch
    return ty


def _iter_simtype_nodes(ty, path=(), seen=None):
    """Yield `(path, type)` for a SimType and its nested SimTypes, in the order of `deobf_writer.iter_simtype_nodes`."""
    from angr.sim_type import SimType  # pylint:disable=import-outside-toplevel

    if seen is None:
        seen = set()
    if not isinstance(ty, SimType) or id(ty) in seen:
        return
    seen.add(id(ty))
    yield path, ty
    for field in getattr(ty, "_args", ()):
        value = getattr(ty, field, None)
        if isinstance(value, SimType):
            yield from _iter_simtype_nodes(value, (*path, field), seen)
        elif isinstance(value, (list, tuple)):
            for i, v in enumerate(value):
                yield from _iter_simtype_nodes(v, (*path, field, i), seen)
        elif isinstance(value, dict):
            for k, v in value.items():
                yield from _iter_simtype_nodes(v, (*path, field, str(k)), seen)


def _cc_from_state(state, arch):
    if not state:
        return None
    from angr import calling_conventions  # pylint:disable=import-outside-toplevel

    cls = getattr(calling_conventions, state["cls"], None)
    if cls is None:
        raise DeobfFormatError(f"unknown calling convention class {state['cls']}")
    if state.get("x87_args"):
        return cls(arch, x87_args=state["x87_args"])
    return cls(arch)


def _import_qualified(path):
    module, _, qualname = path.partition(":")
    obj = __import__(module, fromlist=[qualname.split(".")[0]])
    for part in qualname.split("."):
        obj = getattr(obj, part)
    return obj


def _dec_propagator_init_values(x_init):
    """Decode what `_enc_propvalue` of the writer produced."""
    from angr import ailment, claripy  # pylint:disable=import-outside-toplevel
    from angr.knowledge_plugins.propagations.prop_value import Detail, PropValue  # pylint:disable=import-outside-toplevel

    out = {}
    for kind, lst in x_init.items():
        out[kind] = []
        for off, pv in lst:
            details = {
                int(o): Detail(d["size"], ailment.Expr.StackBaseOffset(None, d["bits"], d["stack_base_offset"]), None)
                for o, d in pv["details"].items()
            }
            out[kind].append(
                (off, PropValue(claripy.BVV(int(pv["value"], 16), pv["bits"]), offset_and_details=details))
            )
    return out


def project_options_from_dump(doc):
    """Get the `angr.Project` keyword arguments that rebuild the producer's project. Only faithful dumps have them."""
    rep = doc.get("x_replay")
    if not rep:
        return None
    loader = rep["loader"]
    main_opts = dict(loader.get("main_opts") or {})
    for key in ("base_addr", "entry_point", "custom_base_addr", "custom_entry_point"):
        if isinstance(main_opts.get(key), str):
            main_opts[key] = dec_int(main_opts[key])
    kwargs = {"auto_load_libs": loader.get("auto_load_libs", False), "main_opts": main_opts}
    if loader.get("lib_opts"):
        kwargs["lib_opts"] = loader["lib_opts"]
    proj = rep.get("project") or {}
    if proj.get("engine") and not proj["engine"].endswith(":UberEngine"):
        kwargs["engine"] = _import_qualified(proj["engine"])
    if proj.get("selfmodifying_code"):
        kwargs["selfmodifying_code"] = True
    if proj.get("use_sim_procedures") is False:
        kwargs["use_sim_procedures"] = False
    return kwargs


def _hook_signature(proc):
    cls = type(proc)
    return (
        f"{cls.__module__}:{cls.__qualname__}",
        getattr(proc, "display_name", None),
        getattr(proc, "is_stub", False),
        None if getattr(proc, "cc", None) is None else type(proc.cc).__name__,
        getattr(proc, "prototype", None),
    )


def _surrogate_class(path, surrogate):
    """Build a stand-in for a hook class that the replay cannot import, from its angr base and recorded attributes."""
    module, _, qualname = path.partition(":")
    attrs = dict(surrogate.get("attrs") or {})
    for name in surrogate.get("tuple_attrs") or ():
        attrs[name] = tuple(attrs[name])
    base = _import_qualified(surrogate["base"])
    return type(qualname.rpartition(".")[2], (base,), {**attrs, "__module__": module, "__qualname__": qualname})


_SCRIPT_NAMESPACES = {}


def _script_namespace(script):
    """
    Run the top-level imports, classes and functions of the eval script of the producer in a fresh namespace named
    `__main__`, and return the namespace. We skip statements that fail.
    """
    script = os.path.abspath(script)
    key = (script, os.stat(script).st_mtime_ns)
    ns = _SCRIPT_NAMESPACES.get(key)
    if ns is None:
        with open(script, encoding="utf-8") as fp:
            tree = ast.parse(fp.read(), filename=script)
        ns = types.ModuleType("__main__").__dict__
        ns["__file__"] = script
        keep = (ast.Import, ast.ImportFrom, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        for stmt in tree.body:
            if not isinstance(stmt, keep):
                continue
            try:
                exec(compile(ast.Module([stmt], []), script, "exec"), ns)  # noqa: S102  # pylint:disable=exec-used
            except Exception as ex:  # pylint:disable=broad-except
                _l.warning("%s:%d: skipped while loading script classes: %r", script, stmt.lineno, ex)
        _SCRIPT_NAMESPACES[key] = ns
    return ns


def _hook_class(enc, script=None, surrogates=None):
    """
    Get the class of a dumped hook.
    When the replay cannot import the class, we take the class from the surrogate record of the dump, or from the
    class definitions of `script`.
    """
    path = enc["cls"]
    try:
        return _import_qualified(path)
    except (ImportError, AttributeError):
        pass
    if enc.get("cls_surrogate") is not None:
        # hooks of the same script class share one surrogate class
        surrogates = {} if surrogates is None else surrogates
        if path not in surrogates:
            surrogates[path] = _surrogate_class(path, enc["cls_surrogate"])
        return surrogates[path]
    if script is not None and path.startswith("__main__:"):
        obj = _script_namespace(script)
        try:
            for part in path.partition(":")[2].split("."):
                obj = obj[part] if isinstance(obj, dict) else getattr(obj, part)
            return obj
        except (KeyError, AttributeError):
            raise DeobfFormatError(f"hook class {path} is not defined in {script}") from None
    raise DeobfFormatError(
        f"cannot import hook class {path}; pass the producer's eval script (script=...) to load its classes"
    )


def restore_project_state(project, doc, script=None):
    """
    Make `project` look like the project of the producer at dump time.
    We restore the default calling convention, the SimProcedure hooks with their prototypes and display names, the
    VM-deobfuscation flag and the byte code regions. We keep the hooks that the project already has unchanged.

    :param script:  The eval script of the producer. Only older dumps of hooks whose class the script defines need it.
    """
    rep = doc.get("x_replay") or {}
    arch = project.arch
    proj = rep.get("project") or {}
    if proj.get("factory_default_cc"):
        from angr import calling_conventions  # pylint:disable=import-outside-toplevel

        project.factory._default_cc = getattr(calling_conventions, proj["factory_default_cc"])
    if proj.get("vm_deobfuscation"):
        _set_vm_deobfuscation_active(project)
    if proj.get("byte_code_regions"):
        # the decompiler dereferences reads of byte code as constants
        _vm_state(project).byte_code_regions = [(dec_int(lo), dec_int(hi)) for lo, hi in proj["byte_code_regions"]]
    if proj.get("vm_written_image_pages") is not None:
        _vm_state(project).vm_written_image_pages = [dec_int(page) for page in proj["vm_written_image_pages"]]
    if proj.get("vm_ambiguous_successor_marker") is not None:
        # the extern address of the marker may differ in this project, so we remap the recorded address to it
        from cle.backends.symbol import SymbolType  # pylint:disable=import-outside-toplevel

        sym = project.loader.extern_object.make_extern("__ambiguous_successor", sym_type=SymbolType.TYPE_OBJECT)
        _vm_state(project).vm_ambiguous_successor_marker = sym.rebased_addr
        _vm_state(project)._vm_marker_remap = (dec_int(proj["vm_ambiguous_successor_marker"]), sym.rebased_addr)

    rehooked = []
    surrogates = {}
    for enc in rep.get("hooks") or []:
        addr = dec_int(enc["addr"])
        proto = _type_from_json(enc.get("prototype"), arch)
        cc = _cc_from_state(enc.get("cc"), arch)
        want = (
            enc["cls"],
            enc.get("display_name"),
            enc.get("is_stub"),
            None if cc is None else type(cc).__name__,
            proto,
        )
        have = project.hooked_by(addr) if project.is_hooked(addr) else None
        if have is not None and _hook_signature(have) == want:
            continue
        cls = _hook_class(enc, script=script, surrogates=surrogates)
        proc = cls(
            cc=cc,
            prototype=proto,
            returns=enc.get("returns"),
            is_syscall=enc.get("is_syscall", False),
            is_stub=enc.get("is_stub", False),
            num_args=enc.get("num_args"),
            display_name=enc.get("display_name"),
            library_name=enc.get("library_name"),
            is_function=enc.get("is_function"),
            **(enc.get("kwargs") or {}),
        )
        if enc.get("guessed_prototype") is not None:
            proc.guessed_prototype = enc["guessed_prototype"]
        project.hook(addr, proc, replace=True)
        rehooked.append(addr)
    return rehooked


def restore_labels(project, doc):
    labels = (doc.get("x_replay") or {}).get("labels") or {}
    kb_labels = project.kb.labels
    for addr in labels.get("removed") or []:
        addr = dec_int(addr)
        if addr in kb_labels:
            del kb_labels[addr]
    for addr, name in labels.get("set") or []:
        addr = dec_int(addr)
        if kb_labels.get(addr) != name:
            kb_labels[addr] = name


def _default_cc(project, arch):
    """
    Get an instance of the default calling convention of the project.

    angr 10 exposes `factory.cc()` as the accessor, and older angr only has `factory._default_cc`.
    """
    cc = getattr(project.factory, "cc", None)
    if callable(cc):
        return cc()
    return project.factory._default_cc(arch)


def _name_prototype_args(proto, arg_names=None):
    """
    Make sure that every argument of a parsed prototype has a name.

    Older angr does not name unnamed arguments, and an unnamed argument fails `assert name` in
    `type_to_c_repr_chunks`. We name the arguments `a0`, `a1`, etc., and prefer the names that the dump carried.
    """
    args = getattr(proto, "args", None)
    if not args:
        return proto

    existing = list(getattr(proto, "arg_names", None) or [])
    dumped = list(arg_names or [])
    names = []
    for i in range(len(args)):
        name = None
        if i < len(dumped) and dumped[i]:
            name = dumped[i]
        elif i < len(existing) and existing[i]:
            name = existing[i]
        names.append(name or f"a{i}")

    try:
        proto.arg_names = tuple(names)
    except Exception:  # pylint:disable=broad-except
        _l.warning("deobf load: could not set argument names on %r", proto)
    return proto


def _register_node(func, node):
    """`Function._register_nodes(is_local, *nodes)` became `register_node(is_local, node)`."""
    register_many = getattr(func, "_register_nodes", None)
    if register_many is not None:
        register_many(True, node)
    else:
        func.register_node(True, node)


def _block_id_class():
    for module, name in (
        ("angr.analyses.cfg.cfg_job_base", "BlockID"),
        ("angr.knowledge_plugins.cfg.block_id", "BlockID"),
    ):
        try:
            return getattr(__import__(module, fromlist=[name]), name)
        except (ImportError, AttributeError):
            continue
    return None


def _bits_of(ty):
    # "Ity_I64" -> 64
    return int(ty[len("Ity_I") :])


def _arch(name):
    return archinfo.arch_from_id(name)


def _callee(name):
    # later code only reads the name of a CCall or Dirty callee
    return pyvex.enums.IRCallee(0, name, 0xFFFF)


def _ailment():
    try:
        import ailment  # pylint:disable=import-outside-toplevel

        return ailment
    except ImportError:
        try:
            from angr import ailment  # pylint:disable=import-outside-toplevel

            return ailment
        except ImportError:
            return None


def _ail_manager(ailment, arch):
    """The Rust `Manager` of angr 10 takes no arch, and older ailment requires one."""
    try:
        return ailment.Manager(arch=arch)
    except TypeError:
        return ailment.Manager()


def _ail_addresses_are_u64(arch):
    """
    Probe whether this angr stores AIL addresses as u64.

    We convert a one-block IRSB at a huge address and check whether the conversion overflows.
    """
    ailment = _ailment()
    if ailment is None:
        return False

    probe_addr = 1 << 100
    irsb = pyvex.IRSB.empty_block(
        arch,
        probe_addr,
        statements=[pyvex.stmt.IMark(probe_addr, 1, 0)],
        tyenv=pyvex.block.IRTypeEnv(arch, types=[]),
        nxt=pyvex.expr.Const(pyvex.const.vex_int_class(arch.bits)(probe_addr)),
        jumpkind="Ijk_Boring",
        size=1,
    )
    try:
        ailment.IRSBConverter.convert(irsb, _ail_manager(ailment, arch))
    except OverflowError:
        return True
    except Exception:  # pylint:disable=broad-except
        # any other failure says nothing about the address width, so we do not renumber
        return False
    return False


def _ail_block_addr_comes_from_first_imark(arch):
    """
    Probe whether this angr takes the address of an AIL block from the first IMark.

    The Python converter uses `irsb.addr`, and the Rust converter uses the first IMark.
    We convert a block whose two addresses differ and check which address comes back.
    """
    ailment = _ailment()
    if ailment is None:
        return False

    block_addr, imark_addr = 0x4000, 0x8000
    irsb = pyvex.IRSB.empty_block(
        arch,
        block_addr,
        statements=[pyvex.stmt.IMark(imark_addr, 1, 0)],
        tyenv=pyvex.block.IRTypeEnv(arch, types=[]),
        nxt=pyvex.expr.Const(pyvex.const.vex_int_class(arch.bits)(0)),
        jumpkind="Ijk_Boring",
        size=1,
    )
    try:
        block = ailment.IRSBConverter.convert(irsb, _ail_manager(ailment, arch))
    except Exception:  # pylint:disable=broad-except
        return False
    return getattr(block, "addr", block_addr) == imark_addr


def read_dump(path):
    with gzip.open(path, "rb") as fp:
        return json.loads(fp.read().decode("utf-8"))


def load_decompilation_input(
    project,
    path,
    rewrite_tmp_sentinel=False,
    renumber_addrs="auto",
    align_first_imark="auto",
    faithful="auto",
    report=None,
    script=None,
):
    """
    Rebuild the deobfuscated function stored at `path`.

    :param project:                 A Project over the same binary the dump was made from.
    :param path:                    Path to a dump written by `dump_decompilation_input`.
    :param rewrite_tmp_sentinel:    Replace the "tmp removed" tyenv sentinel with `Ity_I8`.
    :param renumber_addrs:          Whether to pack the wide synthetic addresses of PUSHAN into a
                                    dense 64-bit range. "auto" probes this angr and only renumbers
                                    when needed. True and False force the choice.
    :param faithful:                Whether to replay the exact state of the producer. "auto" replays the
                                    exact state whenever the dump carries it.
    :param report:                  Optional dict that receives replay diagnostics.
    :param script:                  The eval script of the producer. Older dumps need it to load hook classes.
    :param path:                    A dump path, or an already-parsed dump document.
    :return:                        `(function, decompiler_kwargs)`
    """
    doc = path if isinstance(path, dict) else read_dump(path)
    return _Reader(
        project,
        doc,
        rewrite_tmp_sentinel=rewrite_tmp_sentinel,
        renumber_addrs=renumber_addrs,
        align_first_imark=align_first_imark,
        faithful=faithful,
        report=report,
        script=script,
    ).load()
