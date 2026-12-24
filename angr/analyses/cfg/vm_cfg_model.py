from __future__ import annotations

from collections import defaultdict

import networkx

from angr.knowledge_plugins.cfg.cfg_model import CFGModel


class VMCFGModel(CFGModel):
    """
    A CFGModel whose graph is a plain networkx.DiGraph of CFGNode objects.

    The VM-deobfuscation analyses modify the CFG directly as a networkx graph and pass the graph to networkx
    algorithms.
    The SpillingCFG of angr does not keep CFGNode objects in its networkx graph, so we cannot use SpillingCFG as a
    DiGraph.
    This model keeps the plain graph and maintains the block-ID index.
    """

    __slots__ = ("_nodes_by_addr", "_vm_nodes")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._vm_nodes: dict = {}
        # A map from an address to the nodes at this address. The analyses maintain this map.
        self._nodes_by_addr: defaultdict[int, list] = defaultdict(list)
        self.graph = networkx.DiGraph()

    @classmethod
    def from_model(cls, model: CFGModel) -> VMCFGModel:
        """
        Replace a model that CFGManager just created with a VMCFGModel registered under the same identifier.
        """
        if isinstance(model, VMCFGModel):
            return model
        new = cls(
            model.ident,
            cfg_manager=model._cfg_manager,
            is_arm=model.is_arm,
            addr_type=model.addr_type,
        )
        if model._cfg_manager is not None:
            model._cfg_manager[model.ident] = new
        return new

    #
    # Node bookkeeping, which uses BlockID as the key instead of the block key
    #

    @property
    def _nodes(self):
        return self._vm_nodes

    def add_node(self, block_id, node) -> None:
        self._vm_nodes[block_id] = node
        self.graph.add_node(node)

    def remove_node(self, block_id, node) -> None:
        self._vm_nodes.pop(block_id, None)
        if node in self.graph:
            self.graph.remove_node(node)

    def get_node(self, block_id):
        return self._vm_nodes.get(block_id)

    def has_node_id(self, block_id) -> bool:
        return block_id in self._vm_nodes

    def nodes_by_addr(self, addr):
        yield from self._nodes_by_addr.get(addr, [])

    def has_node_addr(self, addr) -> bool:
        return bool(self._nodes_by_addr.get(addr))

    def get_any_node(self, addr, is_syscall=None, anyaddr=False, force_fastpath=False):
        candidates = self._nodes_by_addr.get(addr, None)
        if candidates:
            for node in candidates:
                if is_syscall is None or node.is_syscall == is_syscall:
                    return node

        if force_fastpath or not anyaddr:
            return None

        for node in self.graph.nodes():
            if node.size is None:
                continue
            if not (node.addr <= addr < node.addr + node.size):
                continue
            if is_syscall is None or node.is_syscall == is_syscall:
                return node
        return None

    def get_all_nodes(self, addr, is_syscall=None, anyaddr=False):
        results = []
        for node in self.graph.nodes():
            if anyaddr and node.size is not None:
                matched = node.addr <= addr < node.addr + node.size
            else:
                matched = node.addr == addr
            if matched and (is_syscall is None or node.is_syscall == is_syscall):
                results.append(node)
        return results

    #
    # Edge queries. `CFGModel` asks SpillingCFG for the jumpkinds of edges, and a plain graph keeps them as edge data.
    #

    def get_predecessors_and_jumpkinds(self, node, excluding_fakeret=True):
        return [
            (pred, data["jumpkind"])
            for pred, _, data in self.graph.in_edges([node], data=True)
            if not excluding_fakeret or data["jumpkind"] != "Ijk_FakeRet"
        ]

    def get_successors_and_jumpkinds(self, node, excluding_fakeret=True):
        return [
            (succ, data["jumpkind"])
            for _, succ, data in self.graph.out_edges([node], data=True)
            if not excluding_fakeret or data["jumpkind"] != "Ijk_FakeRet"
        ]

    def get_predecessors(self, cfgnode, excluding_fakeret=True, jumpkind=None):
        if not excluding_fakeret and jumpkind is None:
            return list(self.graph.predecessors(cfgnode)) if cfgnode in self.graph else []
        return [
            pred
            for pred, jk in self.get_predecessors_and_jumpkinds(cfgnode, excluding_fakeret=excluding_fakeret)
            if jumpkind is None or jk == jumpkind
        ]

    def get_successors(self, node, excluding_fakeret=True, jumpkind=None):
        if not excluding_fakeret and jumpkind is None:
            return list(self.graph.successors(node)) if node in self.graph else []
        return [
            succ
            for succ, jk in self.get_successors_and_jumpkinds(node, excluding_fakeret=excluding_fakeret)
            if jumpkind is None or jk == jumpkind
        ]

    #
    # Pickling. `CFGModel.__getstate__` only walks its own `__slots__`, so we collect slots across the MRO.
    #

    def __getstate__(self):
        slots = []
        for klass in type(self).__mro__:
            slots.extend(getattr(klass, "__slots__", ()))
        return {name: getattr(self, name) for name in slots if name not in {"__weakref__", "_cfg_manager"}}
