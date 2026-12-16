from __future__ import annotations

import os
from unittest import TestCase, main

import pyvex

import angr
from angr.analyses.calling_convention.fact_collector import FactCollector
from angr.analyses.cfg.vm_cfg_node import VMCFGENode
from angr.analyses.vm_deobfuscation.vm_deobfuscation import mark_return_endpoints
from angr.codenode import BlockNode
from angr.engines.vm_deobfuscation.context import vm_context
from angr.knowledge_plugins.functions.function import Function
from tests.common import bin_location

BINARY = os.path.join(bin_location, "tests", "x86_64", "fauxware")
A = 0x7000_0000_0000_0000
CODE = {
    # mov rax, <reg>; jmp +0
    "rdi": "4889f8eb00",
    "rsi": "4889f0eb00",
    "rdx": "4889d0eb00",
    # mov rax, <reg>; ret
    "rsi_ret": "4889f0c3",
    "rdx_ret": "4889d0c3",
    "rcx_ret": "4889c8c3",
    "r8_ret": "4c89c0c3",
    # xor eax, eax; ret 8
    "ret8": "31c0c20800",
    # mov rax, rdi; call +0
    "call": "4889f8e800000000",
}


def _vm_function(nodes, edges, cfgnodes=True, hooked=(), bodiless=(), call=None):
    """
    Build a devirtualized function. Node i has the code `CODE[nodes[i]]` and the address A + i * 0x10000.

    :param cfgnodes:    The nodes are CFGNodes over synthetic IRSBs, as VMDeobfuscation creates them. Otherwise the
                        nodes are BlockNodes, as a Function has them after it is copied or pickled.
    :param call:        (the node that calls a hooked callee, the node that the callee returns to).
    """
    project = angr.Project(BINARY, auto_load_libs=False, selfmodifying_code=True)
    ctx = vm_context(project)
    model = project.kb.cfgs.new_model("decomp_graph")
    objs = []
    for i, key in enumerate(nodes):
        addr = A + i * 0x10000
        irsb = pyvex.lift(bytes.fromhex(CODE[key]), addr, project.arch)
        ctx.synthetic_irsbs[addr] = irsb
        size = 0 if i in bodiless else irsb.size
        if cfgnodes:
            objs.append(VMCFGENode(addr, size, model, irsb=irsb, function_address=A))
        else:
            objs.append(BlockNode(addr, size))
            if irsb.jumpkind == "Ijk_Ret":
                # FactCollector lifts the ret instruction of a BlockNode by its address
                ret_addr = irsb.instruction_addresses[-1]
                ret_code = bytes.fromhex(CODE[key])[ret_addr - addr :]
                ctx.synthetic_irsbs[ret_addr] = pyvex.lift(ret_code, ret_addr, project.arch)
    func = Function(project.kb.functions, A, "VM_1", None, is_simprocedure=False)
    project.kb.functions[A] = func
    for src, dst in edges:
        func.transit_to(objs[src], objs[dst])
    if call is not None:
        project.hook(0x500000, angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
        callee = project.kb.functions.function(0x500000, name="callee", create=True)
        callee.is_simprocedure = True
        callee.returning = True
        func.call_to(objs[call[0]], callee, objs[call[1]])
        func.return_from_call(callee, objs[call[1]])
    func.startpoint = objs[0]
    for i in hooked:
        project.hook(objs[i].addr, angr.SIM_PROCEDURES["stubs"]["ReturnUnconstrained"]())
    graph = func.transition_graph
    ends = [n for n in graph.nodes() if graph.out_degree(n) == 0]
    for n in ends:
        func.mark_ret_site(n)
    if cfgnodes:
        mark_return_endpoints(func, {n.addr for n in ends})
    else:
        for n in ends:
            func.add_endpoint(n, "return")
    func.normalized = True
    return project, func


def _facts(project, func, **kwargs) -> FactCollector:
    return project.analyses[FactCollector].prep()(func, **kwargs)


def _arg_regs(facts: FactCollector) -> set[str]:
    return {arg.reg_name for arg in facts.input_args}


class TestFactCollectorVMNodes(TestCase):
    # node 1 is hooked and node 2 has no body
    SKIP_NODES = ["rdi", "rsi", "rdx", "rcx_ret", "r8_ret", "rdx_ret"]
    SKIP_EDGES = [(0, 1), (0, 2), (0, 5), (1, 3), (2, 4)]

    def test_hooked_and_bodiless_cfgnodes_are_skipped(self):
        for option, regs in ((True, {"rdi", "rdx"}), (False, {"rdi", "rsi", "rdx", "rcx", "r8"})):
            project, func = _vm_function(self.SKIP_NODES, self.SKIP_EDGES, hooked=(1,), bodiless=(2,))
            facts = _facts(project, func, vm_deobfuscation=option)
            # we do not walk the successors of a skipped node
            assert _arg_regs(facts) == regs, option
            assert len(facts._ret_values) == (1 if option else 3)

    def test_hooked_block_nodes_are_skipped(self):
        # a BlockNode without a body is skipped with and without the option
        for option, regs in ((True, {"rdi", "rdx"}), (False, {"rdi", "rsi", "rdx", "rcx"})):
            project, func = _vm_function(self.SKIP_NODES, self.SKIP_EDGES, cfgnodes=False, hooked=(1,), bodiless=(2,))
            facts = _facts(project, func, vm_deobfuscation=option)
            assert _arg_regs(facts) == regs, option

    def test_each_node_is_enqueued_once(self):
        for cfgnodes in (True, False):
            project, func = _vm_function(
                ["rdi", "rsi", "rdx", "rcx_ret"], [(0, 1), (0, 2), (1, 3), (2, 3)], cfgnodes=cfgnodes
            )
            facts = _facts(project, func, vm_deobfuscation=True)
            # the join node is only walked with the state of its first predecessor
            assert len(facts._ret_values) == 1
            assert _arg_regs(facts) == {"rdi", "rsi", "rcx"}

    def test_walk_stops_at_hooked_callee_function(self):
        # the callee of a devirtualized function is a Function object, and it is skipped as a hooked node
        project, func = _vm_function(["call", "rsi_ret"], [], call=(0, 1))
        facts = _facts(project, func, vm_deobfuscation=True)
        assert facts.input_args == []
        assert facts._ret_values == []
        assert facts.callsites == {}
        # the endpoint is still read
        assert facts.retval_size == 8

    def test_cfgnode_endpoints(self):
        project, func = _vm_function(["rdi", "ret8", "rdx_ret"], [(0, 1), (0, 2)])
        facts = _facts(project, func, vm_deobfuscation=True)
        assert facts.retval_size == 8
        # the pops are measured on the IRSBs of the nodes
        assert facts._ret_pops(func) == {0, 8}
        assert facts.extra_pop == 8
        # a CFGNode is no ret site of the must-define analysis
        assert not facts._reg_defined_at_all_rets(project.arch.registers["rax"][0])

    def test_block_node_endpoints(self):
        project, func = _vm_function(["rdi", "ret8", "rdx_ret"], [(0, 1), (0, 2)], cfgnodes=False)
        facts = _facts(project, func, vm_deobfuscation=True)
        assert facts.retval_size == 8
        assert facts._ret_pops(func) == {0, 8}
        assert facts._reg_defined_at_all_rets(project.arch.registers["rax"][0])


if __name__ == "__main__":
    main()
