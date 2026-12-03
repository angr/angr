from __future__ import annotations

from enum import Enum

from angr import ailment
from angr.analyses.forward_analysis import (
    DataSensitiveFunctionSubGraphVisitor,
    FunctionGraphVisitor,
    SingleNodeGraphVisitor,
)
from angr.block import Block
from angr.knowledge_plugins.functions.function_manager import Function


class SubjectType(Enum):
    Function = 1
    Block = 2
    CallTrace = 3
    Tuple = 4


class Subject:
    _visitor: FunctionGraphVisitor | SingleNodeGraphVisitor

    def __init__(self, content, func_graph=None, cc=None):
        """
        The thing being analysed, and the way (visitor) to analyse it.

        :param Union[ailment.Block, angr.Block, Function] content:
            Thing to be analysed.
        :param networkx.DiGraph func_graph: Alternative graph for function.graph.
        :param SimCC cc: Calling convention of the function.
        """

        self._content = content

        if isinstance(content, Function):
            self._cc = cc or content.calling_convention
            self._func_graph = func_graph
            self._type = SubjectType.Function
            self._visitor = FunctionGraphVisitor(content, func_graph)
        elif isinstance(content, (ailment.Block, Block)):
            self._type = SubjectType.Block
            self._visitor = SingleNodeGraphVisitor(content)
        elif isinstance(content, tuple):
            # `(graph, start_node)` is a slice of a data-sensitive CFG
            self._type = SubjectType.Tuple
            self._visitor = DataSensitiveFunctionSubGraphVisitor(content)
        else:
            raise TypeError("Unsupported analysis target.")

    @property
    def cc(self):
        if self.type not in (SubjectType.Function, SubjectType.CallTrace):
            raise TypeError(f"There are no `cc` attribute for <{self.type}>.")
        return self._cc

    @property
    def content(self):
        return self._content

    @property
    def func_graph(self):
        if self.type is not SubjectType.Function:
            raise TypeError(f"There are no `func_graph` attribute for <{self.type}>.")
        return self._func_graph

    @property
    def type(self):
        return self._type

    @property
    def visitor(self) -> FunctionGraphVisitor | SingleNodeGraphVisitor:
        return self._visitor
