#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use,no-member
from __future__ import annotations

__package__ = __package__ or "tests.knowledge_plugins.functions"  # pylint:disable=redefined-builtin

import os
import unittest
from unittest import mock

import angr
from angr.knowledge_plugins.functions import function_parser
from angr.knowledge_plugins.functions.function_parser import reused_function_messages
from angr.protos import function_pb2
from tests.common import bin_location

FAUXWARE = os.path.join(bin_location, "tests", "x86_64", "fauxware")


class TestReusedFunctionMessages(unittest.TestCase):
    def test_messages_are_empty_and_replaced(self):
        with mock.patch.object(function_parser, "RECORDS_PER_MESSAGE", 3):
            generator = reused_function_messages()
            messages = []
            for i in range(7):
                cmsg = next(generator)
                assert cmsg == function_pb2.Function()
                cmsg.ea = i
                cmsg.returning = False
                cmsg.tags.append("tag")
                messages.append(cmsg)
        assert [cmsg is messages[0] for cmsg in messages] == [True] * 3 + [False] * 4
        assert messages[3] is messages[5] and messages[5] is not messages[6]

    def test_cfg_recovery_stores_the_same_records(self):
        def records(records_per_message: int) -> dict[int, bytes]:
            with mock.patch.object(function_parser, "RECORDS_PER_MESSAGE", records_per_message):
                proj = angr.Project(FAUXWARE, auto_load_libs=False, cache_limits={"functions": 1})
                proj.analyses.CFGFast(normalize=True)
                functions = proj.kb.functions
                return {addr: functions.get_by_addr(addr).serialize() for addr in functions}

        new_messages = records(1)
        assert len(new_messages) > 20
        assert records(1000) == new_messages


if __name__ == "__main__":
    unittest.main()
