from __future__ import annotations

import unittest

import pyvex

import angr
from angr.analyses.cfg.indirect_jump_resolvers.arm_elf_fast import (
    ArmElfFastResolver,
)


class TestArmElfFastResolver(unittest.TestCase):
    def test_add_without_constants(self):
        project = angr.load_shellcode(
            bytes.fromhex("020081e0"),
            arch="ARMEL",
        )

        resolver = ArmElfFastResolver(project)

        block = pyvex.IRSB(
            bytes.fromhex("020081e0"),
            0x4000,
            project.arch,
            opt_level=0,
        )

        stmt = pyvex.IRStmt.Put(
            pyvex.IRExpr.Const(pyvex.const.U32(0x1000)),
            project.arch.registers["r12"][0],
        )

        self.assertTrue(
            any(
                isinstance(s, pyvex.IRStmt.WrTmp)
                and isinstance(s.data, pyvex.IRExpr.Binop)
                and "Add" in s.data.op
                and not s.constants
                for s in block.statements
            )
        )

        result = resolver._resolve_put(stmt, block, None, None, None)

        self.assertEqual(result, (False, []))


if __name__ == "__main__":
    unittest.main()
