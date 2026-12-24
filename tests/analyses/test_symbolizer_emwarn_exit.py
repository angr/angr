#!/usr/bin/env python3
# pylint:disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

import angr
from angr.analyses.symbolizer.symbolizer import drop_emulation_warning_exits


class TestSymbolizerEmWarnExit(unittest.TestCase):
    def test_drops_the_warning_exit_of_popfd(self):
        # popfd ; ret
        proj = angr.load_shellcode(bytes.fromhex("9dc3"), "x86", load_address=0x1000, selfmodifying_code=True)
        o = angr.sim_options
        state = proj.factory.blank_state(
            addr=0x1000, add_options={o.SYMBOL_FILL_UNCONSTRAINED_MEMORY, o.SYMBOL_FILL_UNCONSTRAINED_REGISTERS}
        )
        successors = proj.factory.successors(state, opt_level=0)
        assert "Ijk_EmWarn" in {s.history.jumpkind for s in successors.all_successors}

        drop_emulation_warning_exits(successors)
        assert [s.history.jumpkind for s in successors.all_successors] == ["Ijk_Ret"]
        assert not successors.flat_successors
        assert [s.history.jumpkind for s in successors.unconstrained_successors] == ["Ijk_Ret"]


if __name__ == "__main__":
    unittest.main()
