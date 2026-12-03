# pylint:disable=missing-class-docstring,no-self-use,protected-access
from __future__ import annotations

import unittest
from types import SimpleNamespace

from angr.ailment.expression import Convert, Register, VirtualVariable, VirtualVariableCategory
from angr.ailment.manager import Manager
from angr.analyses.decompiler.expression_narrower import ExpressionNarrower


def _value(e, byte: int) -> int:
    if isinstance(e, (VirtualVariable, Register)):
        return byte & ((1 << e.bits) - 1)
    v = _value(e.operand, byte)
    if e.to_bits > e.from_bits and e.is_signed and v >> (e.from_bits - 1):
        v -= 1 << e.from_bits
    return v & ((1 << e.to_bits) - 1)


class TestNarrowedVariableExtension(unittest.TestCase):
    def test_full_width_use_reads_the_extension_of_the_definition(self):
        # After `movsx ebp, byte [x]; ...; mov esi, ebp`, rbp is `zext64(sext32(byte))`. When rbp is narrowed to its
        # byte, a use of rbp reads the same extensions of the byte and not a zero extension.
        m = Manager()
        project = SimpleNamespace(arch=SimpleNamespace(byte_width=8))
        narrower = ExpressionNarrower(project, None, m, [], {}, {})
        src = Convert(m.next_atom(), 32, 64, False, Convert(m.next_atom(), 8, 32, True, Register(m.next_atom(), 16, 8)))
        narrower.new_vvar_sizes[7] = 1
        narrower._record_extensions(7, src, 1)
        use = VirtualVariable(m.next_atom(), 7, 64, VirtualVariableCategory.REGISTER, oident=56)
        out = narrower._handle_VirtualVariable(0, use, 0, None, None)
        for byte in (0, 1, 0x7F, 0x80, 0xFF):
            assert _value(out, byte) == _value(src, byte), (hex(byte), out)
        # a definition that is not an extension of the kept bits is re-extended as before
        narrower.new_vvar_sizes[8] = 1
        narrower._record_extensions(8, Register(m.next_atom(), 16, 64), 1)
        use = VirtualVariable(m.next_atom(), 8, 64, VirtualVariableCategory.REGISTER, oident=56)
        out = narrower._handle_VirtualVariable(0, use, 0, None, None)
        assert isinstance(out, Convert) and not out.is_signed and out.from_bits == 8


if __name__ == "__main__":
    unittest.main()
