# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

__package__ = __package__ or "tests.ailment"  # pylint:disable=redefined-builtin

import os
import unittest

import archinfo

import angr
from angr import ailment
from angr.ailment.expression import Convert, Tmp
from angr.ailment.statement import Assignment

# 420e5c  dmulu.l r4, r5   -- SLEIGH writes the 64-bit product to one wide unique and reads a
# 420e5e  sts     MACL, r1     32-bit half of it back for each of MACL and MACH, all under the
# 420e60  sts     MACH, r2     first instruction. The two sts are register moves.
# Derived the way tests/common.py derives bin_location. Importing it from here instead would be
# the first `import tests` of a --collect-only run -- tests/ailment sorts before tests/analyses and
# has no __init__.py, so pytest has only tests/ailment on sys.path at that point, and the "tests"
# that binds is not this one. That poisons every later tests.* import: 337 collection errors.
_binaries = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "..", "binaries")
TEST_BINARY = os.path.join(_binaries, "tests", "sh4", "test-instr_sh4")
BLOCK_ADDR = 0x420E5C
# The instruction bound is load-bearing. The natural block here is 8 instructions and contains two
# shifts of its own, so without it test_the_two_halves_of_a_widening_multiply_differ finds a Shr and
# passes on the unfixed converter. Three is a readable window; one would do.
BLOCK_INSNS = 3

# 11894  shrpw r28, r28, 0x10, r5   -- SLEIGH builds a 64-bit unique from r28, shifts it right by 16 and
#                                     moves its low 32 bits to r5. PA-RISC is big-endian, so those are the
#                                     last four bytes of the unique: unique[3de04:4] of unique[3de00:8].
BE_TEST_BINARY = os.path.join(_binaries, "tests", "hppa", "test-instr_hppa")
# No loader maps EM_PARISC to a SLEIGH language, so the language is named here.
BE_LANGUAGE = "pa-risc:BE:32:default"
BE_BLOCK_ADDR = 0x11894


def _convert(binary=TEST_BINARY, addr=BLOCK_ADDR, insns=BLOCK_INSNS, **project_kwargs):
    """Convert a block to AIL, by default the three SuperH instructions above. Neither SuperH nor
    PA-RISC has a VEX lifter, so this goes through pypcode and the p-code converter."""
    project = angr.Project(binary, auto_load_libs=False, **project_kwargs)
    block = project.factory.block(addr, num_inst=insns)
    return ailment.IRSBConverter.convert(block.vex, ailment.Manager())


def _tmp_indices(block):
    """Return the tmp indices this block defines and the ones it reads, nested reads included."""
    defined, used = set(), set()

    def collect(expr):
        if isinstance(expr, Tmp):
            used.add(expr.tmp_idx)
        for operand in getattr(expr, "operands", None) or ():
            collect(operand)

    for stmt in block.statements:
        dst = getattr(stmt, "dst", None)
        if isinstance(dst, Tmp):
            defined.add(dst.tmp_idx)
        if isinstance(stmt, Assignment):
            collect(stmt.src)
    return defined, used


class TestPcodeConverter(unittest.TestCase):
    def test_partial_read_of_a_wide_unique_names_the_defining_tmp(self):
        """
        A SLEIGH multiply writes one wide value into unique space and the following instruction reads
        half of it. The converter remaps unique-space addresses to tmp indices, and the partial read
        used to name the parent by its unique-space address instead of its remapped index, producing a
        tmp that no statement defines. Nothing rejects it: the decompiler prints the read as
        `/* unsupported instruction */`.
        """
        block = _convert()

        defined, used = _tmp_indices(block)
        assert used, "the block should read at least one tmp"
        assert not (used - defined), f"tmp read without a definition: {sorted(used - defined)}"

    def test_the_two_halves_of_a_widening_multiply_differ(self):
        """
        The high half of a little-endian wide unique lives at the higher address, so extracting it needs
        a shift. Computing that offset the big-endian way returns the low half for both halves, which
        decompiles to two identical assignments instead of MACH and MACL.
        """
        block = _convert()

        halves = [str(stmt.src) for stmt in block.statements if isinstance(stmt, Assignment)]
        shifted = [h for h in halves if "Shr" in h]
        assert shifted, f"neither half of the product is shifted: {halves}"

    def test_big_endian_partial_read_takes_the_low_half_unshifted(self):
        """
        On a big-endian target the low half of a wide unique sits at the higher address, so reading the
        last four bytes of an eight-byte unique takes the low half as it is. The read must still name the
        parent by its remapped index, and must not be shifted the way a little-endian high half is.
        """
        block = _convert(BE_TEST_BINARY, BE_BLOCK_ADDR, 1, arch=archinfo.ArchPcode(BE_LANGUAGE))

        defined, used = _tmp_indices(block)
        assert not (used - defined), f"tmp read without a definition: {sorted(used - defined)}"
        narrowed = [
            stmt.src
            for stmt in block.statements
            if isinstance(stmt, Assignment)
            and isinstance(stmt.src, Convert)
            and (stmt.src.from_bits, stmt.src.to_bits) == (64, 32)
        ]
        assert narrowed, "the block should narrow the 64-bit unique to 32 bits"
        for conv in narrowed:
            assert isinstance(conv.operand, Tmp), f"the low half of a big-endian unique needs no shift: {conv}"


if __name__ == "__main__":
    unittest.main()
