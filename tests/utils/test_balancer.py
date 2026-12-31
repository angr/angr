# pylint: disable=missing-class-docstring,no-self-use
from __future__ import annotations

import unittest

from angr import claripy
from angr.utils.balancer import Balancer, constraint_to_si


class TestBalancer(unittest.TestCase):
    def test_complex(self):
        guy_wide = claripy.widen(
            claripy.union(
                claripy.union(
                    claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)),
                    claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)) + claripy.BVV(1, 32),
                ),
                claripy.union(
                    claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)),
                    claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)) + claripy.BVV(1, 32),
                )
                + claripy.BVV(1, 32),
            ),
            claripy.union(
                claripy.union(
                    claripy.union(
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)),
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)) + claripy.BVV(1, 32),
                    ),
                    claripy.union(
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)),
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)) + claripy.BVV(1, 32),
                    )
                    + claripy.BVV(1, 32),
                ),
                claripy.union(
                    claripy.union(
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)),
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)) + claripy.BVV(1, 32),
                    ),
                    claripy.union(
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)),
                        claripy.union(claripy.BVV(0, 32), claripy.BVV(1, 32)) + claripy.BVV(1, 32),
                    )
                    + claripy.BVV(1, 32),
                )
                + claripy.BVV(1, 32),
            ),
        )
        guy_inc = guy_wide + claripy.BVV(1, 32)
        guy_zx = claripy.ZeroExt(32, guy_inc)

        s, r = Balancer(guy_inc <= claripy.BVV(39, 32)).compat_ret
        assert s
        assert r[0][0] is guy_wide
        assert claripy.vsa.min(r[0][1]) == 0
        assert set(claripy.vsa.eval(r[0][1], 1000)) == {4294967295, *list(range(39))}

        s, r = Balancer(guy_zx <= claripy.BVV(39, 64)).compat_ret
        assert r[0][0] is guy_wide
        assert claripy.vsa.min(r[0][1]) == 0
        assert set(claripy.vsa.eval(r[0][1], 1000)) == {4294967295, *list(range(39))}

    def test_simple(self):
        x = claripy.BVS("x", 32)
        s, r = Balancer(x <= claripy.BVV(39, 32)).compat_ret
        assert s
        assert r[0][0] is x
        assert claripy.vsa.min(r[0][1]) == 0
        assert claripy.vsa.max(r[0][1]) == 39

        s, r = Balancer(x + 1 <= claripy.BVV(39, 32)).compat_ret
        assert s
        assert r[0][0] is x
        all_vals = claripy.vsa.eval(r[0][1], 1000)
        assert len(all_vals)
        assert min(all_vals) == 0
        assert max(all_vals) == 4294967295
        all_vals.remove(4294967295)
        assert max(all_vals) == 38

    def test_widened(self):
        w = claripy.widen(claripy.BVV(1, 32), claripy.BVV(0, 32))
        s, r = Balancer(w <= claripy.BVV(39, 32)).compat_ret
        assert s
        assert r[0][0] is w
        assert claripy.vsa.min(r[0][1]) == 0
        assert claripy.vsa.max(r[0][1]) == 1  # used to be 39, but that was a bug in the VSA widening

        s, r = Balancer(w + 1 <= claripy.BVV(39, 32)).compat_ret
        assert s
        assert r[0][0] is w
        assert claripy.vsa.min(r[0][1]) == 0
        all_vals = claripy.vsa.eval(r[0][1], 1000)
        assert set(all_vals) == {4294967295, 0, 1}

    def test_overflow(self):
        x = claripy.BVS("x", 32)

        # x + 10 <= 20
        s, r = Balancer(x + 10 <= claripy.BVV(20, 32)).compat_ret
        # mn,mx = claripy.vsa.min(r[0][1]), claripy.vsa.max(r[0][1])
        assert s
        assert r[0][0] is x
        assert set(claripy.vsa.eval(r[0][1], 1000)) == {
            4294967286,
            4294967287,
            4294967288,
            4294967289,
            4294967290,
            4294967291,
            4294967292,
            4294967293,
            4294967294,
            4294967295,
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
        }

        # x - 10 <= 20
        s, r = Balancer(x - 10 <= claripy.BVV(20, 32)).compat_ret
        assert s
        assert r[0][0] is x
        assert set(claripy.vsa.eval(r[0][1], 1000)) == set(range(10, 31))

    def test_extract_zeroext(self):
        x = claripy.BVS("x", 8)
        expr = claripy.Extract(31, 0, claripy.ZeroExt(56, x)) <= claripy.BVV(0xE, 32)
        s, r = Balancer(expr).compat_ret

        assert s is True
        assert len(r) == 1
        assert r[0][0] is x

    def test_complex_case_0(self):
        """
        <Bool ((0#48 .. Reverse(unconstrained_read_69_16)) << 0x30) <= 0x40000000000000>

        Created by VEX running on the following x86_64 assembly:
        cmp     word ptr [rdi], 40h
        ja      skip
        """

        x = claripy.BVS("x", 16)
        expr = (claripy.ZeroExt(48, claripy.Reverse(x)) << 0x30) <= 0x40000000000000

        s, r = Balancer(expr).compat_ret

        assert s
        assert r[0][0] is x
        assert set(claripy.vsa.eval(r[0][1], 1000)) == set(range(0, 65 * 0x100, 0x100))

    def test_complex_case_1(self):
        """
        <Bool (0#31 .. (if (0x8 < (0#32 .. (0xfffffffe + reg_284_0_32{UNINITIALIZED}))) then 1 else 0)) == 0x0>

        Created by VEX running on the following S390X assembly:
        0x40062c:       ahik    %r2, %r11, -2
        0x400632:       clijh   %r2, 8, 0x40065c

        IRSB {
        t0:Ity_I32 t1:Ity_I32 t2:Ity_I32 t3:Ity_I32 t4:Ity_I32 t5:Ity_I32
        t6:Ity_I64 t7:Ity_I64 t8:Ity_I64 t9:Ity_I64 t10:Ity_I32 t11:Ity_I1
        t12:Ity_I64 t13:Ity_I64 t14:Ity_I64 t15:Ity_I32 t16:Ity_I1

        00 | ------ IMark(0x40062c, 6, 0) ------
        01 | t0 = GET:I32(r11_32)
        02 | t1 = Add32(0xfffffffe,t0)
        03 | PUT(352) = 0x0000000000000003
        04 | PUT(360) = 0xfffffffffffffffe
        05 | t13 = 32Sto64(t0)
        06 | t7 = t13
        07 | PUT(368) = t7
        08 | PUT(376) = 0x0000000000000000
        09 | PUT(r2_32) = t1
        10 | PUT(ia) = 0x0000000000400632
        11 | ------ IMark(0x400632, 6, 0) ------
        12 | t14 = 32Uto64(t1)
        13 | t8 = t14
        14 | t16 = CmpLT64U(0x0000000000000008,t8)
        15 | t15 = 1Uto32(t16)
        16 | t10 = t15
        17 | t11 = CmpNE32(t10,0x00000000)
        18 | if (t11) { PUT(ia) = 0x40065c; Ijk_Boring }
        NEXT: PUT(ia) = 0x0000000000400638; Ijk_Boring
        }
        """

        x = claripy.BVS("x", 32)
        expr = claripy.ZeroExt(
            31, claripy.If(claripy.BVV(0x8, 32) < claripy.BVV(0xFFFFFFFE, 32) + x, claripy.BVV(1, 1), claripy.BVV(0, 1))
        ) == claripy.BVV(0, 32)
        s, r = Balancer(expr).compat_ret

        assert s is True
        assert len(r) == 1
        assert r[0][0] is x

    def test_complex_case_2(self):
        x = claripy.BVS("x", 32)
        expr = claripy.ZeroExt(
            31, claripy.If(claripy.BVV(0xC, 32) < x, claripy.BVV(1, 1), claripy.BVV(0, 1))
        ) == claripy.BVV(0, 32)
        s, r = Balancer(expr).compat_ret

        assert s is True
        assert len(r) == 1
        assert r[0][0] is x

    def test_adding_multiple_symbolic_variables(self):
        x0 = claripy.BVS("x0", 32)
        x1 = claripy.BVS("x1", 32)
        expr = x0 + x1 + claripy.BVV(1, 32) < claripy.BVV(99, 32)
        s, r = Balancer(expr).compat_ret

        assert s is True
        assert len(r) == 1
        print(r)
        assert r[0][0] is x0 + x1
        assert claripy.vsa.cardinality(r[0][1]) == 99

        expr = x0 + claripy.BVV(8, 32) + x1 < claripy.BVV(99, 32)
        s, r = Balancer(expr).compat_ret

        assert s is True
        assert len(r) == 1
        print(r)
        assert r[0][0] is x0 + x1
        assert claripy.vsa.cardinality(r[0][1]) == 99


class TestConstraintToSI(unittest.TestCase):
    def test_if_si_equals_1(self):
        # If(SI == 0, 1, 0) == 1
        s1 = claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=2)
        ast_true = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(1, 1), claripy.BVV(0, 1)) == claripy.BVV(1, 1)
        ast_false = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(1, 1), claripy.BVV(0, 1)) != claripy.BVV(1, 1)

        trueside_sat, trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat
        assert len(trueside_replacement) == 1
        assert trueside_replacement[0][0] is s1
        # True side: claripy.SI<32>0[0, 0]
        assert claripy.vsa.is_true(
            trueside_replacement[0][1] == claripy.SI(bits=32, stride=0, lower_bound=0, upper_bound=0)
        )

        falseside_sat, falseside_replacement = constraint_to_si(ast_false)
        assert falseside_sat is True
        assert len(falseside_replacement) == 1
        assert falseside_replacement[0][0] is s1
        # False side; claripy.SI<32>1[1, 2]
        assert claripy.vsa.identical(
            falseside_replacement[0][1], claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=2)
        )

    def test_if_si_less_than_or_equal_1(self):
        # If(SI == 0, 1, 0) <= 1
        s1 = claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=2)
        ast_true = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(1, 1), claripy.BVV(0, 1)) <= claripy.BVV(1, 1)
        ast_false = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(1, 1), claripy.BVV(0, 1)) > claripy.BVV(1, 1)

        trueside_sat, _trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat  # Always satisfiable

        falseside_sat, _falseside_replacement = constraint_to_si(ast_false)
        assert not falseside_sat  # Not satisfiable

    def test_if_si_greater_than_15(self):
        # If(SI == 0, 20, 10) > 15
        s1 = claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=2)
        ast_true = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(20, 32), claripy.BVV(10, 32)) > claripy.BVV(15, 32)
        ast_false = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(20, 32), claripy.BVV(10, 32)) <= claripy.BVV(
            15, 32
        )

        trueside_sat, trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat
        assert len(trueside_replacement) == 1
        assert trueside_replacement[0][0] is s1
        # True side: SI<32>0[0, 0]
        assert claripy.vsa.identical(
            trueside_replacement[0][1], claripy.SI(bits=32, stride=0, lower_bound=0, upper_bound=0)
        )

        falseside_sat, falseside_replacement = constraint_to_si(ast_false)
        assert falseside_sat
        assert len(falseside_replacement) == 1
        assert falseside_replacement[0][0] is s1
        # False side; SI<32>1[1, 2]
        assert claripy.vsa.identical(
            falseside_replacement[0][1], claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=2)
        )

    def test_if_si_greater_than_or_equal_15(self):
        # If(SI == 0, 20, 10) >= 15
        s1 = claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=2)
        ast_true = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(15, 32), claripy.BVV(10, 32)) >= claripy.BVV(15, 32)
        ast_false = claripy.If(s1 == claripy.BVV(0, 32), claripy.BVV(15, 32), claripy.BVV(10, 32)) < claripy.BVV(15, 32)

        trueside_sat, trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat
        assert len(trueside_replacement) == 1
        assert trueside_replacement[0][0] is s1
        # True side: SI<32>0[0, 0]
        assert claripy.vsa.identical(
            trueside_replacement[0][1], claripy.SI(bits=32, stride=0, lower_bound=0, upper_bound=0)
        )

        falseside_sat, falseside_replacement = constraint_to_si(ast_false)
        assert falseside_sat
        assert len(falseside_replacement) == 1
        assert falseside_replacement[0][0] is s1
        # False side; SI<32>0[0,0]
        assert claripy.vsa.identical(
            falseside_replacement[0][1], claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=2)
        )

    def test_extract_and_concat(self):
        # Extract(0, 0, Concat(BVV(0, 63), If(SI == 0, 1, 0))) == 1
        s2 = claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=2)
        ast_true = (
            claripy.Extract(
                0, 0, claripy.Concat(claripy.BVV(0, 63), claripy.If(s2 == 0, claripy.BVV(1, 1), claripy.BVV(0, 1)))
            )
            == 1
        )
        ast_false = (
            claripy.Extract(
                0, 0, claripy.Concat(claripy.BVV(0, 63), claripy.If(s2 == 0, claripy.BVV(1, 1), claripy.BVV(0, 1)))
            )
            != 1
        )

        trueside_sat, trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat
        assert len(trueside_replacement) == 1
        assert trueside_replacement[0][0] is s2
        # True side: claripy.SI<32>0[0, 0]
        assert claripy.vsa.identical(
            trueside_replacement[0][1], claripy.SI(bits=32, stride=0, lower_bound=0, upper_bound=0)
        )

        falseside_sat, falseside_replacement = constraint_to_si(ast_false)
        assert falseside_sat
        assert len(falseside_replacement) == 1
        assert falseside_replacement[0][0] is s2
        # False side; claripy.SI<32>1[1, 2]
        assert claripy.vsa.identical(
            falseside_replacement[0][1], claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=2)
        )

    def test_zero_extend_and_extract(self):
        # Extract(0, 0, ZeroExt(32, If(SI == 0, BVV(1, 32), BVV(0, 32)))) == 1
        s3 = claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=2)
        ast_true = (
            claripy.Extract(0, 0, claripy.ZeroExt(32, claripy.If(s3 == 0, claripy.BVV(1, 32), claripy.BVV(0, 32)))) == 1
        )
        ast_false = (
            claripy.Extract(0, 0, claripy.ZeroExt(32, claripy.If(s3 == 0, claripy.BVV(1, 32), claripy.BVV(0, 32)))) != 1
        )

        trueside_sat, trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat
        assert len(trueside_replacement) == 1
        assert trueside_replacement[0][0] is s3
        # True side: claripy.SI<32>0[0, 0]
        assert claripy.vsa.identical(
            trueside_replacement[0][1], claripy.SI(bits=32, stride=0, lower_bound=0, upper_bound=0)
        )

        falseside_sat, falseside_replacement = constraint_to_si(ast_false)
        assert falseside_sat
        assert len(falseside_replacement) == 1
        assert falseside_replacement[0][0] is s3
        # False side; claripy.SI<32>1[1, 2]
        assert claripy.vsa.identical(
            falseside_replacement[0][1], claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=2)
        )

    def test_extract_zero_extend_if_expr(self):
        # Extract(0, 0, ZeroExt(32, If(Extract(32, 0, (SI & claripy.SI)) < 0, BVV(1, 1), BVV(0, 1))))
        s4 = claripy.SI(bits=64, stride=1, lower_bound=0, upper_bound=0xFFFFFFFFFFFFFFFF)
        ast_true = (
            claripy.Extract(
                0,
                0,
                claripy.ZeroExt(
                    32,
                    claripy.If(claripy.Extract(31, 0, (s4 & s4)).SLT(0), claripy.BVV(1, 32), claripy.BVV(0, 32)),
                ),
            )
            == 1
        )
        ast_false = (
            claripy.Extract(
                0,
                0,
                claripy.ZeroExt(
                    32,
                    claripy.If(claripy.Extract(31, 0, (s4 & s4)).SLT(0), claripy.BVV(1, 32), claripy.BVV(0, 32)),
                ),
            )
            != 1
        )

        trueside_sat, trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat
        assert len(trueside_replacement) == 1
        assert trueside_replacement[0][0] is s4[31:0]
        # True side: claripy.SI<32>0[0, 0]
        assert claripy.vsa.identical(
            trueside_replacement[0][1],
            claripy.SI(bits=32, stride=1, lower_bound=-0x80000000, upper_bound=-1),
        )

        falseside_sat, falseside_replacement = constraint_to_si(ast_false)
        assert falseside_sat
        assert len(falseside_replacement) == 1
        assert falseside_replacement[0][0] is s4[31:0]
        # False side; claripy.SI<32>1[1, 2]
        assert claripy.vsa.identical(
            falseside_replacement[0][1],
            claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=0x7FFFFFFF),
        )

    def test_lshr(self):
        x = claripy.BVS("x", 32)

        _, replacements = constraint_to_si(claripy.LShR(x, 7) == 0)
        bound = next(new for old, new in replacements if old is x)
        assert (claripy.vsa.min(bound), claripy.vsa.max(bound)) == (0, 127)

        _, replacements = constraint_to_si(claripy.LShR(x, 7) != 0)
        bound = next(new for old, new in replacements if old is x)
        assert claripy.vsa.min(bound) == 128

    def test_two_multivalued_sides(self):
        # i < n with both sides multi-valued bounds i from above and n from below
        i = claripy.SI(bits=32, stride=1, lower_bound=5, upper_bound=255)
        n = claripy.SI(bits=32, stride=1, lower_bound=1, upper_bound=127)

        _, replacements = constraint_to_si(claripy.ULT(i, n))
        new_i = next(new for old, new in replacements if old is i)
        new_n = next(new for old, new in replacements if old is n)
        assert claripy.vsa.max(new_i) == 126
        assert claripy.vsa.min(new_n) == 6

    def test_top_si_not_equal_neg1(self):
        # TOP_SI != -1
        s5 = claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=0xFFFFFFFF)
        ast_true = s5 == claripy.SI(bits=32, stride=1, lower_bound=0xFFFFFFFF, upper_bound=0xFFFFFFFF)
        ast_false = s5 != claripy.SI(bits=32, stride=1, lower_bound=0xFFFFFFFF, upper_bound=0xFFFFFFFF)

        trueside_sat, trueside_replacement = constraint_to_si(ast_true)
        assert trueside_sat
        assert len(trueside_replacement) == 1
        assert trueside_replacement[0][0] is s5
        # True side: claripy.SI<32>0xFFFFFFFF[0xFFFFFFFF, 0xFFFFFFFF]
        assert claripy.vsa.identical(
            trueside_replacement[0][1],
            claripy.SI(bits=32, stride=1, lower_bound=0xFFFFFFFF, upper_bound=0xFFFFFFFF),
        )

        falseside_sat, falseside_replacement = constraint_to_si(ast_false)
        assert falseside_sat
        assert len(falseside_replacement) == 1
        assert falseside_replacement[0][0] is s5
        # False side: claripy.SI<32>0xFFFFFFFF[0, 0xFFFFFFFE]
        assert claripy.vsa.identical(
            falseside_replacement[0][1],
            claripy.SI(bits=32, stride=1, lower_bound=0, upper_bound=0xFFFFFFFE),
        )

    def test_replacements_outer_before_inner(self):
        # SimSolver.add applies replacements one by one with structural replace(); if an inner expression is
        # rewritten first, the outer one no longer matches and its bound is lost. The order must not come from set
        # iteration over AST hashes, which differ per process.
        x = claripy.BVS("x", 64)
        exprs = [x]
        for i in range(6):
            exprs.append((exprs[-1] + (i + 1)) & 0xFFFF_FFFF)
        bal = Balancer(claripy.true())
        for i, e in enumerate(exprs):
            bal._add_lower_bound(e, i)
            bal._add_upper_bound(e, 100 + i)
        reps = bal.replacements
        assert len(reps) == len(exprs)
        depths = [o.depth for o, _ in reps]
        assert depths == sorted(depths, reverse=True)
        assert reps[0][0] is exprs[-1]
        assert reps[-1][0] is x
        # applying the replacements in order keeps every bound
        result = exprs[-1]
        for o, n in reps:
            result = claripy.replace(result, o, n)
        assert sum(1 for v in result.variables if v.startswith("bound")) == len(exprs)

    def test_replacements_shared_subexpressions(self):
        # each level uses the one below it twice, so the expression has 130 distinct nodes but its text would repeat x
        # 2**64 times; ordering the replacements must not render it
        x = claripy.BVS("x", 32)
        e = x
        for _ in range(64):
            e = e ^ (e + 1)
        sat, reps = constraint_to_si(claripy.ULE(e, 10))
        assert sat
        assert len(reps) == 1
        assert reps[0][0] is e

    def test_replacements_deep_expression(self):
        # deeper than Python's default recursion limit; ordering the replacements must not walk it recursively
        x = claripy.BVS("x", 32)
        y = claripy.BVS("y", 32)
        e = x
        for i in range(1000):
            e = (e ^ y) + 1 if i % 2 == 0 else (e * 3) ^ y
        sat, reps = constraint_to_si(claripy.ULE(e, 10))
        assert sat
        assert len(reps) == 1
        assert reps[0][0] is e

    def test_sub_multivalued_subtrahend(self):
        x = claripy.BVS("x", 32)
        y = claripy.BVS("y", 32)
        e = x - y
        sat, reps = constraint_to_si(claripy.ULE(e, 11))
        assert sat
        assert len(reps) == 1
        assert reps[0][0] is e
        assert claripy.vsa.min(reps[0][1]) == 0
        assert claripy.vsa.max(reps[0][1]) == 11

        sat, reps = constraint_to_si(claripy.ULE(x - 5, 11))
        assert sat
        assert len(reps) == 1
        assert reps[0][0] is x
        assert claripy.vsa.max(reps[0][1]) == 16

    def test_bound_on_a_truncation(self):
        # The code is `lea eax, [rdx + 0x3c]; cmp eax, 0x3c; ja`, and the truncation keeps its own bound
        rdx = claripy.BVS("rdx", 64)
        index = claripy.ZeroExt(32, rdx[31:0] + 0x3C)
        sat, reps = constraint_to_si(claripy.ULE(rdx[31:0] + 0x3C, 0x3C))
        assert sat
        # `rdx[31:0]` is in [-0x3c, 0], which wraps, so the bound is not moved to rdx
        assert [o.size() for o, _ in reps] == [32]
        for o, n in reps:
            index = claripy.replace(index, o, n)
        assert (claripy.vsa.min(index), claripy.vsa.max(index)) == (0, 0x3C)

    def test_bound_moved_across_an_add_with_a_multivalued_right_hand_side(self):
        x = claripy.BVS("x", 8)
        k = claripy.BVS("k", 8).annotate(claripy.annotation.StridedIntervalAnnotation(1, 0, 64))
        # x + 0x10 is in [0, 64], so x is in [-0x10, 0x30]
        sat, reps = constraint_to_si(claripy.ULE(x + 0x10, k))
        assert sat
        bound = next(n for o, n in reps if o is x)
        assert sorted(claripy.vsa.eval(bound, 256)) == [*range(0x31), *range(0xF0, 0x100)]

        k = claripy.BVS("k", 8).annotate(claripy.annotation.StridedIntervalAnnotation(1, 5, 64))
        # x + 0x10 is in [5, 0xff], so x is in [-0xb, 0xef]
        sat, reps = constraint_to_si(claripy.UGE(x + 0x10, k))
        assert sat
        bound = next(n for o, n in reps if o is x)
        assert sorted(claripy.vsa.eval(bound, 256)) == [*range(0xF0), *range(0xF5, 0x100)]

    def test_strict_bound_moved_across_an_add(self):
        x = claripy.BVS("x", 8)
        # x - 0x18 is in [-0x80, 0x67] as a signed value, so x is in [-0x68, 0x7f]
        sat, reps = constraint_to_si(claripy.SLT(x + 0xE8, claripy.BVV(0x68, 8)))
        assert sat
        bound = next(n for o, n in reps if o is x)
        assert sorted(claripy.vsa.eval(bound, 256)) == [*range(0x80), *range(0x98, 0x100)]

    def test_bound_moved_across_a_sub_on_a_bounded_value(self):
        x = claripy.BVS("x", 8).annotate(claripy.annotation.StridedIntervalAnnotation(1, 130, 200))
        # x - 20 is in [7, 127] as a signed value, so x is in [27, 147]
        sat, reps = constraint_to_si(claripy.SGE(x - 20, claripy.BVV(7, 8)))
        assert sat
        bound = next(n for o, n in reps if o is x)
        assert sorted(claripy.vsa.eval(bound, 256)) == list(range(130, 148))

    def test_both_ends_of_a_moved_bound_are_on_the_same_value(self):
        # `andi s1, t9, 0xff00; srl v0, s1, 8; addiu v1, v0, -1; sltiu v0, v1, 0x28`
        t9 = claripy.BVS("t9", 32)
        v0 = claripy.LShR(t9 & 0xFF00, 8)
        index = v0 - 1
        sat, reps = constraint_to_si(claripy.ULT(index, 0x28))
        assert sat
        # v0 is in [1, 0x28], and both ends must bound v0 itself
        bound = next(n for o, n in reps if o is v0)
        assert sorted(claripy.vsa.eval(bound, 256)) == list(range(1, 0x29))
        for o, n in reps:
            index = claripy.replace(index, o, n)
        assert sorted(claripy.vsa.eval(index, 256)) == list(range(0x28))

    def test_wrapping_bound_is_not_moved_further(self):
        x = claripy.BVS("x", 16)
        # `x[7:0]` is in [-0x10, 0x30], which does not bound x
        sat, reps = constraint_to_si(claripy.ULE(x[7:0] + 0x10, 0x40))
        assert sat
        assert [o.size() for o, _ in reps] == [8]
        assert sorted(claripy.vsa.eval(reps[0][1], 256)) == [*range(0x31), *range(0xF0, 0x100)]

    def test_bound_on_the_low_bits_does_not_bound_the_high_bits(self):
        # The code is `tst r3, #0x7f; beq`, and the table is indexed with `(r3 & 0xff00) >> 8`
        r3 = claripy.BVS("r3", 32)
        sat, reps = constraint_to_si((r3 & 0x7F) == 0)
        assert sat
        index, low_bits = claripy.LShR(r3, 8)[7:0], r3[6:0]
        for o, n in reps:
            index, low_bits = claripy.replace(index, o, n), claripy.replace(low_bits, o, n)
        assert list(claripy.vsa.eval(low_bits, 2)) == [0]
        assert (claripy.vsa.min(index), claripy.vsa.max(index)) == (0, 0xFF)

    def test_bound_on_a_single_bit(self):
        # The code is `bt ecx, 2; jae`
        ecx = claripy.BVS("ecx", 32)
        sat, reps = constraint_to_si(claripy.LShR(ecx, 2)[0:0] == 1)
        assert sat
        bound = next(n for o, n in reps if o is ecx)
        assert (claripy.vsa.min(bound[2:0]), claripy.vsa.max(bound[2:0])) == (4, 7)
        assert claripy.vsa.max(bound) == 0xFFFFFFFF

    def test_assumption_alone_does_not_bound_a_moved_value(self):
        x = claripy.BVS("x", 8).annotate(claripy.annotation.StridedIntervalAnnotation(1, 69, 151))
        k = claripy.BVS("k", 8).annotate(claripy.annotation.StridedIntervalAnnotation(1, 0x1E, 0x9B))
        # Every x has a k that is not above x + 1 as a signed value
        sat, reps = constraint_to_si(claripy.SGE(x + 1, k))
        assert sat
        bounds = [n for o, n in reps if o is x]
        assert not bounds or sorted(claripy.vsa.eval(bounds[0], 256)) == list(range(69, 152))

    #     # TODO: Add some more insane test cases


if __name__ == "__main__":
    unittest.main()
