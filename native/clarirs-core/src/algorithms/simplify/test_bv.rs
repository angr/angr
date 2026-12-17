use crate::algorithms::replace::Replacements;
use crate::prelude::*;
use num_bigint::BigUint;
use smallvec::SmallVec;

#[test]
fn test_neg() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64)> = vec![
        (0, 0),
        (1, u64::MAX),
        (2, u64::MAX - 1),
        (3, u64::MAX - 2),
        (4, u64::MAX - 3),
        (5, u64::MAX - 4),
        (6, u64::MAX - 5),
        (7, u64::MAX - 6),
        (8, u64::MAX - 7),
        (9, u64::MAX - 8),
        (u64::MAX, 1),
        (u64::MAX - 1, 2),
        (u64::MAX - 2, 3),
    ];

    for (a, expected) in table.clone() {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.neg(&a)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_double_negation() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // Test with concrete values
    let table: Vec<(u64, u64)> = vec![
        (0, 0),
        (1, 1),
        (2, 2),
        (42, 42),
        (u64::MAX, u64::MAX),
        (u64::MAX - 1, u64::MAX - 1),
    ];

    for (a, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let neg_a = ctx.neg(&a)?;
        let double_neg = ctx.neg(&neg_a)?.simplify()?;
        assert_eq!(double_neg, expected);
    }

    // Test with symbolic value
    let x = ctx.bvs("x", 64)?;
    let neg_x = ctx.neg(&x)?;
    let double_neg_x = ctx.neg(&neg_x)?.simplify()?;
    assert_eq!(double_neg_x, x);

    Ok(())
}

#[test]
fn test_add() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 1),
        (1, 0, 1),
        (1, 1, 2),
        (1, 2, 3),
        (2, 1, 3),
        (2, 2, 4),
        (2, 3, 5),
        (3, 2, 5),
        (3, 3, 6),
        (u64::MAX, 0, u64::MAX),
        (0, u64::MAX, u64::MAX),
        (u64::MAX, 1, 0),
        (1, u64::MAX, 0),
        (u64::MAX, u64::MAX, u64::MAX - 1),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.add(&a, &b)?;
        let simplified = result.simplify()?;

        assert_eq!(simplified, expected);
    }

    Ok(())
}

#[test]
fn test_sub() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, u64::MAX),
        (1, 0, 1),
        (1, 1, 0),
        (1, 2, u64::MAX),
        (2, 1, 1),
        (2, 2, 0),
        (2, 3, u64::MAX),
        (3, 2, 1),
        (3, 3, 0),
        (123, 45, 78),
        (u64::MAX, 1, u64::MAX - 1),
        (u64::MAX, u64::MAX, 0),
        (u64::MAX, 0, u64::MAX),
        (0, u64::MAX, 1),
        (1, u64::MAX, 2),
        (u64::MAX - 1, u64::MAX, u64::MAX),
        (45, 123, u64::MAX - 77),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.sub(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_mul() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 0),
        (1, 0, 0),
        (1, 1, 1),
        (1, 2, 2),
        (2, 1, 2),
        (2, 2, 4),
        (2, 3, 6),
        (3, 2, 6),
        (3, 3, 9),
        (u64::MAX, 0, 0),
        (0, u64::MAX, 0),
        (u64::MAX, 1, u64::MAX),
        (1, u64::MAX, u64::MAX),
        (u64::MAX, u64::MAX, 1),
        (0x8000000000000000, 2, 0),
        (2, 0x8000000000000000, 0),
        (0x8000000000000001, 2, 2),
        (2, 0x8000000000000001, 2),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.mul(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_udiv() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u8, u8, u8)> = vec![
        (0, 1, 0),
        (1, 1, 1),
        (255, 1, 255),
        (0, 255, 0),
        (1, 255, 0),
        (255, 255, 1),
        (128, 128, 1),
        (255, 128, 1),
        (1, 2, 0),
        (100, 200, 0),
        (u8::MAX, 3, 85),
        (u8::MAX, 4, 63),
        (240, 15, 16),
        ((u8::MAX - 1) / 2, 2, 63),
        ((u8::MAX - 1) / 2, 8, 15),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((u64::from(a), 8))).unwrap();
        let b = ctx.bvv(BitVec::from((u64::from(b), 8))).unwrap();
        let expected = ctx.bvv(BitVec::from((u64::from(expected), 8))).unwrap();

        let result = ctx.udiv(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_sdiv() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(i64, i64, i64)> = vec![
        (0, 1, 0),
        (1, 1, 1),
        (1, 2, 0),
        (2, 1, 2),
        (2, 2, 1),
        (2, 3, 0),
        (3, 2, 1),
        (3, 3, 1),
        (-1, 1, -1),
        (-2, 3, 0),
        (-3, 2, -1),
        (-4, 3, -1),
        (1, -1, -1),
        (2, -3, 0),
        (3, -2, -1),
        (4, -3, -1),
        (-1, -1, 1),
        (-2, -3, 0),
        (-3, -2, 1),
        (-4, -3, 1),
        (0, 2, 0),
        (0, -2, 0),
        (14, 7, 2),
        (14, -7, -2),
        (-14, 7, -2),
        (-14, -7, 2),
        (15, 4, 3),
        (15, -4, -3),
        (-15, 4, -3),
        (-15, -4, 3),
        (1, i64::MAX, 0),
        (-1, i64::MAX, 0),
        (i64::MAX, 2, 4611686018427387903),
        (i64::MIN, 2, -4611686018427387904),
        (i64::MIN, 3, -3074457345618258602),
    ];

    for (a_i64, b_i64, expected_i64) in table {
        let a_bits = a_i64 as u64;
        let b_bits = b_i64 as u64;
        let expected_bits = expected_i64 as u64;

        let a = ctx.bvv(BitVec::from((a_bits, 64)))?;
        let b = ctx.bvv(BitVec::from((b_bits, 64)))?;
        let expected = ctx.bvv(BitVec::from((expected_bits, 64)))?;

        let result = ctx.sdiv(&a, &b)?.simplify()?;
        assert_eq!(result, expected, "Failed for a={a_i64}, b={b_i64}");
    }

    Ok(())
}

#[test]
fn test_urem() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 1, 0),
        (1, 1, 0),
        (1, 2, 1),
        (2, 1, 0),
        (2, 2, 0),
        (2, 3, 2),
        (3, 2, 1),
        (3, 3, 0),
        (4, 2, 0),
        (5, 2, 1),
        (5, 5, 0),
        (5, 0, 5),
        (10, 3, 1),
        (10, 5, 0),
        (15, 4, 3),
        (16, 8, 0),
        (u64::MAX, 1, 0),
        (u64::MAX, 2, 1),
        (u64::MAX, u64::MAX, 0),
        (u64::MAX - 1, u64::MAX, u64::MAX - 1),
        (0, u64::MAX, 0),
        (1, u64::MAX, 1),
        (1 << 63, 1 << 32, (1 << 63) % (1 << 32)),
        (98765432123456789, 123456789, 98765432123456789 % 123456789),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.urem(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_srem() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(i64, i64, i64)> = vec![
        (0, 1, 0),
        (1, 1, 0),
        (1, 0, 1),
        (1, 2, 1),
        (2, 1, 0),
        (2, 2, 0),
        (2, 3, 2),
        (3, 2, 1),
        (3, 3, 0),
        (-1, 2, -1),
        (-2, 3, -2),
        (-3, 2, -1),
        (-4, 3, -1),
        (1, -2, 1),
        (2, -3, 2),
        (3, -2, 1),
        (4, -3, 1),
        (-1, -2, -1),
        (-2, -3, -2),
        (-3, -2, -1),
        (-4, -3, -1),
        (0, 2, 0),
        (0, -2, 0),
        (1, i64::MAX, 1),
        (-1, i64::MAX, -1),
        (i64::MAX, 2, 1),
        (i64::MIN, 2, 0),
        (i64::MIN, 3, -2),
    ];

    for (a_i64, b_i64, expected_i64) in table {
        // Cast to u64 to interpret bits in two's complement form
        let a_bits = a_i64 as u64;
        let b_bits = b_i64 as u64;
        let expected_bits = expected_i64 as u64;

        let a = ctx.bvv(BitVec::from((a_bits, 64)))?;
        let b = ctx.bvv(BitVec::from((b_bits, 64)))?;
        let expected = ctx.bvv(BitVec::from((expected_bits, 64)))?;

        let result = ctx.srem(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_and() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 0),
        (1, 0, 0),
        (1, 1, 1),
        (1, 2, 0),
        (2, 1, 0),
        (2, 2, 2),
        (2, 3, 2),
        (3, 2, 2),
        (3, 3, 3),
        (u64::MAX, 0, 0),
        (u64::MAX, u64::MAX, u64::MAX),
        (u64::MAX, 1, 1),
        (1, u64::MAX, 1),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.and2(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_or() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 1),
        (1, 0, 1),
        (1, 1, 1),
        (1, 2, 3),
        (2, 1, 3),
        (2, 2, 2),
        (2, 3, 3),
        (3, 2, 3),
        (3, 3, 3),
        (u64::MAX, 0, u64::MAX),
        (u64::MAX, u64::MAX, u64::MAX),
        (u64::MAX, 1, u64::MAX),
        (1, u64::MAX, u64::MAX),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.or2(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_xor() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 1),
        (1, 0, 1),
        (1, 1, 0),
        (1, 2, 3),
        (2, 1, 3),
        (2, 2, 0),
        (2, 3, 1),
        (3, 2, 1),
        (3, 3, 0),
        (u64::MAX, 0, u64::MAX),
        (u64::MAX, u64::MAX, 0),
        (u64::MAX, 1, u64::MAX - 1),
        (1, u64::MAX, u64::MAX - 1),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.xor2(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_not() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64)> = vec![
        (0, u64::MAX),
        (1, u64::MAX - 1),
        (2, u64::MAX - 2),
        (3, u64::MAX - 3),
        (4, u64::MAX - 4),
        (5, u64::MAX - 5),
        (6, u64::MAX - 6),
        (7, u64::MAX - 7),
        (8, u64::MAX - 8),
        (9, u64::MAX - 9),
        (u64::MAX, 0),
        (u64::MAX - 1, 1),
        (u64::MAX - 2, 2),
    ];

    for (a, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.not(&a)?.simplify()?;
        assert_eq!(result, expected);
    }

    Ok(())
}

#[test]
fn test_shl() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 0),
        (1, 0, 1),
        (1, 1, 2),
        (1, 2, 4),
        (2, 1, 4),
        (2, 2, 8),
        (2, 3, 16),
        (3, 2, 12),
        (3, 3, 24),
        (u64::MAX, 1, u64::MAX - 1),
        (u64::MAX, 2, u64::MAX - 3),
        (42, 1, 84),
        (255, 8, 65280),
        // Amounts too large for u32 still shift every bit out
        (1, 1 << 32, 0),
        (u64::MAX, 1 << 63, 0),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.shl(&a, &b)?.simplify()?;
        assert_eq!(result, expected, "shl({a:?}, {b:?})");
    }

    // Test zero-shift with symbolic value
    let x = ctx.bvs("x", 64)?;
    let zero = ctx.bvv(BitVec::from((0, 64)))?;
    let result = ctx.shl(&x, &zero)?.simplify()?;
    assert_eq!(result, x);

    // An amount wider than 64 bits is read by value
    let x = ctx.bvv(BitVec::from((1, 128)))?;
    let three = ctx.bvv(BitVec::from((3, 128)))?;
    assert_eq!(
        ctx.shl(&x, &three)?.simplify()?,
        ctx.bvv(BitVec::from((8, 128)))?
    );

    Ok(())
}

#[test]
fn test_lshr() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 0),
        (1, 0, 1),
        (1, 1, 0),
        (1, 2, 0),
        (2, 1, 1),
        (2, 2, 0),
        (2, 3, 0),
        (3, 2, 0),
        (3, 3, 0),
        (0, 64, 0),
        (0, 63, 0),
        (64, 2, 16),
        (64, 3, 8),
        (64, 4, 4),
        (64, 5, 2),
        (64, 6, 1),
        (64, 7, 0),
        (0x8000000000000000, 0, 0x8000000000000000),
        (0x8000000000000000, 1, 0x4000000000000000),
        (0x8000000000000000, 63, 1),
        (0x8000000000000000, 64, 0),
        (u64::MAX, 0, u64::MAX),
        (u64::MAX, 1, u64::MAX >> 1),
        (u64::MAX, 63, 1),
        (u64::MAX, 64, 0),
        // Amounts too large for u32 still shift every bit out
        (1, 1 << 32, 0),
        (u64::MAX, 1 << 63, 0),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.lshr(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    // Test zero-shift with symbolic value
    let x = ctx.bvs("x", 64)?;
    let zero = ctx.bvv(BitVec::from((0, 64)))?;
    let result = ctx.lshr(&x, &zero)?.simplify()?;
    assert_eq!(result, x);

    Ok(())
}

#[test]
fn test_lshr_of_shl() -> Result<(), ClarirsError> {
    // (lshr (shl x n) m) folds to an extract of x; check the rewrite against
    // concrete evaluation for every (n, m) pair, including n > m, n == m,
    // n < m, and shift amounts that clear the value entirely.
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;

    for n in 0..=8u64 {
        for m in 0..=8u64 {
            let shifted = ctx.lshr(
                &ctx.shl(&x, &ctx.bvv(BitVec::from((n, 8)))?)?,
                &ctx.bvv(BitVec::from((m, 8)))?,
            )?;
            let simplified = shifted.simplify()?;
            for val in [0x01u64, 0x5a, 0x80, 0xff] {
                let expected = ((val << n) as u8 as u64) >> m;
                let concrete = simplified
                    .replace(&x, &ctx.bvv(BitVec::from((val, 8)))?)?
                    .simplify()?;
                let AstOp::BVV(result) = concrete.op() else {
                    panic!("expected concrete result for n={n} m={m}");
                };
                assert_eq!(
                    result.to_u64().unwrap(),
                    expected,
                    "lshr(shl(x={val:#x}, {n}), {m})"
                );
            }
        }
    }

    Ok(())
}

#[test]
fn test_ashr() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 0),
        (1, 0, 1),
        (1, 1, 0),
        (1, 2, 0),
        (2, 1, 1),
        (2, 2, 0),
        (2, 3, 0),
        (3, 2, 0),
        (3, 3, 0),
        (64, 2, 16),
        (64, 3, 8),
        (64, 6, 1),
        (64, 7, 0),
        // Edge cases for signed numbers
        (u64::MAX, 1, u64::MAX),
        (u64::MAX, 2, u64::MAX),
        (u64::MAX, 64, u64::MAX),
        (0x8000000000000000, 0, 0x8000000000000000),
        (0x8000000000000000, 1, 0xC000000000000000),
        (0x8000000000000000, 63, 0xFFFFFFFFFFFFFFFF),
        (0x8000000000000000, 64, 0xFFFFFFFFFFFFFFFF),
        (0xFFFFFFFFFFFFFFFF, 0, 0xFFFFFFFFFFFFFFFF),
        (0xFFFFFFFFFFFFFFFF, 1, 0xFFFFFFFFFFFFFFFF),
        (0xFFFFFFFFFFFFFFFF, 63, 0xFFFFFFFFFFFFFFFF),
        (0xFFFFFFFFFFFFFFFF, 64, 0xFFFFFFFFFFFFFFFF),
        // Amounts too large for u32 still shift every bit out
        (1, 1 << 32, 0),
        (0x8000000000000000, 1 << 63, 0xFFFFFFFFFFFFFFFF),
    ];

    for (a, b, expected) in table {
        let a = ctx.bvv(BitVec::from((a, 64))).unwrap();
        let b = ctx.bvv(BitVec::from((b, 64))).unwrap();
        let expected = ctx.bvv(BitVec::from((expected, 64))).unwrap();

        let result = ctx.ashr(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    // Test zero-shift with symbolic value
    let x = ctx.bvs("x", 64)?;
    let zero = ctx.bvv(BitVec::from((0, 64)))?;
    let result = ctx.ashr(&x, &zero)?.simplify()?;
    assert_eq!(result, x);

    Ok(())
}

#[test]
fn test_zext() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((0, 4)))?,
            0,
            ctx.bvv(BitVec::from((0, 4)))?,
        ),
        (
            ctx.bvv(BitVec::from((0, 4)))?,
            1,
            ctx.bvv(BitVec::from((0, 5)))?,
        ),
        (
            ctx.bvv(BitVec::from((1, 4)))?,
            0,
            ctx.bvv(BitVec::from((1, 4)))?,
        ),
        (
            ctx.bvv(BitVec::from((1, 4)))?,
            1,
            ctx.bvv(BitVec::from((1, 5)))?,
        ),
    ];

    for (a, b, expected) in table {
        assert_eq!(ctx.zero_ext(&a, b)?.simplify()?, expected);
    }

    Ok(())
}

#[test]
fn test_sext() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let table = vec![
        (
            ctx.bvv(BitVec::from((0, 4)))?,
            0,
            ctx.bvv(BitVec::from((0, 4)))?,
        ),
        (
            ctx.bvv(BitVec::from((0, 4)))?,
            1,
            ctx.bvv(BitVec::from((0, 5)))?,
        ),
        (
            ctx.bvv(BitVec::from((1, 4)))?,
            0,
            ctx.bvv(BitVec::from((1, 4)))?,
        ),
        (
            ctx.bvv(BitVec::from((1, 4)))?,
            1,
            ctx.bvv(BitVec::from((1, 5)))?,
        ),
        (
            ctx.bvv(BitVec::from((15, 4)))?,
            0,
            ctx.bvv(BitVec::from((15, 4)))?,
        ),
        (
            ctx.bvv(BitVec::from((15, 4)))?,
            1,
            ctx.bvv(BitVec::from((31, 5)))?,
        ),
        (
            ctx.bvv(BitVec::from((0, 1)))?,
            1,
            ctx.bvv(BitVec::from((0, 2)))?,
        ),
        (
            ctx.bvv(BitVec::from((1, 1)))?,
            1,
            ctx.bvv(BitVec::from((3, 2)))?,
        ),
        (
            ctx.bvv(BitVec::from((8, 4)))?,
            4,
            ctx.bvv(BitVec::from((248, 8)))?,
        ),
        (
            ctx.bvv(BitVec::from((5, 4)))?,
            4,
            ctx.bvv(BitVec::from((5, 8)))?,
        ),
    ];

    for (a, b, expected) in table {
        assert_eq!(ctx.sign_ext(&a, b)?.simplify()?, expected);
    }

    Ok(())
}

#[test]
fn test_byte_reverse() -> Result<(), ClarirsError> {
    let context = Context::new();

    let table: Vec<(u64, u64)> = vec![
        (0, 0),
        (1, 0x0100000000000000),
        (4, 0x0400000000000000),
        (5, 0x0500000000000000),
        (1 << 63, 128),
        (1 << 62, 64),
        (128, 1 << 63),
        (255, 0xFF00000000000000),
        (0xFF00FF00AB000012, 0x120000AB00FF00FF),
    ];

    for (a, expected) in table {
        let a = context.bvv(BitVec::from((a, 64))).unwrap();
        let expected = context.bvv(BitVec::from((expected, 64))).unwrap();

        let result = context.byte_reverse(&a)?.simplify()?;
        assert_eq!(result, expected);
    }

    // Testing multi-word bitvector
    // Input: 0xEEFFFFFFFFFFFFFFFF.
    // Internal representation (little-endian), it is stored as:
    //   word[0] = 0xFFFFFFFFFFFFFFFF
    //   word[1] = 0x00000000000000EE   (only 8 bits used)
    let mut words: SmallVec<[u64; 1]> = SmallVec::new();
    words.push(0xFFFFFFFFFFFFFFFF);
    words.push(0xEE);
    let original = BitVec::new(words, 72)?;

    // Input: [EE, FF, FF, FF, FF, FF, FF, FF, FF].
    // After byte reversal: [FF, FF, FF, FF, FF, FF, FF, FF, EE].
    // When repacked in little-endian order, the new words should be:
    //   new_words[0] = 0xFFFFFFFFFFFFFFEE
    //   new_words[1] = 0x00000000000000FF
    let reversed = original.reverse_bytes()?;

    // Expected words after byte reversal
    let mut expected_words: SmallVec<[u64; 1]> = SmallVec::new();
    expected_words.push(0xFFFFFFFFFFFFFFEE);
    expected_words.push(0x00000000000000FF);
    let expected = BitVec::new(expected_words, 72)?;

    assert_eq!(
        reversed, expected,
        "Multi-word bitvector byte reversal failed"
    );

    Ok(())
}

#[test]
fn test_rotate_left() -> Result<(), ClarirsError> {
    let context = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 0),
        (0, 2, 0),
        (0, 3, 0),
        (1, 1, 2),
        (1, 2, 4),
        (1, 3, 8),
        (1, 4, 1),
        (8, 2, 2),
        (8, 3, 4),
        (15, 0, 15),
        (15, 1, 15),
        (15, 2, 15),
        (15, 3, 15),
        (15, 4, 15),
        (10, 1, 5),
        (10, 2, 10),
        (10, 3, 5),
        (10, 4, 10),
        (10, 5, 5),
        (13, 1, 11),
        (5, 1, 10),
    ];

    for (a, b, expected) in table {
        let a = context.bvv(BitVec::from((a, 4))).unwrap();
        let b = context.bvv(BitVec::from((b, 4))).unwrap();
        let expected = context.bvv(BitVec::from((expected, 4))).unwrap();

        let result = context.rotate_left(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    // Test zero-rotation with symbolic value
    let x = context.bvs("x", 4)?;
    let zero = context.bvv(BitVec::from((0, 4)))?;
    let result = context.rotate_left(&x, &zero)?.simplify()?;
    assert_eq!(result, x);

    Ok(())
}

#[test]
fn test_rotate_right() -> Result<(), ClarirsError> {
    let context = Context::new();

    let table: Vec<(u64, u64, u64)> = vec![
        (0, 0, 0),
        (0, 1, 0),
        (0, 2, 0),
        (0, 3, 0),
        (1, 1, 8),
        (1, 2, 4),
        (1, 3, 2),
        (1, 4, 1),
        (8, 2, 2),
        (8, 3, 1),
        (15, 0, 15),
        (15, 1, 15),
        (15, 2, 15),
        (15, 3, 15),
        (15, 4, 15),
        (10, 1, 5),
        (10, 2, 10),
        (10, 3, 5),
        (10, 4, 10),
        (10, 5, 5),
        (13, 1, 14),
        (5, 1, 10),
    ];

    for (a, b, expected) in table {
        let a = context.bvv(BitVec::from((a, 4))).unwrap();
        let b = context.bvv(BitVec::from((b, 4))).unwrap();
        let expected = context.bvv(BitVec::from((expected, 4))).unwrap();

        let result = context.rotate_right(&a, &b)?.simplify()?;
        assert_eq!(result, expected);
    }

    // Test zero-rotation with symbolic value
    let x = context.bvs("x", 4)?;
    let zero = context.bvv(BitVec::from((0, 4)))?;
    let result = context.rotate_right(&x, &zero)?.simplify()?;
    assert_eq!(result, x);

    Ok(())
}

#[test]
fn test_extract() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // Whole bitvector, concrete
    let bv = ctx.bvv(BitVec::from((0x1234_5678_9ABC_DEF0, 64))).unwrap();
    let extract = ctx.extract(&bv, 63, 0)?.simplify()?;
    assert_eq!(extract, bv);

    // Whole bitvector, symbolic
    let x = ctx.bvs("x", 64)?;
    let extract = ctx.extract(&x, 63, 0)?.simplify()?;
    assert_eq!(extract, x);

    // Partial extraction, concrete
    let extract = ctx.extract(&bv, 63, 32)?.simplify()?;
    let expected = ctx.bvv(BitVec::from((0x1234_5678, 32))).unwrap();
    assert_eq!(extract, expected);

    Ok(())
}

#[test]
fn test_concat_constant_runs_around_extracts() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 16)?;
    let concat = ctx.concat([
        ctx.bvv(BitVec::from((0xa, 4)))?,
        ctx.bvv(BitVec::from((0xb, 4)))?,
        ctx.bvv(BitVec::from((0xc, 4)))?,
        ctx.extract(&x, 15, 8)?,
        ctx.extract(&x, 7, 0)?,
        ctx.bvv(BitVec::from((0, 8)))?,
        ctx.bvv(BitVec::from((0xde, 8)))?,
        ctx.bvv(BitVec::from((0xf, 4)))?,
    ])?;
    let expected = ctx.concat([
        ctx.bvv(BitVec::from((0xabc, 12)))?,
        x,
        ctx.bvv(BitVec::from((0xdef, 20)))?,
    ])?;
    assert_eq!(concat.simplify()?, expected);
    Ok(())
}

#[test]
fn test_extract_lshr_known_zeros() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;
    for n in (0u64..=8).chain([255]) {
        let shifted = ctx.lshr(&x, &ctx.bvv(BitVec::from((n, 8)))?)?;
        for high in 0..8 {
            for low in 0..=high {
                let bits = ctx.extract(&shifted, high, low)?.simplify()?;
                assert_eq!(bits.size(), high - low + 1);
                for v in [1u64, 0x5a, 0x80, 0xff] {
                    let expected = (v >> (n.min(8) + u64::from(low))) & ((1 << bits.size()) - 1);
                    let result = bits
                        .replace(&x, &ctx.bvv(BitVec::from((v, 8)))?)?
                        .simplify()?;
                    assert_eq!(result, ctx.bvv(BitVec::from((expected, bits.size())))?);
                }
            }
        }
    }

    // A sign test on a zero-extended comparison cannot take the negative branch.
    let one = ctx.bvv(BitVec::from((1, 32)))?;
    let zero = ctx.bvv(BitVec::zeros(32))?;
    let flag = ctx.ite(&ctx.bools("flag")?, &one, &zero)?;
    let sign = ctx.lshr(&flag, &ctx.bvv(BitVec::from((31, 32)))?)?;
    assert_eq!(
        ctx.extract(&sign, 0, 0)?.simplify()?,
        ctx.bvv(BitVec::zeros(1))?
    );
    // Zero fill and leading zero bits both contribute. A slice that reaches
    // a differing bit of the two arms must still depend on the condition.
    let cond = ctx.bools("other")?;
    let a = ctx.bvv(BitVec::from((0x08, 8)))?;
    let b = ctx.bvv(BitVec::from((0x13, 8)))?;
    let choice = ctx.ite(&cond, &a, &b)?;
    let shifted = ctx.lshr(&choice, ctx.bvv(BitVec::from((2, 8)))?)?;
    assert_eq!(
        ctx.extract(&shifted, 6, 3)?.simplify()?,
        ctx.bvv(BitVec::zeros(4))?
    );
    let slice = ctx.extract(&shifted, 6, 2)?.simplify()?;
    for (truth, expected) in [(true, 0u64), (false, 1u64)] {
        assert_eq!(
            slice.replace(&cond, &ctx.boolv(truth)?)?.simplify()?,
            ctx.bvv(BitVec::from((expected, 5)))?
        );
    }

    Ok(())
}

#[test]
fn test_extract_concat() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // Symbolic test cases
    let x = ctx.bvs("x", 16)?;
    let y = ctx.bvs("y", 16)?;
    let concat = ctx.concat2(x.clone(), y.clone())?;

    // Extract exactly one side of symbolic values
    let extract_left = ctx.extract(&concat, 31, 16)?.simplify()?;
    assert_eq!(extract_left, x);

    let extract_right = ctx.extract(&concat, 15, 0)?.simplify()?;
    assert_eq!(extract_right, y);

    // Extract middle bits crossing the symbolic boundary
    let middle = ctx.extract(&concat, 23, 8)?.simplify()?;

    // Verify properties of the middle extraction
    let size = middle.size();
    assert_eq!(size, 16); // Should be 16 bits

    Ok(())
}

#[test]
fn test_extract_concat_all_ranges() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    // Uniform, small mixed, and indexed mixed Concats, including unaligned pieces.
    for widths in [&[3u32; 9][..], &[5, 1, 7], &[1, 4, 2, 5, 3, 1, 2, 4, 3, 1]] {
        let mut parts = Vec::new();
        let mut replacements = Replacements::new();
        let mut value = 0u64;
        for (i, &width) in widths.iter().enumerate() {
            let part = ctx.bvs(format!("part{i}"), width)?;
            let bits = (i as u64 * 13 + 5) & ((1 << width) - 1);
            value = (value << width) | bits;
            replacements.insert(part.clone(), ctx.bvv(BitVec::from((bits, width)))?);
            parts.push(part);
        }
        let concat = ctx.concat(parts)?.simplify()?;
        for high in 0..concat.size() {
            for low in 0..=high {
                let slice = ctx.extract(&concat, high, low)?.simplify()?;
                let width = high - low + 1;
                let expected = (value >> low) & ((1 << width) - 1);
                assert_eq!(
                    slice.replace_many(&replacements)?.simplify()?,
                    ctx.bvv(BitVec::from((expected, width)))?,
                    "widths={widths:?}, high={high}, low={low}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn test_extract_concat_annotations() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;
    let y = ctx.bvs("y", 8)?;
    let concat = ctx.concat2(&x, &y)?;
    let marker = Annotation::new(AnnotationType::Uninitialized, true, true);
    let marked = ctx.annotate(&concat, [marker.clone()])?;
    let high = ctx.extract(&marked, 15, 8)?.simplify()?;
    assert_eq!(high, ctx.annotate(&x, [marker])?);
    // An exact constructor may leave a marker only on the operand. A slice
    // selecting that operand must still propagate the marker.
    let exact = ctx.make_ast_exact(AstOp::Concat(vec![high.clone(), y]), Default::default())?;
    assert_eq!(ctx.extract(exact, 15, 8)?.simplify()?, high);

    let block = Annotation::new(AnnotationType::SimplificationAvoidance, false, false);
    let blocked = ctx.annotate(&concat, [block])?;
    let low = ctx.extract(blocked, 7, 0)?;
    assert_eq!(low.simplify()?, low);
    Ok(())
}

#[test]
fn test_identity_simplifications() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let x = ctx.bvs("x", 64)?;

    let zero = ctx.bvv(BitVec::from((0, 64)))?;
    let one = ctx.bvv(BitVec::from((1, 64)))?;
    let all_ones = ctx.bvv(BitVec::from((u64::MAX, 64)))?;

    // AND identities
    let simplified = ctx.and2(&x, &zero)?.simplify()?;
    assert_eq!(simplified, zero);

    let simplified = ctx.and2(&zero, &x)?.simplify()?;
    assert_eq!(simplified, zero);

    let simplified = ctx.and2(&x, &all_ones)?.simplify()?;
    assert_eq!(simplified, x);

    let simplified = ctx.and2(&all_ones, &x)?.simplify()?;
    assert_eq!(simplified, x);

    // OR identities
    let simplified = ctx.or2(&x, &zero)?.simplify()?;
    assert_eq!(simplified, x);

    let simplified = ctx.or2(&zero, &x)?.simplify()?;
    assert_eq!(simplified, x);

    let simplified = ctx.or2(&x, &all_ones)?.simplify()?;
    assert_eq!(simplified, all_ones);

    let simplified = ctx.or2(&all_ones, &x)?.simplify()?;
    assert_eq!(simplified, all_ones);

    // XOR identities
    let simplified = ctx.xor2(&x, &zero)?.simplify()?;
    assert_eq!(simplified, x);

    let simplified = ctx.xor2(&zero, &x)?.simplify()?;
    assert_eq!(simplified, x);

    // XOR with all-ones is intentionally NOT rewritten to bvnot; it stays a xor.
    let simplified = ctx.xor2(&x, &all_ones)?.simplify()?;
    assert!(matches!(simplified.op(), AstOp::Xor(_)));

    let simplified = ctx.xor2(&all_ones, &x)?.simplify()?;
    assert!(matches!(simplified.op(), AstOp::Xor(_)));

    // ADD identities
    let simplified = ctx.add(&x, &zero)?.simplify()?;
    assert_eq!(simplified, x);

    let simplified = ctx.add(&zero, &x)?.simplify()?;
    assert_eq!(simplified, x);

    // SUB identities
    let simplified = ctx.sub(&x, &zero)?.simplify()?;
    assert_eq!(simplified, x);

    let simplified = ctx.sub(&x, &x)?.simplify()?;
    assert_eq!(simplified, zero);

    // MUL identities
    let simplified = ctx.mul(&x, &zero)?.simplify()?;
    assert_eq!(simplified, zero);

    let simplified = ctx.mul(&zero, &x)?.simplify()?;
    assert_eq!(simplified, zero);

    let simplified = ctx.mul(&x, &one)?.simplify()?;
    assert_eq!(simplified, x);

    let simplified = ctx.mul(&one, &x)?.simplify()?;
    assert_eq!(simplified, x);

    // UDIV identities
    let simplified = ctx.udiv(&x, &one)?.simplify()?;
    assert_eq!(simplified, x);

    // SDIV identities
    let simplified = ctx.sdiv(&x, &one)?.simplify()?;
    assert_eq!(simplified, x);

    Ok(())
}

#[test]
fn test_bitvec_not_identities() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let x = ctx.bvs("x", 64)?;
    let not_x = ctx.not(&x)?;
    let zero = ctx.bvv(BitVec::from((0, 64)))?;
    let all_ones = ctx.bvv(BitVec::from((u64::MAX, 64)))?;

    // x & ¬x = 0
    let simplified = ctx.and2(&x, &not_x)?.simplify()?;
    assert_eq!(simplified, zero);

    let simplified = ctx.and2(&not_x, &x)?.simplify()?;
    assert_eq!(simplified, zero);

    // x | ¬x = -1 (all ones)
    let simplified = ctx.or2(&x, &not_x)?.simplify()?;
    assert_eq!(simplified, all_ones);

    let simplified = ctx.or2(&not_x, &x)?.simplify()?;
    assert_eq!(simplified, all_ones);

    Ok(())
}

#[test]
fn test_extract_full_width() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // Test extracting full width of a 32-bit BVS
    let bvs = ctx.bvs("test", 32)?;
    let extract_full = ctx.extract(&bvs, 31, 0)?;
    let simplified = extract_full.simplify()?;

    // Should simplify to the original BVS
    assert_eq!(simplified, bvs);

    // Test extracting full width of a BVV
    let bvv = ctx.bvv(BitVec::from((42, 32)))?;
    let extract_full_bvv = ctx.extract(&bvv, 31, 0)?;
    let simplified_bvv = extract_full_bvv.simplify()?;

    // Should simplify to the original BVV
    assert_eq!(simplified_bvv, bvv);

    Ok(())
}

#[test]
fn test_extract_zeroext() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // Test Extract(ZeroExt(x, n), high, low) where high < original_size
    let original = ctx.bvs("test", 32)?;
    let zero_ext = ctx.zero_ext(&original, 64)?; // 32 -> 64 bits
    let extract = ctx.extract(&zero_ext, 31, 0)?; // Extract original 32 bits
    let simplified = extract.simplify()?;

    // Should simplify to the original (since we're extracting the full original width)
    assert_eq!(simplified, original);

    Ok(())
}

#[test]
fn test_debug_extract_size() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    let bvs = ctx.bvs("test", 32)?;
    println!("BVS size: {}", bvs.size());

    let extract_full = ctx.extract(&bvs, 31, 0)?;
    println!("Extract before simplify: {extract_full:?}");

    let simplified = extract_full.simplify()?;
    println!("Extract after simplify: {simplified:?}");

    Ok(())
}

#[test]
fn test_fp_to_sbv_negative_value() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let converted = ctx
        .fp_to_sbv(ctx.fpv(Float::from(-3.0_f64))?, 32, FPRM::NearestTiesToEven)?
        .simplify()?;
    assert_eq!(converted, ctx.bvv(BitVec::from((0xffff_fffd, 32)))?);
    Ok(())
}

/// The concrete fold rounds by the conversion's mode, as `fp.to_sbv` /
/// `fp.to_ubv` do; it used to truncate whatever the mode.
#[test]
fn test_fp_to_bv_rounds_by_mode() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let sbv = |v: f64, rm: FPRM| -> Result<AstRef<'_>, ClarirsError> {
        ctx.fp_to_sbv(ctx.fpv(Float::from(v))?, 32, rm)?.simplify()
    };
    let bv32 = |v: u64| ctx.bvv(BitVec::from((v, 32)));
    assert_eq!(sbv(1.5, FPRM::NearestTiesToEven)?, bv32(2)?);
    assert_eq!(sbv(2.5, FPRM::NearestTiesToEven)?, bv32(2)?);
    assert_eq!(sbv(-1.5, FPRM::NearestTiesToEven)?, bv32(0xffff_fffe)?);
    assert_eq!(sbv(2.5, FPRM::NearestTiesToAway)?, bv32(3)?);
    assert_eq!(sbv(1.2, FPRM::TowardPositive)?, bv32(2)?);
    assert_eq!(sbv(-1.2, FPRM::TowardNegative)?, bv32(0xffff_fffe)?);
    assert_eq!(sbv(-1.7, FPRM::TowardZero)?, bv32(0xffff_ffff)?);
    let ubv = ctx
        .fp_to_ubv(ctx.fpv(Float::from(1.5_f64))?, 32, FPRM::NearestTiesToEven)?
        .simplify()?;
    assert_eq!(ubv, bv32(2)?);

    // Results wider than 64 bits are exact, not saturated
    let wide = ctx
        .fp_to_ubv(ctx.fpv(Float::from(1e30_f64))?, 128, FPRM::TowardZero)?
        .simplify()?;
    let exact: BigUint = "1000000000000000019884624838656".parse().unwrap();
    assert_eq!(wide, ctx.bvv(BitVec::from((exact, 128)))?);
    Ok(())
}

#[test]
fn test_rotate_over_symbolic_rotation_by_constant() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 8)?;
    let s = ctx.bvs("s", 8)?;
    let three = ctx.bvv(BitVec::from((3, 8)))?;
    let values: Replacements<'_> = [
        (x.clone(), ctx.bvv(BitVec::from((0b1001_0110, 8)))?),
        (s.clone(), ctx.bvv(BitVec::from((2, 8)))?),
    ]
    .into_iter()
    .collect();

    for expr in [
        ctx.rotate_left(ctx.rotate_left(&x, &s)?, &three)?,
        ctx.rotate_right(ctx.rotate_right(&x, &s)?, &three)?,
    ] {
        // The rewrite of the outer rotation must agree with folding the
        // original expression once the symbolic amount is known.
        let rewritten = expr.simplify()?.replace_many(&values)?.simplify()?;
        let folded = expr.replace_many(&values)?.simplify()?;
        assert_eq!(rewritten, folded);
    }

    Ok(())
}

#[test]
fn test_rotate_amount_reduced_unsigned_modulo_width() -> Result<(), ClarirsError> {
    let ctx = Context::new();

    // 58 is -6 as a signed 6-bit value, which a signed modulus reads as a
    // multiple of the width; unsigned it is a rotation by 4.
    let one = ctx.bvv(BitVec::from((1, 6)))?;
    let amount = ctx.bvv(BitVec::from((58, 6)))?;
    assert_eq!(
        ctx.rotate_left(&one, &amount)?.simplify()?,
        ctx.bvv(BitVec::from((16, 6)))?
    );

    // Amounts wider than 64 bits were read as zero.
    let one = ctx.bvv(BitVec::from((1, 128)))?;
    let wide = (BigUint::from(1u8) << 64u32) + BigUint::from(1u8);
    let amount = ctx.bvv(BitVec::from((wide, 128)))?;
    assert_eq!(
        ctx.rotate_left(&one, &amount)?.simplify()?,
        ctx.bvv(BitVec::from((2, 128)))?
    );

    Ok(())
}

#[test]
fn test_union_intersection_flatten_and_dedup() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 32)?;
    let y = ctx.bvs("y", 32)?;
    let z = ctx.bvs("z", 32)?;

    // Nested operations of the same kind flatten into one n-ary node
    let nested = ctx.union2(&ctx.union2(&x, &y)?, &z)?;
    assert_eq!(
        nested.simplify()?,
        ctx.union([x.clone(), y.clone(), z.clone()])?
    );
    let nested = ctx.intersection2(&x, &ctx.intersection2(&y, &z)?)?;
    assert_eq!(
        nested.simplify()?,
        ctx.intersection([x.clone(), y.clone(), z.clone()])?
    );

    // Duplicates are removed, and a single remaining operand is returned as is
    let dup = ctx.union([x.clone(), y.clone(), x.clone()])?;
    assert_eq!(dup.simplify()?, ctx.union2(&x, &y)?);
    assert_eq!(ctx.intersection2(&x, &x)?.simplify()?, x);

    // Different operations are not merged into each other
    let mixed = ctx.union2(&ctx.intersection2(&x, &y)?, &z)?;
    assert_eq!(mixed.simplify()?, mixed);

    Ok(())
}

#[test]
fn test_extract_distributes_over_union() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 32)?;
    let union = ctx.union([ctx.bvv(BitVec::from((0x11223344u64, 32)))?, x.clone()])?;

    let extracted = ctx.extract(&union, 15, 8)?.simplify()?;
    let AstOp::Union(members) = extracted.op() else {
        panic!("expected a Union, got {:?}", extracted.op());
    };
    let members: std::collections::HashSet<u64> = members.iter().map(|m| m.hash()).collect();
    let expected: std::collections::HashSet<u64> = [
        ctx.bvv(BitVec::from((0x33u64, 8)))?.hash(),
        ctx.extract(&x, 15, 8)?.simplify()?.hash(),
    ]
    .into_iter()
    .collect();
    assert_eq!(members, expected);

    // through a Concat, only the covered part of the union is kept
    let concat = ctx.concat([union, ctx.bvv(BitVec::from((0x55667788u64, 32)))?])?;
    let extracted = ctx.extract(&concat, 39, 24)?.simplify()?;
    let AstOp::Concat(pieces) = extracted.op() else {
        panic!("expected a Concat, got {:?}", extracted.op());
    };
    assert!(matches!(pieces[0].op(), AstOp::Union(..)));

    Ok(())
}

#[test]
fn test_shared_subterms_simplify_once_per_call() -> Result<(), ClarirsError> {
    // Each level uses the previous node twice, and rewrites push the extract
    // down through every level, so simplifying a shared subterm once per path
    // to it would take 2^LEVELS work.
    const LEVELS: u64 = 24;
    let ctx = Context::new();
    let x = ctx.bvs("shared_x", 32)?;
    let mut node = x.clone();
    for i in 0..LEVELS {
        let mask = ctx.bvv(BitVec::from((0x0f0f_0f0f ^ i, 32)))?;
        let bits = ctx.bvv(BitVec::from((0x3030_3030 | i, 32)))?;
        node = ctx.xor2(ctx.and2(node.clone(), mask)?, ctx.or2(node, bits)?)?;
    }
    let root = ctx.extract(node, 7, 0)?;
    let simplified = root.simplify()?;
    assert_eq!(simplified.size(), 8);

    for value in [0, 1, 0x8000_0001, 0xdead_beef, u32::MAX as u64] {
        let point = ctx.bvv(BitVec::from((value, 32)))?;
        assert_eq!(
            root.replace(&x, &point)?.simplify()?,
            simplified.replace(&x, &point)?.simplify()?,
            "differs at x = {value:#x}"
        );
    }
    Ok(())
}

#[test]
fn test_ite_absorbs_nested_ite_on_same_condition() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let c = ctx.bools("c")?;
    let a = ctx.bvs("a", 32)?;
    let b = ctx.bvs("b", 32)?;
    let d = ctx.bvs("d", 32)?;
    let inner = ctx.ite(&c, &a, &b)?;

    // If(c, If(c, a, b), d) -> If(c, a, d)
    assert_eq!(ctx.ite(&c, &inner, &d)?.simplify()?, ctx.ite(&c, &a, &d)?);
    // If(c, d, If(c, a, b)) -> If(c, d, b)
    assert_eq!(ctx.ite(&c, &d, &inner)?.simplify()?, ctx.ite(&c, &d, &b)?);
    // Both sides at once.
    assert_eq!(
        ctx.ite(&c, &inner, ctx.ite(&c, &d, &b)?)?.simplify()?,
        ctx.ite(&c, &a, &b)?
    );
    // Absorbing can leave identical branches: If(c, If(c, a, b), a) -> a
    assert_eq!(ctx.ite(&c, &inner, &a)?.simplify()?, a);
    // The condition is compared after If(!c, x, y) -> If(c, y, x).
    assert_eq!(
        ctx.ite(ctx.not(&c)?, &d, &inner)?.simplify()?,
        ctx.ite(&c, &a, &d)?
    );
    // A different inner condition is left alone.
    let other = ctx.ite(ctx.bools("c2")?, &a, &b)?;
    let unrelated = ctx.ite(&c, &other, &d)?;
    assert_eq!(unrelated.simplify()?, unrelated);
    Ok(())
}

#[test]
fn test_add_of_negative_constant_is_a_sub() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 32)?;
    let c = |v: u64| ctx.bvv(BitVec::from((v, 32))).unwrap();

    // x + c with the sign bit of c set is x - (-c), and constants fold into that form
    assert_eq!(ctx.add(&x, c(0xffff_ffff))?.simplify()?, ctx.sub(&x, c(1))?);
    assert_eq!(
        ctx.add(&ctx.sub(&x, c(0x1e8))?, c(0x120))?.simplify()?,
        ctx.sub(&x, c(0xc8))?
    );
    assert_eq!(
        ctx.add(&ctx.add(&x, c(0x100))?, c(0xffff_ff00))?
            .simplify()?,
        x
    );

    // the smallest signed value is its own negation and stays an Add
    let min = ctx.add(&x, c(0x8000_0000))?;
    assert_eq!(min.simplify()?, min);

    // a sum of symbols keeps its constant on the outside
    let y = ctx.bvs("y", 32)?;
    assert_eq!(
        ctx.add_many(vec![x.clone(), y.clone(), c(0xffff_fffe)])?
            .simplify()?,
        ctx.sub(&ctx.add(&x, &y)?, c(2))?
    );
    Ok(())
}

#[test]
fn test_rotate_shift_mask_amounts_overflow() -> Result<(), ClarirsError> {
    let ctx = Context::new();
    let x = ctx.bvs("x", 64)?;
    let shl = ctx.shl(&x, &ctx.bvv(BitVec::from((65u64, 64)))?)?;
    let lshr = ctx.lshr(&x, &ctx.bvv(BitVec::from((u64::MAX, 64)))?)?;
    let masked = ctx.and2(
        &ctx.or2(&shl, &lshr)?,
        &ctx.bvv(BitVec::from((0xffu64, 64)))?,
    )?;
    assert_eq!(masked.simplify()?, masked);
    Ok(())
}
