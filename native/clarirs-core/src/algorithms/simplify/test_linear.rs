use crate::prelude::*;
type Result<T, E = ClarirsError> = std::result::Result<T, E>;
use std::time::Instant;

/// A context with linear simplification.
fn linear_context<'c>() -> Context<'c> {
    let ctx = Context::new();
    ctx.set_linear_simplification(true);
    ctx
}

fn bvv<'c>(ctx: &'c Context<'c>, v: u64, n: u32) -> AstRef<'c> {
    ctx.bvv(BitVec::from((v, n))).unwrap()
}

#[test]
fn test_cancel_add_sub() -> Result<()> {
    let ctx = linear_context();
    let y = ctx.bvs("y", 32)?;
    let c = bvv(&ctx, 3, 32);

    let e = ctx.sub(ctx.add(&c, &y)?, &y)?;
    assert_eq!(e.simplify()?, c);

    // 5 - (7 + y) + y + 7
    let e = ctx.add_many([
        ctx.sub(bvv(&ctx, 5, 32), ctx.add(bvv(&ctx, 7, 32), &y)?)?,
        y.clone(),
        bvv(&ctx, 7, 32),
    ])?;
    assert_eq!(e.simplify()?, bvv(&ctx, 5, 32));

    // (K - (C + Y)) + Y + C, built from binary adds
    let k = bvv(&ctx, 0x1400_0a000, 64);
    let cc = bvv(&ctx, 0x7f12_3456, 64);
    let yy = ctx.bvs("Y", 64)?;
    let e = ctx.add(ctx.add(ctx.sub(&k, ctx.add(&cc, &yy)?)?, &yy)?, &cc)?;
    assert_eq!(e.simplify()?, k);
    Ok(())
}

#[test]
fn test_partial_cancel_and_coefficients() -> Result<()> {
    let ctx = linear_context();
    let a = ctx.bvs("a", 32)?;
    let b = ctx.bvs("b", 32)?;
    let c = ctx.bvs("c", 32)?;

    // a - (b + c) + c => a - b
    let e = ctx.add(ctx.sub(&a, ctx.add(&b, &c)?)?, &c)?;
    assert_eq!(e.simplify()?, ctx.sub(&a, &b)?);

    // (a + a) - a => a
    let e = ctx.sub(ctx.add(&a, &a)?, &a)?;
    assert_eq!(e.simplify()?, a);

    // a + a + b - b => a * 2
    let e = ctx.sub(ctx.add_many([a.clone(), a.clone(), b.clone()])?, &b)?;
    assert_eq!(e.simplify()?, ctx.mul(&a, bvv(&ctx, 2, 32))?);

    // -a + a => 0, -(a - b) - b => -a
    assert_eq!(ctx.add(ctx.neg(&a)?, &a)?.simplify()?, bvv(&ctx, 0, 32));
    let e = ctx.sub(ctx.neg(ctx.sub(&a, &b)?)?, &b)?;
    assert_eq!(e.simplify()?, ctx.neg(&a)?);

    // 3*a - 2*a - a + 9 => 9
    let e = ctx.add_many([
        ctx.mul(&a, bvv(&ctx, 3, 32))?,
        ctx.neg(ctx.mul(bvv(&ctx, 2, 32), &a)?)?,
        ctx.neg(&a)?,
        bvv(&ctx, 9, 32),
    ])?;
    assert_eq!(e.simplify()?, bvv(&ctx, 9, 32));

    // nothing cancels, so we leave the shape to the existing rules
    let e = ctx.sub(ctx.add(&a, &b)?, &c)?;
    assert_eq!(e.simplify()?, e);
    Ok(())
}

#[test]
fn test_wraparound_and_widths() -> Result<()> {
    let ctx = linear_context();
    let x = ctx.bvs("x", 32)?;
    let e = ctx.add_many([x.clone(), bvv(&ctx, 0xffff_ffff, 32), bvv(&ctx, 1, 32)])?;
    assert_eq!(e.simplify()?, x);

    // 1-bit: x + x == 0
    let b = ctx.bvs("b", 1)?;
    assert_eq!(ctx.add(&b, &b)?.simplify()?, bvv(&ctx, 0, 1));

    // 8-bit: x*0x80 + x*0x80 == 0
    let x8 = ctx.bvs("x8", 8)?;
    let h = ctx.mul(&x8, bvv(&ctx, 0x80, 8))?;
    assert_eq!(ctx.add(&h, &h)?.simplify()?, bvv(&ctx, 0, 8));

    // 128-bit coefficients and constants wrap at 2^128
    let w = ctx.bvs("w", 128)?;
    let max = ctx.bvv(BitVec::ones(128))?;
    let e = ctx.sub(
        ctx.add_many([w.clone(), max.clone(), bvv(&ctx, 5, 128)])?,
        &w,
    )?;
    assert_eq!(e.simplify()?, bvv(&ctx, 4, 128));

    // terms of other widths are opaque
    let y8 = ctx.bvs("y8", 8)?;
    let e = ctx.zero_ext(ctx.sub(ctx.add(&x8, &y8)?, &y8)?, 24)?;
    assert_eq!(e.simplify()?, ctx.zero_ext(&x8, 24)?);
    let a = ctx.bvs("a", 64)?;
    let lo = ctx.extract(&a, 31, 0)?;
    let e = ctx.add(ctx.sub(&x, &lo)?, &lo)?;
    assert_eq!(e.simplify()?, x);
    let hi = ctx.extract(&a, 63, 32)?;
    let e = ctx.sub(ctx.add(&lo, &x)?, &hi)?;
    assert_eq!(e.simplify()?, e);
    Ok(())
}

#[test]
fn test_annotations() -> Result<()> {
    let ctx = linear_context();
    let x = ctx.bvs("x", 32)?;
    let y = ctx.bvs("y", 32)?;
    let c = bvv(&ctx, 3, 32);

    // a term with a relocatable annotation cancels against the same term, and the annotation moves to the result
    let reloc = Annotation::new(AnnotationType::Uninitialized, false, true);
    let ya = ctx.annotate(&y, [reloc.clone()])?;
    let r = ctx.sub(ctx.add(&c, &ya)?, &ya)?.simplify()?;
    assert!(matches!(r.op(), AstOp::BVV(v) if v.to_u64() == Some(3)));
    assert!(r.annotations().contains(&reloc));
    // differently annotated leaves are different terms
    let e = ctx.sub(ctx.add(&c, &ya)?, &y)?;
    assert!(e.simplify()?.variables().len() == 1 && !matches!(e.simplify()?.op(), AstOp::BVV(_)));

    // A term whose annotation is eliminatable and not relocatable only cancels against itself.
    // We drop the annotation.
    let elim = Annotation::new(AnnotationType::Uninitialized, true, false);
    let ye = ctx.annotate(&y, [elim])?;
    let r = ctx.sub(ctx.add(&x, &ye)?, &ye)?.simplify()?;
    assert_eq!(r, x);
    let e = ctx.sub(ctx.add(&x, &ye)?, &y)?;
    assert_eq!(e.simplify()?, e);

    // a term whose annotation is neither eliminatable nor relocatable is never cancelled or merged
    let pin = Annotation::new(AnnotationType::SimplificationAvoidance, false, false);
    let yp = ctx.annotate(&y, [pin])?;
    let e = ctx.sub(ctx.add(&x, &yp)?, ctx.add(&yp, &c)?)?;
    let r = e.simplify()?;
    assert!(r.variables().len() == 2, "{r:?}");

    Ok(())
}

#[test]
fn test_shared_dag_stays_linear() -> Result<()> {
    let ctx = linear_context();
    let x = ctx.bvs("x", 64)?;
    let start = Instant::now();

    // e' = (e + e) - e collapses at every level
    let mut e = x.clone();
    for _ in 0..60 {
        e = ctx.sub(ctx.add(&e, &e)?, &e)?;
    }
    // we do not print these DAGs on failure, because the DAGs print as exponentially large trees
    assert!(e.simplify()? == x, "(e + e) - e not collapsed");

    // `e' = (e ^ k) + e - k` shares `e`, and nothing cancels across levels
    let mut e = x.clone();
    for i in 0..60u64 {
        let k = bvv(&ctx, i + 1, 64);
        e = ctx.sub(ctx.add(ctx.xor2(&e, &k)?, &e)?, &k)?;
    }
    e.simplify()?;

    // `e' = ((k - (c + e)) + e + c) + e` is the shape of a VM handler.
    // Without cancellation, the flattened Add doubles at every level.
    let mut e = x.clone();
    let mut total = 0u64;
    for i in 0..16u64 {
        let k = bvv(&ctx, 0x1000 + i, 64);
        let c = bvv(&ctx, 0x77 * i, 64);
        let t = ctx.add(ctx.add(ctx.sub(&k, ctx.add(&c, &e)?)?, &e)?, &c)?;
        e = ctx.add(&t, &e)?;
        total += 0x1000 + i;
    }
    assert!(
        e.simplify()? == ctx.add(&x, bvv(&ctx, total, 64))?,
        "VM shape not collapsed"
    );
    assert!(start.elapsed().as_secs_f64() < 2.0);
    Ok(())
}

/// A linear expression over the variables `a`, `b` and `c`.
#[derive(Clone)]
enum Linear {
    Var(usize),
    Const(u64),
    Neg(Box<Linear>),
    MulConst(Box<Linear>, u64),
    Add(Box<Linear>, Box<Linear>),
    Sub(Box<Linear>, Box<Linear>),
}

const VARS: [&str; 3] = ["a", "b", "c"];

impl Linear {
    fn build<'c>(&self, ctx: &'c Context<'c>, w: u32) -> Result<AstRef<'c>> {
        let mask = (1u64 << w) - 1;
        Ok(match self {
            Linear::Var(i) => ctx.bvs(VARS[*i], w)?,
            Linear::Const(v) => bvv(ctx, v & mask, w),
            Linear::Neg(x) => ctx.neg(x.build(ctx, w)?)?,
            Linear::MulConst(x, k) => ctx.mul(x.build(ctx, w)?, bvv(ctx, k & mask, w))?,
            Linear::Add(x, y) => ctx.add(x.build(ctx, w)?, y.build(ctx, w)?)?,
            Linear::Sub(x, y) => ctx.sub(x.build(ctx, w)?, y.build(ctx, w)?)?,
        })
    }

    /// The values of this expression under every assignment in `env`.
    fn eval(&self, env: &[Vec<u64>; 3], mask: u64) -> Vec<u64> {
        let zip = |x: &Linear, y: &Linear, f: fn(u64, u64) -> u64| -> Vec<u64> {
            let (x, y) = (x.eval(env, mask), y.eval(env, mask));
            x.iter().zip(&y).map(|(p, q)| f(*p, *q) & mask).collect()
        };
        match self {
            Linear::Var(i) => env[*i].clone(),
            Linear::Const(v) => vec![v & mask; env[0].len()],
            Linear::Neg(x) => x
                .eval(env, mask)
                .iter()
                .map(|p| p.wrapping_neg() & mask)
                .collect(),
            Linear::MulConst(x, k) => x
                .eval(env, mask)
                .iter()
                .map(|p| p.wrapping_mul(*k) & mask)
                .collect(),
            Linear::Add(x, y) => zip(x, y, u64::wrapping_add),
            Linear::Sub(x, y) => zip(x, y, u64::wrapping_sub),
        }
    }
}

/// The values of the simplified AST `e` under every assignment in `env`.
fn eval_ast(e: &AstRef<'_>, env: &[Vec<u64>; 3], mask: u64) -> Vec<u64> {
    let fold = |args: &[AstRef<'_>], f: fn(u64, u64) -> u64| -> Vec<u64> {
        let mut acc = eval_ast(&args[0], env, mask);
        for arg in &args[1..] {
            let v = eval_ast(arg, env, mask);
            acc.iter_mut()
                .zip(&v)
                .for_each(|(p, q)| *p = f(*p, *q) & mask);
        }
        acc
    };
    match e.op() {
        AstOp::BVS(name, _) => env[VARS.iter().position(|v| *v == name.as_str()).unwrap()].clone(),
        AstOp::BVV(v) => vec![v.to_u64().unwrap(); env[0].len()],
        AstOp::Neg(x) => eval_ast(x, env, mask)
            .iter()
            .map(|p| p.wrapping_neg() & mask)
            .collect(),
        AstOp::Add(args) => fold(args, u64::wrapping_add),
        AstOp::Mul(args) => fold(args, u64::wrapping_mul),
        AstOp::Sub(x, y) => fold(&[x.clone(), y.clone()], u64::wrapping_sub),
        op => panic!("unexpected operator in a simplified linear expression: {op:?}"),
    }
}

#[test]
fn test_cancellation_is_sound_exhaustive() -> Result<()> {
    let leaves = [
        Linear::Var(0),
        Linear::Var(1),
        Linear::Var(2),
        Linear::Const(1),
    ];
    let binary = |pool: &[Linear]| -> Vec<Linear> {
        let mut out = Vec::new();
        for x in pool {
            for y in pool {
                out.push(Linear::Add(Box::new(x.clone()), Box::new(y.clone())));
                out.push(Linear::Sub(Box::new(x.clone()), Box::new(y.clone())));
            }
        }
        out
    };
    let mut pool = leaves.to_vec();
    for i in 0..3 {
        pool.push(Linear::Neg(Box::new(Linear::Var(i))));
        pool.push(Linear::MulConst(Box::new(Linear::Var(i)), 3));
    }
    pool.extend(binary(&leaves));
    let mut shapes = binary(&pool);
    shapes.extend(pool.iter().map(|x| Linear::Neg(Box::new(x.clone()))));
    shapes.extend(pool);

    for (w, linear) in (1..=4u32).flat_map(|w| [(w, false), (w, true)]) {
        let ctx = Context::new();
        ctx.set_linear_simplification(linear);
        let mask = (1u64 << w) - 1;
        // every assignment of `a`, `b` and `c`
        let n = 1u64 << (3 * w);
        let env: [Vec<u64>; 3] =
            std::array::from_fn(|i| (0..n).map(|x| (x >> (i as u32 * w)) & mask).collect());
        for (idx, shape) in shapes.iter().enumerate() {
            let simplified = shape.build(&ctx, w)?.simplify()?;
            assert!(
                eval_ast(&simplified, &env, mask) == shape.eval(&env, mask),
                "shape {idx} at width {w} simplifies to {simplified:?} (linear: {linear})"
            );
        }
    }
    Ok(())
}

#[test]
fn test_linear_simplification_setting() -> Result<()> {
    let ctx = Context::new();
    assert!(!ctx.linear_simplification());
    ctx.set_linear_simplification(true);
    let a = ctx.bvs("a", 32)?;
    let b = ctx.bvs("b", 32)?;
    let sum = ctx.sub(ctx.add(&a, &b)?, &b)?;
    let low = ctx.extract(ctx.add(ctx.xor2(&a, &b)?, bvv(&ctx, 1, 32))?, 7, 0)?;
    let narrowed = ctx.add(
        ctx.xor2(ctx.extract(&a, 7, 0)?, ctx.extract(&b, 7, 0)?)?,
        bvv(&ctx, 1, 8),
    )?;

    // each setting gives its own forms, and a form cached under the other setting is not reused
    for linear in [false, true, false, true] {
        assert_eq!(ctx.set_linear_simplification(linear), !linear);
        if linear {
            assert_eq!(sum.simplify()?, a);
            assert_eq!(low.simplify()?, low);
            // a parent whose children were simplified under the other setting
            assert_eq!(ctx.neg(&sum)?.simplify()?, ctx.neg(&a)?);
            assert_eq!(ctx.not(&narrowed)?.simplify()?, ctx.not(&narrowed)?);
        } else {
            assert_eq!(sum.simplify()?, sum);
            assert_eq!(low.simplify()?, narrowed);
            assert_eq!(ctx.neg(&sum)?.simplify()?, ctx.neg(&sum)?);
            assert_eq!(ctx.not(&low)?.simplify()?, ctx.not(&narrowed)?);
        }
    }
    Ok(())
}
