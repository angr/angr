//! Decide a temporary arithmetic predicate over a short unsigned interval.
//! Keep model selection and all other solver state in the existing backend.

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::sync::Arc;

use clarirs_core::prelude::*;

// Bound both the number of instantiations and the work in each.
const MAX_VALUES: u64 = 256;
const MAX_EDGES: usize = 256;

/// Accept only direct bounds on the same free symbol. Each value in the
/// resulting interval satisfies every assertion, and none outside it does.
fn interval<'a, 'c>(assertions: &'a [AstRef<'c>]) -> Option<(&'a AstRef<'c>, RangeInclusive<u64>)> {
    use AstOp::*;
    if !(1..=MAX_EDGES).contains(&assertions.len()) {
        return None;
    }
    let mut variable = None;
    let mut lo = 0;
    let mut hi = u64::MAX;
    for c in assertions {
        let (x, bound) = match c.op() {
            ULT(x, v) | ULE(x, v) | UGT(x, v) | UGE(x, v) => (x, v),
            _ => return None,
        };
        if !matches!(x.op(), BVS(_, 1..=64))
            || !Arc::ptr_eq(*variable.get_or_insert(x), x)
            || x.ast_type() != bound.ast_type()
            || !c.annotations().is_empty()
            || !x.annotations().is_empty()
            || !bound.annotations().is_empty()
        {
            return None;
        }
        let BVV(v) = bound.op() else { return None };
        let k = v.to_u64()?;
        match c.op() {
            ULT(..) => hi = hi.min(k.checked_sub(1)?),
            ULE(..) => hi = hi.min(k),
            UGT(..) => lo = lo.max(k.checked_add(1)?),
            UGE(..) => lo = lo.max(k),
            _ => unreachable!(),
        }
    }
    let x = variable?;
    hi = hi.min(u64::MAX >> (64 - x.size()));
    (hi.checked_sub(lo)? < MAX_VALUES).then_some((x, lo..=hi))
}

/// Target expensive queries that mix symbolic words and read higher bits
/// of repeated products. Simple affine equations and low-bit projections
/// are often cheaper in Z3, especially when many candidates would fail.
fn mixes_products<'c>(query: &AstRef<'c>, input: &AstRef<'c>) -> bool {
    use AstOp::*;
    let mut pending = vec![query.clone()];
    let mut seen = HashSet::new();
    let mut budget = MAX_EDGES;
    let mut products = 0;
    let mut mixed = false;
    let mut high_bits = false;
    while let Some(node) = pending.pop() {
        if !seen.insert(Arc::as_ptr(&node)) {
            continue;
        }
        if !node.annotations().is_empty()
            || !matches!(node.ast_type(), AstType::Bool | AstType::BitVec(1..=64))
        {
            return false;
        }
        match node.op() {
            BVS(..) => {
                if !Arc::ptr_eq(&node, input) {
                    return false;
                }
            }
            Mul(terms) | Xor(terms) => {
                if node.size() >= 32 && matches!(node.op(), Mul(_)) {
                    products += 1;
                }
                mixed |= terms.iter().filter(|term| term.symbolic()).nth(1).is_some();
            }
            LShR(..) | Extract(_, _, 1..) => high_bits = true,
            BoolV(_) | BVV(_) | Eq(..) | Neq(..) | ULT(..) | ULE(..) | UGT(..) | UGE(..)
            | Not(_) | Add(_) | Sub(..) | And(_) | Or(_) | ShL(..) | ZeroExt(..) | SignExt(..)
            | Extract(..) | Concat(_) => (),
            _ => return false,
        }
        let children = node.child_iter();
        if children.len() > budget {
            return false;
        }
        budget -= children.len();
        pending.extend(children);
    }
    products >= 2 && mixed && high_bits
}

pub(super) fn check<'c>(assertions: &[AstRef<'c>], query: &AstRef<'c>) -> Option<bool> {
    if query.depth() < 4 || !query.ast_type().is_bool() || query.variables().len() != 1 {
        return None;
    }
    let (x, values) = interval(assertions)?;
    if !mixes_products(query, x) {
        return None;
    }
    // Use the same concrete substitution as the model cache. Refuse to
    // infer UNSAT unless every substitution simplifies to exactly false.
    for i in values {
        let constant = x.context().bvv(BitVec::from((i, x.size()))).ok()?;
        match query.replace(x, &constant).ok()?.simplify().ok()?.op() {
            AstOp::BoolV(true) => return Some(true),
            AstOp::BoolV(false) => (),
            _ => return None,
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_interval() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64)?;
        let other = ctx.bvs("other", 64)?;
        let k = |v: u64| ctx.bvv(BitVec::from((v, 64)));
        let low = ctx.ugt(&x, k(9)?)?;
        let high = ctx.ult(&x, k(266)?)?;
        assert_eq!(interval(&[low.clone(), high.clone()]).unwrap().1, 10..=265);
        assert!(interval(&[low.clone(), ctx.ule(&x, k(266)?)?]).is_none());
        assert!(interval(&[ctx.ult(&x, k(0)?)?]).is_none());
        assert!(interval(&[ctx.ugt(&x, k(u64::MAX)?)?]).is_none());
        assert!(interval(&[low.clone(), ctx.ult(&x, k(3)?)?]).is_none());
        assert!(interval(&[ctx.uge(&other, k(4)?)?, low.clone(), high.clone()]).is_none());
        assert!(interval(&[low, high, ctx.neq(&x, k(20)?)?]).is_none());
        let near_end = ctx.uge(&x, k(u64::MAX - 15)?)?;
        assert_eq!(interval(&[near_end]).unwrap().1, u64::MAX - 15..=u64::MAX);
        let y = ctx.bvs("y", 32)?;
        let near_end = ctx.ugt(y, ctx.bvv(BitVec::from((0xffff_ff00u64, 32)))?)?;
        assert_eq!(interval(&[near_end]).unwrap().1, 0xffff_ff01..=0xffff_ffff);
        Ok(())
    }

    #[test]
    fn matches_all_digit_queries() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bvs("x", 64)?;
        let k = |v: u64| ctx.bvv(BitVec::from((v, 64)));
        let bounds = [ctx.ugt(&x, k(0)?)?, ctx.ult(&x, k(8)?)?];
        let product = ctx.mul(ctx.add(ctx.mul(&x, &x)?, k(3)?)?, &x)?;
        let digit = ctx.extract(&product, 7, 4)?;
        for i in 0..16u64 {
            let query = ctx.eq_(&digit, ctx.bvv(BitVec::from((i, 4)))?)?;
            let expected = (1..8).any(|n| ((((n * n + 3) * n) >> 4) & 15) == i);
            assert_eq!(check(&bounds, &query), Some(expected));
            assert_eq!(check(&[], &query), None);
            assert_eq!(check(&[ctx.ult(&x, k(257)?)?], &query), None);
        }
        // The low nibble does not depend on any higher bits.
        let low = ctx.extract(&product, 3, 0)?;
        let query = ctx.eq_(low, ctx.bvv(BitVec::from((0u64, 4)))?)?;
        assert_eq!(check(&bounds, &query), None);
        let affine = ctx.mul(ctx.add(ctx.mul(&x, k(3)?)?, k(1)?)?, k(7)?)?;
        let query = ctx.eq_(
            ctx.extract(affine, 7, 4)?,
            ctx.bvv(BitVec::from((0u64, 4)))?,
        )?;
        assert_eq!(check(&bounds, &query), None);
        let other = ctx.bvs("y", 64)?;
        let query = ctx.eq_(&product, other)?;
        assert_eq!(check(&bounds, &query), None);
        Ok(())
    }
}
