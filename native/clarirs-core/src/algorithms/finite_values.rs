//! Exact images of small bitvector expressions with no assumptions.
//!
//! Symbolic memory reads enumerate a table's addresses, assert that the
//! address is one of them, then build a chain of conditional values. Reuse
//! the same domain calculation for all three operations.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::prelude::*;

// The default symbolic read strategy tries up to 1024 addresses. Bound
// both the number of values and the number of operations applied to them.
const INDEX_BITS: u32 = 10;
const MAX_OPS: usize = 16;
const MAX_CASES: usize = 1 << INDEX_BITS;

/// All distinct values, in unsigned order, or None if we cannot prove
/// the exact set. Callers must account for path constraints separately.
pub fn unconstrained_values(expr: &AstRef<'_>) -> Option<Vec<BitVec>> {
    let mut values = image(expr, MAX_OPS, MAX_CASES)?;
    values.sort_unstable();
    values.dedup();
    Some(values)
}

fn literal<'a>(expr: &'a AstRef<'_>) -> Option<&'a BitVec> {
    match expr.op() {
        AstOp::BVV(v) if expr.annotations().is_empty() => Some(v),
        _ => None,
    }
}

fn comparison<'a, 'c>(test: &'a AstRef<'c>) -> Option<(&'a AstRef<'c>, &'a BitVec)> {
    if let AstOp::Eq(a, b) = test.op()
        && test.annotations().is_empty()
        && let Some(v) = literal(b)
        && a.ast_type() == b.ast_type()
    {
        return Some((a, v));
    }
    None
}

/// Prove a disjunction of equalities covers every possible selector.
/// This needs to hold independently of any current path constraints.
pub(crate) fn exhaustive(tests: &[AstRef<'_>]) -> Option<bool> {
    if !(2..=MAX_CASES).contains(&tests.len()) {
        return None;
    }
    let (selector, _) = comparison(tests.first()?)?;
    // Most small disjunctions on an unrestricted field cannot cover it.
    if selector.size() > tests.len().ilog2() && Input::from_expr(selector).is_some() {
        return None;
    }
    let mut keys = HashSet::with_capacity(tests.len());
    for test in tests {
        let (other, k) = comparison(test)?;
        if !Arc::ptr_eq(other, selector) {
            return None;
        }
        keys.insert(k);
    }
    // Keep the cost proportional to the disjunction. In particular a
    // handful of tests on a transformed byte should never scan 256 inputs.
    // We may miss a proof for a many-to-one mapping, which is safe.
    let values = image(selector, MAX_OPS, keys.len())?;
    Some(values.iter().all(|v| keys.contains(v)))
}

/// A free symbol or a slice of one. Track the bits read so that disjoint
/// fields of a packed word can be treated as independent variables.
struct Input {
    symbol: InternedString,
    low: u32,
    high: u32,
}

impl Input {
    fn from_expr(expr: &AstRef<'_>) -> Option<Self> {
        use AstOp::*;
        if !expr.annotations().is_empty() {
            return None;
        }
        let (mut x, mut high, mut low) = match expr.op() {
            Extract(x, high, low) if high >= low && *high < x.size() => (x, *high, *low),
            BVS(_, bits) if *bits > 0 => (expr, bits - 1, 0),
            _ => return None,
        };
        // A field extracted after a constant shift can still be a free
        // slice, provided none of its bits came from zero fill.
        if let LShR(inner, k) = x.op()
            && x.annotations().is_empty()
        {
            let shift = literal(k)?.to_shift_amount();
            high = high.checked_add(shift)?;
            low = low.checked_add(shift)?;
            x = inner;
        }
        if let ZeroExt(inner, _) = x.op()
            && x.annotations().is_empty()
        {
            x = inner;
        }
        let BVS(name, width) = x.op() else {
            return None;
        };
        (high < *width && x.annotations().is_empty()).then(|| Self {
            symbol: name.clone(),
            low,
            high,
        })
    }

    /// XOR with a free field is a bijection for every fixed assignment
    /// of the other bits. Check the other terms for reads of this field,
    /// including indirect reads through a previous lookup.
    fn independent_of(&self, mut pending: Vec<AstRef<'_>>) -> bool {
        use AstOp::*;
        let mut seen = HashSet::new();
        // Count edges, including repeated references. Shared subgraphs are
        // traversed once, and the original expression keeps all nodes alive.
        let mut budget = MAX_OPS * MAX_CASES;
        while let Some(node) = pending.pop() {
            if !seen.insert(Arc::as_ptr(&node)) {
                continue;
            }
            if !node.annotations().is_empty() {
                return false;
            }
            if let Some(other) = Self::from_expr(&node) {
                if self.symbol == other.symbol && self.low <= other.high && other.low <= self.high {
                    return false;
                }
                continue;
            }
            // Restrict the proof to total, ordinary bitvector operations.
            match node.op() {
                BVV(_) | BoolV(_) => continue,
                Eq(..) | ITE(..) | ZeroExt(..) | SignExt(..) | Extract(..) | ShL(..) | LShR(..)
                | Add(_) | Xor(_) | Mul(_) | And(_) | Or(_) | Not(_) | Concat(_) => (),
                _ => return false,
            }
            let children = node.child_iter();
            if children.len() > budget {
                return false;
            }
            budget -= children.len();
            pending.extend(children);
        }
        true
    }
}

fn full_domain(expr: &AstRef<'_>, limit: usize) -> Option<Vec<BitVec>> {
    let width = expr.size();
    if width > INDEX_BITS || 1 << width > limit {
        return None;
    }
    if Input::from_expr(expr).is_none() {
        let AstOp::Xor(args) = expr.op() else {
            return None;
        };
        if args.len() > MAX_CASES {
            return None;
        }
        let (index, bits) = args
            .iter()
            .enumerate()
            .find_map(|(i, arg)| Input::from_expr(arg).map(|bits| (i, bits)))?;
        let mut others = args.clone();
        others.swap_remove(index);
        if !bits.independent_of(others) {
            return None;
        }
    }
    Some(
        (0..1u64 << width)
            .map(|v| BitVec::from((v, width)))
            .collect(),
    )
}

// Each transformation has only one symbolic operand, except for an XOR
// already proven surjective by full_domain. Do not combine independent
// lists of possible values for potentially correlated operands.
fn image(expr: &AstRef<'_>, remaining: usize, limit: usize) -> Option<Vec<BitVec>> {
    use AstOp::*;
    if remaining == 0
        || !matches!(expr.ast_type(), AstType::BitVec(1..=64))
        || !expr.annotations().is_empty()
        || expr.has_blocking_annotations
    {
        return None;
    }
    if let Some(values) = full_domain(expr, limit) {
        return Some(values);
    }
    let recurse = |inner| image(inner, remaining - 1, limit);
    match expr.op() {
        ITE(..) => table(expr, remaining - 1, limit),
        ZeroExt(x, bits) => recurse(x)?
            .iter()
            .map(|v| v.zero_extend(*bits).ok())
            .collect(),
        SignExt(x, bits) => recurse(x)?
            .iter()
            .map(|v| v.sign_extend(*bits).ok())
            .collect(),
        Extract(x, hi, lo) => recurse(x)?
            .iter()
            .map(|v| v.extract(*lo, *hi).ok())
            .collect(),
        Not(x) => recurse(x)?.into_iter().map(|v| (!v).ok()).collect(),
        ShL(x, k) => {
            let shift = literal(k)?.to_shift_amount();
            recurse(x)?.into_iter().map(|v| (v << shift).ok()).collect()
        }
        LShR(x, k) => {
            let shift = literal(k)?.to_shift_amount();
            recurse(x)?.into_iter().map(|v| (v >> shift).ok()).collect()
        }
        Add(args) | Xor(args) | Mul(args) | And(args) | Or(args) => {
            let [a, b] = args.as_slice() else { return None };
            let (x, k) = if let Some(k) = literal(a) {
                (b, k)
            } else {
                (a, literal(b)?)
            };
            recurse(x)?
                .into_iter()
                .map(|v| {
                    match expr.op() {
                        Add(_) => v + k.clone(),
                        Xor(_) => v ^ k.clone(),
                        Mul(_) => v * k.clone(),
                        And(_) => v & k.clone(),
                        Or(_) => v | k.clone(),
                        _ => unreachable!(),
                    }
                    .ok()
                })
                .collect()
        }
        _ => None,
    }
}

/// If(selector == key, value, ...), with constant values and default.
/// Earlier cases take precedence. Unreachable entries (including the
/// symbolic-read sentinel) contribute no values.
fn table(expr: &AstRef<'_>, remaining: usize, limit: usize) -> Option<Vec<BitVec>> {
    let mut cases = HashMap::new();
    let mut selector = None;
    let mut tail = expr;
    let mut budget = limit;
    while let AstOp::ITE(test, value, rest) = tail.op() {
        budget = budget.checked_sub(1)?;
        let (x, key) = comparison(test)?;
        if !tail.annotations().is_empty() || !Arc::ptr_eq(*selector.get_or_insert(x), x) {
            return None;
        }
        cases.entry(key).or_insert(literal(value)?);
        tail = rest;
    }
    let default = literal(tail)?;
    Some(
        image(selector?, remaining, limit)?
            .iter()
            .map(|v| (*cases.get(v).unwrap_or(&default)).clone())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scaled_index_and_table() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let word = ctx.bvs("word", 128)?;
        let key = ctx.zero_ext(ctx.extract(&word, 64, 62)?, 61)?;
        let offset = ctx.shl(&key, ctx.bvv(BitVec::from((2, 64)))?)?;
        let addr = ctx.add(&offset, ctx.bvv(BitVec::from((u64::MAX - 3, 64)))?)?;
        let mut entries = Vec::new();
        let mut value = ctx.bvv(BitVec::from((99, 8)))?;
        for i in 0..8u64 {
            let constant = ctx.bvv(BitVec::from(((i * 4).wrapping_sub(4), 64)))?;
            let test = ctx.eq_(&addr, constant)?;
            value = ctx.ite(&test, ctx.bvv(BitVec::from((i % 3, 8)))?, value)?;
            entries.push(test);
        }
        assert_eq!(exhaustive(&entries), Some(true));
        assert_ne!(exhaustive(&entries[1..]), Some(true));
        let mut missing = entries.clone();
        missing[0] = ctx.eq_(&addr, ctx.bvv(BitVec::from((44, 64)))?)?;
        assert_eq!(exhaustive(&missing), Some(false));
        // A duplicate output is returned once, and the default is unreachable.
        assert_eq!(
            unconstrained_values(&value).unwrap(),
            (0..3).map(|i| BitVec::from((i, 8))).collect::<Vec<_>>()
        );
        Ok(())
    }

    #[test]
    fn xor_requires_independent_bits() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let word = ctx.bvs("word", 32)?;
        let byte = ctx.extract(&word, 7, 0)?;
        let shifted = ctx.lshr(&word, ctx.bvv(BitVec::from((8, 32)))?)?;
        let high = ctx.extract(shifted, 7, 0)?;
        let overlap = ctx.extract(&word, 14, 7)?;
        let condition = ctx.eq_(&overlap, ctx.bvv(BitVec::from((0, 8)))?)?;
        let indirect = ctx.ite(condition, &high, ctx.bvv(BitVec::from((1, 8)))?)?;
        assert_eq!(
            unconstrained_values(&ctx.xor2(&byte, &high)?)
                .unwrap()
                .len(),
            256
        );
        assert!(unconstrained_values(&ctx.xor2(&byte, overlap)?).is_none());
        assert!(unconstrained_values(&ctx.xor2(&byte, indirect)?).is_none());
        assert!(unconstrained_values(&ctx.add(&byte, &high)?).is_none());
        Ok(())
    }

    #[test]
    fn bounded_work() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let index = ctx.bvs("index", INDEX_BITS)?;
        assert_eq!(unconstrained_values(&index).unwrap().len(), MAX_CASES);
        assert!(unconstrained_values(&ctx.bvs("wide", INDEX_BITS + 1)?).is_none());
        let shifted = ctx.shl(&index, ctx.bvv(BitVec::from((2, INDEX_BITS)))?)?;
        let eq = |i| ctx.eq_(&shifted, ctx.bvv(BitVec::from((i, INDEX_BITS)))?);
        assert_eq!(exhaustive(&[eq(0)?, eq(4)?, eq(8)?]), None);
        assert_eq!(unconstrained_values(&shifted).unwrap().len(), MAX_CASES / 4);
        let mut expr = index;
        for _ in 0..MAX_OPS {
            expr = ctx.not(expr)?;
        }
        assert!(unconstrained_values(&expr).is_none());
        Ok(())
    }
}
