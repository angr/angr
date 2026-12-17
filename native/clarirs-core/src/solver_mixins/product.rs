//! Generate witnesses when comparisons constrain the bytes of an invertible
//! product. It can be much cheaper to enumerate those bytes and multiply by
//! the inverse than to bit-blast all the arithmetic on the original symbol.

use std::collections::HashSet;
use std::sync::Arc;

use super::linear::inverse_odd;
use crate::prelude::*;

const MAX_VALUES: usize = 4096;
const MAX_EDGES: usize = 1024;

/// Map an aligned field through extracts and byte reversals to the underlying
/// word. The offset is in bits, measured from its least significant end.
fn field<'a, 'c>(mut term: &'a AstRef<'c>) -> Option<(&'a AstRef<'c>, u32, bool)> {
    let width = term.size();
    if width == 0 || !width.is_multiple_of(8) {
        return None;
    }
    let mut offset = 0u32;
    let mut reversed = false;
    loop {
        if term.size() > 64 || !term.annotations().is_empty() {
            return None;
        }
        match term.op() {
            AstOp::Extract(x, _, low) if low.is_multiple_of(8) => {
                offset = offset.checked_add(*low)?;
                term = x;
            }
            AstOp::ByteReverse(x) => {
                offset = x.size().checked_sub(width)?.checked_sub(offset)?;
                reversed = !reversed;
                term = x;
            }
            _ => return Some((term, offset, reversed)),
        }
    }
}

/// Find a literal equality fixing at least part of a single-word product.
fn fixed<'a, 'c>(c: &'a AstRef<'c>) -> Option<(&'a AstRef<'c>, u32, BitVec)> {
    use AstOp::*;
    let Eq(a, b) = c.op() else { return None };
    let (x, value) = match (a.op(), b.op()) {
        (BVV(n), _) => (b, n),
        (_, BVV(n)) => (a, n),
        _ => return None,
    };
    let (word, offset, reversed) = field(x)?;
    if !matches!(word.op(), Mul(_)) || !word.size().is_multiple_of(8) || value.len() != x.size() {
        return None;
    }
    let bytes = if reversed {
        value.reverse_bytes().ok()?
    } else {
        value.clone()
    };
    Some((word, offset, bytes))
}

/// Identify a byte tested by a comparison, possibly inside a range or a
/// disjunction of ranges. Substitution below checks the *whole* predicate.
fn tested_byte<'a, 'c>(mut c: &'a AstRef<'c>) -> Option<&'a AstRef<'c>> {
    use AstOp::*;
    loop {
        match c.op() {
            And(args) | Or(args) => c = args.first()?,
            Eq(a, b) | Neq(a, b) | UGE(a, b) | ULE(a, b) | ULT(a, b) | UGT(a, b) => {
                let x = if a.symbolic() { a } else { b };
                return (x.size() == 8).then_some(x);
            }
            _ => return None,
        }
    }
}

pub(super) struct Candidates<'a, 'c> {
    pub input: &'a AstRef<'c>,
    pub values: Vec<u64>,
    /// Check the other arithmetic before rechecking every projected byte.
    pub filters: Vec<&'a AstRef<'c>>,
}

pub(super) fn candidates<'a, 'c>(constraints: &'a [AstRef<'c>]) -> Option<Candidates<'a, 'c>> {
    use AstOp::*;
    if !(2..=128).contains(&constraints.len()) {
        return None;
    }
    let (word, offset, value) = constraints.iter().find_map(fixed)?;
    let Mul(args) = word.op() else { return None };
    let [a, b] = args.as_slice() else { return None };
    let (input, factor) = match (a.op(), b.op()) {
        (BVS(..), BVV(n)) => (a, n.to_u64()?),
        (BVV(n), BVS(..)) => (b, n.to_u64()?),
        _ => return None,
    };
    if factor % 2 == 0 || !input.annotations().is_empty() {
        return None;
    }
    let inverse = inverse_odd(factor);
    let mut domains = vec![Vec::new(); (word.size() / 8) as usize];
    for (i, byte) in value
        .to_u64()?
        .to_le_bytes()
        .into_iter()
        .take((value.len() / 8) as usize)
        .enumerate()
    {
        domains.get_mut(offset as usize / 8 + i)?.push(byte);
    }

    // Only target single-input bitvector problems with more arithmetic
    // outside the product. Bound the work for each substitution.
    let mut other_product = false;
    let mut budget = MAX_EDGES;
    let mut seen = HashSet::new();
    let mut pending = constraints.to_vec();
    while let Some(node) = pending.pop() {
        if !seen.insert(Arc::as_ptr(&node)) {
            continue;
        }
        if !node.annotations().is_empty()
            || !matches!(node.ast_type(), AstType::Bool | AstType::BitVec(1..=128))
            || (matches!(node.op(), BVS(..) | BoolS(..)) && !Arc::ptr_eq(&node, input))
        {
            return None;
        }
        other_product |= matches!(node.op(), Mul(_)) && !Arc::ptr_eq(&node, word);
        let children = node.child_iter();
        budget = budget.checked_sub(children.len())?;
        pending.extend(children);
    }
    if !other_product {
        return None;
    }

    let mut filters = Vec::new();
    for c in constraints {
        if let Some(byte) = tested_byte(c)
            && let Some((base, offset, _)) = field(byte)
            && Arc::ptr_eq(base, word)
        {
            let domain = domains.get_mut((offset / 8) as usize)?;
            if domain.is_empty() {
                for i in 0..=u8::MAX {
                    let k = input.context().bvv(BitVec::from((u64::from(i), 8))).ok()?;
                    if !c.replace(byte, &k).ok()?.simplify().ok()?.is_false() {
                        domain.push(i);
                    }
                }
                if domain.is_empty() {
                    return None;
                }
            }
        } else if fixed(c).is_none() {
            filters.push(c);
        }
    }
    if filters.is_empty() {
        return None;
    }
    let mut values = vec![0u64];
    for domain in domains.iter_mut().rev() {
        if domain.is_empty() {
            domain.extend(0..=u8::MAX);
        }
        if values.len() * domain.len() > MAX_VALUES {
            return None;
        }
        values = values
            .into_iter()
            .flat_map(|hi| domain.iter().map(move |lo| (hi << 8) | u64::from(*lo)))
            .collect();
    }
    for v in &mut values {
        *v = v.wrapping_mul(inverse);
    }
    Some(Candidates {
        input,
        values,
        filters,
    })
}
