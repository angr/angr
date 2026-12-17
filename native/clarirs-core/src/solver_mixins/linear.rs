//! Find a candidate model for small systems of affine bit-vector equalities.
//!
//! This is only a source of witnesses. In particular an even pivot can leave
//! free high bits, and sign extensions and overlapping extracts can restrict
//! which solutions are realizable. The model cache checks the full original
//! constraint set before using the assignment. A miss never proves UNSAT.

use std::collections::HashMap;
use std::sync::Arc;

use smallvec::SmallVec;

use crate::algorithms::replace::Replacements;
use crate::prelude::*;

// Bound the cubic elimination, the temporary matrix and traversal of shared
// expressions. Very large or nonlinear systems go to the normal backend.
const MAX_COLUMNS: usize = 64;
const MAX_ROWS: usize = 2 * MAX_COLUMNS;
const MAX_TERMS: usize = 4 * MAX_COLUMNS * MAX_COLUMNS;

struct Row {
    coeff: [u64; MAX_COLUMNS],
    rhs: u64,
}

/// Flatten lhs - rhs, moving constants to the right. A scalar input may be
/// a slice of a larger symbol, optionally extended to the equation width.
fn equation<'a, 'c>(
    lhs: &'a AstRef<'c>,
    rhs: &'a AstRef<'c>,
    columns: &mut Vec<&'a AstRef<'c>>,
    remaining: &mut usize,
) -> Option<Row> {
    use AstOp::*;

    let mut row = Row {
        coeff: [0; MAX_COLUMNS],
        rhs: 0,
    };
    let mut stack = vec![(rhs, u64::MAX), (lhs, 1)];
    while let Some((term, scale)) = stack.pop() {
        *remaining = remaining.checked_sub(1)?;
        if !term.annotations().is_empty() {
            return None;
        }
        match term.op() {
            BVV(n) => row.rhs = row.rhs.wrapping_sub(scale.wrapping_mul(n.to_u64()?)),
            Add(args) => {
                if args.len() > remaining.checked_sub(stack.len())? {
                    return None;
                }
                stack.extend(args.iter().map(|arg| (arg, scale)));
            }
            Sub(a, b) => {
                stack.push((a, scale));
                stack.push((b, scale.wrapping_neg()));
            }
            Neg(a) => stack.push((a, scale.wrapping_neg())),
            Mul(args) if args.len() == 2 => {
                let (arg, n) = match (args[0].op(), args[1].op()) {
                    (BVV(n), _) => (&args[1], n),
                    (_, BVV(n)) => (&args[0], n),
                    _ => return None,
                };
                stack.push((arg, scale.wrapping_mul(n.to_u64()?)));
            }
            ShL(a, b) => {
                let BVV(n) = b.op() else { return None };
                let shift = u32::try_from(n.to_u64()?).ok()?;
                stack.push((a, scale.checked_shl(shift)?));
            }
            BVS(..) | Extract(..) | SignExt(..) | ZeroExt(..) => {
                let col = match columns.iter().position(|&v| Arc::ptr_eq(v, term)) {
                    Some(i) => i,
                    None if columns.len() < MAX_COLUMNS => {
                        columns.push(term);
                        columns.len() - 1
                    }
                    _ => return None,
                };
                row.coeff[col] = row.coeff[col].wrapping_add(scale);
            }
            _ => return None,
        }
    }
    Some(row)
}

/// Multiplicative inverse modulo 2^64, also valid at any narrower width.
pub(super) fn inverse_odd(odd: u64) -> u64 {
    debug_assert!(odd % 2 == 1);
    // Newton lifting doubles the number of correct low bits each time.
    let mut inverse = 1u64;
    for _ in 0..6 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(inverse)));
    }
    inverse
}

/// Eliminate modulo 2^bits. In each remaining submatrix choose a coefficient
/// divisible by the smallest power of two. Its odd part is invertible and
/// every coefficient below it is a multiple of the resulting pivot.
fn solve(rows: &mut [Row], columns: &mut [&AstRef<'_>], bits: u32) -> Option<Vec<u64>> {
    let n = columns.len();
    if n < 2 || n > rows.len() {
        return None;
    }
    let mask = u64::MAX >> (64 - bits);
    for i in 0..n {
        let mut best = (bits, i, i);
        'search: for (j, row) in rows.iter().enumerate().skip(i) {
            for (k, coefficient) in row.coeff.iter().enumerate().take(n).skip(i) {
                let shift = coefficient.trailing_zeros();
                if shift < best.0 {
                    best = (shift, j, k);
                    if shift == 0 {
                        break 'search;
                    }
                }
            }
        }
        let (shift, j, k) = best;
        if shift == bits || rows[j].rhs.trailing_zeros() < shift {
            return None;
        }
        rows.swap(i, j);
        if i != k {
            columns.swap(i, k);
            for row in rows.iter_mut() {
                row.coeff.swap(i, k);
            }
        }

        let (top, rest) = rows.split_at_mut(i + 1);
        let pivot = &mut top[i];
        let inverse = inverse_odd(pivot.coeff[i] >> shift);
        for c in &mut pivot.coeff[i..n] {
            *c = c.wrapping_mul(inverse);
        }
        pivot.rhs = pivot.rhs.wrapping_mul(inverse);
        for row in rest {
            let scale = row.coeff[i] >> shift;
            for j in i..n {
                row.coeff[j] = row.coeff[j].wrapping_sub(scale.wrapping_mul(pivot.coeff[j]));
            }
            row.rhs = row.rhs.wrapping_sub(scale.wrapping_mul(pivot.rhs));
        }
    }
    let mut values = vec![0; n];
    for i in (0..n).rev() {
        let row = &rows[i];
        let mut rhs = row.rhs;
        for (c, &v) in row.coeff[i + 1..n].iter().zip(&values[i + 1..]) {
            rhs = rhs.wrapping_sub(c.wrapping_mul(v));
        }
        values[i] = (rhs & mask) >> row.coeff[i].trailing_zeros();
    }
    Some(values)
}

#[expect(clippy::mutable_key_type)]
pub(super) fn candidate<'c>(
    ctx: &'c Context<'c>,
    constraints: &[AstRef<'c>],
) -> Option<Replacements<'c>> {
    use AstOp::*;

    if !(2..=4 * MAX_ROWS).contains(&constraints.len()) {
        return None;
    }
    // Skip simple literal comparisons and isolated arithmetic guards.
    let arithmetic = |x: &AstRef<'_>| matches!(x.op(), Add(_) | Sub(..) | Mul(_) | ShL(..));
    let mut widths = constraints.iter().filter_map(|c| match c.op() {
        Eq(a, b) if arithmetic(a) || arithmetic(b) => Some(a.size()),
        _ => None,
    });
    let bits = widths.next()?;
    if !(1..=64).contains(&bits) || widths.next()? != bits {
        return None;
    }
    let mut columns = Vec::new();
    let mut rows = Vec::new();
    let mut remaining = MAX_TERMS;
    for c in constraints {
        if !c.annotations().is_empty() {
            return None;
        }
        if let Eq(a, b) = c.op() {
            if !a.ast_type().is_bitvec() || a.size() != bits || rows.len() >= MAX_ROWS {
                return None;
            }
            rows.push(equation(a, b, &mut columns, &mut remaining)?);
        }
    }
    let values = solve(&mut rows, &mut columns, bits)?;
    let mut inputs: HashMap<_, SmallVec<[u64; 1]>> = HashMap::new();
    let mut budget = MAX_TERMS / 64;
    for (term, value) in columns.into_iter().zip(values) {
        let field = match term.op() {
            SignExt(a, _) | ZeroExt(a, _) => a,
            _ => term,
        };
        let (input, offset) = match field.op() {
            Extract(x, _, low) => (x, *low),
            BVS(..) => (field, 0),
            _ => return None,
        };
        if !matches!(input.op(), BVS(..))
            || !input.annotations().is_empty()
            || !field.annotations().is_empty()
            || offset.checked_add(field.size())? > input.size()
        {
            return None;
        }
        let words = inputs.entry(input).or_default();
        if words.is_empty() {
            let len = input.size().div_ceil(64) as usize;
            budget = budget.checked_sub(len)?;
            words.resize(len, 0);
        }
        for i in 0..field.size() {
            let bit = offset + i;
            words[(bit / 64) as usize] |= ((value >> i) & 1) << (bit % 64);
        }
    }
    let mut assignments = Replacements::new();
    for (input, words) in inputs {
        assignments.insert(
            input.clone(),
            ctx.bvv(BitVec::new(words, input.size()).ok()?).ok()?,
        );
    }
    Some(assignments)
}
