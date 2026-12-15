//! Exact bounds for one unconstrained bitvector or one of its slices.
//!
//! Split the bit patterns at the sign bit. Each half is ordered the same
//! way by signed and unsigned comparisons, even when the two are mixed.

use std::{collections::HashSet, ops::Range};

use crate::prelude::*;

pub(super) enum Extremum {
    MinUnsigned,
    MaxUnsigned,
    MinSigned,
    MaxSigned,
}

struct Bounds {
    nonnegative: Range<i128>,
    negative: Range<i128>,
}

impl Bounds {
    fn solve<'a, 'c>(
        mut subject: Option<&'a AstRef<'c>>,
        assertions: &'a [AstRef<'c>],
        extra: &'a [AstRef<'c>],
    ) -> Option<Self> {
        use AstOp::*;

        // Half-open bounds in a type wide enough for 2^64 and -2^63.
        let mut unsigned = 0i128..(1i128 << 64);
        let mut signed = -(1i128 << 63)..(1i128 << 63);
        let mut excluded = HashSet::new();
        // Reject an unsupported temporary predicate before walking the
        // persistent assertions. A flat conjunction is just a list of tests.
        let terms = extra.iter().chain(assertions).flat_map(|c| match c.op() {
            And(terms) if c.annotations().is_empty() => terms.as_slice(),
            _ => std::slice::from_ref(c),
        });
        for c in terms {
            if !c.annotations().is_empty() {
                return None;
            }
            let (a, b) = match c.op() {
                Eq(a, b)
                | Neq(a, b)
                | ULT(a, b)
                | ULE(a, b)
                | UGT(a, b)
                | UGE(a, b)
                | SLT(a, b)
                | SLE(a, b)
                | SGT(a, b)
                | SGE(a, b) => (a, b),
                _ => return None,
            };
            let (x, value, reversed) = match (a.op(), b.op()) {
                (_, BVV(value)) => (a, value, false),
                (BVV(value), _) => (b, value, true),
                _ => return None,
            };
            if !a.annotations().is_empty()
                || !b.annotations().is_empty()
                || *subject.get_or_insert(x) != x
                || x.size() != value.len()
                || !(1..=64).contains(&x.size())
            {
                return None;
            }
            let mut n = i128::from(value.to_u64()?);
            let range = if matches!(c.op(), SLT(..) | SLE(..) | SGT(..) | SGE(..)) {
                let modulus = 1i128 << x.size();
                if n >= modulus / 2 {
                    n -= modulus;
                }
                &mut signed
            } else {
                &mut unsigned
            };
            match (c.op(), reversed) {
                (Eq(..), _) => {
                    range.start = range.start.max(n);
                    range.end = range.end.min(n + 1);
                }
                (Neq(..), _) => {
                    excluded.insert(n);
                }
                (ULT(..) | SLT(..), false) | (UGT(..) | SGT(..), true) => {
                    range.end = range.end.min(n)
                }
                (ULE(..) | SLE(..), false) | (UGE(..) | SGE(..), true) => {
                    range.end = range.end.min(n + 1)
                }
                (UGT(..) | SGT(..), false) | (ULT(..) | SLT(..), true) => {
                    range.start = range.start.max(n + 1)
                }
                (UGE(..) | SGE(..), false) | (ULE(..) | SLE(..), true) => {
                    range.start = range.start.max(n)
                }
                _ => unreachable!(),
            }
        }
        let x = subject?;
        if !x.annotations().is_empty() || !(1..=64).contains(&x.size()) {
            return None;
        }
        // Every bit pattern of a slice of a bare symbol is realizable.
        // Arithmetic expressions need not cover their whole output width.
        let unrestricted = match x.op() {
            BVS(..) => true,
            Extract(base, high, low) => {
                matches!(base.op(), BVS(..))
                    && base.annotations().is_empty()
                    && high >= low
                    && *high < base.size()
            }
            _ => false,
        };
        if !unrestricted {
            return None;
        }
        let modulus = 1i128 << x.size();
        let sign = modulus / 2;
        unsigned.end = unsigned.end.min(modulus);
        signed.start = signed.start.max(-sign);
        signed.end = signed.end.min(sign);

        // The negative half is represented by its unsigned bit patterns.
        // Only excluded endpoints can change feasibility or the extrema.
        let intersect = |offset| {
            let mut span =
                unsigned.start.max(signed.start + offset)..unsigned.end.min(signed.end + offset);
            while !span.is_empty() && excluded.contains(&span.start) {
                span.start += 1;
            }
            while !span.is_empty() && excluded.contains(&(span.end - 1)) {
                span.end -= 1;
            }
            span
        };
        Some(Self {
            nonnegative: intersect(0),
            negative: intersect(modulus),
        })
    }

    fn extreme(&self, which: Extremum) -> Option<u64> {
        use Extremum::*;
        // Negative values sort first in signed order, last in unsigned order.
        let order = match which {
            MinUnsigned | MaxSigned => [&self.nonnegative, &self.negative],
            MinSigned | MaxUnsigned => [&self.negative, &self.nonnegative],
        };
        let first = order.into_iter().find(|r| !r.is_empty())?;
        let n = match which {
            MinUnsigned | MinSigned => first.start,
            MaxUnsigned | MaxSigned => first.end - 1,
        };
        Some(n as u64)
    }
}

pub(super) fn feasible<'c>(solver: &impl Solver<'c>, extra: &[AstRef<'c>]) -> Option<bool> {
    let bounds = Bounds::solve(None, solver.plain_constraints()?, extra)?;
    Some(!bounds.nonnegative.is_empty() || !bounds.negative.is_empty())
}

pub(super) fn extreme<'c>(
    solver: &impl Solver<'c>,
    expr: &AstRef<'c>,
    which: Extremum,
) -> Option<Result<AstRef<'c>, ClarirsError>> {
    let bounds = Bounds::solve(Some(expr), solver.plain_constraints()?, &[])?;
    Some(match bounds.extreme(which) {
        Some(value) => solver.context().bvv(BitVec::from((value, expr.size()))),
        None => Err(ClarirsError::Unsat),
    })
}
