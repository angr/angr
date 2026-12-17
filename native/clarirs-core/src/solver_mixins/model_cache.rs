use std::{collections::HashSet, sync::Arc};

use super::scalar_bounds::{self, Extremum};
use super::{linear, product};
use crate::algorithms::collect_vars::collect_vars;
use crate::algorithms::replace::Replacements;
use crate::prelude::*;

/// Upper bound on the number of distinct models retained. Bounds the work each
/// query may do scanning the cache; once reached, no new models are stored
/// (existing ones are still used).
const MAX_CACHED_MODELS: usize = 64;

/// A cached satisfying assignment: a map from each variable's hash to a
/// concrete value, plus bookkeeping to keep reuse cheap. This mirrors
/// claripy's `ModelCache`.
#[derive(Debug)]
struct Model<'c> {
    /// Variable -> concrete value.
    assignments: Replacements<'c>,
    /// Order-independent signature of `assignments`, used to deduplicate
    /// models without comparing the whole map.
    signature: u64,
}

impl<'c> Model<'c> {
    fn new(assignments: Replacements<'c>) -> Self {
        let signature = assignments
            .iter()
            .map(|(k, v)| k.hash().wrapping_mul(31).wrapping_add(v.hash()))
            .fold(0u64, u64::wrapping_add);
        Self {
            assignments,
            signature,
        }
    }

    /// Guess one input satisfying byte equalities and disequalities. This
    /// covers both extracted bytes of a packet and separate byte symbols.
    /// Later guesses can overwrite earlier ones, so verify the entire model
    /// and leave any conflicts to the solver.
    #[expect(clippy::mutable_key_type)]
    fn from_bytes(
        ctx: &'c Context<'c>,
        constraints: &[AstRef<'c>],
        exprs: &[AstRef<'c>],
    ) -> Option<Self> {
        use AstOp::*;
        use smallvec::SmallVec;
        use std::collections::HashMap;

        if constraints.len() < 2 {
            return None;
        }
        // Bound the allocation even for sparse slices of a huge variable.
        let mut remaining_words = constraints.len();
        let mut inputs: HashMap<_, SmallVec<[u64; 1]>> = HashMap::new();
        for c in constraints {
            let (var, low, byte) = Self::byte_candidate(c)?;
            let words = inputs.entry(var).or_default();
            if words.is_empty() {
                let n = var.size().div_ceil(64) as usize;
                remaining_words = remaining_words.checked_sub(n)?;
                words.resize(n, 0);
            }
            // A byte-aligned slice fits in a single little-endian word.
            let word = &mut words[low as usize / 64];
            let shift = low % 64;
            *word = (*word & !(0xff << shift)) | (u64::from(byte) << shift);
        }

        let mut assignments = Replacements::new();
        for (input, words) in inputs {
            let value = ctx.bvv(BitVec::new(words, input.size()).ok()?).ok()?;
            assignments.insert(input.clone(), value);
        }
        // The requested packet can include unconstrained bytes, such as
        // the last byte of a full read. Complete those with zero.
        for expr in exprs {
            let bytes = match expr.op() {
                Concat(args) => args.as_slice(),
                _ => std::slice::from_ref(expr),
            };
            for byte in bytes {
                if matches!(byte.op(), BVS(_, 8))
                    && byte.annotations().is_empty()
                    && assignments.get(byte).is_none()
                {
                    assignments.insert(byte.clone(), ctx.bvv(BitVec::zeros(8)).ok()?);
                }
            }
        }
        let model = Self::new(assignments);
        model.satisfies(constraints).ok()?.then_some(model)
    }

    /// Return the variable, bit offset and a byte satisfying this comparison.
    fn byte_candidate<'a>(c: &'a AstRef<'c>) -> Option<(&'a AstRef<'c>, u32, u8)> {
        use AstOp::*;
        let (a, b, equal) = match c.op() {
            Eq(a, b) => (a, b, true),
            Neq(a, b) => (a, b, false),
            _ => return None,
        };
        let (byte, value) = match (a.op(), b.op()) {
            (_, BVV(value)) => (a, value),
            (BVV(value), _) => (b, value),
            _ => return None,
        };
        let (var, low) = match byte.op() {
            BVS(_, 8) => (byte, 0),
            Extract(var, high, low)
                if matches!(var.op(), BVS(..))
                    && high.checked_sub(*low) == Some(7)
                    && *high < var.size()
                    && low.is_multiple_of(8) =>
            {
                (var, *low)
            }
            _ => return None,
        };
        if value.len() != 8 || [c, a, b, var].iter().any(|v| !v.annotations().is_empty()) {
            return None;
        }
        let value = value.to_u64()? as u8;
        Some((var, low, if equal { value } else { !value }))
    }

    /// Evaluate `expr` under this assignment. The result is concrete when the
    /// assignment covers every variable in `expr`; otherwise it stays
    /// (partially) symbolic and callers must treat it as a cache miss.
    ///
    /// Annotations are not respected: a model is a concrete assignment, so an
    /// annotation meant to keep an expression from being rewritten (such as a
    /// preconstraint's `SimplificationAvoidanceAnnotation`) must not keep it
    /// from being evaluated.
    fn eval(&self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        expr.replace_many(&self.assignments)?
            .simplify_ext(false, false)
    }

    /// A ground term can still need the backend to produce a value, for
    /// example a division whose denominator was assigned zero.
    fn eval_value(&self, expr: &AstRef<'c>) -> Option<AstRef<'c>> {
        let value = self.eval(expr).ok()?;
        match value.op() {
            AstOp::BVV(_) | AstOp::BoolV(_) | AstOp::FPV(_) | AstOp::StringV(_) => Some(value),
            _ => None,
        }
    }

    /// A constraint the assignment cannot decide counts as a cache miss.
    fn satisfies(&self, constraints: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        for c in constraints {
            if !self.eval(c)?.is_true() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn from_arithmetic(ctx: &'c Context<'c>, constraints: &[AstRef<'c>]) -> Option<Self> {
        if let Some(assignments) = linear::candidate(ctx, constraints) {
            let model = Self::new(assignments);
            return model.satisfies(constraints).ok()?.then_some(model);
        }
        let candidates = product::candidates(constraints)?;
        let input = candidates.input;
        // An unselective set of filters should not cause thousands of
        // evaluations of the entire path. Limit both kinds of work.
        let mut filter_checks = 8192usize;
        let mut full_checks = 32usize;
        'search: for word in candidates.values {
            let k = ctx.bvv(BitVec::from((word, input.size()))).ok()?;
            let model = Self::new([(input.clone(), k)].into_iter().collect());
            for c in &candidates.filters {
                filter_checks = filter_checks.checked_sub(1)?;
                if !model.eval(c).ok()?.is_true() {
                    continue 'search;
                }
            }
            full_checks = full_checks.checked_sub(1)?;
            if model.satisfies(constraints).ok()? {
                return Some(model);
            }
        }
        None
    }
}

/// A mixin that caches satisfiability results and satisfying models, reusing
/// them to answer queries without re-invoking the underlying solver.
///
/// This is what distinguishes claripy's `Solver` from `SolverCacheless`: the
/// former layers `SatCacheMixin` + `ModelCacheMixin` over the backend, the
/// latter does not. The two caches mirror those mixins:
/// - `sat`: the satisfiability of the current constraint set (claripy's
///   `SatCacheMixin`).
/// - `models`: known satisfying assignments, populated by evaluation and
///   reused to answer `eval`/`satisfiable` without the backend (claripy's
///   `ModelCacheMixin`).
///
/// The cache only ever *avoids* work — it can never change an answer:
/// - A model is only trusted after it has been verified to satisfy the current
///   constraints, so a backend returning an inconsistent assignment simply
///   yields a cache miss.
/// - When the cache cannot fully answer a query, the underlying solver is
///   consulted and remains authoritative.
#[derive(Clone, Debug)]
pub struct ModelCacheMixin<'c, S: Solver<'c>> {
    inner: S,
    /// Cached satisfiability of the current constraints, when known. `None`
    /// means "unknown, ask the solver". Adding a constraint can only turn a
    /// satisfiable set unsatisfiable, never the reverse, so an unsatisfiable
    /// result survives `add` while a satisfiable one is invalidated.
    sat: Option<bool>,
    /// Known satisfying assignments for the current constraints.
    models: Vec<Arc<Model<'c>>>,
    /// All cached models have been checked against the same constraint prefix.
    /// Only additions since the last query need to be checked on the next one.
    pending: Vec<AstRef<'c>>,
}

impl<'c, S: Solver<'c>> ModelCacheMixin<'c, S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            sat: None,
            models: Vec::new(),
            pending: Vec::new(),
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        // The caller can change the constraint set without going through add.
        self.sat = None;
        self.clear_models();
        &mut self.inner
    }

    fn clear_models(&mut self) {
        self.models.clear();
        self.pending.clear();
    }

    fn valid_models(&mut self) -> &[Arc<Model<'c>>] {
        if !self.pending.is_empty() {
            self.models
                .retain(|model| matches!(model.satisfies(&self.pending), Ok(true)));
            self.pending.clear();
        }
        &self.models
    }

    fn try_direct_model(&mut self, exprs: &[AstRef<'c>]) {
        if self.sat.is_none()
            && self.valid_models().is_empty()
            && let Some(constraints) = self.inner.plain_constraints()
            && let Some(model) = Model::from_bytes(self.context(), constraints, exprs)
                .or_else(|| Model::from_arithmetic(self.context(), constraints))
        {
            self.sat = Some(true);
            self.models.push(Arc::new(model));
        }
    }

    /// Extract a model from the inner solver for the current constraints and
    /// cache it for future reuse. Best-effort: any failure (including an
    /// unverifiable assignment) is silently ignored, since the cache is only
    /// an optimization.
    fn cache_model(&mut self) {
        if self.models.len() >= MAX_CACHED_MODELS {
            return;
        }
        let _ = self.try_cache_model();
    }

    fn try_cache_model(&mut self) -> Result<(), ClarirsError> {
        let constraints = self.inner.constraints()?;

        // Collect every distinct variable leaf across all constraints.
        let mut leaves: Vec<AstRef<'c>> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        for c in &constraints {
            for v in collect_vars(c)? {
                if seen.insert(v.hash()) {
                    leaves.push(v);
                }
            }
        }

        // A single batch_eval yields a consistent assignment for all leaves.
        let values = match self.inner.batch_eval(&leaves) {
            Ok(values) => values,
            Err(ClarirsError::Unsat) => {
                self.sat = Some(false);
                return Ok(());
            }
            // Don't let caching surface backend errors; treat as a miss.
            Err(_) => return Ok(()),
        };

        let assignments: Replacements<'c> = leaves.iter().cloned().zip(values).collect();
        let model = Model::new(assignments);

        // Only trust the model if it actually satisfies the constraints. This
        // guards against backends that don't return a consistent model.
        if !model.satisfies(&constraints).unwrap_or(false) {
            return Ok(());
        }
        if self.models.iter().any(|m| m.signature == model.signature) {
            return Ok(());
        }
        self.models.push(Arc::new(model));
        Ok(())
    }
}

impl<'c, S: Solver<'c>> HasContext<'c> for ModelCacheMixin<'c, S> {
    fn context(&self) -> &'c Context<'c> {
        self.inner.context()
    }
}

impl<'c, S: Solver<'c>> Solver<'c> for ModelCacheMixin<'c, S> {
    fn add(&mut self, constraint: &AstRef<'c>) -> Result<(), ClarirsError> {
        // Adding a constraint only tightens the set. A satisfiable result may
        // no longer hold, so drop it; an unsatisfiable result stays
        // unsatisfiable, so keep it. Cached models that the new constraint
        // invalidates are pruned lazily on the next query.
        if self.sat == Some(true) {
            self.sat = None;
        }
        if let Err(err) = self.inner.add(constraint) {
            self.clear_models();
            return Err(err);
        }
        if !self.models.is_empty() {
            self.pending.push(constraint.clone());
        }
        Ok(())
    }

    fn clear(&mut self) -> Result<(), ClarirsError> {
        self.sat = None;
        self.clear_models();
        self.inner.clear()
    }

    fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        self.inner.constraints()
    }

    fn plain_constraints(&self) -> Option<&[AstRef<'c>]> {
        self.inner.plain_constraints()
    }

    fn simplify(&mut self) -> Result<(), ClarirsError> {
        // Simplification rewrites the constraints; drop cached models rather
        // than reason about whether each still applies. Equivalence-preserving
        // simplification cannot change satisfiability, so keep `sat`.
        self.clear_models();
        self.inner.simplify()
    }

    fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
        if let Some(sat) = self.sat {
            return Ok(sat);
        }
        self.try_direct_model(&[]);
        let sat = if !self.models.is_empty() {
            true
        } else if let Some(result) = scalar_bounds::feasible(&self.inner, &[]) {
            result
        } else {
            self.inner.satisfiable()?
        };
        self.sat = Some(sat);
        Ok(sat)
    }

    fn satisfiable_with_extra(&mut self, extra: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        if extra.is_empty() {
            return self.satisfiable();
        }
        // If the persistent set alone is unsatisfiable, so is any extension.
        if self.sat == Some(false) {
            return Ok(false);
        }
        // Temporary constraints must never discard a persistent witness.
        if self
            .valid_models()
            .iter()
            .any(|model| matches!(model.satisfies(extra), Ok(true)))
        {
            return Ok(true);
        }
        if let Some(result) = scalar_bounds::feasible(&self.inner, extra) {
            return Ok(result);
        }
        // Cache miss: defer to the inner solver, which can check the extra
        // constraints incrementally (e.g. via Z3 assumptions).
        self.inner.satisfiable_with_extra(extra)
    }

    fn batch_eval_n(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
        if n == 0 || self.sat == Some(false) {
            return Ok(Vec::new());
        }

        if n == 1 {
            self.try_direct_model(exprs);
        }
        // Try to answer entirely from cached models. Each row comes from a
        // model verified to satisfy the constraints, so it is a genuine,
        // mutually consistent assignment; rows are deduplicated as tuples.
        let mut rows: Vec<Vec<AstRef<'c>>> = Vec::new();
        let mut seen: HashSet<Vec<u64>> = HashSet::new();
        for model in self.valid_models() {
            let row: Option<Vec<AstRef<'c>>> =
                exprs.iter().map(|expr| model.eval_value(expr)).collect();
            if let Some(row) = row
                && seen.insert(row.iter().map(|v| v.hash()).collect())
            {
                rows.push(row);
                if rows.len() == n as usize {
                    return Ok(rows);
                }
            }
        }

        // The cache could not fully answer the query; the inner solver is
        // authoritative. Warm the cache with a fresh model for next time.
        let results = self.inner.batch_eval_n(exprs, n)?;
        if !results.is_empty() {
            // A solution exists, so the constraints are satisfiable.
            self.sat = Some(true);
            self.cache_model();
        }
        Ok(results)
    }

    fn is_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.inner.is_true(expr)
    }

    fn is_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.inner.is_false(expr)
    }

    fn has_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        if let Some(result) = scalar_bounds::feasible(&self.inner, std::slice::from_ref(expr)) {
            return Ok(result);
        }
        self.inner.has_true(expr)
    }

    fn has_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.inner.has_false(expr)
    }

    fn min_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        scalar_bounds::extreme(&self.inner, expr, Extremum::MinUnsigned)
            .unwrap_or_else(|| self.inner.min_unsigned(expr))
    }

    fn max_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        scalar_bounds::extreme(&self.inner, expr, Extremum::MaxUnsigned)
            .unwrap_or_else(|| self.inner.max_unsigned(expr))
    }

    fn min_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        scalar_bounds::extreme(&self.inner, expr, Extremum::MinSigned)
            .unwrap_or_else(|| self.inner.min_signed(expr))
    }

    fn max_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        scalar_bounds::extreme(&self.inner, expr, Extremum::MaxSigned)
            .unwrap_or_else(|| self.inner.max_signed(expr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    /// Wraps a solver and counts how many times each cacheable query reaches
    /// it, so tests can assert that the cache short-circuits calls.
    #[derive(Clone, Debug)]
    struct CountingSolver<'c, S: Solver<'c>> {
        inner: S,
        satisfiable_calls: Rc<Cell<usize>>,
        eval_calls: Rc<Cell<usize>>,
        constraint_reads: Rc<Cell<usize>>,
        _marker: std::marker::PhantomData<&'c ()>,
    }

    impl<'c, S: Solver<'c>> CountingSolver<'c, S> {
        fn new(inner: S) -> Self {
            Self {
                inner,
                satisfiable_calls: Rc::new(Cell::new(0)),
                eval_calls: Rc::new(Cell::new(0)),
                constraint_reads: Rc::new(Cell::new(0)),
                _marker: std::marker::PhantomData,
            }
        }
    }

    impl<'c, S: Solver<'c>> HasContext<'c> for CountingSolver<'c, S> {
        fn context(&self) -> &'c Context<'c> {
            self.inner.context()
        }
    }

    impl<'c, S: Solver<'c>> Solver<'c> for CountingSolver<'c, S> {
        fn add(&mut self, constraint: &AstRef<'c>) -> Result<(), ClarirsError> {
            self.inner.add(constraint)
        }
        fn clear(&mut self) -> Result<(), ClarirsError> {
            self.inner.clear()
        }
        fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
            self.constraint_reads.set(self.constraint_reads.get() + 1);
            self.inner.constraints()
        }
        fn simplify(&mut self) -> Result<(), ClarirsError> {
            self.inner.simplify()
        }
        fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
            self.satisfiable_calls.set(self.satisfiable_calls.get() + 1);
            self.inner.satisfiable()
        }
        fn batch_eval_n(
            &mut self,
            exprs: &[AstRef<'c>],
            n: u32,
        ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
            self.eval_calls.set(self.eval_calls.get() + 1);
            self.inner.batch_eval_n(exprs, n)
        }

        fn is_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
            self.inner.is_true(expr)
        }
        fn is_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
            self.inner.is_false(expr)
        }
        fn has_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
            self.inner.has_true(expr)
        }
        fn has_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
            self.inner.has_false(expr)
        }
        fn min_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            self.inner.min_unsigned(expr)
        }
        fn max_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            self.inner.max_unsigned(expr)
        }
        fn min_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            self.inner.min_signed(expr)
        }
        fn max_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            self.inner.max_signed(expr)
        }
    }

    #[test]
    fn test_model_eval_and_satisfies() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bvs("x", 8)?;
        let five = ctx.bvv(BitVec::from((5, 8)))?;

        let mut assignments = Replacements::new();
        assignments.insert(x.clone(), five.clone());
        let model = Model::new(assignments);

        // x + 1 under {x: 5} evaluates to 6.
        let expr = ctx.add(&x, &ctx.bvv(BitVec::from((1, 8)))?)?;
        assert_eq!(model.eval(&expr)?, ctx.bvv(BitVec::from((6, 8)))?);
        // An annotation that blocks simplification does not block evaluation.
        let blocked = expr.annotate([Annotation::new(
            AnnotationType::SimplificationAvoidance,
            false,
            false,
        )])?;
        assert_eq!(model.eval(&blocked)?, ctx.bvv(BitVec::from((6, 8)))?);

        // The model satisfies x == 5 but not x == 6.
        assert!(model.satisfies(&[ctx.eq_(&x, &five)?])?);
        assert!(!model.satisfies(&[ctx.eq_(&x, &ctx.bvv(BitVec::from((6, 8)))?)?])?);

        Ok(())
    }

    /// A model that does not cover a variable cannot decide a constraint on it,
    /// so `satisfies` conservatively returns false.
    #[test]
    fn test_model_partial_assignment_is_conservative() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bvs("x", 8)?;
        let y = ctx.bvs("y", 8)?;

        let mut assignments = Replacements::new();
        assignments.insert(x.clone(), ctx.bvv(BitVec::from((5, 8)))?);
        let model = Model::new(assignments);

        // Constraint references y, which the model doesn't assign.
        assert!(!model.satisfies(&[ctx.eq_(&y, &ctx.bvv(BitVec::from((1, 8)))?)?])?);
        Ok(())
    }

    #[test]
    fn test_satisfiable_is_cached() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let inner = CountingSolver::new(ConcreteSolver::new(&ctx));
        let calls = inner.satisfiable_calls.clone();
        let mut solver = ModelCacheMixin::new(inner);

        assert!(solver.satisfiable()?);
        assert!(solver.satisfiable()?);
        // The second call is answered from the cache (a known model), so the
        // inner solver is only consulted once.
        assert_eq!(calls.get(), 1);
        Ok(())
    }

    #[test]
    fn test_eval_reuses_cached_model() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let inner = CountingSolver::new(ConcreteSolver::new(&ctx));
        let eval_calls = inner.eval_calls.clone();
        let constraint_reads = inner.constraint_reads.clone();
        let mut solver = ModelCacheMixin::new(inner);

        let expr = ctx.add(
            &ctx.bvv(BitVec::from((1, 8)))?,
            &ctx.bvv(BitVec::from((2, 8)))?,
        )?;

        let first = solver.eval(&expr)?;
        // The first eval reaches the inner solver (once for the query itself,
        // once more to extract a model for the cache).
        let calls_after_first = eval_calls.get();
        assert!(calls_after_first >= 1);
        let second = solver.eval(&expr)?;
        assert_eq!(first, second);
        assert_eq!(first, ctx.bvv(BitVec::from((3, 8)))?);
        // ConcreteSolver has no variables, so the cached (empty) model can
        // evaluate the concrete expression and the second eval avoids the
        // inner solver entirely.
        assert_eq!(eval_calls.get(), calls_after_first);
        solver.add(&ctx.true_()?)?;
        assert!(solver.satisfiable_with_extra(&[ctx.true_()?])?);
        assert!(solver.satisfiable()?);
        assert_eq!(solver.eval(&expr)?, first);
        // Only the initial model extraction requires a constraint snapshot.
        assert_eq!(constraint_reads.get(), 1);
        Ok(())
    }

    #[test]
    fn test_clear_resets_cache() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let inner = CountingSolver::new(ConcreteSolver::new(&ctx));
        let calls = inner.satisfiable_calls.clone();
        let mut solver = ModelCacheMixin::new(inner);

        assert!(solver.satisfiable()?);
        solver.clear()?;
        assert!(solver.satisfiable()?);
        // The cache was reset by clear(), so the inner solver is consulted
        // again.
        assert_eq!(calls.get(), 2);
        // Mutable access can replace the entire constraint set behind the cache.
        solver.inner_mut().clear()?;
        assert!(solver.satisfiable()?);
        assert_eq!(calls.get(), 3);
        Ok(())
    }
}
