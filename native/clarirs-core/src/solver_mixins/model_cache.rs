use std::collections::{HashMap, HashSet};

use crate::algorithms::collect_vars::collect_vars;
use crate::prelude::*;

/// Upper bound on the number of distinct models retained. Bounds the work each
/// query may do scanning the cache; once reached, no new models are stored
/// (existing ones are still used).
const MAX_CACHED_MODELS: usize = 64;

/// A cached satisfying assignment: a map from each variable's hash to a
/// concrete value, plus bookkeeping to keep reuse cheap. This mirrors
/// claripy's `ModelCache`.
#[derive(Clone, Debug)]
struct Model<'c> {
    /// A map from the hash of a variable to the concrete value of the variable.
    assignments: HashMap<u64, AstRef<'c>>,
    /// Order-independent signature of `assignments`, used to deduplicate
    /// models without comparing the whole map.
    signature: u64,
    /// Hashes of persistent constraints this model is already known to
    /// satisfy. Because constraints are only ever appended, re-checking a
    /// model against the growing set only evaluates the constraints it has not
    /// seen yet, keeping verification amortized-cheap.
    verified: HashSet<u64>,
}

impl<'c> Model<'c> {
    fn new(assignments: HashMap<u64, AstRef<'c>>) -> Self {
        let signature = assignments
            .iter()
            .map(|(k, v)| k.wrapping_mul(31).wrapping_add(v.hash()))
            .fold(0u64, u64::wrapping_add);
        Self {
            assignments,
            signature,
            verified: HashSet::new(),
        }
    }

    /// Evaluate `expr` under this assignment. The result is concrete when the
    /// assignment covers every variable in `expr`; otherwise it stays
    /// (partially) symbolic and callers must treat it as a cache miss.
    ///
    /// The replacement rebuilds every node without the annotations of the node, so an annotation that
    /// prevents rewriting, like `SimplificationAvoidanceAnnotation`, does not prevent the evaluation.
    fn eval(&self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        expr.replace_by_hash(&self.assignments)?.simplify()
    }

    /// Whether this model satisfies every persistent constraint. Constraints
    /// already verified are skipped. Returns `false` on the first constraint
    /// the model fails (or cannot decide); the caller then discards the model
    /// as stale.
    fn satisfies(&mut self, constraints: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        for c in constraints {
            if self.verified.contains(&c.hash()) {
                continue;
            }
            if self.eval(c)?.is_true() {
                self.verified.insert(c.hash());
            } else {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether this model satisfies all of `extra`. These transient
    /// constraints are never memoized, since they are not part of the solver's
    /// persistent set.
    fn satisfies_extra(&self, extra: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        for c in extra {
            if !self.eval(c)?.is_true() {
                return Ok(false);
            }
        }
        Ok(true)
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
    models: Vec<Model<'c>>,
    /// Expressions, by hash, for which `eval_n` returned fewer values than requested. The values are all
    /// solutions. This map mirrors claripy's `_eval_exhausted`, and is valid until the constraints change.
    eval_exhausted: HashMap<u64, Vec<AstRef<'c>>>,
}

impl<'c, S: Solver<'c>> ModelCacheMixin<'c, S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            sat: None,
            models: Vec::new(),
            eval_exhausted: HashMap::new(),
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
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

        let assignments: HashMap<u64, AstRef<'c>> =
            leaves.iter().map(|l| l.hash()).zip(values).collect();
        let mut model = Model::new(assignments);

        // Only trust the model if it actually satisfies the constraints. This
        // guards against backends that don't return a consistent model.
        if !model.satisfies(&constraints).unwrap_or(false) {
            return Ok(());
        }
        if self.models.iter().any(|m| m.signature == model.signature) {
            return Ok(());
        }
        self.models.push(model);
        Ok(())
    }

    /// Return true if a cached model satisfies all `constraints`. Models found
    /// to be stale (failing a constraint) are dropped along the way.
    fn has_witness(&mut self, constraints: &[AstRef<'c>]) -> bool {
        while let Some(model) = self.models.first_mut() {
            match model.satisfies(constraints) {
                Ok(true) => return true,
                _ => {
                    self.models.swap_remove(0);
                }
            }
        }
        false
    }

    /// Return true if a cached model satisfies all `constraints` *and* all
    /// `extra`. A model that satisfies the persistent constraints but not the
    /// transient `extra` is kept (it remains a valid witness for the persistent
    /// set); only genuinely stale models are dropped.
    fn has_witness_with_extra(&mut self, constraints: &[AstRef<'c>], extra: &[AstRef<'c>]) -> bool {
        let mut i = 0;
        while i < self.models.len() {
            match self.models[i].satisfies(constraints) {
                Ok(true) => {
                    if matches!(self.models[i].satisfies_extra(extra), Ok(true)) {
                        return true;
                    }
                    i += 1;
                }
                _ => {
                    self.models.swap_remove(i);
                }
            }
        }
        false
    }
}

impl<'c, S: Solver<'c>> ModelCacheMixin<'c, S> {
    /// Implement `eval_n`. With `unique`, a verified model that is completed in two ways may replace the two
    /// solutions of the backend. See [`Solver::eval_unique`].
    fn eval_n_impl(
        &mut self,
        expr: &AstRef<'c>,
        n: u32,
        unique: bool,
    ) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        if self.sat == Some(false) {
            return Ok(Vec::new());
        }

        if let Some(all) = self.eval_exhausted.get(&expr.hash()) {
            return Ok(all.iter().take(n as usize).cloned().collect());
        }

        // Try to answer entirely from cached models. Each value comes from a
        // model verified to satisfy the constraints, so it is a genuine,
        // distinct solution.
        let constraints = self.inner.constraints()?;
        let mut solutions: Vec<AstRef<'c>> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        let mut i = 0;
        while i < self.models.len() {
            match self.models[i].satisfies(&constraints) {
                Ok(true) => {
                    if let Ok(value) = self.models[i].eval(expr)
                        && value.concrete()
                        && seen.insert(value.hash())
                    {
                        solutions.push(value);
                        if solutions.len() == n as usize {
                            return Ok(solutions);
                        }
                    }
                    i += 1;
                }
                _ => {
                    self.models.swap_remove(i);
                }
            }
        }

        // The cache could not fully answer the query; the inner solver is
        // authoritative. Warm the cache with a fresh model for next time.
        let completed = if unique { self.two_completions(expr, &constraints).unwrap_or(None) } else { None };
        let results = match completed {
            Some(two) => two,
            None => self.inner.eval_n(expr, n)?,
        };
        if results.len() < n as usize {
            self.eval_exhausted.insert(expr.hash(), results.clone());
        }
        if !results.is_empty() {
            // A solution exists, so the constraints are satisfiable.
            self.sat = Some(true);
            self.cache_model();
        }
        Ok(results)
    }

    /// Find two different values of `expr` under assignments that satisfy the constraints. We take a cached
    /// model, which is already verified against `constraints`, and set every variable that no constraint
    /// mentions to all zeros and then to all ones. This function returns `None` when the two values are not
    /// distinct constants.
    fn two_completions(
        &self,
        expr: &AstRef<'c>,
        constraints: &[AstRef<'c>],
    ) -> Result<Option<Vec<AstRef<'c>>>, ClarirsError> {
        let empty = HashMap::new();
        let assignments = match self.models.first() {
            Some(model) => &model.assignments,
            None if constraints.is_empty() => &empty,
            None => return Ok(None),
        };
        let ctx = expr.context();
        let mut low = assignments.clone();
        let mut high = assignments.clone();
        let mut free = 0;
        for var in collect_vars(expr)? {
            if assignments.contains_key(&var.hash()) {
                continue;
            }
            let (name, lo, hi) = match var.op() {
                AstOp::BVS(name, size) => (name, ctx.bvv(BitVec::zeros(*size))?, ctx.bvv(BitVec::ones(*size))?),
                AstOp::BoolS(name) => (name, ctx.false_()?, ctx.true_()?),
                _ => return Ok(None),
            };
            // a constrained variable that the model misses is not free
            if constraints.iter().any(|c| c.variables().contains(name)) {
                return Ok(None);
            }
            low.insert(var.hash(), lo);
            high.insert(var.hash(), hi);
            free += 1;
        }
        if free == 0 {
            return Ok(None);
        }
        let a = expr.replace_by_hash(&low)?.simplify()?;
        let b = expr.replace_by_hash(&high)?.simplify()?;
        let distinct = match (a.op(), b.op()) {
            (AstOp::BVV(x), AstOp::BVV(y)) => x != y,
            (AstOp::BoolV(x), AstOp::BoolV(y)) => x != y,
            _ => false,
        };
        Ok(if distinct { Some(vec![a, b]) } else { None })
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
        // invalidates are pruned lazily on next use (see `has_witness`).
        if self.sat == Some(true) {
            self.sat = None;
        }
        self.eval_exhausted.clear();
        self.inner.add(constraint)
    }

    fn clear(&mut self) -> Result<(), ClarirsError> {
        self.sat = None;
        self.models.clear();
        self.eval_exhausted.clear();
        self.inner.clear()
    }

    fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        self.inner.constraints()
    }

    fn simplify(&mut self) -> Result<(), ClarirsError> {
        // Simplification rewrites the constraints; drop cached models rather
        // than reason about whether each still applies. Equivalence-preserving
        // simplification cannot change satisfiability, so keep `sat`.
        self.models.clear();
        self.eval_exhausted.clear();
        self.inner.simplify()
    }

    fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
        if let Some(sat) = self.sat {
            return Ok(sat);
        }
        let constraints = self.inner.constraints()?;
        let sat = if self.has_witness(&constraints) {
            true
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
        let constraints = self.inner.constraints()?;
        if self.has_witness_with_extra(&constraints, extra) {
            return Ok(true);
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

        // Try to answer entirely from cached models. Each row comes from a
        // model verified to satisfy the constraints, so it is a genuine,
        // mutually consistent assignment; rows are deduplicated as tuples.
        let constraints = self.inner.constraints()?;
        let mut rows: Vec<Vec<AstRef<'c>>> = Vec::new();
        let mut seen: HashSet<Vec<u64>> = HashSet::new();
        let mut i = 0;
        while i < self.models.len() {
            match self.models[i].satisfies(&constraints) {
                Ok(true) => {
                    let row: Option<Vec<AstRef<'c>>> = exprs
                        .iter()
                        .map(|expr| self.models[i].eval(expr).ok().filter(|v| v.concrete()))
                        .collect();
                    if let Some(row) = row
                        && seen.insert(row.iter().map(|v| v.hash()).collect())
                    {
                        rows.push(row);
                        if rows.len() == n as usize {
                            return Ok(rows);
                        }
                    }
                    i += 1;
                }
                _ => {
                    self.models.swap_remove(i);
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

    fn eval_n(&mut self, expr: &AstRef<'c>, n: u32) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        self.eval_n_impl(expr, n, false)
    }

    fn eval_unique(&mut self, expr: &AstRef<'c>) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        self.eval_n_impl(expr, 2, true)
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
        _marker: std::marker::PhantomData<&'c ()>,
    }

    impl<'c, S: Solver<'c>> CountingSolver<'c, S> {
        fn new(inner: S) -> Self {
            Self {
                inner,
                satisfiable_calls: Rc::new(Cell::new(0)),
                eval_calls: Rc::new(Cell::new(0)),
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

        let mut assignments = HashMap::new();
        assignments.insert(x.hash(), five.clone());
        let mut model = Model::new(assignments);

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

        let mut assignments = HashMap::new();
        assignments.insert(x.hash(), ctx.bvv(BitVec::from((5, 8)))?);
        let mut model = Model::new(assignments);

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
    fn test_exhausted_eval_n_is_not_resolved() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let inner = CountingSolver::new(ConcreteSolver::new(&ctx));
        let eval_calls = inner.eval_calls.clone();
        let mut solver = ModelCacheMixin::new(inner);
        let expr = ctx.add(
            &ctx.bvv(BitVec::from((1, 8)))?,
            &ctx.bvv(BitVec::from((2, 8)))?,
        )?;

        // The solver returns fewer values than requested, so every solution is known.
        // The repeated query does not reach the backend.
        assert_eq!(solver.eval_n(&expr, 3)?.len(), 1);
        let calls = eval_calls.get();
        assert_eq!(solver.eval_n(&expr, 3)?.len(), 1);
        assert_eq!(eval_calls.get(), calls);

        // New constraints invalidate the record.
        solver.add(&ctx.true_()?)?;
        solver.eval_n(&expr, 3)?;
        assert!(eval_calls.get() > calls);
        Ok(())
    }

    #[test]
    fn test_eval_reuses_cached_model() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let inner = CountingSolver::new(ConcreteSolver::new(&ctx));
        let eval_calls = inner.eval_calls.clone();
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
        Ok(())
    }

    /// A solver that keeps the constraints that it is given and counts `eval_n` calls.
    #[derive(Clone, Debug)]
    struct StoringSolver<'c> {
        inner: CountingSolver<'c, ConcreteSolver<'c>>,
        constraints: Vec<AstRef<'c>>,
    }

    impl<'c> HasContext<'c> for StoringSolver<'c> {
        fn context(&self) -> &'c Context<'c> {
            self.inner.context()
        }
    }

    impl<'c> Solver<'c> for StoringSolver<'c> {
        fn add(&mut self, constraint: &AstRef<'c>) -> Result<(), ClarirsError> {
            self.constraints.push(constraint.clone());
            Ok(())
        }
        fn clear(&mut self) -> Result<(), ClarirsError> {
            self.constraints.clear();
            Ok(())
        }
        fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
            Ok(self.constraints.clone())
        }
        fn simplify(&mut self) -> Result<(), ClarirsError> {
            Ok(())
        }
        fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
            Ok(true)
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
        fn eval_n(&mut self, expr: &AstRef<'c>, n: u32) -> Result<Vec<AstRef<'c>>, ClarirsError> {
            // we only count the queries for two solutions, and not the single evaluations of `cache_model`
            if n == 2 {
                self.inner.eval_n(expr, n)
            } else {
                self.inner.inner.eval_n(expr, n)
            }
        }
        fn batch_eval_n(
            &mut self,
            exprs: &[AstRef<'c>],
            n: u32,
        ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
            self.inner.inner.batch_eval_n(exprs, n)
        }
    }

    fn storing_cache<'c>(
        ctx: &'c Context<'c>,
    ) -> (ModelCacheMixin<'c, StoringSolver<'c>>, Rc<Cell<usize>>) {
        let inner = CountingSolver::new(ConcreteSolver::new(ctx));
        let calls = inner.eval_calls.clone();
        let solver = ModelCacheMixin::new(StoringSolver {
            inner,
            constraints: Vec::new(),
        });
        (solver, calls)
    }

    #[test]
    fn test_eval_unique_free_variable_without_backend() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let (mut solver, calls) = storing_cache(&ctx);
        let x = ctx.bvs("x", 8)?;
        let y = ctx.bvs("y", 8)?;
        let five = ctx.bvv(BitVec::from((5, 8)))?;

        // without constraints, any assignment is a model
        let r = solver.eval_unique(&ctx.add(&x, &ctx.bvv(BitVec::from((1, 8)))?)?)?;
        assert_eq!(r.len(), 2);
        assert_ne!(r[0], r[1]);
        assert_eq!(calls.get(), 0);
        assert_eq!(solver.sat, Some(true));

        // a verified model for the constrained `y`, while `x` is still free
        solver.add(&ctx.eq_(&y, &five)?)?;
        let mut assignments = HashMap::new();
        assignments.insert(y.hash(), five.clone());
        solver.models.push(Model::new(assignments));
        assert_eq!(solver.eval_unique(&ctx.add(&x, &y)?)?.len(), 2);
        assert_eq!(calls.get(), 0);
        assert!(solver.eval_exhausted.is_empty());
        Ok(())
    }

    #[test]
    fn test_eval_unique_falls_back_to_backend() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let (mut solver, calls) = storing_cache(&ctx);
        let x = ctx.bvs("x", 8)?;
        let y = ctx.bvs("y", 8)?;
        let five = ctx.bvv(BitVec::from((5, 8)))?;
        solver.add(&ctx.eq_(&y, &five)?)?;
        let mut assignments = HashMap::new();
        assignments.insert(y.hash(), five.clone());
        solver.models.push(Model::new(assignments));

        // without a free variable, the model only gives one value and the backend decides
        let _ = solver.eval_unique(&ctx.add(&y, &ctx.bvv(BitVec::from((1, 8)))?)?);
        assert_eq!(calls.get(), 1);
        // both completions agree, because `x <= 0xff` always holds
        let _ = solver.eval_unique(&ctx.ule(&x, &ctx.bvv(BitVec::from((0xff, 8)))?)?);
        assert_eq!(calls.get(), 2);
        // `y` under an annotation is the constrained `y`, and is not a free variable
        let y_anno = y.clone().annotate(std::iter::once(Annotation::new(
            AnnotationType::Uninitialized,
            true,
            true,
        )))?;
        let _ = solver.eval_unique(&ctx.add(&x, &y_anno)?);
        assert_eq!(calls.get(), 3);
        // without a model there is nothing to complete
        solver.models.clear();
        let _ = solver.eval_unique(&ctx.add(&x, &y)?);
        assert_eq!(calls.get(), 4);
        Ok(())
    }

}
