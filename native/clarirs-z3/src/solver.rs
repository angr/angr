use crate::astext::AstExtZ3;
use crate::rc::{RcAst, RcModel, RcOptimize, RcParamSet, RcSolver};
use clarirs_core::prelude::*;
use clarirs_core::solver::batch_eval_n_packed;
pub use clarirs_core::solver::{
    fresh_solver_for_single_eval, packed_batch_eval, set_fresh_solver_for_single_eval,
    set_packed_batch_eval,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use z3_sys::{Z3_L_FALSE, Z3_L_TRUE, Z3_L_UNDEF, Z3_lbool};

/// A persistent z3 solver, incrementally extended as constraints are added.
///
/// Kept in thread-local storage keyed by [`Z3Solver::cache_id`], since z3 objects
/// are bound to the thread-local `Z3_CONTEXT`. `Z3Solver` stores only the id, so
/// it stays `Send`; first use on a new thread rebuilds there.
struct CachedSolver {
    solver: RcSolver,
    /// Converted roots of the asserted constraints. The z3 solver holds these
    /// terms internally anyway; keeping the `RcAst` roots too pins their
    /// conversion-cache entries for the solver's lifetime, so shared subterms
    /// of later conversions hit the cache instead of being rebuilt.
    roots: Vec<RcAst>,
    /// Number of `Z3Solver::assertions` already pushed into `solver`.
    asserted: usize,
    timeout: Option<u32>,
    unsat_core: bool,
    /// Result of the last plain `check()` over the current assertions.
    last_check: Option<Z3_lbool>,
}

thread_local! {
    static SOLVER_CACHE: RefCell<HashMap<u64, CachedSolver>> = RefCell::new(HashMap::new());
}

static NEXT_SOLVER_ID: AtomicU64 = AtomicU64::new(1);

fn next_solver_id() -> u64 {
    NEXT_SOLVER_ID.fetch_add(1, Ordering::Relaxed)
}

/// The work budget, in z3 resource units, of a check on a solver that is extended after the solver answered.
/// The budget is below one second. We use a resource limit because a time limit depends on the machine load.
const INCREMENTAL_RLIMIT: u32 = 5_000_000;

#[derive(Debug)]
pub struct Z3Solver<'c> {
    ctx: &'c Context<'c>,
    assertions: Vec<AstRef<'c>>,
    timeout: Option<u32>,
    unsat_core: bool,
    // Maps constraint index to tracking variable
    tracking_vars: HashMap<usize, AstRef<'c>>,
    /// Identifies this solver's incremental z3 solver in [`SOLVER_CACHE`].
    cache_id: u64,
    /// See [`Z3Solver::set_fresh_solver_for_single_eval`].
    fresh_solver_for_single_eval: bool,
    /// See [`Z3Solver::set_packed_batch_eval`].
    packed_batch_eval: bool,
}

impl<'c> Clone for Z3Solver<'c> {
    fn clone(&self) -> Self {
        Z3Solver {
            ctx: self.ctx,
            assertions: self.assertions.clone(),
            timeout: self.timeout,
            unsat_core: self.unsat_core,
            tracking_vars: self.tracking_vars.clone(),
            cache_id: next_solver_id(),
            fresh_solver_for_single_eval: self.fresh_solver_for_single_eval,
            packed_batch_eval: self.packed_batch_eval,
        }
    }
}

impl Drop for Z3Solver<'_> {
    fn drop(&mut self) {
        let _ = SOLVER_CACHE.try_with(|cell| {
            if let Ok(mut map) = cell.try_borrow_mut() {
                map.remove(&self.cache_id);
            }
        });
    }
}

impl<'c> Z3Solver<'c> {
    pub fn new(ctx: &'c Context<'c>) -> Self {
        Self {
            ctx,
            assertions: vec![],
            timeout: None,
            unsat_core: false,
            tracking_vars: HashMap::new(),
            cache_id: next_solver_id(),
            fresh_solver_for_single_eval: fresh_solver_for_single_eval(),
            packed_batch_eval: packed_batch_eval(),
        }
    }

    pub fn new_with_timeout(ctx: &'c Context<'c>, timeout: Option<u32>) -> Self {
        Self {
            ctx,
            assertions: vec![],
            timeout,
            unsat_core: false,
            tracking_vars: HashMap::new(),
            cache_id: next_solver_id(),
            fresh_solver_for_single_eval: fresh_solver_for_single_eval(),
            packed_batch_eval: packed_batch_eval(),
        }
    }

    pub fn new_with_options(ctx: &'c Context<'c>, timeout: Option<u32>, unsat_core: bool) -> Self {
        Self {
            ctx,
            assertions: vec![],
            timeout,
            unsat_core,
            tracking_vars: HashMap::new(),
            cache_id: next_solver_id(),
            fresh_solver_for_single_eval: fresh_solver_for_single_eval(),
            packed_batch_eval: packed_batch_eval(),
        }
    }

    /// Whether `eval_n(expr, 1)` solves on a fresh z3 solver.
    pub fn fresh_solver_for_single_eval(&self) -> bool {
        self.fresh_solver_for_single_eval
    }

    /// Select the z3 solver that `eval_n(expr, 1)` reads the value from.
    ///
    /// Without the flag, the value comes from the model of the persistent incremental solver, like a row of
    /// `batch_eval_n`. With the flag, `eval_n` asserts the constraints into a fresh z3 solver and reads the
    /// model of this solver. The two models can give different values to an expression with several
    /// solutions. Clones keep the flag.
    ///
    /// The flag only applies to `eval_n(expr, 1)`. See [`Z3Solver::set_packed_batch_eval`] for the other
    /// evaluations.
    pub fn set_fresh_solver_for_single_eval(&mut self, enabled: bool) {
        self.fresh_solver_for_single_eval = enabled;
    }

    /// Whether the solver evaluates as [`Solver::packed_evaluation`] describes.
    pub fn packed_batch_eval(&self) -> bool {
        self.packed_batch_eval
    }

    /// Select the evaluation strategy of [`Solver::packed_evaluation`] for `batch_eval_n`, `eval_unique`, and
    /// `eval_n` with `n != 1`. Clones keep the flag.
    pub fn set_packed_batch_eval(&mut self, enabled: bool) {
        self.packed_batch_eval = enabled;
    }

    /// Get the unsat core from the last unsatisfiable check.
    /// Returns a vector of constraint indices that form the unsat core.
    ///
    /// This method only works if the solver was created with unsat_core enabled
    /// and the last satisfiability check returned UNSAT.
    pub fn unsat_core(&mut self) -> Result<Vec<usize>, ClarirsError> {
        if !self.unsat_core {
            return Err(ClarirsError::UnsupportedOperation(
                "Unsat core tracking is not enabled. Use new_with_options with unsat_core=true"
                    .to_string(),
            ));
        }

        self.with_checked_solver(|z3_solver, verdict| {
            // Check if UNSAT
            if verdict != Z3_L_FALSE {
                return Err(ClarirsError::UnsupportedOperation(
                    "Can only get unsat core after an UNSAT result".to_string(),
                ));
            }

            let core_vector = z3_solver.get_unsat_core()?;
            let core_size = core_vector.size();

            let mut core_indices = Vec::new();

            // Build a reverse map from tracking variable to index
            let mut track_to_idx: HashMap<String, usize> = HashMap::new();
            for (idx, track_var) in &self.tracking_vars {
                // Extract the variable name
                if let Some(vars) = track_var.variables().iter().next() {
                    track_to_idx.insert(vars.to_string(), *idx);
                }
            }

            for i in 0..core_size {
                let core_ast = core_vector.get(i)?;
                // Convert the Z3 AST back to a AstRef to get its variable name
                let bool_ast = AstRef::from_z3(self.ctx, &core_ast)?;
                if let Some(vars) = bool_ast.variables().iter().next()
                    && let Some(idx) = track_to_idx.get(&vars.to_string())
                {
                    core_indices.push(*idx);
                }
            }

            Ok(core_indices)
        })
    }
}

impl<'c> HasContext<'c> for Z3Solver<'c> {
    fn context(&self) -> &'c Context<'c> {
        self.ctx
    }
}

impl<'c> Z3Solver<'c> {
    /// Build a fresh z3 solver configured with this solver's params (timeout,
    /// unsat_core) but with no assertions yet.
    fn new_z3_solver(&self) -> Result<RcSolver, ClarirsError> {
        let mut z3_solver = RcSolver::new()?;
        z3_solver.set_params(self.z3_params(None)?)?;
        Ok(z3_solver)
    }

    /// Check whether a check that began at `started` reached the timeout of this solver.
    fn timed_out(&self, started: std::time::Instant) -> bool {
        self.timeout
            .is_some_and(|t| started.elapsed() >= std::time::Duration::from_millis(t.into()))
    }

    /// The z3 params of this solver, plus a resource limit for each check if given.
    fn z3_params(&self, rlimit: Option<u32>) -> Result<RcParamSet, ClarirsError> {
        let mut params = RcParamSet::new()?;
        if let Some(timeout) = self.timeout {
            params.set_u32("timeout", timeout)?;
        }
        if self.unsat_core {
            params.set_bool("unsat_core", true)?;
        }
        // Z3 >= 4.14 regression: the propagate-values stage of the default
        // tactic loses DAG sharing on fpa2bv output, and the loss compounds
        // per round -- a chained-FP-add goal grows ~50x over the default 4
        // rounds and bit-blasts into an intractable SAT instance (claripy
        // sidesteps this by pinning z3-solver 4.13). One round keeps the
        // encoding compact; the same formula then solves faster than on 4.13.
        params.set_u32("max_rounds", 1)?;
        if let Some(rlimit) = rlimit {
            params.set_u32("rlimit", rlimit)?;
        }
        Ok(params)
    }

    /// Assert `self.assertions[idx]` into `z3_solver`, using assert-and-track
    /// when unsat-core extraction is enabled. The converted root is pushed into
    /// `roots` so its conversion-cache entries stay live while the z3 solver
    /// holds the term.
    fn assert_at(
        &self,
        z3_solver: &mut RcSolver,
        roots: &mut Vec<RcAst>,
        idx: usize,
    ) -> Result<(), ClarirsError> {
        let converted = self.assertions[idx].to_z3()?;
        if self.unsat_core
            && let Some(track_var) = self.tracking_vars.get(&idx)
        {
            let track_z3 = track_var.to_z3()?;
            z3_solver.assert_and_track(&converted, &track_z3)?;
        } else {
            z3_solver.assert(&converted)?;
        }
        roots.push(converted);
        Ok(())
    }

    /// Run `f` against this solver's cached z3 solver (per thread), pushing only
    /// the assertions added since the previous call rather than rebuilding and
    /// re-asserting the whole set each time.
    fn with_cached_solver<T>(
        &self,
        f: impl FnOnce(&mut RcSolver) -> Result<T, ClarirsError>,
    ) -> Result<T, ClarirsError> {
        self.with_cached_entry(|cached| {
            cached.last_check = None;
            f(&mut cached.solver)
        })
    }

    /// Run `f` with the result of `check()`, reusing the last one if it is
    /// still current.
    fn with_checked_solver<T>(
        &self,
        f: impl FnOnce(&mut RcSolver, Z3_lbool) -> Result<T, ClarirsError>,
    ) -> Result<T, ClarirsError> {
        self.with_cached_entry(|cached| {
            let verdict = match cached.last_check {
                Some(v) => v,
                None => {
                    let v = cached.solver.check()?;
                    // Don't keep an unknown, so a query after a timeout retries.
                    if v != Z3_L_UNDEF {
                        cached.last_check = Some(v);
                    }
                    v
                }
            };
            f(&mut cached.solver, verdict)
        })
    }

    fn with_cached_entry<T>(
        &self,
        f: impl FnOnce(&mut CachedSolver) -> Result<T, ClarirsError>,
    ) -> Result<T, ClarirsError> {
        SOLVER_CACHE.with(|cell| {
            // Reusable only if built with the same params and its asserted
            // constraints are still a prefix of the current set.
            let reusable = match cell.borrow().get(&self.cache_id) {
                Some(c) => {
                    c.timeout == self.timeout
                        && c.unsat_core == self.unsat_core
                        && c.asserted <= self.assertions.len()
                }
                None => false,
            };

            if !reusable {
                // Build outside the cache borrow.
                let mut solver = self.new_z3_solver()?;
                let mut roots = Vec::new();
                for idx in 0..self.assertions.len() {
                    self.assert_at(&mut solver, &mut roots, idx)?;
                }
                cell.borrow_mut().insert(
                    self.cache_id,
                    CachedSolver {
                        solver,
                        roots,
                        asserted: self.assertions.len(),
                        timeout: self.timeout,
                        unsat_core: self.unsat_core,
                        last_check: None,
                    },
                );
            }

            let mut map = cell.borrow_mut();
            let cached = map
                .get_mut(&self.cache_id)
                .expect("cache entry just ensured");
            // Push any assertions added since the last call.
            while cached.asserted < self.assertions.len() {
                let idx = cached.asserted;
                cached.last_check = None;
                self.assert_at(&mut cached.solver, &mut cached.roots, idx)?;
                cached.asserted = idx + 1;
            }
            f(cached)
        })
    }

    /// Drop this solver's cached z3 solver, forcing a rebuild on next use.
    /// Required whenever the assertion set changes other than by appending.
    fn invalidate_cache(&self) {
        SOLVER_CACHE.with(|cell| {
            cell.borrow_mut().remove(&self.cache_id);
        });
    }

    fn mk_filled_optimize(&self) -> Result<RcOptimize, ClarirsError> {
        let mut z3_optimize = RcOptimize::new()?;

        for assertion in &self.assertions {
            let converted = assertion.to_z3()?;
            z3_optimize.assert(&converted)?;
        }

        Ok(z3_optimize)
    }

    fn make_model(&self) -> Result<RcModel, ClarirsError> {
        self.with_checked_solver(|z3_solver, verdict| {
            match verdict {
                Z3_L_TRUE => {}
                Z3_L_FALSE => return Err(ClarirsError::Unsat),
                _ => return Err(ClarirsError::SolverUnknown(z3_solver.reason_unknown())),
            }
            z3_solver.model()
        })
    }
}

impl<'c> Solver<'c> for Z3Solver<'c> {
    fn add(&mut self, constraint: &AstRef<'c>) -> Result<(), ClarirsError> {
        let idx = self.assertions.len();
        self.assertions.push(constraint.clone());

        // Create a tracking variable if unsat_core is enabled
        if self.unsat_core {
            let track_name = format!("__track_{idx}");
            let track_var = self.ctx.bools(&track_name)?;
            self.tracking_vars.insert(idx, track_var);
        }

        Ok(())
    }

    fn clear(&mut self) -> Result<(), ClarirsError> {
        self.assertions.clear();
        self.tracking_vars.clear();
        self.invalidate_cache();
        Ok(())
    }

    fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        Ok(self.assertions.clone())
    }

    fn simplify(&mut self) -> Result<(), ClarirsError> {
        self.assertions = self
            .assertions
            .iter()
            .filter_map(|c| {
                let simplified = c.simplify_z3().ok()?;
                if simplified.is_true() {
                    None
                } else {
                    Some(Ok(simplified))
                }
            })
            .collect::<Result<Vec<_>, ClarirsError>>()?;
        // The assertion set changed in place; the cached solver is now stale.
        self.invalidate_cache();
        Ok(())
    }

    fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
        self.with_checked_solver(|z3_solver, verdict| match verdict {
            Z3_L_TRUE => Ok(true),
            Z3_L_FALSE => Ok(false),
            _ => Err(ClarirsError::SolverUnknown(z3_solver.reason_unknown())),
        })
    }

    fn satisfiable_with_extra(&mut self, extra: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        // Check with the extra constraints as assumptions on the persistent
        // incremental solver: no clone, no from-scratch re-assertion. This is
        // angr's hottest solver call (every branch feasibility check).
        let mut assumptions = Vec::with_capacity(extra.len());
        for c in extra {
            assumptions.push(c.simplify_z3()?.to_z3()?);
        }
        self.with_cached_solver(
            |z3_solver| match z3_solver.check_assumptions(&assumptions)? {
                Z3_L_TRUE => Ok(true),
                Z3_L_FALSE => Ok(false),
                _ => Err(ClarirsError::SolverUnknown(z3_solver.reason_unknown())),
            },
        )
    }

    fn batch_eval_n(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
        if self.packed_evaluation() {
            return self.batch_eval_n_packed_mode(exprs, n);
        }
        if n == 0 {
            return Ok(Vec::new());
        }
        let ctx = self.context();

        let exprs: Vec<AstRef<'c>> = exprs
            .iter()
            .map(|expr| expr.simplify_z3())
            .collect::<Result<_, _>>()?;

        // Values are read straight out of the model. `Z3_model_eval` is called
        // with model completion, so bits left unconstrained by the assertions
        // default to zero. Floats evaluate to float constants, NaN included,
        // and so does any bit view of a NaN (rewriter.hi_fp_unspecified).
        //
        // Per expression: the term whose model value is read and excluded
        // between rows. Concrete expressions have no target.
        let targets: Vec<Option<AstRef<'c>>> = exprs
            .iter()
            .map(|expr| (!expr.concrete()).then(|| expr.clone()))
            .collect();

        // Read one row out of `model`: concrete expressions are their own
        // value; the rest come from their target. Alongside, build the
        // disequalities that exclude the row's values from later rows. Float
        // disequality is IEEE (NaN != NaN always holds, +0.0 != -0.0 never
        // does), so a float is excluded by its NaN-ness or its bit pattern.
        let read_row =
            |model: &RcModel| -> Result<(Vec<AstRef<'c>>, Vec<AstRef<'c>>), ClarirsError> {
                let mut row = Vec::with_capacity(exprs.len());
                let mut disequalities = Vec::new();
                for (expr, target) in exprs.iter().zip(&targets) {
                    let Some(target) = target else {
                        row.push(expr.clone());
                        continue;
                    };
                    let solution = AstRef::from_z3(ctx, model.eval(&target.to_z3()?)?)?;
                    disequalities.push(match solution.op() {
                        AstOp::FPV(f) if f.is_nan() => ctx.not(&ctx.fp_is_nan(target)?)?,
                        AstOp::FPV(f) => {
                            ctx.neq(&ctx.fp_to_ieeebv(target)?, &ctx.bvv(f.to_ieee_bits())?)?
                        }
                        _ => ctx.neq(target, &solution)?,
                    });
                    row.push(solution);
                }
                Ok((row, disequalities))
            };

        // A single row needs no exclusion constraints, so it can be read from
        // the persistent incremental solver's model instead of a solver built
        // from scratch.
        if n == 1 {
            return match self.make_model() {
                Ok(model) => Ok(vec![read_row(&model)?.0]),
                Err(ClarirsError::Unsat) => Ok(Vec::new()),
                Err(e) => Err(e),
            };
        }

        // Create and fill a Z3 solver once, applying this solver's params
        // (timeout in particular) so evaluation cannot run unbounded.
        let mut z3_solver = self.new_z3_solver()?;
        for assertion in &self.assertions {
            z3_solver.assert(&assertion.to_z3()?)?;
        }

        // The later checks run on the incremental core of z3, which can take tens of minutes to prove that
        // no other row exists. So the later checks get a work budget, and we redo a check that exhausts the
        // budget on a fresh solver.
        let mut blocking_clauses: Vec<RcAst> = Vec::new();
        let mut budgeted = false;

        let mut rows = Vec::new();
        for round in 0..n {
            if round > 0 && !budgeted {
                z3_solver.set_params(self.z3_params(Some(INCREMENTAL_RLIMIT))?)?;
                budgeted = true;
            }
            let started = std::time::Instant::now();
            let mut verdict = z3_solver.check()?;
            if verdict == Z3_L_UNDEF && budgeted && !self.timed_out(started) {
                z3_solver = self.new_z3_solver()?;
                for assertion in &self.assertions {
                    z3_solver.assert(&assertion.to_z3()?)?;
                }
                for clause in &blocking_clauses {
                    z3_solver.assert(clause)?;
                }
                budgeted = false;
                verdict = z3_solver.check()?;
            }
            match verdict {
                Z3_L_TRUE => {}
                Z3_L_FALSE => break,
                _ => return Err(ClarirsError::SolverUnknown(z3_solver.reason_unknown())),
            }

            // `Z3_model_eval` is called with model completion, so bits left
            // unconstrained by the assertions default to zero.
            let model = z3_solver.model()?;
            let (row, disequalities) = read_row(&model)?;
            rows.push(row);

            // Exclude this whole assignment: the next row must differ on at
            // least one expression. With no symbolic column there is nothing
            // to differ on, so that one row is the only one.
            if disequalities.is_empty() {
                break;
            }
            let blocking_clause = ctx.or(disequalities)?.to_z3()?;
            z3_solver.assert(&blocking_clause)?;
            blocking_clauses.push(blocking_clause);
        }

        Ok(rows)
    }

    fn is_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        let expr = expr.simplify_z3()?;
        Ok(expr.concrete() && expr.is_true())
    }

    fn is_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        let expr = expr.simplify_z3()?;
        Ok(expr.concrete() && expr.is_false())
    }

    fn has_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        let mut solver = self.clone();
        solver.add(expr)?;
        solver.satisfiable()
    }

    fn has_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        let mut solver = self.clone();
        solver.add(&self.context().not(expr)?)?;
        solver.satisfiable()
    }

    fn min_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        let mut optimize = self.mk_filled_optimize()?;
        optimize.minimize(&expr.to_z3()?)?;
        match optimize.check()? {
            Z3_L_TRUE => {}
            Z3_L_FALSE => return Err(ClarirsError::Unsat),
            _ => return Err(ClarirsError::SolverUnknown(optimize.reason_unknown())),
        }

        let model = optimize.get_model()?;
        AstRef::from_z3(expr.context(), model.eval(&expr.to_z3()?)?)?
            .into_bitvec()
            .ok_or(ClarirsError::TypeError("Expected AstRef".to_string()))
    }

    fn max_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        let mut optimize = self.mk_filled_optimize()?;
        optimize.maximize(&expr.to_z3()?)?;
        match optimize.check()? {
            Z3_L_TRUE => {}
            Z3_L_FALSE => return Err(ClarirsError::Unsat),
            _ => return Err(ClarirsError::SolverUnknown(optimize.reason_unknown())),
        }

        let model = optimize.get_model()?;
        AstRef::from_z3(expr.context(), model.eval(&expr.to_z3()?)?)?
            .into_bitvec()
            .ok_or(ClarirsError::TypeError("Expected AstRef".to_string()))
    }

    fn min_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        let mut optimize = self.mk_filled_optimize()?;
        // Get the size of the bitvector
        let size = expr.size();

        // For signed minimization, the sign bit should be 1 (for negative numbers)
        // Extract the sign bit
        let sign_bit = self.ctx.extract(expr, size - 1, size - 1)?;
        let one_bit = self.ctx.bvv(BitVec::from((1, 1)))?;

        // Create a target variable equal to the expression
        let target_name = format!("min_signed_target_{size}");
        let target = self.ctx.bvs(&target_name, size)?;
        let equality = self.ctx.eq_(&target, expr)?;
        optimize.assert(&equality.to_z3()?)?;

        // First, maximize the sign bit with a high weight
        // This will prefer negative numbers (sign bit = 1) over positive ones
        let sign_equality = self.ctx.eq_(&sign_bit, &one_bit)?;
        optimize.assert_soft(&sign_equality.to_z3()?, 1000000)?;

        // Then minimize the target value (with lower weight)
        // This will find the smallest value among those with the preferred sign bit
        optimize.minimize(&target.to_z3()?)?;

        match optimize.check()? {
            Z3_L_TRUE => {}
            Z3_L_FALSE => return Err(ClarirsError::Unsat),
            _ => return Err(ClarirsError::SolverUnknown(optimize.reason_unknown())),
        }

        let model = optimize.get_model()?;
        AstRef::from_z3(expr.context(), model.eval(&expr.to_z3()?)?)?
            .into_bitvec()
            .ok_or(ClarirsError::TypeError("Expected AstRef".to_string()))
    }

    fn max_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        let mut optimize = self.mk_filled_optimize()?;
        // Get the size of the bitvector
        let size = expr.size();

        // For signed maximization, the sign bit should be 0 (for positive numbers)
        // Extract the sign bit
        let sign_bit = self.ctx.extract(expr, size - 1, size - 1)?;
        let zero_bit = self.ctx.bvv(BitVec::from((0, 1)))?;

        // Create a target variable equal to the expression
        let target_name = format!("max_signed_target_{size}");
        let target = self.ctx.bvs(&target_name, size)?;
        let equality = self.ctx.eq_(&target, expr)?;
        optimize.assert(&equality.to_z3()?)?;

        // First, maximize making the sign bit 0 with a high weight
        // This will prefer positive numbers (sign bit = 0) over negative ones
        let sign_equality = self.ctx.eq_(&sign_bit, &zero_bit)?;
        optimize.assert_soft(&sign_equality.to_z3()?, 1000000)?;

        // Then maximize the target value (with lower weight)
        // This will find the largest value among those with the preferred sign bit
        optimize.maximize(&target.to_z3()?)?;

        match optimize.check()? {
            Z3_L_TRUE => {}
            Z3_L_FALSE => return Err(ClarirsError::Unsat),
            _ => return Err(ClarirsError::SolverUnknown(optimize.reason_unknown())),
        }

        let model = optimize.get_model()?;
        AstRef::from_z3(expr.context(), model.eval(&expr.to_z3()?)?)?
            .into_bitvec()
            .ok_or(ClarirsError::TypeError("Expected AstRef".to_string()))
    }

    fn eval_n(&mut self, expr: &AstRef<'c>, n: u32) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        // `fresh_solver_for_single_eval` selects the z3 solver of a single value, and `packed_batch_eval`
        // selects the enumeration of several values.
        // With only `fresh_solver_for_single_eval`, we enumerate several values with blocking clauses.
        // With only `packed_batch_eval`, we read a single value from the model of the persistent solver.
        let scoped = if n == 1 {
            self.fresh_solver_for_single_eval || fresh_solver_for_single_eval()
        } else {
            self.packed_evaluation()
        };
        if scoped {
            return self.eval_n_impl(expr, n, false);
        }
        Ok(self
            .batch_eval_n(std::slice::from_ref(expr), n)?
            .into_iter()
            .filter_map(|mut row| row.pop())
            .collect())
    }

    fn eval_unique(&mut self, expr: &AstRef<'c>) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        if self.packed_evaluation() {
            return self.eval_n_impl(expr, 2, true);
        }
        self.eval_n(expr, 2)
    }

    fn packed_evaluation(&self) -> bool {
        self.packed_batch_eval || packed_batch_eval()
    }
}

impl<'c> Z3Solver<'c> {
    /// Implement `batch_eval_n` with the `packed_batch_eval` flag. See [`Solver::packed_evaluation`].
    fn batch_eval_n_packed_mode(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
        if n != 0 && exprs.is_empty() {
            return Ok(if self.satisfiable()? {
                vec![Vec::new()]
            } else {
                Vec::new()
            });
        }
        if n != 1 {
            return batch_eval_n_packed(self, exprs, n);
        }
        // A single row needs no exclusion constraints, so we read it from the model of the persistent
        // incremental solver.
        let model = match self.make_model() {
            Ok(model) => model,
            Err(ClarirsError::Unsat) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let row = exprs
            .iter()
            .map(|expr| {
                let expr = expr.simplify()?.simplify_z3()?;
                if expr.concrete() {
                    return Ok(expr);
                }
                AstRef::from_z3(expr.context(), model.eval(&expr.to_z3()?)?)
            })
            .collect::<Result<Vec<_>, ClarirsError>>()?;
        Ok(vec![row])
    }

    /// Implement `eval_n`. With `unique` and an expression that shares no variable with any assertion, the
    /// second check runs on a fresh solver that only holds the exclusion. See [`Solver::eval_unique`].
    fn eval_n_impl(&mut self, expr: &AstRef<'c>, n: u32, unique: bool) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        let mut results = Vec::new();

        // The simplifier of z3 can only short-circuit a concrete result. We solve on the claripy form, as
        // claripy does.
        let z3_simplified = expr.simplify_z3()?;
        if z3_simplified.concrete() {
            return Ok(vec![z3_simplified]);
        }
        let expr = expr.simplify()?;

        let ctx = self.context();
        let z3_expr = expr.to_z3()?;

        // We exclude found values inside a scope, as claripy does.
        //
        // The later checks run on the incremental core of z3, which can take tens of minutes to prove that
        // a value is unique. So the later checks get a work budget, and we redo a check that exhausts the
        // budget on a fresh solver.
        let fresh_solver = |exclusions: &[RcAst]| -> Result<RcSolver, ClarirsError> {
            let mut z3_solver = self.new_z3_solver()?;
            for assertion in &self.assertions {
                z3_solver.assert(&assertion.to_z3()?)?;
            }
            for exclusion in exclusions {
                z3_solver.assert(exclusion)?;
            }
            Ok(z3_solver)
        };
        let mut z3_solver = fresh_solver(&[])?;
        if n > 1 {
            z3_solver.push()?;
        }
        let mut exclusions: Vec<RcAst> = Vec::new();
        let mut budgeted = false;
        let standalone = unique
            && n == 2
            && self.assertions.iter().all(|a| a.variables().is_disjoint(expr.variables()));

        for round in 0..n {
            if round > 0 && standalone {
                let mut solver = self.new_z3_solver()?;
                for exclusion in &exclusions {
                    solver.assert(exclusion)?;
                }
                z3_solver = solver;
            } else if round > 0 && !budgeted {
                z3_solver.set_params(self.z3_params(Some(INCREMENTAL_RLIMIT))?)?;
                budgeted = true;
            }
            let started = std::time::Instant::now();
            let mut verdict = z3_solver.check()?;
            let mut reopen_scope = false;
            if verdict == Z3_L_UNDEF && budgeted && !self.timed_out(started) {
                z3_solver = fresh_solver(&exclusions)?;
                budgeted = false;
                verdict = z3_solver.check()?;
                reopen_scope = round + 1 < n;
            }
            match verdict {
                Z3_L_TRUE => {}
                Z3_L_FALSE => break,
                _ => return Err(ClarirsError::SolverUnknown(z3_solver.reason_unknown())),
            }

            // `Z3_model_eval` is called with model completion, so bits left
            // unconstrained by the assertions default to zero.
            let model = z3_solver.model()?;
            let eval_result = model.eval(&z3_expr)?;
            drop(model);

            let solution = AstRef::from_z3(ctx, eval_result)?;

            // A push discards the model of the last check, so the fresh solver opens the exclusion scope
            // after we read the model.
            if reopen_scope {
                z3_solver.push()?;
            }

            if round + 1 < n {
                // Float disequality is IEEE (NaN != NaN always holds, +0.0 != -0.0 never
                // does), so a float is excluded by its NaN-ness or its bit pattern.
                let exclusion = match solution.op() {
                    AstOp::FPV(f) if f.is_nan() => ctx.not(&ctx.fp_is_nan(&expr)?)?,
                    AstOp::FPV(f) => {
                        ctx.neq(&ctx.fp_to_ieeebv(&expr)?, &ctx.bvv(f.to_ieee_bits())?)?
                    }
                    _ => ctx.neq(&expr, &solution)?,
                }
                .to_z3()?;
                z3_solver.assert(&exclusion)?;
                exclusions.push(exclusion);
            }
            results.push(solution);
        }

        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clarirs_core::solver_mixins::ModelCacheMixin;

    #[test]
    fn solver_pins_conversion_cache_for_its_lifetime() -> Result<(), ClarirsError> {
        use clarirs_core::cache::Cache;

        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let x = ctx.bvs("pin_x", 64)?;
        let constraint = ctx.eq_(&x, &ctx.bvv(BitVec::from((42, 64)))?)?;
        solver.add(&constraint)?;
        assert!(solver.satisfiable()?);

        crate::Z3_AST_CACHE.with(|cache| {
            assert!(cache.get(&x.hash()).is_some());
            assert!(cache.get(&constraint.hash()).is_some());
        });

        drop(solver);
        crate::Z3_AST_CACHE.with(|cache| {
            assert!(cache.get(&x.hash()).is_none());
            assert!(cache.get(&constraint.hash()).is_none());
        });
        Ok(())
    }

    #[test]
    fn test_solver_simple() -> Result<(), ClarirsError> {
        let ctx = Context::new();

        let mut solver = Z3Solver::new(&ctx);

        let x = ctx.bools("x")?;
        let y = ctx.bools("y")?;

        solver.add(&ctx.neq(&x, &y)?)?;

        let x_val = solver.eval(&x).unwrap();
        let y_val = solver.eval(&y).unwrap();

        assert_ne!(x_val, y_val);

        Ok(())
    }

    #[test]
    fn test_last_check_cleared_by_new_assertions() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let x = ctx.bvs("x", 8)?;
        let k = |v: u64| ctx.bvv(BitVec::from((v, 8)));

        solver.add(&ctx.ugt(&x, &k(5)?)?)?;
        assert!(solver.satisfiable()?);
        solver.add(&ctx.ult(&x, &k(7)?)?)?;
        assert_eq!(solver.eval(&x)?, k(6)?);

        assert!(solver.satisfiable()?);
        solver.add(&ctx.eq_(&x, &k(1)?)?)?;
        assert!(!solver.satisfiable()?);
        assert!(matches!(solver.eval(&x), Err(ClarirsError::Unsat)));
        Ok(())
    }

    #[test]
    fn test_eval_unique_expression_disjoint_from_assertions() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let x = ctx.bvs("ux", 16)?;
        let y = ctx.bvs("uy", 8)?;
        let k = |v: u64, w: u32| ctx.bvv(BitVec::from((v, w)));
        solver.add(&ctx.eq_(&y, &k(5, 8)?)?)?;
        let below = |c: u64| ctx.ite(&ctx.ult(&ctx.urem(&x, &k(10, 16)?)?, &k(c, 16)?)?, &k(1, 8)?, &k(0, 8)?);
        // x % 10 < 10 always holds
        let unique = below(10)?;
        assert!(!unique.simplify()?.concrete());
        assert_eq!(solver.eval_unique(&unique)?, vec![k(1, 8)?]);
        let two = solver.eval_unique(&below(5)?)?;
        assert_eq!(two.len(), 2);
        assert_ne!(two[0], two[1]);
        // the assertions still decide satisfiability
        solver.add(&ctx.eq_(&y, &k(6, 8)?)?)?;
        assert!(solver.eval_unique(&unique)?.is_empty());
        assert!(solver.eval_unique(&below(5)?)?.is_empty());
        Ok(())
    }

    #[test]
    fn test_fresh_solver_for_single_eval_flag() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let x = ctx.bvs("fx", 8)?;
        let k = |v: u64| ctx.bvv(BitVec::from((v, 8)));
        solver.add(&ctx.ugt(&x, &k(250)?)?)?;
        assert!(!solver.fresh_solver_for_single_eval());
        assert!(!solver.clone().fresh_solver_for_single_eval());

        for fresh in [false, true] {
            solver.set_fresh_solver_for_single_eval(fresh);
            let mut clone = solver.clone();
            assert_eq!(clone.fresh_solver_for_single_eval(), fresh);
            let values = clone.eval_n(&x, 1)?;
            assert_eq!(values.len(), 1);
            assert!(clone.satisfiable_with_extra(&[ctx.eq_(&x, &values[0])?])?);
            clone.add(&ctx.ult(&x, &k(5)?)?)?;
            assert!(clone.eval_n(&x, 1)?.is_empty());
            assert!(matches!(clone.eval(&x), Err(ClarirsError::Unsat)));
        }
        Ok(())
    }

    #[test]
    fn test_last_check_cleared_by_assumption_check() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let x = ctx.bvs("x", 8)?;
        let k = |v: u64| ctx.bvv(BitVec::from((v, 8)));

        solver.add(&ctx.ult(&x, &k(10)?)?)?;
        assert!(solver.satisfiable()?);
        assert!(!solver.satisfiable_with_extra(&[ctx.eq_(&x, &k(200)?)?])?);
        let v = solver.eval(&x)?;
        assert!(solver.satisfiable_with_extra(&[ctx.eq_(&x, &v)?])?);
        Ok(())
    }

    #[test]
    fn test_batch_eval_consistent_model() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);

        let x = ctx.bvs("x", 8)?;
        let y = ctx.bvs("y", 8)?;
        // y == x + 1, so any model must keep that relationship.
        solver.add(&ctx.eq_(&y, &ctx.add(&x, &ctx.bvv(BitVec::from((1, 8)))?)?)?)?;

        let values = solver.batch_eval(&[x.clone(), y.clone()])?;
        assert_eq!(values.len(), 2);
        let (x_val, y_val) = (values[0].clone(), values[1].clone());

        // The two values come from one model, so y_val == x_val + 1.
        let expected_y = ctx
            .add(&x_val, &ctx.bvv(BitVec::from((1, 8)))?)?
            .simplify()?;
        assert_eq!(y_val, expected_y);
        Ok(())
    }

    #[test]
    fn test_eval_n_float_distinguishes_nan_and_signed_zeros() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let x = ctx.fps("x", FSort::f64())?;

        // x is NaN, 1.5, or IEEE-equal to zero. That is four distinct values:
        // +0.0 and -0.0 differ, and every NaN counts as the same value.
        solver.add(&ctx.or(vec![
            ctx.fp_is_nan(&x)?,
            ctx.fp_eq(&x, &ctx.fpv(Float::from(1.5f64))?)?,
            ctx.fp_eq(&x, &ctx.fpv(Float::from(0.0f64))?)?,
        ])?)?;

        let values = solver.eval_n(&x, 10)?;
        let floats: Vec<&Float> = values
            .iter()
            .map(|v| match v.op() {
                AstOp::FPV(f) => f,
                other => panic!("expected a float constant, got {other:?}"),
            })
            .collect();
        assert_eq!(floats.len(), 4);
        assert_eq!(floats.iter().filter(|f| f.is_nan()).count(), 1);
        let bits: std::collections::HashSet<u64> = floats
            .iter()
            .filter(|f| !f.is_nan())
            .map(|f| f.to_ieee_bits().to_u64().unwrap())
            .collect();
        assert_eq!(
            bits,
            [0.0f64.to_bits(), (-0.0f64).to_bits(), 1.5f64.to_bits()].into()
        );
        Ok(())
    }

    #[test]
    fn test_eval_ieee_bits_of_nan() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let x = ctx.fps("x", FSort::f64())?;
        solver.add(&ctx.fp_is_nan(&x)?)?;

        // fp.to_ieee_bv(NaN) evaluates to a NaN encoding (rewriter.hi_fp_unspecified).
        let bits = ctx.fp_to_ieeebv(&x)?;
        let as_u64 = |ast: &AstRef<'_>| match ast.op() {
            AstOp::BVV(bv) => bv.to_u64().unwrap(),
            other => panic!("expected a bitvector constant, got {other:?}"),
        };
        for value in [solver.eval(&bits)?, solver.eval_n(&bits, 1)?.remove(0)] {
            // The exponent field (bits 62..52) is all ones for every NaN.
            assert_eq!((as_u64(&value) >> 52) & 0x7ff, 0x7ff);
        }
        assert_eq!(as_u64(&solver.eval(&ctx.extract(&bits, 62, 52)?)?), 0x7ff);
        let roundtrip = ctx.bv_to_fp(&bits, FSort::f64())?;
        assert!(matches!(solver.eval(&roundtrip)?.op(), AstOp::FPV(f) if f.is_nan()));
        Ok(())
    }

    #[test]
    fn test_batch_eval_n_enumerates_distinct_consistent_rows() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let k = |v: u64| ctx.bvv(BitVec::from((v, 8)));

        let x = ctx.bvs("x", 8)?;
        let y = ctx.bvs("y", 8)?;
        // x < 3 and y == x + 1: exactly three (x, y) rows exist.
        solver.add(&ctx.ult(&x, &k(3)?)?)?;
        solver.add(&ctx.eq_(&y, &ctx.add(&x, &k(1)?)?)?)?;

        let rows = solver.batch_eval_n(&[x.clone(), y.clone()], 10)?;
        assert_eq!(rows.len(), 3);
        let mut seen = std::collections::HashSet::new();
        for row in &rows {
            assert_eq!(row.len(), 2);
            // Every row is one model, so y == x + 1 holds within it.
            let expected_y = ctx.add(&row[0], &k(1)?)?.simplify()?;
            assert_eq!(row[1], expected_y);
            // Rows are distinct as tuples.
            assert!(seen.insert((row[0].hash(), row[1].hash())));
        }

        // Asking for fewer rows truncates; the single-expression entry points
        // agree with the batch.
        assert_eq!(solver.batch_eval_n(&[x.clone(), y.clone()], 2)?.len(), 2);
        let xs = solver.eval_n(&x, 10)?;
        assert_eq!(xs.len(), 3);
        assert!(xs.iter().all(|v| v.concrete()));
        assert_eq!(solver.batch_eval(&[x.clone(), y.clone()])?.len(), 2);
        Ok(())
    }

    #[test]
    fn test_batch_eval_n_with_each_combination_of_flags() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let k = |v: u64| ctx.bvv(BitVec::from((v, 8)));
        let x = ctx.bvs("x", 8)?;
        let y = ctx.bvs("y", 8)?;
        let f = ctx.fps("f", FSort::f64())?;

        for (fresh, packed) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut solver = Z3Solver::new(&ctx);
            solver.set_fresh_solver_for_single_eval(fresh);
            solver.set_packed_batch_eval(packed);
            assert_eq!(solver.packed_evaluation(), packed);
            assert_eq!(solver.clone().packed_batch_eval(), packed);
            assert_eq!(solver.clone().fresh_solver_for_single_eval(), fresh);
            solver.add(&ctx.ult(&x, &k(3)?)?)?;
            solver.add(&ctx.eq_(&y, &ctx.add(&x, &k(1)?)?)?)?;

            for n in [1, 2, 10] {
                let rows = solver.batch_eval_n(&[x.clone(), y.clone()], n)?;
                assert_eq!(rows.len(), n.min(3) as usize);
                let mut seen = std::collections::HashSet::new();
                for row in &rows {
                    assert_eq!(row[1], ctx.add(&row[0], &k(1)?)?.simplify()?);
                    assert!(solver.satisfiable_with_extra(&[ctx.eq_(&x, &row[0])?])?);
                    assert!(seen.insert(row[0].hash()));
                }
                assert_eq!(solver.eval_n(&x, n)?.len(), n.min(3) as usize);
            }
            assert_eq!(solver.batch_eval_n(&[], 3)?, vec![Vec::new()]);
            assert_eq!(solver.eval_unique(&y)?.len(), 2);
            assert_eq!(solver.eval_unique(&ctx.ult(&x, &k(9)?)?)?, vec![ctx.true_()?]);

            // every NaN counts as the same value
            solver.add(&ctx.fp_is_nan(&f)?)?;
            solver.add(&ctx.eq_(&x, &k(0)?)?)?;
            let rows = solver.batch_eval_n(&[f.clone(), x.clone()], 3)?;
            assert!(rows.iter().all(|row| matches!(row[0].op(), AstOp::FPV(v) if v.is_nan())));
            assert_eq!(rows.len(), 1);
        }
        Ok(())
    }

    #[test]
    fn test_batch_eval_n_unsat() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx);
        let k = |v: u64| ctx.bvv(BitVec::from((v, 8)));
        let x = ctx.bvs("x", 8)?;
        solver.add(&ctx.eq_(&x, &k(5)?)?)?;
        solver.add(&ctx.eq_(&x, &k(6)?)?)?;

        // No rows, and the single-model entry points report Unsat.
        assert!(solver.batch_eval_n(&[x.clone(), k(9)?], 3)?.is_empty());
        assert!(solver.batch_eval_n(&[], 3)?.is_empty());
        assert!(solver.eval_n(&x, 3)?.is_empty());
        assert!(matches!(
            solver.batch_eval(std::slice::from_ref(&x)),
            Err(ClarirsError::Unsat)
        ));
        assert!(matches!(solver.eval(&x), Err(ClarirsError::Unsat)));
        Ok(())
    }

    /// The model cache must never change an answer: a cached and a cacheless
    /// Z3 solver agree on satisfiability and evaluation.
    #[test]
    fn test_model_cache_matches_cacheless() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut cached = ModelCacheMixin::new(Z3Solver::new(&ctx));
        let mut cacheless = Z3Solver::new(&ctx);

        let x = ctx.bvs("x", 32)?;
        // 10 <= x <= 20
        let c1 = ctx.uge(&x, &ctx.bvv(BitVec::from((10, 32)))?)?;
        let c2 = ctx.ule(&x, &ctx.bvv(BitVec::from((20, 32)))?)?;
        cached.add(&c1)?;
        cached.add(&c2)?;
        cacheless.add(&c1)?;
        cacheless.add(&c2)?;

        // Satisfiability agrees, and a second (cached) check still agrees.
        assert_eq!(cached.satisfiable()?, cacheless.satisfiable()?);
        assert!(cached.satisfiable()?);

        // Any value the cache yields for x must lie within the constraints.
        let v = cached.eval(&x)?;
        let in_range = cached.is_true(&ctx.and2(
            &ctx.uge(&v, &ctx.bvv(BitVec::from((10, 32)))?)?,
            &ctx.ule(&v, &ctx.bvv(BitVec::from((20, 32)))?)?,
        )?)?;
        assert!(
            in_range,
            "cached eval produced an out-of-range value: {v:?}"
        );

        // A satisfiable extra constraint reachable by a cached model.
        let extra_sat = ctx.eq_(&x, v.clone().into_bitvec().unwrap())?;
        assert!(cached.satisfiable_with_extra(&[extra_sat])?);

        // An unsatisfiable extra constraint must fall through and report unsat.
        let extra_unsat = ctx.eq_(&x, &ctx.bvv(BitVec::from((100, 32)))?)?;
        assert_eq!(
            cached.satisfiable_with_extra(std::slice::from_ref(&extra_unsat))?,
            cacheless.satisfiable_with_extra(&[extra_unsat])?,
        );
        assert!(
            !cached.satisfiable_with_extra(&[ctx.eq_(&x, &ctx.bvv(BitVec::from((100, 32)))?)?])?
        );

        Ok(())
    }

    #[test]
    fn test_model_cache_unsat() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut cached = ModelCacheMixin::new(Z3Solver::new(&ctx));

        let x = ctx.bvs("x", 8)?;
        cached.add(&ctx.eq_(&x, &ctx.bvv(BitVec::from((1, 8)))?)?)?;
        cached.add(&ctx.eq_(&x, &ctx.bvv(BitVec::from((2, 8)))?)?)?;

        // Unsat, and the cached flag keeps it unsat on repeated checks.
        assert!(!cached.satisfiable()?);
        assert!(!cached.satisfiable()?);
        Ok(())
    }

    #[test]
    fn test_fp_neq_is_ieee() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.fps("x", FSort::f64())?;

        // not(fp.eq x x) is satisfiable for floats: NaN is IEEE-unequal to
        // itself...
        let mut solver = Z3Solver::new(&ctx);
        solver.add(&ctx.not(&ctx.fp_eq(&x, &x)?)?)?;
        assert!(solver.satisfiable()?);

        // ...and NaN is the only witness.
        solver.add(&ctx.not(&ctx.fp_is_nan(&x)?)?)?;
        assert!(!solver.satisfiable()?);

        // `distinct` is identity of the value, as in Z3: x != x has no
        // witness, NaN included.
        let mut solver = Z3Solver::new(&ctx);
        solver.add(&ctx.neq(&x, &x)?)?;
        assert!(!solver.satisfiable()?);

        Ok(())
    }

    #[test]
    fn test_fp_eq_and_eq_differ_on_signed_zero() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.fps("x", FSort::f64())?;
        let pos_zero = ctx.fpv(Float::from(0.0f64))?;
        let neg_zero = ctx.fpv(Float::from(-0.0f64))?;

        // fp.eq x +0.0 admits -0.0.
        let mut solver = Z3Solver::new(&ctx);
        solver.add(&ctx.fp_eq(&x, &pos_zero)?)?;
        assert!(solver.satisfiable_with_extra(&[ctx.eq_(&x, &neg_zero)?])?);

        // x = +0.0 does not.
        let mut solver = Z3Solver::new(&ctx);
        solver.add(&ctx.eq_(&x, &pos_zero)?)?;
        assert!(!solver.satisfiable_with_extra(&[ctx.eq_(&x, &neg_zero)?])?);

        Ok(())
    }

    #[test]
    fn test_solver_unsat() -> Result<(), ClarirsError> {
        let ctx = Context::new();

        let mut solver = Z3Solver::new(&ctx);

        let x = ctx.bools("x")?;
        let y = ctx.bools("y")?;

        solver.add(&ctx.eq_(&x, &y)?)?;
        solver.add(&ctx.neq(&x, &y)?)?;

        assert!(!solver.satisfiable()?);

        Ok(())
    }

    #[test]
    fn test_solver_bool() -> Result<(), ClarirsError> {
        let ctx = Context::new();

        let mut solver = Z3Solver::new(&ctx);

        let x = ctx.bools("x")?;
        let y = ctx.bools("y")?;

        solver.add(&ctx.not(&ctx.eq_(&x, &y)?)?).unwrap();
        solver.add(&ctx.eq_(&x, &ctx.true_()?)?).unwrap();

        let x_val = solver.eval(&x).unwrap();
        let y_val = solver.eval(&y).unwrap();

        assert_ne!(x_val, y_val);
        assert!(x_val.is_true());
        assert!(y_val.is_false());

        Ok(())
    }

    mod test_eval_bool {
        use super::*;

        #[test]
        fn test_eval_bool_symbol() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            let x = ctx.bools("x")?;
            solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?;

            let result = solver.eval(&x)?;
            assert!(result.is_true());

            Ok(())
        }

        #[test]
        fn test_eval_bool_value() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            let t = ctx.true_()?;
            let f = ctx.false_()?;

            assert!(solver.satisfiable()?);
            let t_result = solver.eval(&t)?;
            let f_result = solver.eval(&f)?;

            assert!(t_result.is_true());
            assert!(f_result.is_false());

            Ok(())
        }

        #[test]
        fn test_eval_bool_not() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Test with concrete value
            let t = ctx.true_()?;
            let not_t = ctx.not(&t)?;
            let result = solver.eval(&not_t)?;
            assert!(result.is_false());

            // Test with symbolic value
            let x = ctx.bools("x")?;
            solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?;
            let not_x = ctx.not(&x)?;
            let result = solver.eval(&not_x)?;
            assert!(result.is_false());

            Ok(())
        }

        #[test]
        fn test_eval_bool_and() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Test with concrete values - truth table
            let t = ctx.true_()?;
            let f = ctx.false_()?;

            let tt = solver.eval(&ctx.and2(&t, &t)?)?;
            let tf = solver.eval(&ctx.and2(&t, &f)?)?;
            let ft = solver.eval(&ctx.and2(&f, &t)?)?;
            let ff = solver.eval(&ctx.and2(&f, &f)?)?;

            assert!(tt.is_true());
            assert!(tf.is_false());
            assert!(ft.is_false());
            assert!(ff.is_false());

            // Test with symbolic values
            let x = ctx.bools("x")?;
            let y = ctx.bools("y")?;
            solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?;
            solver.add(&ctx.eq_(&y, &ctx.false_()?)?)?;

            let result = solver.eval(&ctx.and2(&x, &y)?)?;
            assert!(result.is_false());

            Ok(())
        }

        #[test]
        fn test_eval_bool_or() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Test with concrete values - truth table
            let t = ctx.true_()?;
            let f = ctx.false_()?;

            let tt = solver.eval(&ctx.or2(&t, &t)?)?;
            let tf = solver.eval(&ctx.or2(&t, &f)?)?;
            let ft = solver.eval(&ctx.or2(&f, &t)?)?;
            let ff = solver.eval(&ctx.or2(&f, &f)?)?;

            assert!(tt.is_true());
            assert!(tf.is_true());
            assert!(ft.is_true());
            assert!(ff.is_false());

            // Test with symbolic values
            let x = ctx.bools("x")?;
            let y = ctx.bools("y")?;
            solver.add(&ctx.eq_(&x, &ctx.false_()?)?)?;
            solver.add(&ctx.eq_(&y, &ctx.true_()?)?)?;

            let result = solver.eval(&ctx.or2(&x, &y)?)?;
            assert!(result.is_true());

            Ok(())
        }

        #[test]
        fn test_eval_bool_xor() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Test with concrete values - truth table
            let t = ctx.true_()?;
            let f = ctx.false_()?;

            let tt = solver.eval(&ctx.xor2(&t, &t)?)?;
            let tf = solver.eval(&ctx.xor2(&t, &f)?)?;
            let ft = solver.eval(&ctx.xor2(&f, &t)?)?;
            let ff = solver.eval(&ctx.xor2(&f, &f)?)?;

            assert!(tt.is_false());
            assert!(tf.is_true());
            assert!(ft.is_true());
            assert!(ff.is_false());

            // Test with symbolic values
            let x = ctx.bools("x")?;
            let y = ctx.bools("y")?;
            solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?;
            solver.add(&ctx.eq_(&y, &ctx.true_()?)?)?;

            let result = solver.eval(&ctx.xor2(&x, &y)?)?;
            assert!(result.is_false());

            Ok(())
        }

        #[test]
        fn test_eval_bool_eq() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Test with concrete values
            let t = ctx.true_()?;
            let f = ctx.false_()?;

            let tt = solver.eval(&ctx.eq_(&t, &t)?)?;
            let tf = solver.eval(&ctx.eq_(&t, &f)?)?;

            assert!(tt.is_true());
            assert!(tf.is_false());

            // Test with symbolic values
            let x = ctx.bools("x")?;
            let y = ctx.bools("y")?;
            solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?;
            solver.add(&ctx.eq_(&y, &ctx.true_()?)?)?;

            let result = solver.eval(&ctx.eq_(&x, &y)?)?;
            assert!(result.is_true());

            Ok(())
        }

        #[test]
        fn test_eval_bool_neq() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Test with concrete values
            let t = ctx.true_()?;
            let f = ctx.false_()?;

            let tt = solver.eval(&ctx.neq(&t, &t)?)?;
            let tf = solver.eval(&ctx.neq(&t, &f)?)?;

            assert!(tt.is_false());
            assert!(tf.is_true());

            // Test with symbolic values
            let x = ctx.bools("x")?;
            let y = ctx.bools("y")?;
            solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?;
            solver.add(&ctx.eq_(&y, &ctx.false_()?)?)?;

            let result = solver.eval(&ctx.neq(&x, &y)?)?;
            assert!(result.is_true());

            Ok(())
        }

        #[test]
        fn test_eval_bool_if() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Test with concrete values
            let t = ctx.true_()?;
            let f = ctx.false_()?;

            let tt = solver.eval(&ctx.ite(&t, &t, &f)?)?;
            let tf = solver.eval(&ctx.ite(&f, &t, &f)?)?;

            assert!(tt.is_true());
            assert!(tf.is_false());

            // Test with symbolic values
            let c = ctx.bools("c")?;
            let x = ctx.bools("x")?;
            let y = ctx.bools("y")?;

            solver.add(&ctx.eq_(&c, &ctx.true_()?)?)?;
            solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?;
            solver.add(&ctx.eq_(&y, &ctx.false_()?)?)?;

            let result = solver.eval(&ctx.ite(c, x, y)?)?;
            assert!(result.is_true());

            Ok(())
        }
    }

    mod test_bitvec_optimize {
        use super::*;

        #[test]
        fn test_min_unsigned_concrete() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Using a concrete value should return the same value
            let bv = ctx.bvv(BitVec::from((42, 64)))?;
            let result = solver.min_unsigned(&bv)?;

            assert_eq!(result, bv);

            Ok(())
        }

        #[test]
        fn test_max_unsigned_concrete() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Using a concrete value should return the same value
            let bv = ctx.bvv(BitVec::from((42, 64)))?;
            let result = solver.max_unsigned(&bv)?;

            assert_eq!(result, bv);

            Ok(())
        }

        #[test]
        fn test_min_unsigned_constrained() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create a variable with constraints
            let x = ctx.bvs("x", 64)?;

            // Add constraints: 10 <= x <= 20
            let lower_bound = ctx.bvv(BitVec::from((10, 64)))?;
            let upper_bound = ctx.bvv(BitVec::from((20, 64)))?;

            solver.add(&ctx.uge(&x, &lower_bound)?)?;
            solver.add(&ctx.ule(&x, &upper_bound)?)?;

            // Min value should be 10
            let result = solver.min_unsigned(&x)?;
            assert_eq!(result, lower_bound);

            Ok(())
        }

        #[test]
        fn test_max_unsigned_constrained() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create a variable with constraints
            let x = ctx.bvs("x", 64)?;

            // Add constraints: 10 <= x <= 20
            let lower_bound = ctx.bvv(BitVec::from((10, 64)))?;
            let upper_bound = ctx.bvv(BitVec::from((20, 64)))?;

            solver.add(&ctx.uge(&x, &lower_bound)?)?;
            solver.add(&ctx.ule(&x, &upper_bound)?)?;

            // Max value should be 20
            let result = solver.max_unsigned(&x)?;
            assert_eq!(result, upper_bound);

            Ok(())
        }

        #[test]
        fn test_min_unsigned_complex() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create variables
            let x = ctx.bvs("x", 8)?;
            let y = ctx.bvs("y", 8)?;

            // Add constraints:
            // x must be greater than 5
            // y must be less than 10
            // x + y must be even (lowest bit is 0)
            let five = ctx.bvv(BitVec::from((5, 8)))?;
            let ten = ctx.bvv(BitVec::from((10, 8)))?;

            solver.add(&ctx.ugt(&x, &five)?)?;
            solver.add(&ctx.ult(&y, &ten)?)?;

            // x + y must be even
            let sum = ctx.add(&x, &y)?;
            let zero = ctx.bvv(BitVec::from((0, 1)))?;
            solver.add(&ctx.eq_(&ctx.extract(&sum, 0, 0)?, &zero)?)?;

            // Find min value of x
            let result = solver.min_unsigned(&x)?;

            // Min value should be 6
            // Because x > 5, and if x = 6 and y = 0, then 6+0=6 which is even
            let six = ctx.bvv(BitVec::from((6, 8)))?;
            assert_eq!(result, six);

            Ok(())
        }

        #[test]
        fn test_max_unsigned_complex() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create variables
            let x = ctx.bvs("x", 8)?;
            let y = ctx.bvs("y", 8)?;

            // Add constraints:
            // x must be less than 100
            // y must be greater than 20
            // x must be greater than y
            let hundred = ctx.bvv(BitVec::from((100, 8)))?;
            let twenty = ctx.bvv(BitVec::from((20, 8)))?;

            solver.add(&ctx.ult(&x, &hundred)?)?;
            solver.add(&ctx.ugt(&y, &twenty)?)?;
            solver.add(&ctx.ugt(&x, &y)?)?;

            // Find max value of x
            let result = solver.max_unsigned(&x)?;

            // Max value should be 99 (since x < 100)
            let ninety_nine = ctx.bvv(BitVec::from((99, 8)))?;
            assert_eq!(result, ninety_nine);

            Ok(())
        }

        // Tests for signed bitvector operations

        #[test]
        fn test_min_signed_concrete() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Using a concrete value should return the same value
            let bv = ctx.bvv(BitVec::from((42, 64)))?;
            let result = solver.min_signed(&bv)?;

            assert_eq!(result, bv);

            Ok(())
        }

        #[test]
        fn test_max_signed_concrete() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Using a concrete value should return the same value
            let bv = ctx.bvv(BitVec::from((42, 64)))?;
            let result = solver.max_signed(&bv)?;

            assert_eq!(result, bv);

            Ok(())
        }

        #[test]
        fn test_min_signed_constrained() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create a variable with constraints
            let x = ctx.bvs("x", 64)?;

            // Add constraints: -10 <= x <= 20 (in signed interpretation)
            // -10 in 64-bit two's complement is 0xfffffffffffffff6
            let lower_bound = ctx.bvv(BitVec::from((0xfffffffffffffff6, 64)))?;
            let upper_bound = ctx.bvv(BitVec::from((20, 64)))?;

            solver.add(&ctx.sge(&x, &lower_bound)?)?;
            solver.add(&ctx.sle(&x, &upper_bound)?)?;

            // Min value should be -10
            let result = solver.min_signed(&x)?;
            assert_eq!(result, lower_bound);

            Ok(())
        }

        #[test]
        fn test_max_signed_constrained() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create a variable with constraints
            let x = ctx.bvs("x", 64)?;

            // Add constraints: -10 <= x <= 20 (in signed interpretation)
            // -10 in 64-bit two's complement is 0xfffffffffffffff6
            let lower_bound = ctx.bvv(BitVec::from((0xfffffffffffffff6, 64)))?;
            let upper_bound = ctx.bvv(BitVec::from((20, 64)))?;

            solver.add(&ctx.sge(&x, &lower_bound)?)?;
            solver.add(&ctx.sle(&x, &upper_bound)?)?;

            // Max value should be 20
            let result = solver.max_signed(&x)?;
            assert_eq!(result, upper_bound);

            Ok(())
        }

        #[test]
        fn test_min_signed_complex() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create variables
            let x = ctx.bvs("x", 8)?;
            let y = ctx.bvs("y", 8)?;

            // Add constraints:
            // x must be greater than -5 (signed)
            // y must be less than 10 (signed)
            // x + y must be even (lowest bit is 0)

            // -5 in 8-bit two's complement is 0xfb (251 in unsigned)
            let neg_five = ctx.bvv(BitVec::from((0xfb, 8)))?;
            let ten = ctx.bvv(BitVec::from((10, 8)))?;

            solver.add(&ctx.sgt(&x, &neg_five)?)?;
            solver.add(&ctx.slt(&y, &ten)?)?;

            // x + y must be even
            let sum = ctx.add(&x, &y)?;
            let zero = ctx.bvv(BitVec::from((0, 1)))?;
            solver.add(&ctx.eq_(&ctx.extract(&sum, 0, 0)?, &zero)?)?;

            // Find min value of x
            let result = solver.min_signed(&x)?;

            // Min value should be -4 (0xfc in 8-bit two's complement)
            // Because x > -5, and if x = -4 and y = 0, then -4+0=-4 which is even
            let neg_four = ctx.bvv(BitVec::from((0xfc, 8)))?;
            assert_eq!(result, neg_four);

            Ok(())
        }

        #[test]
        fn test_max_signed_complex() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create variables
            let x = ctx.bvs("x", 8)?;
            let y = ctx.bvs("y", 8)?;

            // Add constraints:
            // x must be less than 100 (signed)
            // y must be greater than -20 (signed)
            // x must be greater than y (signed)
            let hundred = ctx.bvv(BitVec::from((100, 8)))?;

            // -20 in 8-bit two's complement is 0xec (236 in unsigned)
            let neg_twenty = ctx.bvv(BitVec::from((0xec, 8)))?;

            solver.add(&ctx.slt(&x, &hundred)?)?;
            solver.add(&ctx.sgt(&y, &neg_twenty)?)?;
            solver.add(&ctx.sgt(&x, &y)?)?;

            // Find max value of x
            let result = solver.max_signed(&x)?;

            // Max value should be 99 (since x < 100)
            let ninety_nine = ctx.bvv(BitVec::from((99, 8)))?;
            assert_eq!(result, ninety_nine);

            Ok(())
        }

        #[test]
        fn test_min_signed_negative_range() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create a variable with constraints
            let x = ctx.bvs("x", 8)?;

            // Add constraints: -100 <= x <= -10 (in signed interpretation)
            // -100 in 8-bit two's complement is 0x9c (156 in unsigned)
            // -10 in 8-bit two's complement is 0xf6 (246 in unsigned)
            let lower_bound = ctx.bvv(BitVec::from((0x9c, 8)))?;
            let upper_bound = ctx.bvv(BitVec::from((0xf6, 8)))?;

            solver.add(&ctx.sge(&x, &lower_bound)?)?;
            solver.add(&ctx.sle(&x, &upper_bound)?)?;

            // Min value should be -100
            let result = solver.min_signed(&x)?;
            assert_eq!(result, lower_bound);

            Ok(())
        }

        #[test]
        fn test_max_signed_negative_range() -> Result<(), ClarirsError> {
            let ctx = Context::new();
            let mut solver = Z3Solver::new(&ctx);

            // Create a variable with constraints
            let x = ctx.bvs("x", 8)?;

            // Add constraints: -100 <= x <= -10 (in signed interpretation)
            // -100 in 8-bit two's complement is 0x9c (156 in unsigned)
            // -10 in 8-bit two's complement is 0xf6 (246 in unsigned)
            let lower_bound = ctx.bvv(BitVec::from((0x9c, 8)))?;
            let upper_bound = ctx.bvv(BitVec::from((0xf6, 8)))?;

            solver.add(&ctx.sge(&x, &lower_bound)?)?;
            solver.add(&ctx.sle(&x, &upper_bound)?)?;

            // Max value should be -10
            let result = solver.max_signed(&x)?;
            assert_eq!(result, upper_bound);

            Ok(())
        }
    }

    #[test]
    fn test_unsat_core_simple() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new_with_options(&ctx, None, true);

        let x = ctx.bools("x")?;
        let y = ctx.bools("y")?;

        // Add contradictory constraints
        solver.add(&ctx.eq_(&x, &ctx.true_()?)?)?; // constraint 0
        solver.add(&ctx.eq_(&y, &ctx.true_()?)?)?; // constraint 1
        solver.add(&ctx.eq_(&x, &y)?)?; // constraint 2
        solver.add(&ctx.neq(&x, &y)?)?; // constraint 3 - contradicts with 0, 1, and 2

        // Should be unsat
        assert!(!solver.satisfiable()?);

        // Get unsat core
        let core = solver.unsat_core()?;

        // The core should contain the contradictory constraints
        // At minimum, it should contain constraint 2 and 3 (or 0, 1, and 3)
        assert!(!core.is_empty());
        assert!(core.len() <= 4); // Should be a subset of all constraints

        Ok(())
    }

    #[test]
    fn test_unsat_core_minimal() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new_with_options(&ctx, None, true);

        let x = ctx.bvs("x", 8)?;

        // Add constraints
        let c0 = ctx.ugt(&x, &ctx.bvv(BitVec::from((10, 8)))?)?; // x > 10
        let c1 = ctx.ult(&x, &ctx.bvv(BitVec::from((5, 8)))?)?; // x < 5 - contradicts c0
        let c2 = ctx.ugt(&x, &ctx.bvv(BitVec::from((0, 8)))?)?; // x > 0 - doesn't contribute to unsat

        solver.add(&c0)?; // constraint 0
        solver.add(&c1)?; // constraint 1
        solver.add(&c2)?; // constraint 2

        // Should be unsat
        assert!(!solver.satisfiable()?);

        // Get unsat core
        let core = solver.unsat_core()?;

        // The core should contain constraints 0 and 1, but not necessarily 2
        assert!(!core.is_empty());
        assert!(core.contains(&0));
        assert!(core.contains(&1));

        Ok(())
    }

    #[test]
    fn test_unsat_core_not_enabled() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new(&ctx); // unsat_core not enabled

        let x = ctx.bools("x")?;

        solver.add(&x)?;
        solver.add(&ctx.not(&x)?)?;

        // Should be unsat
        assert!(!solver.satisfiable()?);

        // Getting unsat core should fail because it's not enabled
        assert!(solver.unsat_core().is_err());

        Ok(())
    }

    #[test]
    fn test_unsat_core_on_sat() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new_with_options(&ctx, None, true);

        let x = ctx.bools("x")?;
        solver.add(&x)?;

        // Should be sat
        assert!(solver.satisfiable()?);

        // Getting unsat core on a SAT result should fail
        assert!(solver.unsat_core().is_err());

        Ok(())
    }
}
