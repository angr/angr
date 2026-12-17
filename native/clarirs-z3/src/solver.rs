use crate::astext::AstExtZ3;
use crate::rc::{RcAst, RcModel, RcOptimize, RcParamSet, RcSolver};
use clarirs_core::prelude::*;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Arc;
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
    isolated_model: Option<RcModel>,
}

impl CachedSolver {
    /// Only plain checks are reusable. An interrupted check must be retried.
    fn check(&mut self) -> Result<Z3_lbool, ClarirsError> {
        if let Some(result) = self.last_check {
            return Ok(result);
        }
        let result = self.solver.check()?;
        if result != Z3_L_UNDEF {
            self.last_check = Some(result);
        }
        Ok(result)
    }

    fn model(&mut self) -> Result<RcModel, ClarirsError> {
        if let Some(model) = &self.isolated_model {
            return Ok(model.clone());
        }
        // A newly combined solver may share terms with a branch checker.
        // Keep its first choice of model independent of sibling exploration.
        if self.timeout.is_none()
            && !self.unsat_core
            && self.last_check.is_none()
            && !self.roots.is_empty()
            && BRANCH_CHECKER.with_borrow(|slot| {
                slot.as_ref()
                    .and_then(|checker| checker.roots.first())
                    .is_some_and(|first| self.roots.iter().any(|root| **root == **first))
            })
            && let Some(model) = RcSolver::isolated_model(&self.roots)?
        {
            self.isolated_model = Some(model.clone());
            return Ok(model);
        }
        match self.check()? {
            Z3_L_TRUE => self.solver.model(),
            Z3_L_FALSE => Err(ClarirsError::Unsat),
            _ => Err(ClarirsError::SolverUnknown(self.solver.reason_unknown())),
        }
    }
}

/// A single incremental checker for related branches on this thread. Its
/// assertions are always checked against the requested path before use. It
/// never supplies models or unsat cores to an individual solver.
struct BranchChecker {
    family: u64,
    solver: RcSolver,
    roots: Vec<RcAst>,
    /// Number of assertions preceding each push.
    scopes: Vec<usize>,
}

impl BranchChecker {
    fn check(&mut self, assertions: &[AstRef<'_>]) -> Result<Z3_lbool, ClarirsError> {
        // Siblings differ most often in only the last condition. Make it
        // temporary, committing it on the next call only if a child needs it.
        let Some((branch, assertions)) = assertions.split_last() else {
            return Ok(Z3_L_TRUE);
        };
        let mut common = 0;
        for (old, new) in self.roots.iter().zip(assertions) {
            // Both Z3 nodes are live in the same context. Compare the actual
            // handles, not the length of the path or a digest of its terms.
            if **old != *new.to_z3()? {
                break;
            }
            common += 1;
        }
        let mut pops = 0;
        while self.roots.len() > common {
            self.roots.truncate(self.scopes.pop().unwrap());
            pops += 1;
        }
        if pops > 0 {
            self.solver.pop(pops)?;
        }

        let start = self.roots.len();
        if start < assertions.len() {
            self.solver.push()?;
            self.scopes.push(start);
            for assertion in &assertions[start..] {
                let root = assertion.to_z3()?;
                self.solver.assert(&root)?;
                self.roots.push(root);
            }
        }
        self.solver.check_assumptions(&[branch.to_z3()?])
    }
}

#[derive(Debug)]
struct BranchFamily(u64);

impl Drop for BranchFamily {
    fn drop(&mut self) {
        let _ = BRANCH_CHECKER.try_with(|slot| {
            if let Ok(mut checker) = slot.try_borrow_mut() {
                checker.take_if(|c| c.family == self.0);
            }
        });
    }
}

thread_local! {
    static SOLVER_CACHE: RefCell<HashMap<u64, CachedSolver>> = RefCell::new(HashMap::new());
    static BRANCH_CHECKER: RefCell<Option<BranchChecker>> = const { RefCell::new(None) };
    // Keep at most one backend per thread alive solely for candidate queries.
    // A dropped solver's id is harmless here since ids are never reused.
    static CANDIDATE_ID: Cell<Option<u64>> = const { Cell::new(None) };
}

enum CacheUse {
    Persistent,
    Candidate,
}

static NEXT_SOLVER_ID: AtomicU64 = AtomicU64::new(1);

fn next_solver_id() -> u64 {
    NEXT_SOLVER_ID.fetch_add(1, Ordering::Relaxed)
}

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
    /// Created only after a successful plain check. Descendants can then
    /// amortize the cost of solving their common constraints.
    family: Option<Arc<BranchFamily>>,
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
            family: self.family.clone(),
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
        Self::new_with_options(ctx, None, false)
    }

    pub fn new_with_timeout(ctx: &'c Context<'c>, timeout: Option<u32>) -> Self {
        Self::new_with_options(ctx, timeout, false)
    }

    pub fn new_with_options(ctx: &'c Context<'c>, timeout: Option<u32>, unsat_core: bool) -> Self {
        Self {
            ctx,
            assertions: vec![],
            timeout,
            unsat_core,
            tracking_vars: HashMap::new(),
            cache_id: next_solver_id(),
            family: None,
        }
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

        self.with_cached_entry(CacheUse::Persistent, |cached| {
            if cached.check()? != Z3_L_FALSE {
                return Err(ClarirsError::UnsupportedOperation(
                    "Can only get unsat core after an UNSAT result".to_string(),
                ));
            }

            let core_vector = cached.solver.get_unsat_core()?;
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
        params.set_u32("max_rounds", RcSolver::MAX_ROUNDS)?;
        z3_solver.set_params(params)?;
        Ok(z3_solver)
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

    /// Reuse the thread's backend and push only newly added assertions.
    fn with_cached_entry<T>(
        &self,
        usage: CacheUse,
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

            // Repeated probes on one state should share a solver. Probing
            // many live branches once each must not pin a solver per branch.
            // A regular query promotes the provisional entry to persistent.
            match usage {
                CacheUse::Candidate if !reusable => {
                    if let Some(previous) = CANDIDATE_ID.replace(Some(self.cache_id)) {
                        cell.borrow_mut().remove(&previous);
                    }
                }
                CacheUse::Persistent if CANDIDATE_ID.get() == Some(self.cache_id) => {
                    CANDIDATE_ID.set(None);
                }
                _ => {}
            }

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
                        isolated_model: None,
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
                cached.isolated_model = None;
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

    fn check_branch(&self, family: u64) -> Result<Option<bool>, ClarirsError> {
        // Take ownership until the check succeeds. An error discards the
        // entire incremental state, including any partially filled scope.
        let mut checker = match BRANCH_CHECKER.take() {
            Some(checker) if checker.family == family => checker,
            _ => BranchChecker {
                family,
                solver: self.new_z3_solver()?,
                roots: Vec::new(),
                scopes: Vec::new(),
            },
        };
        let result = checker.check(&self.assertions)?;
        if result == Z3_L_UNDEF {
            // The regular solver may decide more theories in one-shot mode.
            return Ok(None);
        }
        BRANCH_CHECKER.set(Some(checker));
        Ok(Some(result == Z3_L_TRUE))
    }

    fn mk_filled_optimize(&self) -> Result<RcOptimize, ClarirsError> {
        let mut z3_optimize = RcOptimize::new()?;

        for assertion in &self.assertions {
            let converted = assertion.to_z3()?;
            z3_optimize.assert(&converted)?;
        }

        Ok(z3_optimize)
    }

    fn check_assumptions(
        &self,
        assumptions: &[RcAst],
        usage: CacheUse,
    ) -> Result<bool, ClarirsError> {
        let result = self.with_cached_entry(usage, |cached| {
            // A temporary result cannot answer a subsequent plain check.
            cached.last_check = None;
            match cached.solver.check_assumptions(assumptions)? {
                Z3_L_TRUE => Ok(true),
                Z3_L_FALSE => Ok(false),
                _ => Err(ClarirsError::SolverUnknown(cached.solver.reason_unknown())),
            }
        });
        // Z3 can retain the encoding of an interrupted assumption. Even a
        // trivial next check may time out processing that temporary formula.
        // Return the original error and rebuild from our assertions on demand.
        if matches!(result, Err(ClarirsError::SolverUnknown(_))) {
            self.invalidate_cache();
        }
        result
    }

    fn make_model(&self) -> Result<RcModel, ClarirsError> {
        self.with_cached_entry(CacheUse::Persistent, CachedSolver::model)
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
        self.family = None;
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
        if let Some(family) = self.family.as_deref()
            && family.0 != self.cache_id
            && !SOLVER_CACHE.with(|cache| cache.borrow().contains_key(&self.cache_id))
            && let Some(result) = self.check_branch(family.0)?
        {
            return Ok(result);
        }
        let result =
            self.with_cached_entry(CacheUse::Persistent, |cached| match cached.check()? {
                Z3_L_TRUE => Ok(true),
                Z3_L_FALSE => Ok(false),
                _ => Err(ClarirsError::SolverUnknown(cached.solver.reason_unknown())),
            })?;
        if result
            && !self.assertions.is_empty()
            && self.timeout.is_none()
            && !self.unsat_core
            && self.family.is_none()
        {
            self.family = Some(Arc::new(BranchFamily(self.cache_id)));
        }
        Ok(result)
    }

    fn satisfiable_with_extra(&mut self, extra: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        // Check with the extra constraints as assumptions on the persistent
        // incremental solver: no clone, no from-scratch re-assertion. This is
        // angr's hottest solver call (every branch feasibility check).
        let mut assumptions = Vec::with_capacity(extra.len());
        for c in extra {
            assumptions.push(c.simplify_z3()?.to_z3()?);
        }
        self.check_assumptions(&assumptions, CacheUse::Persistent)
    }

    fn batch_eval_n(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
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

        let mut rows = Vec::new();
        for _ in 0..n {
            match z3_solver.check()? {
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
            z3_solver.assert(&ctx.or(disequalities)?.to_z3()?)?;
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
        self.check_assumptions(&[expr.to_z3()?], CacheUse::Candidate)
    }

    fn has_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.check_assumptions(&[self.ctx.not(expr)?.to_z3()?], CacheUse::Candidate)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use clarirs_core::solver_mixins::ModelCacheMixin;

    #[test]
    fn branch_checks_restore_the_exact_prefix() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bvs("x", 8)?;
        let byte = |n: u64| ctx.bvv(BitVec::from((n, 8)));
        let mut parent = Z3Solver::new(&ctx);
        parent.add(&ctx.ult(&x, byte(10)?)?)?;
        assert!(parent.satisfiable()?);
        let family = parent.cache_id;
        let shared = || BRANCH_CHECKER.with_borrow(|slot| slot.as_ref().map(|c| c.family));

        let mut left = parent.clone();
        left.add(&ctx.ult(&x, byte(5)?)?)?;
        left.add(&ctx.eq_(&x, byte(3)?)?)?;
        assert!(left.satisfiable()?);
        assert_eq!(shared(), Some(family));
        let mut child = left.clone();
        child.add(&ctx.neq(&x, byte(3)?)?)?;
        assert!(!child.satisfiable()?);
        child.add(&ctx.ult(&x, byte(8)?)?)?;
        assert!(!child.satisfiable()?);

        // Diverge inside the first push, then revisit a shorter path.
        let mut right = parent.clone();
        right.add(&ctx.uge(&x, byte(5)?)?)?;
        right.add(&ctx.eq_(&x, byte(7)?)?)?;
        assert!(right.satisfiable()?);
        let mut outside = parent.clone();
        outside.add(&ctx.eq_(&x, byte(12)?)?)?;
        assert!(!outside.satisfiable()?);
        assert!(left.satisfiable()?);
        SOLVER_CACHE.with_borrow(|cache| {
            assert!(cache.contains_key(&parent.cache_id));
            for s in [&left, &right, &child, &outside] {
                assert!(!cache.contains_key(&s.cache_id));
            }
        });

        // Private model and assumption queries must use the requested path.
        assert_eq!(right.eval(&x)?, byte(7)?);
        assert!(!left.satisfiable_with_extra(&[ctx.eq_(&x, byte(7)?)?])?);
        assert_eq!(left.eval(&x)?, byte(3)?);
        child.simplify()?;
        assert!(!child.satisfiable()?);
        child.clear()?;
        child.add(&ctx.eq_(&x, byte(12)?)?)?;
        assert!(child.satisfiable()?);
        assert_eq!(child.eval(&x)?, byte(12)?);
        drop((left, right, parent));
        assert_eq!(shared(), Some(family));
        drop(outside);
        assert_eq!(shared(), None);
        Ok(())
    }

    #[test]
    fn branch_checks_respect_solver_options() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let flag = ctx.bools("flag")?;
        for (timeout, core) in [(Some(10_000), false), (None, true)] {
            let mut parent = Z3Solver::new_with_options(&ctx, timeout, core);
            parent.add(&flag)?;
            assert!(parent.satisfiable()?);
            assert!(parent.family.is_none());
            let mut branch = parent.clone();
            branch.add(&ctx.not(&flag)?)?;
            assert!(!branch.satisfiable()?);
            if core {
                let mut indices = branch.unsat_core()?;
                indices.sort_unstable();
                assert_eq!(indices, [0, 1]);
            }
        }
        Ok(())
    }

    #[test]
    fn branch_model_survives_assumptions_but_not_new_assertions() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bvs("x", 8)?;
        let byte = |n: u64| ctx.bvv(BitVec::from((n, 8)));
        let mut parent = Z3Solver::new(&ctx);
        parent.add(&ctx.ult(&x, byte(4)?)?)?;
        assert!(parent.satisfiable()?);
        let mut branch = parent.clone();
        branch.add(&ctx.ugt(&x, byte(0)?)?)?;
        assert!(branch.satisfiable()?);
        let value = branch.eval(&x)?;
        assert!(matches!(value.op(), AstOp::BVV(n) if (1..4).contains(&n.to_u64().unwrap())));
        let id = branch.cache_id;
        let isolated = || SOLVER_CACHE.with_borrow(|map| map[&id].isolated_model.is_some());
        assert!(isolated());
        let different = ctx.neq(&x, &value)?;
        assert!(branch.satisfiable_with_extra(std::slice::from_ref(&different))?);
        assert_eq!(branch.eval(&x)?, value);
        branch.add(&different)?;
        assert!(branch.satisfiable()?);
        assert!(!isolated());
        assert_ne!(branch.eval(&x)?, value);
        assert!(parent.satisfiable_with_extra(&[ctx.eq_(&x, value)?])?);
        Ok(())
    }

    #[test]
    fn possibility_checks_reuse_the_solver_without_reusing_the_verdict() -> Result<(), ClarirsError>
    {
        let ctx = Context::new();
        let mut s = Z3Solver::new(&ctx);
        let id = s.cache_id;
        let cached = || {
            SOLVER_CACHE.with(|solvers| {
                solvers
                    .borrow()
                    .get(&id)
                    .map(|entry| (entry.asserted, entry.last_check.is_some()))
            })
        };
        let x = ctx.bvs("x", 32)?;
        let seven = ctx.bvv(BitVec::from((7, 32)))?;
        let fixed = ctx.eq_(&x, &seven)?;
        s.add(&fixed)?;
        assert!(s.satisfiable()?);
        assert_eq!(cached(), Some((1, true)));

        assert!(!s.has_false(&fixed)?);
        assert_eq!(cached(), Some((1, false)));
        assert_eq!(s.eval(&x)?, seven);
        assert!(!s.has_true(&ctx.not(&fixed)?)?);
        assert_eq!(cached(), Some((1, false)));
        assert!(s.has_true(&fixed)?);
        assert!(s.satisfiable()?);
        assert_eq!(s.constraints()?, vec![fixed]);
        assert_eq!(cached(), Some((1, true)));
        Ok(())
    }

    #[test]
    fn candidate_queries_retain_only_one_provisional_solver() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bvs("x", 32)?;
        let fixed = ctx.eq_(&x, &ctx.bvv(BitVec::from((7, 32)))?)?;
        let mut original = Z3Solver::new(&ctx);
        original.add(&fixed)?;
        let mut branches = vec![original.clone(); 8];
        let cached =
            |s: &Z3Solver<'_>| SOLVER_CACHE.with(|cache| cache.borrow().contains_key(&s.cache_id));

        assert!(original.has_true(&fixed)?);
        assert!(cached(&original));
        assert!(original.satisfiable()?);
        for branch in &mut branches {
            assert!(branch.has_true(&fixed)?);
            assert!(!branch.has_false(&fixed)?);
            assert!(cached(branch));
            assert!(cached(&original));
        }
        assert_eq!(branches.iter().filter(|s| cached(s)).count(), 1);
        assert!(branches[0].has_true(&fixed)?);
        assert!(cached(&branches[0]));
        assert!(!cached(branches.last().unwrap()));
        Ok(())
    }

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
    fn interrupted_assumption_discards_only_the_backend() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let mut solver = Z3Solver::new_with_options(&ctx, None, true);
        let x = ctx.bvs("x", 32)?;
        let k = |v: u64| ctx.bvv(BitVec::from((v, 32)));
        let lower = ctx.ugt(&x, k(5)?)?;
        let below = ctx.ult(&x, k(3)?)?;
        let above = ctx.eq_(&x, k(6)?)?;
        solver.add(&lower)?;
        assert!(solver.satisfiable()?);

        // Use a deterministic resource limit on this one backend, avoiding
        // dependence on wall-clock time or machine speed.
        let id = solver.cache_id;
        let cached = || SOLVER_CACHE.with(|cache| cache.borrow().contains_key(&id));
        let mut params = RcParamSet::new()?;
        params.set_u32("rlimit", 1)?;
        SOLVER_CACHE.with(|cache| {
            cache
                .borrow_mut()
                .get_mut(&id)
                .unwrap()
                .solver
                .set_params(params)
        })?;
        assert!(matches!(
            solver.satisfiable_with_extra(std::slice::from_ref(&above)),
            Err(ClarirsError::SolverUnknown(_))
        ));
        assert!(!cached());
        assert_eq!(solver.constraints()?, vec![lower]);
        assert!(solver.satisfiable_with_extra(&[above])?);
        assert!(cached());
        assert!(!solver.satisfiable_with_extra(std::slice::from_ref(&below))?);
        assert!(cached());
        solver.add(&below)?;
        assert!(!solver.satisfiable()?);
        let mut core = solver.unsat_core()?;
        core.sort_unstable();
        assert_eq!(core, vec![0, 1]);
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
