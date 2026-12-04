use std::collections::BTreeSet;

use crate::claripy::ast::{and, or};
use crate::claripy::{dynsolver::DynSolver, prelude::*};
use clarirs_core::solver::HybridSolver;
use clarirs_core::solver_mixins::{
    ConcreteEarlyResolutionMixin, ModelCacheMixin, SimplificationMixin,
};
use clarirs_vsa::VSASolver;
use clarirs_z3::Z3Solver;
use num_bigint::BigInt;
use pyo3::types::{PyDict, PyTuple};

#[pyclass(name = "Solver", module = "angr.rustylib.claripy.solver", subclass)]
#[derive(Debug)]
pub struct PySolver {
    inner: DynSolver,
    #[pyo3(get, set)]
    timeout: Option<u32>,
    #[pyo3(get, set)]
    unsat_core: bool,
}

// Helper function to wrap a solver with mixins
fn wrap_solver<'c, S: Solver<'c>>(
    solver: S,
) -> SimplificationMixin<'c, ConcreteEarlyResolutionMixin<'c, S>> {
    SimplificationMixin::new(ConcreteEarlyResolutionMixin::new(solver))
}

// Wrap a Z3 solver in the caching stack used by the default `Solver` (and the
// composite/replacement/hybrid frontends, mirroring claripy): a
// `ModelCacheMixin` just above the backend caches satisfiability and models.
// `SolverCacheless` uses `wrap_solver` directly to omit this layer.
fn wrap_z3_cached<'c>(
    solver: Z3Solver<'c>,
) -> SimplificationMixin<'c, ConcreteEarlyResolutionMixin<'c, ModelCacheMixin<'c, Z3Solver<'c>>>> {
    wrap_solver(ModelCacheMixin::new(solver))
}

impl PySolver {
    /// Wrap a solver derived from `like` in `like`'s Python class, so a branch, blank copy,
    /// split or merge of a SolverReplacement (or any other subclass) stays an instance of it.
    fn wrap_like<'py>(
        like: &Bound<'py, Self>,
        solver: PySolver,
    ) -> Result<Bound<'py, PySolver>, ClaripyError> {
        let py = like.py();
        macro_rules! as_subclass {
            ($sub:ident) => {
                if like.is_instance_of::<$sub>() {
                    let init = PyClassInitializer::from(solver).add_subclass($sub);
                    return Ok(Bound::new(py, init)?.into_super());
                }
            };
        }
        as_subclass!(PyConcreteSolver);
        as_subclass!(PyZ3Solver);
        as_subclass!(PyCachelessSolver);
        as_subclass!(PyVSASolver);
        as_subclass!(PyHybridSolver);
        as_subclass!(PyReplacementSolver);
        as_subclass!(PyCompositeSolver);
        Ok(Bound::new(py, solver)?)
    }

    fn blank_copy_solver(&self) -> Result<PySolver, ClaripyError> {
        let mut copy = PySolver {
            inner: match &self.inner {
                DynSolver::Concrete(..) => {
                    DynSolver::Concrete(ConcreteSolver::new(&GLOBAL_CONTEXT))
                }
                DynSolver::Z3(..) => DynSolver::Z3(wrap_z3_cached(Z3Solver::new_with_options(
                    &GLOBAL_CONTEXT,
                    self.timeout,
                    self.unsat_core,
                ))),
                DynSolver::Z3Cacheless(..) => DynSolver::Z3Cacheless(wrap_solver(
                    Z3Solver::new_with_options(&GLOBAL_CONTEXT, self.timeout, self.unsat_core),
                )),
                DynSolver::Vsa(..) => DynSolver::Vsa(wrap_solver(VSASolver::new(&GLOBAL_CONTEXT))),
                DynSolver::Hybrid(..) => {
                    DynSolver::Hybrid(wrap_solver(HybridSolver::new_with_options(
                        &GLOBAL_CONTEXT,
                        wrap_solver(VSASolver::new(&GLOBAL_CONTEXT)),
                        wrap_z3_cached(Z3Solver::new_with_options(
                            &GLOBAL_CONTEXT,
                            self.timeout,
                            self.unsat_core,
                        )),
                        self.inner.approximate_first(),
                    )))
                }
                DynSolver::Replacement(..) => {
                    let mut solver = ReplacementSolver::new_with_options(
                        wrap_z3_cached(Z3Solver::new_with_options(
                            &GLOBAL_CONTEXT,
                            self.timeout,
                            self.unsat_core,
                        )),
                        self.inner.auto_replace(),
                    );
                    solver.set_ignore_annotations(self.inner.ignore_annotations())?;
                    DynSolver::Replacement(solver)
                }
                DynSolver::Composite(..) => DynSolver::Composite(CompositeSolver::new(
                    &GLOBAL_CONTEXT,
                    wrap_z3_cached(Z3Solver::new_with_options(
                        &GLOBAL_CONTEXT,
                        self.timeout,
                        self.unsat_core,
                    )),
                )),
            },
            timeout: self.timeout,
            unsat_core: self.unsat_core,
        };
        if self.inner.fresh_solver_for_single_eval() {
            copy.inner.set_fresh_solver_for_single_eval(true);
        }
        if self.inner.packed_batch_eval() {
            copy.inner.set_packed_batch_eval(true);
        }
        Ok(copy)
    }

    /// Build the Python object of a new solver. `fresh_solver_for_single_eval` and `packed_batch_eval` turn
    /// their flags on, and the solver also has a flag when the process-wide setting of this flag is on.
    fn init(
        mut inner: DynSolver,
        timeout: Option<u32>,
        unsat_core: bool,
        fresh_solver_for_single_eval: bool,
        packed_batch_eval: bool,
    ) -> PyClassInitializer<Self> {
        if fresh_solver_for_single_eval {
            inner.set_fresh_solver_for_single_eval(true);
        }
        if packed_batch_eval {
            inner.set_packed_batch_eval(true);
        }
        PyClassInitializer::from(PySolver {
            inner,
            timeout,
            unsat_core,
        })
    }

    /// Extract the `exact` Python kwarg into an `Option<bool>`.
    fn extract_exact(exact: Option<Bound<PyAny>>) -> Option<bool> {
        exact.and_then(|e| e.extract::<bool>().ok())
    }

    /// Calls `f` with a mutable reference to a solver that includes the given
    /// extra constraints. When no extra constraints are provided, `f` receives
    /// `&mut self.inner` directly, avoiding a clone.
    ///
    /// When `exact` is `Some(true)` and this is a Hybrid solver, the closure
    /// receives only the exact (Z3) backend. When `Some(false)`, only the
    /// approximate (VSA) backend. Otherwise the full hybrid dispatch is used.
    fn with_extra_constraints<T>(
        &mut self,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<bool>,
        f: impl FnOnce(&mut DynSolver) -> Result<T, ClaripyError>,
    ) -> Result<T, ClaripyError> {
        let asts: Vec<AstRef<'static>> = extra_constraints
            .into_iter()
            .flatten()
            .map(|c| c.inner.clone())
            .collect();
        let has_extra = !asts.is_empty();
        let needs_sub_solver = exact.is_some() && matches!(&self.inner, DynSolver::Hybrid(_));

        if has_extra || needs_sub_solver {
            let mut solver = match (exact, &self.inner) {
                (Some(true), DynSolver::Hybrid(h)) => {
                    DynSolver::Z3(h.inner().inner().exact().clone())
                }
                (Some(false), DynSolver::Hybrid(h)) => {
                    DynSolver::Vsa(h.inner().inner().approximate().clone())
                }
                _ => self.inner.clone(),
            };
            for constraint in &asts {
                solver.add(constraint)?;
            }
            f(&mut solver)
        } else {
            f(&mut self.inner)
        }
    }
}

impl PySolver {
    fn eval_ast_impl<'py>(
        &mut self,
        py: Python<'py>,
        expr: Bound<'py, Base>,
        n: u32,
        unique: bool,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> Result<Vec<Bound<'py, Base>>, ClaripyError> {
        let exact = Self::extract_exact(exact);
        let ast = expr.get().ast();
        self.with_extra_constraints(extra_constraints, exact, |solver| {
            let solutions = if unique {
                solver.eval_unique(&ast)?
            } else {
                solver.eval_n(&ast, n)?
            };
            solutions
                .into_iter()
                .map(|sol| Base::from_ast(py, sol))
                .collect()
        })
    }

    fn eval_values_impl<'py>(
        &mut self,
        py: Python<'py>,
        expr: Bound<'py, Base>,
        n: u32,
        unique: bool,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        match self.eval_ast_impl(py, expr, n, unique, extra_constraints, exact) {
            Ok(results) => results
                .into_iter()
                .filter_map(|r| {
                    if let Ok(bv_value) = r.cast::<BV>() {
                        if let AstOp::BVV(bv) = bv_value.get().inner.op() {
                            Some(bv.to_biguint().into_bound_py_any(py))
                        } else {
                            None
                        }
                    } else if let Ok(bool_value) = r.cast::<Bool>() {
                        if let AstOp::BoolV(b) = bool_value.get().inner.op() {
                            Some(b.into_bound_py_any(py))
                        } else {
                            None
                        }
                    } else if let Ok(fp_value) = r.cast::<FP>() {
                        if let AstOp::FPV(fp) = fp_value.get().inner.op() {
                            fp.to_f64().map(|f| f.into_bound_py_any(py))
                        } else {
                            None
                        }
                    } else if let Ok(string_value) = r.cast::<PyAstString>() {
                        if let AstOp::StringV(s) = string_value.get().inner.op() {
                            Some(s.into_bound_py_any(py))
                        } else {
                            None
                        }
                    } else {
                        Some(Err(ClaripyError::UnsupportedOperation(
                            "eval: Unsupported type".to_string(),
                        )
                        .into()))
                    }
                })
                .collect::<Result<Vec<Bound<PyAny>>, pyo3::PyErr>>(),
            Err(e) => {
                if e.to_string().contains("UNSAT") {
                    Ok(vec![]) // Return empty list on UNSAT
                } else {
                    Err(e.into())
                }
            }
        }
    }

}

#[pymethods]
impl PySolver {
    #[new]
    #[pyo3(signature = (timeout = None, track = false, fresh_solver_for_single_eval = false, packed_batch_eval = false))]
    fn new(
        timeout: Option<u32>,
        track: bool,
        fresh_solver_for_single_eval: bool,
        packed_batch_eval: bool,
    ) -> Result<PyClassInitializer<Self>, ClaripyError> {
        Ok(Self::init(
            DynSolver::Z3(wrap_z3_cached(Z3Solver::new_with_options(
                &GLOBAL_CONTEXT,
                timeout,
                track,
            ))),
            timeout,
            track,
            fresh_solver_for_single_eval,
            packed_batch_eval,
        ))
    }

    #[getter]
    fn constraints<'py>(&self, py: Python<'py>) -> Result<Vec<Bound<'py, Bool>>, ClaripyError> {
        self.inner
            .constraints()?
            .iter()
            .map(|c| Bool::new(py, c))
            .collect::<Result<Vec<_>, _>>()
    }

    #[getter]
    fn variables(&self) -> Result<BTreeSet<String>, ClaripyError> {
        Ok(self
            .inner
            .variables()?
            .iter()
            .map(|s| s.to_string())
            .collect())
    }

    fn blank_copy<'py>(slf: &Bound<'py, Self>) -> Result<Bound<'py, PySolver>, ClaripyError> {
        let solver = slf.borrow().blank_copy_solver()?;
        Self::wrap_like(slf, solver)
    }

    fn branch<'py>(slf: &Bound<'py, Self>) -> Result<Bound<'py, PySolver>, ClaripyError> {
        let this = slf.borrow();
        let solver = PySolver {
            inner: this.inner.clone(),
            timeout: this.timeout,
            unsat_core: this.unsat_core,
        };
        drop(this);
        Self::wrap_like(slf, solver)
    }

    /// Split into one solver per independent (variable-connected) constraint
    /// group, like claripy's `constrained_frontend.split()`. Each returned
    /// solver is a blank copy of this one holding one group's constraints.
    fn split<'py>(slf: &Bound<'py, Self>) -> Result<Vec<Bound<'py, PySolver>>, ClaripyError> {
        let this = slf.borrow();
        let constraints = this.inner.constraints()?;

        // Group constraints by shared variables (transitively).
        let mut groups: Vec<(BTreeSet<InternedString>, Vec<AstRef<'static>>)> = Vec::new();
        for constraint in constraints {
            let vars = constraint.variables().clone();
            let (mut merged_vars, mut merged_constraints) = (vars, vec![constraint]);
            let mut remaining = Vec::with_capacity(groups.len());
            for (group_vars, group_constraints) in groups {
                if group_vars.intersection(&merged_vars).next().is_some() {
                    merged_vars.extend(group_vars);
                    merged_constraints.extend(group_constraints);
                } else {
                    remaining.push((group_vars, group_constraints));
                }
            }
            remaining.push((merged_vars, merged_constraints));
            groups = remaining;
        }

        groups
            .into_iter()
            .map(|(_, group_constraints)| {
                let mut solver = this.inner.clone();
                solver.clear()?;
                for constraint in &group_constraints {
                    solver.add(constraint)?;
                }
                Self::wrap_like(
                    slf,
                    PySolver {
                        inner: solver,
                        timeout: this.timeout,
                        unsat_core: this.unsat_core,
                    },
                )
            })
            .collect()
    }

    #[pyo3(signature = (others, merge_conditions, common_ancestor = None))]
    fn merge<'py>(
        slf: &Bound<'py, Self>,
        py: Python<'py>,
        others: Vec<Bound<'py, PySolver>>,
        merge_conditions: Vec<Bound<'py, Bool>>,
        common_ancestor: Option<Bound<'py, PySolver>>,
    ) -> Result<(bool, Bound<'py, PySolver>), ClaripyError> {
        let merged = if let Some(ancestor) = &common_ancestor {
            // Branch from common ancestor
            let merged_bound = PySolver::branch(ancestor)?;

            // Add Or(*merge_conditions)
            let or_args: Vec<Bound<PyAny>> =
                merge_conditions.into_iter().map(|c| c.into_any()).collect();
            let or_expr = or(py, or_args)?;
            let or_expr_any = or_expr.into_any();
            merged_bound.borrow_mut().add(or_expr_any)?;

            merged_bound
        } else {
            // Create a blank copy
            let merged_bound = PySolver::blank_copy(slf)?;

            // Build options: for each solver and merge condition, create And(condition, *constraints)
            let mut options = Vec::new();

            // Process self first
            let self_constraints = slf.borrow().constraints(py)?;
            let mut self_and_args: Vec<Bound<PyAny>> = vec![merge_conditions[0].clone().into_any()];
            self_and_args.extend(self_constraints.into_iter().map(|c| c.into_any()));
            let self_and_expr = and(py, self_and_args)?;
            options.push(self_and_expr);

            // Process others
            for (other, condition) in others.iter().zip(merge_conditions.iter().skip(1)) {
                let other_constraints = other.borrow().constraints(py)?;
                let mut other_and_args: Vec<Bound<PyAny>> = vec![condition.clone().into_any()];
                other_and_args.extend(other_constraints.into_iter().map(|c| c.into_any()));
                let other_and_expr = and(py, other_and_args)?;
                options.push(other_and_expr);
            }

            // Add Or(*options) to the merged solver
            let or_expr = or(py, options.into_iter().map(|o| o.into_any()).collect())?;
            let or_expr_any = or_expr.into_any();
            merged_bound.borrow_mut().add(or_expr_any)?;

            merged_bound
        };

        Ok((
            matches!(
                slf.borrow().inner,
                DynSolver::Z3(..)
                    | DynSolver::Z3Cacheless(..)
                    | DynSolver::Hybrid(..)
                    | DynSolver::Replacement(..)
                    | DynSolver::Composite(..)
            ),
            merged,
        ))
    }

    #[pyo3(signature = (exprs))]
    fn add<'py>(
        &mut self,
        exprs: Bound<'py, PyAny>,
    ) -> Result<Vec<Bound<'py, Bool>>, ClaripyError> {
        // First try to handle as a single Bool, then as an iterable of them.
        let py = exprs.py();
        let bool_exprs = if let Ok(coerced) = exprs.extract::<Bool>() {
            vec![coerced.inner.clone()]
        } else if let Ok(iter) = exprs.try_iter() {
            // Convert iterable of expressions to Vec<AstRef>
            iter.map(|expr_result| {
                let expr = expr_result
                    .map_err(|e| ClaripyError::TypeError(format!("add: iteration error: {e}")))?;
                expr.extract::<Bool>()
                    .map(|b| b.inner.clone())
                    .map_err(|_| {
                        ClaripyError::TypeError("add: expression must be a boolean".to_string())
                    })
            })
            .collect::<Result<Vec<_>, _>>()?
        } else {
            return Err(ClaripyError::TypeError(
                "add: expression must be a boolean or iterable of booleans".to_string(),
            ));
        };

        // Skip exact duplicates of stored (or earlier-in-batch) constraints before
        // storing, like claripy's ConstraintDeduplicatorMixin: a merge that re-adds
        // both sides' constraint lists must not double the solver each time.
        // Return only the constraints actually added.
        let mut seen: std::collections::HashSet<u64> =
            self.inner.constraints()?.iter().map(|c| c.hash()).collect();
        let mut added = Vec::with_capacity(bool_exprs.len());
        for ast in bool_exprs {
            if !seen.insert(ast.hash()) {
                continue;
            }
            self.inner.add(&ast)?;
            if ast.simplify()?.is_true() {
                continue;
            }
            added.push(Bool::new(py, &ast)?);
        }

        Ok(added)
    }

    fn simplify(&mut self) -> Result<(), ClaripyError> {
        self.inner.simplify()?;
        Ok(())
    }

    /// Free memory associated with the solver by clearing internal caches.
    ///
    /// claripy exposes this as a memory-management hint; clarirs manages its
    /// caches internally, so this is a no-op that exists for API parity (angr
    /// calls `state.solver.downsize()`). It never affects results.
    fn downsize(&self) {}

    /// Render the solver's constraints as a self-contained SMT-LIB 2 benchmark
    /// string, mirroring claripy's `solver._get_solver().to_smt2()`. rex's CGC
    /// exploit generation slices this output line-wise, so it keeps z3's
    /// two-line header and `(check-sat)` footer framing.
    fn to_smt2(&self) -> Result<String, ClaripyError> {
        Ok(clarirs_core::smtlib::constraints_to_smtlib(
            &self.inner.constraints()?,
        )?)
    }

    #[pyo3(signature = (extra_constraints = None, exact = None))]
    fn satisfiable<'py>(
        &mut self,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> Result<bool, ClaripyError> {
        let exact = Self::extract_exact(exact);
        // Fast path: scoped extra-constraint checks reuse the persistent
        // incremental backend solvers instead of cloning cold copies.
        if exact.is_none() || !matches!(&self.inner, DynSolver::Hybrid(_)) {
            let asts: Vec<AstRef<'static>> = extra_constraints
                .into_iter()
                .flatten()
                .map(|c| c.inner.clone())
                .collect();
            return Ok(self.inner.satisfiable_with_extra(&asts)?);
        }
        self.with_extra_constraints(extra_constraints, exact, |solver| Ok(solver.satisfiable()?))
    }

    #[pyo3(signature = (extra_constraints = None))]
    fn unsat_core(
        &mut self,
        extra_constraints: Option<Vec<Bool>>,
    ) -> Result<Vec<usize>, ClaripyError> {
        let extras: Vec<AstRef<'static>> = extra_constraints
            .iter()
            .flatten()
            .map(|c| c.inner.clone())
            .collect();
        if extras.is_empty() {
            return Ok(self.inner.unsat_core()?);
        }
        // The core names positions in `constraints` followed by the extra
        // constraints. The extras are added to a copy of this solver, and a
        // composite copy can regroup its constraints as they go in, so map
        // the copy's indices back to that order.
        let mut order = self.inner.constraints()?;
        order.extend(extras);
        self.with_extra_constraints(extra_constraints, None, |solver| {
            let local = solver.constraints()?;
            solver
                .unsat_core()?
                .into_iter()
                .map(|i| {
                    local
                        .get(i)
                        .and_then(|c| order.iter().position(|a| a == c))
                        .ok_or_else(|| {
                            ClarirsError::InvalidArguments(format!(
                                "unsat core index {i} names no constraint of the solver"
                            ))
                            .into()
                        })
                })
                .collect()
        })
    }

    #[pyo3(signature = (expr, n, extra_constraints = None, exact = None))]
    fn eval_to_ast<'py>(
        &mut self,
        py: Python<'py>,
        expr: Bound<'py, Base>,
        n: u32,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> Result<Vec<Bound<'py, Base>>, ClaripyError> {
        self.eval_ast_impl(py, expr, n, false, extra_constraints, exact)
    }

    #[pyo3(signature = (expr, n, extra_constraints = None, exact = None))]
    fn eval<'py>(
        &mut self,
        py: Python<'py>,
        expr: Bound<'py, Base>,
        n: u32,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        self.eval_values_impl(py, expr, n, false, extra_constraints, exact)
    }

    /// Run `eval(expr, 2)` for a uniqueness check. One value is the only solution, and no value
    /// means unsatisfiable. Two values only mean that more than one solution exists.
    #[pyo3(signature = (expr, extra_constraints = None, exact = None))]
    fn eval_unique<'py>(
        &mut self,
        py: Python<'py>,
        expr: Bound<'py, Base>,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        self.eval_values_impl(py, expr, 2, true, extra_constraints, exact)
    }

    /// Returns up to `n` distinct tuples, each holding one value per
    /// expression, with all values in a tuple drawn from a single model
    /// (claripy semantics).
    #[pyo3(signature = (exprs, n, extra_constraints = None, exact = None))]
    fn batch_eval<'py>(
        &mut self,
        py: Python<'py>,
        exprs: Vec<Bound<'py, Base>>,
        n: u32,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Vec<Bound<'py, PyTuple>>> {
        if exprs.is_empty() {
            return Ok(vec![PyTuple::empty(py)]);
        }

        let asts: Vec<AstRef<'static>> = exprs.iter().map(|expr| expr.get().ast()).collect();
        let exact = Self::extract_exact(exact);

        let rows: Vec<Vec<AstRef<'static>>> = self
            .with_extra_constraints(extra_constraints, exact, |solver| {
                Ok(solver.batch_eval_n(&asts, n)?)
            })
            .map_err(PyErr::from)?;

        let to_py = |ast: &AstRef<'static>| -> PyResult<Bound<'py, PyAny>> {
            Ok(match ast.op() {
                AstOp::BVV(bv) => bv.to_biguint().into_bound_py_any(py)?,
                AstOp::BoolV(b) => b.into_bound_py_any(py)?,
                AstOp::FPV(fp) => fp
                    .to_f64()
                    .ok_or_else(|| {
                        ClaripyError::UnsupportedOperation(
                            "batch_eval: non-finite float solution".to_string(),
                        )
                    })?
                    .into_bound_py_any(py)?,
                AstOp::StringV(s) => s.into_bound_py_any(py)?,
                _ => {
                    return Err(ClaripyError::UnsupportedOperation(
                        "batch_eval: solver returned a non-constant solution".to_string(),
                    )
                    .into());
                }
            })
        };

        let mut tuples = Vec::with_capacity(rows.len());
        for row in &rows {
            let values = row.iter().map(&to_py).collect::<PyResult<Vec<_>>>()?;
            tuples.push(PyTuple::new(py, values)?);
        }
        Ok(tuples)
    }

    #[pyo3(signature = (expr, value, extra_constraints = None, exact = None))]
    fn solution(
        &mut self,
        expr: CoerceBase,
        value: Bound<PyAny>,
        extra_constraints: Option<Vec<Bound<Bool>>>,
        exact: Option<Bound<PyAny>>,
    ) -> Result<bool, ClaripyError> {
        let exact = Self::extract_exact(exact);
        let expr = expr.0;

        /// The error for a `value` that does not coerce to `expr`'s sort.
        fn cannot_coerce(value: &Bound<'_, PyAny>, sort: &str) -> ClaripyError {
            match value.get_type().name().and_then(|n| n.extract::<String>()) {
                Ok(value_type) => {
                    ClaripyError::TypeError(format!("can't coerce a {value_type} to a {sort} ast"))
                }
                Err(e) => e.into(),
            }
        }

        self.with_extra_constraints(
            extra_constraints.map(|v| {
                v.into_iter()
                    .map(|c| Bool {
                        inner: c.get().inner.clone(),
                    })
                    .collect()
            }),
            exact,
            |solver| {
                let value = match expr.ast_type() {
                    AstType::Bool => value
                        .extract::<Bool>()
                        .map(|v| v.inner.clone())
                        .map_err(|_| cannot_coerce(&value, "bool"))?,
                    AstType::BitVec(_) => value
                        .extract::<CoerceBV>()
                        .map_err(|_| cannot_coerce(&value, "bv"))?
                        .unpack_like(&expr)?,
                    AstType::Float(_) => value
                        .extract::<CoerceFP>()
                        .map_err(|_| cannot_coerce(&value, "float"))?
                        .unpack_like(&expr)?,
                    AstType::String => value
                        .extract::<CoerceString>()
                        .map(|v| v.0)
                        .map_err(|_| cannot_coerce(&value, "string"))?,
                };
                Ok(solver.has_true(&solver.context().eq_(&expr, &value)?)?)
            },
        )
    }

    #[pyo3(signature = (expr, extra_constraints = None, exact = None))]
    fn is_true<'py>(
        &mut self,
        expr: Bool,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> Result<bool, ClaripyError> {
        let exact = Self::extract_exact(exact);
        if let AstOp::BoolV(b) = expr.inner.op() {
            return Ok(*b);
        }
        self.with_extra_constraints(extra_constraints, exact, |solver| {
            Ok(solver.is_true(&expr.inner)?)
        })
    }

    #[pyo3(signature = (expr, extra_constraints = None, exact = None))]
    fn is_false<'py>(
        &mut self,
        expr: Bool,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> Result<bool, ClaripyError> {
        let exact = Self::extract_exact(exact);
        if let AstOp::BoolV(b) = expr.inner.op() {
            return Ok(!*b);
        }
        self.with_extra_constraints(extra_constraints, exact, |solver| {
            Ok(solver.is_false(&expr.inner)?)
        })
    }

    #[pyo3(signature = (expr, extra_constraints = None, exact = None))]
    fn has_true<'py>(
        &mut self,
        expr: Bound<Bool>,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> Result<bool, ClaripyError> {
        let exact = Self::extract_exact(exact);
        self.with_extra_constraints(extra_constraints, exact, |solver| {
            Ok(solver.has_true(&expr.get().inner)?)
        })
    }

    #[pyo3(signature = (expr, extra_constraints = None, exact = None))]
    fn has_false<'py>(
        &mut self,
        expr: Bound<Bool>,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
    ) -> Result<bool, ClaripyError> {
        let exact = Self::extract_exact(exact);
        self.with_extra_constraints(extra_constraints, exact, |solver| {
            Ok(solver.has_false(&expr.get().inner)?)
        })
    }

    #[pyo3(signature = (expr, extra_constraints = None, exact = None, signed = false))]
    fn min<'py>(
        &mut self,
        expr: Bound<'py, BV>,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
        signed: bool,
    ) -> Result<BigInt, ClaripyError> {
        let exact = Self::extract_exact(exact);
        self.with_extra_constraints(extra_constraints, exact, |solver| {
            let result = if signed {
                solver.min_signed(&expr.get().inner)?
            } else {
                solver.min_unsigned(&expr.get().inner)?
            };

            // The bound is a BVV; a signed query reads it as two's complement.
            match result.op() {
                AstOp::BVV(bv) if signed => Ok(bv.to_bigint()),
                AstOp::BVV(bv) => Ok(BigInt::from(bv.to_biguint())),
                _ => Err(ClaripyError::TypeError(
                    "min: expression must be a bitvector".to_string(),
                )),
            }
        })
    }

    #[pyo3(signature = (expr, extra_constraints = None, exact = None, signed = false))]
    fn max<'py>(
        &mut self,
        expr: Bound<'py, BV>,
        extra_constraints: Option<Vec<Bool>>,
        exact: Option<Bound<'py, PyAny>>,
        signed: bool,
    ) -> Result<BigInt, ClaripyError> {
        let exact = Self::extract_exact(exact);
        self.with_extra_constraints(extra_constraints, exact, |solver| {
            let result = if signed {
                solver.max_signed(&expr.get().inner)?
            } else {
                solver.max_unsigned(&expr.get().inner)?
            };

            // The bound is a BVV; a signed query reads it as two's complement.
            match result.op() {
                AstOp::BVV(bv) if signed => Ok(bv.to_bigint()),
                AstOp::BVV(bv) => Ok(BigInt::from(bv.to_biguint())),
                _ => Err(ClaripyError::TypeError(
                    "max: expression must be a bitvector".to_string(),
                )),
            }
        })
    }

    /// Add an explicit replacement mapping. The solver will replace occurrences
    /// of `old` with `new` in all future queries. Only supported for
    /// SolverReplacement.
    fn add_replacement<'py>(
        &mut self,
        old: Bound<'py, Base>,
        new: Bound<'py, PyAny>,
    ) -> Result<(), ClaripyError> {
        // Python claripy converted a bool or int `new` to BoolV or `BVV(old.length)`, and ignored other values.
        let new_dyn: AstRef<'static> = if let Ok(base) = new.cast::<Base>() {
            base.get().ast()
        } else if !new.is_instance_of::<pyo3::types::PyInt>() {
            return Ok(());
        } else if let Ok(bv_old) = old.cast::<BV>() {
            match new.extract::<CoerceBV>() {
                Ok(v) => v.unpack_like(&bv_old.get().inner)?,
                Err(_) => return Ok(()),
            }
        } else if old.cast::<Bool>().is_ok() {
            match new.extract::<BigInt>() {
                Ok(i) => GLOBAL_CONTEXT.boolv(i != BigInt::ZERO)?,
                Err(_) => return Ok(()),
            }
        } else {
            return Ok(());
        };
        let old_dyn = old.get().ast();
        self.inner.add_replacement(old_dyn, new_dyn)?;
        Ok(())
    }

    /// Clear all replacements. Only supported for SolverReplacement.
    fn clear_replacements(&mut self) -> Result<(), ClaripyError> {
        self.inner.clear_replacements()?;
        Ok(())
    }

    /// `expr` with every registered replacement applied, without evaluating it.
    /// Only supported for SolverReplacement.
    fn apply_replacements<'py>(
        &self,
        py: Python<'py>,
        expr: Bound<'py, Base>,
    ) -> Result<Bound<'py, Base>, ClaripyError> {
        let replaced = self.inner.apply_replacements(&expr.get().ast())?;
        Base::from_ast(py, replaced)
    }

    /// The replacement registered for `expr`, or None. Annotations on `expr` are
    /// ignored. Only supported for SolverReplacement.
    fn get_replacement<'py>(
        &self,
        py: Python<'py>,
        expr: Bound<'py, Base>,
    ) -> Result<Option<Bound<'py, Base>>, ClaripyError> {
        match self.inner.get_replacement(&expr.get().ast())? {
            Some(ast) => Ok(Some(Base::from_ast(py, ast)?)),
            None => Ok(None),
        }
    }

    /// The registered replacements as `{Base.hash(): replacement}`. The keys are the u64
    /// structural hashes, which differ from the results of `hash()` in Python.
    /// Only supported for SolverReplacement.
    #[getter]
    fn replacements<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyDict>, ClaripyError> {
        let dict = PyDict::new(py);
        for (hash, ast) in self.inner.replacements()? {
            dict.set_item(*hash, Base::from_ast(py, ast.clone())?)?;
        }
        Ok(dict)
    }

    /// The number of registered replacements. Only SolverReplacement supports this.
    #[getter]
    fn replacement_count(&self) -> Result<usize, ClaripyError> {
        Ok(self.inner.replacements()?.len())
    }

    /// Return `(hash of the constraint sequence, hash of the replacement map)`. Solvers with equal
    /// signatures have identical content, so a query gets the same answer.
    /// Only SolverReplacement supports this.
    #[getter]
    fn signature(&self) -> Result<(u64, u64), ClaripyError> {
        Ok(self.inner.signature()?)
    }

    /// Copy every replacement registered on `other` into this solver. Only supported
    /// for SolverReplacement.
    fn import_replacements<'py>(
        &mut self,
        other: Bound<'py, PySolver>,
    ) -> Result<(), ClaripyError> {
        self.inner.import_replacements(&other.borrow().inner)?;
        Ok(())
    }

    /// Whether replacements also apply to the expressions that only differ from the replaced expression
    /// in annotations. Only SolverReplacement supports turning this on.
    #[getter]
    fn ignore_annotations(&self) -> bool {
        self.inner.ignore_annotations()
    }

    #[setter]
    fn set_ignore_annotations(&mut self, ignore_annotations: bool) -> Result<(), ClaripyError> {
        self.inner.set_ignore_annotations(ignore_annotations)?;
        Ok(())
    }

    /// Whether `eval(expr, 1)` solves on a fresh z3 solver. By default, the value comes from the model of the
    /// persistent z3 solver, which also answers `satisfiable` and `batch_eval(exprs, 1)`. The two solvers can
    /// select different values for an expression with several solutions.
    ///
    /// The flag only applies to `eval(expr, 1)`. See `packed_batch_eval` for the other evaluations.
    ///
    /// Branches, blank copies, splits, merges and pickles of the solver keep the flag. Solvers without a z3
    /// backend ignore the flag.
    #[getter]
    fn fresh_solver_for_single_eval(&self) -> bool {
        self.inner.fresh_solver_for_single_eval()
    }

    #[setter]
    fn set_fresh_solver_for_single_eval(&mut self, enabled: bool) {
        self.inner.set_fresh_solver_for_single_eval(enabled);
    }

    /// Whether the solver enumerates several values on a packed bitvector. By default, the solver enumerates
    /// the values of `eval(expr, n)` and the rows of `batch_eval(exprs, n)` on one z3 solver with a blocking
    /// clause for each row, and it answers a row from its cached models when it can. With the flag,
    /// `eval(expr, n)` with `n != 1` excludes the found values inside a `push` scope of a fresh z3 solver,
    /// and `batch_eval(exprs, n)` packs the expressions into one bitvector and enumerates the values of the
    /// bitvector.
    ///
    /// The flag does not apply to `eval(expr, 1)`. See `fresh_solver_for_single_eval`.
    ///
    /// Branches, blank copies, splits, merges and pickles of the solver keep the flag. Solvers without a z3
    /// backend ignore the flag.
    #[getter]
    fn packed_batch_eval(&self) -> bool {
        self.inner.packed_batch_eval()
    }

    #[setter]
    fn set_packed_batch_eval(&mut self, enabled: bool) {
        self.inner.set_packed_batch_eval(enabled);
    }

    fn __getstate__<'py>(&self, py: Python<'py>) -> Result<Bound<'py, PyTuple>, ClaripyError> {
        // Get the solver type
        let solver_type = match &self.inner {
            DynSolver::Concrete(..) => "Concrete",
            DynSolver::Z3(..) => "Z3",
            DynSolver::Z3Cacheless(..) => "Z3Cacheless",
            DynSolver::Vsa(..) => "Vsa",
            DynSolver::Hybrid(..) => "Hybrid",
            DynSolver::Replacement(..) => "Replacement",
            DynSolver::Composite(..) => "Composite",
        };

        // Get the constraints
        let constraints = self.constraints(py)?;

        // Return a tuple of (solver_type, constraints, flag, ignore_annotations, fresh_solver_for_single_eval,
        // packed_batch_eval).
        // The flag is per-type: auto_replace for the Replacement solver,
        // approximate_first for the Hybrid solver, unused otherwise.
        let flag = match &self.inner {
            DynSolver::Hybrid(..) => self.inner.approximate_first(),
            _ => self.inner.auto_replace(),
        };
        Ok(PyTuple::new(
            py,
            vec![
                solver_type.into_bound_py_any(py)?,
                constraints.into_bound_py_any(py)?,
                flag.into_bound_py_any(py)?,
                self.inner.ignore_annotations().into_bound_py_any(py)?,
                self.inner
                    .fresh_solver_for_single_eval()
                    .into_bound_py_any(py)?,
                self.inner.packed_batch_eval().into_bound_py_any(py)?,
            ],
        )?)
    }

    fn __setstate__<'py>(
        &mut self,
        _py: Python<'py>,
        state: Bound<'py, PyTuple>,
    ) -> Result<(), ClaripyError> {
        // Extract solver type and constraints from the state tuple
        let solver_type: String = state.get_item(0)?.extract()?;
        let constraints: Vec<Bound<'py, Bool>> = state.get_item(1)?.extract()?;
        // The per-type flag (auto_replace / approximate_first) was added later;
        // older state tuples lack it.
        let flag: Option<bool> = state.get_item(2).ok().and_then(|v| v.extract().ok());
        // Default to claripy's `True` for Replacement, `False` for Hybrid.
        let auto_replace = flag.unwrap_or(true);
        let approximate_first = flag.unwrap_or(false);
        let ignore_annotations: bool = state
            .get_item(3)
            .ok()
            .and_then(|v| v.extract().ok())
            .unwrap_or(false);
        let fresh_solver_for_single_eval: bool = state
            .get_item(4)
            .ok()
            .and_then(|v| v.extract().ok())
            .unwrap_or(false);
        // `fresh_solver_for_single_eval` used to select the packed evaluation too, so a state tuple without
        // `packed_batch_eval` takes the value of `fresh_solver_for_single_eval`
        let packed_batch_eval: bool = state
            .get_item(5)
            .ok()
            .and_then(|v| v.extract().ok())
            .unwrap_or(fresh_solver_for_single_eval);

        // Create a new solver based on the type
        self.inner = match solver_type.as_str() {
            "Concrete" => DynSolver::Concrete(ConcreteSolver::new(&GLOBAL_CONTEXT)),
            "Z3" => DynSolver::Z3(wrap_z3_cached(Z3Solver::new_with_timeout(
                &GLOBAL_CONTEXT,
                self.timeout,
            ))),
            "Z3Cacheless" => DynSolver::Z3Cacheless(wrap_solver(Z3Solver::new_with_timeout(
                &GLOBAL_CONTEXT,
                self.timeout,
            ))),
            "Vsa" => DynSolver::Vsa(wrap_solver(VSASolver::new(&GLOBAL_CONTEXT))),
            "Hybrid" => DynSolver::Hybrid(wrap_solver(HybridSolver::new_with_options(
                &GLOBAL_CONTEXT,
                wrap_solver(VSASolver::new(&GLOBAL_CONTEXT)),
                wrap_z3_cached(Z3Solver::new_with_timeout(&GLOBAL_CONTEXT, self.timeout)),
                approximate_first,
            ))),
            "Replacement" => {
                let mut solver = ReplacementSolver::new_with_options(
                    wrap_z3_cached(Z3Solver::new_with_timeout(&GLOBAL_CONTEXT, self.timeout)),
                    auto_replace,
                );
                solver.set_ignore_annotations(ignore_annotations)?;
                DynSolver::Replacement(solver)
            }
            "Composite" => DynSolver::Composite(CompositeSolver::new(
                &GLOBAL_CONTEXT,
                wrap_z3_cached(Z3Solver::new_with_timeout(&GLOBAL_CONTEXT, self.timeout)),
            )),
            _ => {
                return Err(ClaripyError::TypeError(format!(
                    "Unknown solver type: {solver_type}"
                )));
            }
        };
        if fresh_solver_for_single_eval {
            self.inner.set_fresh_solver_for_single_eval(true);
        }
        if packed_batch_eval {
            self.inner.set_packed_batch_eval(true);
        }

        // Add the constraints to the solver
        for constraint in constraints {
            self.inner.add(&constraint.get().inner)?;
        }

        Ok(())
    }
}

#[pyclass(extends = PySolver, name = "SolverConcrete", module = "angr.rustylib.claripy.solver")]
pub struct PyConcreteSolver;

#[pymethods]
impl PyConcreteSolver {
    #[new]
    fn new() -> Result<PyClassInitializer<Self>, ClaripyError> {
        Ok(PyClassInitializer::from(PySolver {
            inner: DynSolver::Concrete(ConcreteSolver::new(&GLOBAL_CONTEXT)),
            timeout: None,
            unsat_core: false,
        })
        .add_subclass(Self {}))
    }
}

#[pyclass(extends = PySolver, name = "SolverZ3", module = "angr.rustylib.claripy.solver")]
pub struct PyZ3Solver;

#[pymethods]
impl PyZ3Solver {
    #[new]
    fn new() -> Result<PyClassInitializer<Self>, ClaripyError> {
        Ok(PyClassInitializer::from(PySolver {
            inner: DynSolver::Z3(wrap_z3_cached(Z3Solver::new_with_options(
                &GLOBAL_CONTEXT,
                None,
                false,
            ))),
            timeout: None,
            unsat_core: false,
        })
        .add_subclass(Self {}))
    }
}

#[pyclass(extends = PySolver, name = "SolverCacheless", module = "angr.rustylib.claripy.solver")]
pub struct PyCachelessSolver;

#[pymethods]
impl PyCachelessSolver {
    #[new]
    #[pyo3(signature = (timeout = None, track = false, fresh_solver_for_single_eval = false, packed_batch_eval = false))]
    fn new(
        timeout: Option<u32>,
        track: bool,
        fresh_solver_for_single_eval: bool,
        packed_batch_eval: bool,
    ) -> Result<PyClassInitializer<Self>, ClaripyError> {
        Ok(PySolver::init(
            DynSolver::Z3Cacheless(wrap_solver(Z3Solver::new_with_options(
                &GLOBAL_CONTEXT,
                timeout,
                track,
            ))),
            timeout,
            track,
            fresh_solver_for_single_eval,
            packed_batch_eval,
        )
        .add_subclass(Self {}))
    }
}

#[pyclass(extends = PySolver, name = "SolverVSA", module = "angr.rustylib.claripy.solver")]
pub struct PyVSASolver;

#[pymethods]
impl PyVSASolver {
    #[new]
    fn new() -> Result<PyClassInitializer<Self>, ClaripyError> {
        Ok(PyClassInitializer::from(PySolver {
            inner: DynSolver::Vsa(wrap_solver(VSASolver::new(&GLOBAL_CONTEXT))),
            timeout: None,
            unsat_core: false,
        })
        .add_subclass(Self {}))
    }
}

#[pyclass(extends = PySolver, name = "SolverHybrid", module = "angr.rustylib.claripy.solver")]
pub struct PyHybridSolver;

#[pymethods]
impl PyHybridSolver {
    #[new]
    #[pyo3(signature = (timeout = None, track = false, approximate_first = false, fresh_solver_for_single_eval = false, packed_batch_eval = false))]
    fn new(
        timeout: Option<u32>,
        track: bool,
        approximate_first: bool,
        fresh_solver_for_single_eval: bool,
        packed_batch_eval: bool,
    ) -> Result<PyClassInitializer<Self>, ClaripyError> {
        Ok(PySolver::init(
            DynSolver::Hybrid(wrap_solver(HybridSolver::new_with_options(
                &GLOBAL_CONTEXT,
                wrap_solver(VSASolver::new(&GLOBAL_CONTEXT)),
                wrap_z3_cached(Z3Solver::new_with_options(&GLOBAL_CONTEXT, timeout, track)),
                approximate_first,
            ))),
            timeout,
            track,
            fresh_solver_for_single_eval,
            packed_batch_eval,
        )
        .add_subclass(Self {}))
    }
}

#[pyclass(extends = PySolver, name = "SolverReplacement", module = "angr.rustylib.claripy.solver")]
pub struct PyReplacementSolver;

#[pymethods]
impl PyReplacementSolver {
    #[new]
    #[pyo3(signature = (auto_replace = true, timeout = None, ignore_annotations = false, fresh_solver_for_single_eval = false, packed_batch_eval = false))]
    fn new(
        auto_replace: bool,
        timeout: Option<u32>,
        ignore_annotations: bool,
        fresh_solver_for_single_eval: bool,
        packed_batch_eval: bool,
    ) -> Result<PyClassInitializer<Self>, ClaripyError> {
        let mut solver = ReplacementSolver::new_with_options(
            wrap_z3_cached(Z3Solver::new_with_options(&GLOBAL_CONTEXT, timeout, false)),
            auto_replace,
        );
        solver.set_ignore_annotations(ignore_annotations)?;
        Ok(PySolver::init(
            DynSolver::Replacement(solver),
            timeout,
            false,
            fresh_solver_for_single_eval,
            packed_batch_eval,
        )
        .add_subclass(Self {}))
    }
}

#[pyclass(extends = PySolver, name = "SolverComposite", module = "angr.rustylib.claripy.solver")]
pub struct PyCompositeSolver;

#[pymethods]
impl PyCompositeSolver {
    #[new]
    #[pyo3(signature = (timeout = None, track = false, fresh_solver_for_single_eval = false, packed_batch_eval = false))]
    fn new(
        timeout: Option<u32>,
        track: bool,
        fresh_solver_for_single_eval: bool,
        packed_batch_eval: bool,
    ) -> Result<PyClassInitializer<Self>, ClaripyError> {
        Ok(PySolver::init(
            DynSolver::Composite(CompositeSolver::new(
                &GLOBAL_CONTEXT,
                wrap_z3_cached(Z3Solver::new_with_options(&GLOBAL_CONTEXT, timeout, track)),
            )),
            timeout,
            track,
            fresh_solver_for_single_eval,
            packed_batch_eval,
        )
        .add_subclass(Self {}))
    }
}

pub(crate) fn import(_: Python, m: &Bound<PyModule>) -> PyResult<()> {
    m.add_class::<PySolver>()?;
    m.add_class::<PyConcreteSolver>()?;
    m.add_class::<PyZ3Solver>()?;
    m.add_class::<PyCachelessSolver>()?;
    m.add_class::<PyVSASolver>()?;
    m.add_class::<PyHybridSolver>()?;
    m.add_class::<PyReplacementSolver>()?;
    m.add_class::<PyCompositeSolver>()?;

    Ok(())
}
