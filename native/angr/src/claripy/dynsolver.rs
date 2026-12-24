use clarirs_core::prelude::*;
use clarirs_core::solver_mixins::{
    ConcreteEarlyResolutionMixin, ModelCacheMixin, SimplificationMixin,
};
use clarirs_vsa::VSASolver;
use clarirs_z3::Z3Solver;
use std::collections::HashMap;

// Type aliases for the wrapped solvers with mixins.
//
// `WrappedZ3Solver` is the caching Z3 stack used by the default `Solver` (and,
// like claripy, by the composite/replacement/hybrid frontends): the
// `ModelCacheMixin` sits just above the Z3 backend and caches satisfiability
// and models. `WrappedZ3CachelessSolver` omits that mixin, mirroring claripy's
// `SolverCacheless`.
type WrappedConcreteSolver<'c> = ConcreteSolver<'c>;
type WrappedZ3Solver<'c> =
    SimplificationMixin<'c, ConcreteEarlyResolutionMixin<'c, ModelCacheMixin<'c, Z3Solver<'c>>>>;
type WrappedZ3CachelessSolver<'c> =
    SimplificationMixin<'c, ConcreteEarlyResolutionMixin<'c, Z3Solver<'c>>>;
type WrappedVSASolver<'c> =
    SimplificationMixin<'c, ConcreteEarlyResolutionMixin<'c, VSASolver<'c>>>;
type WrappedHybridSolver<'c> = SimplificationMixin<
    'c,
    ConcreteEarlyResolutionMixin<'c, HybridSolver<'c, WrappedVSASolver<'c>, WrappedZ3Solver<'c>>>,
>;
type WrappedReplacementSolver<'c> = ReplacementSolver<'c, WrappedZ3Solver<'c>>;
type WrappedCompositeSolver<'c> = CompositeSolver<'c, WrappedZ3Solver<'c>>;

#[derive(Clone, Debug)]
pub(crate) enum DynSolver {
    Concrete(WrappedConcreteSolver<'static>),
    Z3(WrappedZ3Solver<'static>),
    Z3Cacheless(WrappedZ3CachelessSolver<'static>),
    Vsa(WrappedVSASolver<'static>),
    Hybrid(WrappedHybridSolver<'static>),
    Replacement(WrappedReplacementSolver<'static>),
    Composite(WrappedCompositeSolver<'static>),
}

impl HasContext<'static> for DynSolver {
    fn context(&self) -> &'static Context<'static> {
        match self {
            DynSolver::Concrete(solver) => solver.context(),
            DynSolver::Z3(solver) => solver.context(),
            DynSolver::Z3Cacheless(solver) => solver.context(),
            DynSolver::Vsa(solver) => solver.context(),
            DynSolver::Hybrid(solver) => solver.context(),
            DynSolver::Replacement(solver) => solver.context(),
            DynSolver::Composite(solver) => solver.context(),
        }
    }
}

impl DynSolver {
    /// Get unsat core (only supported for Z3 solver)
    pub(crate) fn unsat_core(&mut self) -> Result<Vec<usize>, ClarirsError> {
        match self {
            DynSolver::Z3(wrapped_solver) => {
                // Access through the mixin layers
                // SimplificationMixin -> ConcreteEarlyResolutionMixin -> ModelCacheMixin -> Z3Solver
                let z3_solver = wrapped_solver.inner_mut().inner_mut().inner_mut();
                z3_solver.unsat_core()
            }
            DynSolver::Z3Cacheless(wrapped_solver) => {
                // SimplificationMixin -> ConcreteEarlyResolutionMixin -> Z3Solver
                let z3_solver = wrapped_solver.inner_mut().inner_mut();
                z3_solver.unsat_core()
            }
            DynSolver::Hybrid(wrapped_solver) => {
                // Access through mixin layers to the HybridSolver, then to its exact (Z3) solver
                let hybrid = wrapped_solver.inner_mut().inner_mut();
                let z3_solver = hybrid.exact_mut().inner_mut().inner_mut().inner_mut();
                z3_solver.unsat_core()
            }
            DynSolver::Composite(composite) => {
                // The composite's core is the core of whichever independent
                // child is unsat (claripy's CompositeFrontend does the same).
                // The child reports indices into its own assertions; map each
                // back to that constraint's position in the composite's
                // constraint list, which is what `constraints` returns.
                let all = composite.constraints()?;
                for child in composite.children_mut() {
                    if !child.satisfiable()? {
                        // SimplificationMixin -> ConcreteEarlyResolutionMixin -> ModelCacheMixin -> Z3Solver
                        let z3_solver = child.inner_mut().inner_mut().inner_mut();
                        let local = z3_solver.constraints()?;
                        return z3_solver
                            .unsat_core()?
                            .into_iter()
                            .map(|i| {
                                local
                                    .get(i)
                                    .and_then(|c| all.iter().position(|a| a == c))
                                    .ok_or_else(|| {
                                        ClarirsError::InvalidArguments(format!(
                                            "unsat core index {i} names no constraint of the composite solver"
                                        ))
                                    })
                            })
                            .collect();
                    }
                }
                Ok(vec![])
            }
            _ => Err(ClarirsError::UnsupportedOperation(
                "unsat_core is only supported for Z3 and Hybrid solvers".to_string(),
            )),
        }
    }

    /// Add a replacement (only supported for Replacement solver)
    pub(crate) fn add_replacement(
        &mut self,
        old: AstRef<'static>,
        new: AstRef<'static>,
    ) -> Result<(), ClarirsError> {
        match self {
            DynSolver::Replacement(solver) => {
                solver.add_replacement(old, new);
                Ok(())
            }
            _ => Err(ClarirsError::UnsupportedOperation(
                "add_replacement is only supported for Replacement solver".to_string(),
            )),
        }
    }

    /// Whether automatic replacement extraction is enabled. Only meaningful for
    /// the Replacement solver; other solvers report `false`.
    pub(crate) fn auto_replace(&self) -> bool {
        match self {
            DynSolver::Replacement(solver) => solver.auto_replace(),
            _ => false,
        }
    }

    /// Whether approximate-first evaluation is enabled (only meaningful for
    /// the Hybrid solver).
    pub(crate) fn approximate_first(&self) -> bool {
        match self {
            // SimplificationMixin -> ConcreteEarlyResolutionMixin -> HybridSolver
            DynSolver::Hybrid(solver) => solver.inner().inner().approximate_first(),
            _ => false,
        }
    }

    /// Clear all replacements (only supported for Replacement solver)
    pub(crate) fn clear_replacements(&mut self) -> Result<(), ClarirsError> {
        match self {
            DynSolver::Replacement(solver) => {
                solver.clear_replacements();
                Ok(())
            }
            _ => Err(ClarirsError::UnsupportedOperation(
                "clear_replacements is only supported for Replacement solver".to_string(),
            )),
        }
    }

    fn replacement_solver(&self) -> Result<&WrappedReplacementSolver<'static>, ClarirsError> {
        match self {
            DynSolver::Replacement(solver) => Ok(solver),
            _ => Err(ClarirsError::UnsupportedOperation(
                "replacements are only supported for Replacement solver".to_string(),
            )),
        }
    }

    /// Apply the registered replacements to `ast` (only Replacement solver).
    pub(crate) fn apply_replacements(
        &self,
        ast: &AstRef<'static>,
    ) -> Result<AstRef<'static>, ClarirsError> {
        self.replacement_solver()?.apply_replacements(ast)
    }

    /// The replacement registered for `ast`, if any (only Replacement solver).
    pub(crate) fn get_replacement(
        &self,
        ast: &AstRef<'static>,
    ) -> Result<Option<AstRef<'static>>, ClarirsError> {
        Ok(self.replacement_solver()?.get_replacement(ast))
    }

    /// The replacement map, hash -> replacement (only Replacement solver).
    pub(crate) fn replacements(&self) -> Result<&HashMap<u64, AstRef<'static>>, ClarirsError> {
        Ok(self.replacement_solver()?.replacements())
    }

    /// Return `(constraints hash, replacements hash)`. Only the Replacement solver supports this.
    pub(crate) fn signature(&self) -> Result<(u64, u64), ClarirsError> {
        Ok(self.replacement_solver()?.signature())
    }

    /// Copy `other`'s replacements into this solver (only Replacement solver).
    pub(crate) fn import_replacements(&mut self, other: &DynSolver) -> Result<(), ClarirsError> {
        match (self, other) {
            (DynSolver::Replacement(solver), DynSolver::Replacement(other)) => {
                solver.import_replacements(other)
            }
            _ => Err(ClarirsError::UnsupportedOperation(
                "import_replacements is only supported for Replacement solver".to_string(),
            )),
        }
    }

    /// Whether replacements ignore annotations. Other solvers than the Replacement solver report `false`.
    pub(crate) fn ignore_annotations(&self) -> bool {
        match self {
            DynSolver::Replacement(solver) => solver.ignore_annotations(),
            _ => false,
        }
    }

    pub(crate) fn set_ignore_annotations(
        &mut self,
        ignore_annotations: bool,
    ) -> Result<(), ClarirsError> {
        match self {
            DynSolver::Replacement(solver) => solver.set_ignore_annotations(ignore_annotations),
            _ => Err(ClarirsError::UnsupportedOperation(
                "ignore_annotations is only supported for Replacement solver".to_string(),
            )),
        }
    }

    /// Whether single values are evaluated on a fresh z3 solver. See
    /// [`Z3Solver::set_fresh_solver_for_single_eval`]. Solvers without a z3 backend report `false`.
    pub(crate) fn fresh_solver_for_single_eval(&self) -> bool {
        // SimplificationMixin -> ConcreteEarlyResolutionMixin -> ModelCacheMixin -> Z3Solver
        let of = |solver: &WrappedZ3Solver<'static>| {
            solver
                .inner()
                .inner()
                .inner()
                .fresh_solver_for_single_eval()
        };
        match self {
            DynSolver::Z3(solver) => of(solver),
            DynSolver::Z3Cacheless(solver) => solver.inner().inner().fresh_solver_for_single_eval(),
            DynSolver::Hybrid(solver) => of(solver.inner().inner().exact()),
            DynSolver::Replacement(solver) => of(solver.inner()),
            DynSolver::Composite(solver) => of(solver.template()),
            DynSolver::Concrete(..) | DynSolver::Vsa(..) => false,
        }
    }

    /// Set the flag on every z3 solver of this solver, including the children of a Composite solver and the
    /// template of its later children. Solvers without a z3 backend ignore the flag.
    pub(crate) fn set_fresh_solver_for_single_eval(&mut self, enabled: bool) {
        let set = |solver: &mut WrappedZ3Solver<'static>| {
            solver
                .inner_mut()
                .inner_mut()
                .inner_mut()
                .set_fresh_solver_for_single_eval(enabled)
        };
        match self {
            DynSolver::Z3(solver) => set(solver),
            DynSolver::Z3Cacheless(solver) => solver
                .inner_mut()
                .inner_mut()
                .set_fresh_solver_for_single_eval(enabled),
            DynSolver::Hybrid(solver) => set(solver.inner_mut().inner_mut().exact_mut()),
            DynSolver::Replacement(solver) => set(solver.inner_mut()),
            DynSolver::Composite(solver) => {
                set(solver.template_mut());
                solver.children_mut().for_each(set);
            }
            DynSolver::Concrete(..) | DynSolver::Vsa(..) => {}
        }
    }

    /// Whether the z3 solver has the `packed_batch_eval` flag. See [`Z3Solver::set_packed_batch_eval`].
    /// Solvers without a z3 backend report `false`.
    pub(crate) fn packed_batch_eval(&self) -> bool {
        let of =
            |solver: &WrappedZ3Solver<'static>| solver.inner().inner().inner().packed_batch_eval();
        match self {
            DynSolver::Z3(solver) => of(solver),
            DynSolver::Z3Cacheless(solver) => solver.inner().inner().packed_batch_eval(),
            DynSolver::Hybrid(solver) => of(solver.inner().inner().exact()),
            DynSolver::Replacement(solver) => of(solver.inner()),
            DynSolver::Composite(solver) => of(solver.template()),
            DynSolver::Concrete(..) | DynSolver::Vsa(..) => false,
        }
    }

    /// Set the flag on every z3 solver of this solver, including the children of a Composite solver and the
    /// template of its later children. Solvers without a z3 backend ignore the flag.
    pub(crate) fn set_packed_batch_eval(&mut self, enabled: bool) {
        let set = |solver: &mut WrappedZ3Solver<'static>| {
            solver
                .inner_mut()
                .inner_mut()
                .inner_mut()
                .set_packed_batch_eval(enabled)
        };
        match self {
            DynSolver::Z3(solver) => set(solver),
            DynSolver::Z3Cacheless(solver) => solver
                .inner_mut()
                .inner_mut()
                .set_packed_batch_eval(enabled),
            DynSolver::Hybrid(solver) => set(solver.inner_mut().inner_mut().exact_mut()),
            DynSolver::Replacement(solver) => set(solver.inner_mut()),
            DynSolver::Composite(solver) => {
                set(solver.template_mut());
                solver.children_mut().for_each(set);
            }
            DynSolver::Concrete(..) | DynSolver::Vsa(..) => {}
        }
    }
}

macro_rules! dispatch {
    ($self:expr, $method:ident $(, $arg:expr)*) => {
        match $self {
            DynSolver::Concrete(solver) => solver.$method($($arg),*),
            DynSolver::Z3(solver) => solver.$method($($arg),*),
            DynSolver::Z3Cacheless(solver) => solver.$method($($arg),*),
            DynSolver::Vsa(solver) => solver.$method($($arg),*),
            DynSolver::Hybrid(solver) => solver.$method($($arg),*),
            DynSolver::Replacement(solver) => solver.$method($($arg),*),
            DynSolver::Composite(solver) => solver.$method($($arg),*),
        }
    };
}

impl Solver<'static> for DynSolver {
    fn add(&mut self, constraint: &AstRef<'static>) -> Result<(), ClarirsError> {
        dispatch!(self, add, constraint)
    }

    fn clear(&mut self) -> Result<(), ClarirsError> {
        dispatch!(self, clear)
    }

    fn constraints(&self) -> Result<Vec<AstRef<'static>>, ClarirsError> {
        dispatch!(self, constraints)
    }

    fn simplify(&mut self) -> Result<(), ClarirsError> {
        dispatch!(self, simplify)
    }

    fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
        dispatch!(self, satisfiable)
    }

    fn satisfiable_with_extra(&mut self, extra: &[AstRef<'static>]) -> Result<bool, ClarirsError> {
        dispatch!(self, satisfiable_with_extra, extra)
    }

    fn batch_eval_n(
        &mut self,
        exprs: &[AstRef<'static>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'static>>>, ClarirsError> {
        dispatch!(self, batch_eval_n, exprs, n)
    }

    fn eval_n(
        &mut self,
        expr: &AstRef<'static>,
        n: u32,
    ) -> Result<Vec<AstRef<'static>>, ClarirsError> {
        dispatch!(self, eval_n, expr, n)
    }

    fn packed_evaluation(&self) -> bool {
        dispatch!(self, packed_evaluation)
    }

    fn eval_unique(&mut self, expr: &AstRef<'static>) -> Result<Vec<AstRef<'static>>, ClarirsError> {
        dispatch!(self, eval_unique, expr)
    }

    fn is_true(&mut self, expr: &AstRef<'static>) -> Result<bool, ClarirsError> {
        dispatch!(self, is_true, expr)
    }

    fn is_false(&mut self, expr: &AstRef<'static>) -> Result<bool, ClarirsError> {
        dispatch!(self, is_false, expr)
    }

    fn has_true(&mut self, expr: &AstRef<'static>) -> Result<bool, ClarirsError> {
        dispatch!(self, has_true, expr)
    }

    fn has_false(&mut self, expr: &AstRef<'static>) -> Result<bool, ClarirsError> {
        dispatch!(self, has_false, expr)
    }

    fn min_unsigned(&mut self, expr: &AstRef<'static>) -> Result<AstRef<'static>, ClarirsError> {
        dispatch!(self, min_unsigned, expr)
    }

    fn max_unsigned(&mut self, expr: &AstRef<'static>) -> Result<AstRef<'static>, ClarirsError> {
        dispatch!(self, max_unsigned, expr)
    }

    fn min_signed(&mut self, expr: &AstRef<'static>) -> Result<AstRef<'static>, ClarirsError> {
        dispatch!(self, min_signed, expr)
    }

    fn max_signed(&mut self, expr: &AstRef<'static>) -> Result<AstRef<'static>, ClarirsError> {
        dispatch!(self, max_signed, expr)
    }
}
