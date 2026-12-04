use crate::prelude::*;
use crate::solver::batch_eval_n_packed;

/// A mixin that checks if expressions are concrete and returns them directly
/// without invoking the underlying solver. This can significantly improve
/// performance when working with concrete values.
///
/// Note: This mixin assumes that expressions are already simplified. It is
/// designed to be used inside the SimplificationMixin to avoid redundant
/// simplification calls.
#[derive(Clone, Debug)]
pub struct ConcreteEarlyResolutionMixin<'c, S: Solver<'c>> {
    inner: S,
    _marker: std::marker::PhantomData<&'c ()>,
}

impl<'c, S: Solver<'c>> ConcreteEarlyResolutionMixin<'c, S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            _marker: std::marker::PhantomData,
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<'c, S: Solver<'c>> HasContext<'c> for ConcreteEarlyResolutionMixin<'c, S> {
    fn context(&self) -> &'c Context<'c> {
        self.inner.context()
    }
}

impl<'c, S: Solver<'c>> Solver<'c> for ConcreteEarlyResolutionMixin<'c, S> {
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
        self.inner.satisfiable()
    }

    fn satisfiable_with_extra(&mut self, extra: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        // Concretely-false extras decide the result without the solver.
        if extra
            .iter()
            .any(|c| c.concrete() && matches!(c.op(), AstOp::BoolV(false)))
        {
            return Ok(false);
        }
        self.inner.satisfiable_with_extra(extra)
    }

    fn eval_n(&mut self, expr: &AstRef<'c>, n: u32) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        // we try to resolve a concrete expression without invoking the solver
        if expr.concrete() {
            if n == 0 {
                return Ok(Vec::new());
            }
            let simplified = expr.simplify_ext(false, true)?;
            // We only use the shortcut if simplification folded the expression to
            // a constant. Anything else needs the full solver.
            if matches!(
                simplified.op(),
                AstOp::BoolV(..) | AstOp::BVV(..) | AstOp::FPV(..) | AstOp::StringV(..)
            ) {
                return Ok(vec![simplified]);
            }
        }
        self.inner.eval_n(expr, n)
    }

    fn eval_unique(&mut self, expr: &AstRef<'c>) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        // the same shortcut for concrete expressions as in `eval_n`
        if expr.concrete() {
            let simplified = expr.simplify_ext(false, true)?;
            if matches!(
                simplified.op(),
                AstOp::BoolV(..) | AstOp::BVV(..) | AstOp::FPV(..) | AstOp::StringV(..)
            ) {
                return Ok(vec![simplified]);
            }
        }
        self.inner.eval_unique(expr)
    }

    fn batch_eval_n(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
        // A batch of concrete expressions has exactly one row, known without
        // the solver when simplification folds every expression to a constant.
        // Anything else (e.g. an op the simplifier cannot fold) needs the full
        // solver.
        if exprs.iter().all(|expr| expr.concrete()) {
            let row = exprs
                .iter()
                .map(|expr| expr.simplify_ext(false, true))
                .collect::<Result<Vec<_>, _>>()?;
            if row.iter().all(|value| {
                matches!(
                    value.op(),
                    AstOp::BoolV(..) | AstOp::BVV(..) | AstOp::FPV(..) | AstOp::StringV(..)
                )
            }) {
                return Ok(if n == 0 { Vec::new() } else { vec![row] });
            }
        }
        if self.packed_evaluation() && (n != 1 || exprs.is_empty()) {
            return batch_eval_n_packed(self, exprs, n);
        }
        self.inner.batch_eval_n(exprs, n)
    }

    fn packed_evaluation(&self) -> bool {
        self.inner.packed_evaluation()
    }

    fn is_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        // If the expression is concrete, we can determine the result without the solver
        // Assumes the expression is already simplified
        if expr.concrete() {
            return Ok(matches!(expr.op(), AstOp::BoolV(true)));
        }
        self.inner.is_true(expr)
    }

    fn is_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        // If the expression is concrete, we can determine the result without the solver
        // Assumes the expression is already simplified
        if expr.concrete() {
            return Ok(matches!(expr.op(), AstOp::BoolV(false)));
        }
        self.inner.is_false(expr)
    }

    fn has_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        // If the expression is concrete, has_true is equivalent to is_true
        if expr.concrete() {
            return self.is_true(expr);
        }
        self.inner.has_true(expr)
    }

    fn has_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        // If the expression is concrete, has_false is equivalent to is_false
        if expr.concrete() {
            return self.is_false(expr);
        }
        self.inner.has_false(expr)
    }

    fn min_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if expr.concrete() {
            let simplified = expr.simplify_ext(false, true)?;
            if matches!(simplified.op(), AstOp::BVV(..)) {
                return Ok(simplified);
            }
        }
        self.inner.min_unsigned(expr)
    }

    fn max_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if expr.concrete() {
            let simplified = expr.simplify_ext(false, true)?;
            if matches!(simplified.op(), AstOp::BVV(..)) {
                return Ok(simplified);
            }
        }
        self.inner.max_unsigned(expr)
    }

    fn min_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if expr.concrete() {
            let simplified = expr.simplify_ext(false, true)?;
            if matches!(simplified.op(), AstOp::BVV(..)) {
                return Ok(simplified);
            }
        }
        self.inner.min_signed(expr)
    }

    fn max_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if expr.concrete() {
            let simplified = expr.simplify_ext(false, true)?;
            if matches!(simplified.op(), AstOp::BVV(..)) {
                return Ok(simplified);
            }
        }
        self.inner.max_signed(expr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A solver that panics on any operation - used to verify early resolution
    #[derive(Clone, Debug)]
    struct PanickingSolver<'c> {
        ctx: &'c Context<'c>,
    }

    impl<'c> PanickingSolver<'c> {
        fn new(ctx: &'c Context<'c>) -> Self {
            Self { ctx }
        }
    }

    impl<'c> HasContext<'c> for PanickingSolver<'c> {
        fn context(&self) -> &'c Context<'c> {
            self.ctx
        }
    }

    impl<'c> Solver<'c> for PanickingSolver<'c> {
        fn add(&mut self, _: &AstRef<'c>) -> Result<(), ClarirsError> {
            panic!("PanickingSolver::add should not be called");
        }

        fn clear(&mut self) -> Result<(), ClarirsError> {
            panic!("PanickingSolver::clear should not be called");
        }

        fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
            panic!("PanickingSolver::constraints should not be called");
        }

        fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
            panic!("PanickingSolver::satisfiable should not be called");
        }

        fn batch_eval_n(
            &mut self,
            _: &[AstRef<'c>],
            _: u32,
        ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
            panic!("PanickingSolver::batch_eval_n should not be called");
        }

        fn is_true(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            panic!("PanickingSolver::is_true should not be called");
        }

        fn is_false(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            panic!("PanickingSolver::is_false should not be called");
        }

        fn has_true(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            panic!("PanickingSolver::has_true should not be called");
        }

        fn has_false(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            panic!("PanickingSolver::has_false should not be called");
        }

        fn min_unsigned(&mut self, _: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            panic!("PanickingSolver::min_unsigned should not be called");
        }

        fn max_unsigned(&mut self, _: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            panic!("PanickingSolver::max_unsigned should not be called");
        }

        fn min_signed(&mut self, _: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            panic!("PanickingSolver::min_signed should not be called");
        }

        fn max_signed(&mut self, _: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            panic!("PanickingSolver::max_signed should not be called");
        }

        fn simplify(&mut self) -> Result<(), ClarirsError> {
            panic!("PanickingSolver::simplify should not be called");
        }
    }

    #[test]
    fn test_concrete_early_resolution_avoids_solver_is_true() {
        let ctx = Context::new();
        let panicking_solver = PanickingSolver::new(&ctx);
        let mut solver = ConcreteEarlyResolutionMixin::new(panicking_solver);

        // Test concrete true value - should NOT call underlying solver
        let true_expr = ctx.true_().unwrap();
        assert!(solver.is_true(&true_expr).unwrap());

        // Test concrete false value - should NOT call underlying solver
        let false_expr = ctx.false_().unwrap();
        assert!(!solver.is_true(&false_expr).unwrap());
    }

    #[test]
    fn test_concrete_early_resolution_avoids_solver_is_false() {
        let ctx = Context::new();
        let panicking_solver = PanickingSolver::new(&ctx);
        let mut solver = ConcreteEarlyResolutionMixin::new(panicking_solver);

        // Test concrete false value - should NOT call underlying solver
        let false_expr = ctx.false_().unwrap();
        assert!(solver.is_false(&false_expr).unwrap());

        // Test concrete true value - should NOT call underlying solver
        let true_expr = ctx.true_().unwrap();
        assert!(!solver.is_false(&true_expr).unwrap());
    }

    #[test]
    fn test_concrete_early_resolution_avoids_solver_eval_bitvec() {
        let ctx = Context::new();
        let panicking_solver = PanickingSolver::new(&ctx);
        let mut solver = ConcreteEarlyResolutionMixin::new(panicking_solver);

        // Test concrete bitvec value - should NOT call underlying solver
        let value = ctx.bvv(BitVec::from((42, 64))).unwrap();
        let results = solver.eval_n(&value, 1).unwrap();

        assert_eq!(results.len(), 1);
        assert!(results[0].concrete());
        assert!(matches!(results[0].op(), AstOp::BVV(_)));
    }

    #[test]
    fn test_concrete_early_resolution_avoids_solver_min_max() {
        let ctx = Context::new();
        let panicking_solver = PanickingSolver::new(&ctx);
        let mut solver = ConcreteEarlyResolutionMixin::new(panicking_solver);

        // For concrete values, min/max should return the value itself WITHOUT calling solver
        let value = ctx.bvv(BitVec::from((42, 64))).unwrap();

        let min = solver.min_unsigned(&value).unwrap();
        let max = solver.max_unsigned(&value).unwrap();

        assert!(min.concrete());
        assert!(max.concrete());
        // Verify they're the same as the input
        assert!(matches!(min.op(), AstOp::BVV(_)));
        assert!(matches!(max.op(), AstOp::BVV(_)));
    }

    #[test]
    fn test_concrete_early_resolution_avoids_solver_has_true_false() {
        let ctx = Context::new();
        let panicking_solver = PanickingSolver::new(&ctx);
        let mut solver = ConcreteEarlyResolutionMixin::new(panicking_solver);

        // Test has_true with concrete values - should NOT call underlying solver
        let true_expr = ctx.true_().unwrap();
        assert!(solver.has_true(&true_expr).unwrap());

        let false_expr = ctx.false_().unwrap();
        assert!(!solver.has_true(&false_expr).unwrap());

        // Test has_false with concrete values - should NOT call underlying solver
        assert!(solver.has_false(&false_expr).unwrap());
        assert!(!solver.has_false(&true_expr).unwrap());
    }

    #[test]
    fn test_concrete_early_resolution_eval_n_zero() {
        let ctx = Context::new();
        let panicking_solver = PanickingSolver::new(&ctx);
        let mut solver = ConcreteEarlyResolutionMixin::new(panicking_solver);

        // Test that requesting 0 results returns empty vec WITHOUT calling solver
        let value = ctx.bvv(BitVec::from((42, 64))).unwrap();
        let results = solver.eval_n(&value, 0).unwrap();

        assert_eq!(results.len(), 0);
    }

    #[test]
    fn test_concrete_early_resolution_eval_bool() {
        let ctx = Context::new();
        let panicking_solver = PanickingSolver::new(&ctx);
        let mut solver = ConcreteEarlyResolutionMixin::new(panicking_solver);

        // Test concrete bool evaluation - should NOT call underlying solver
        let true_expr = ctx.true_().unwrap();
        let results = solver.eval_n(&true_expr, 1).unwrap();

        assert_eq!(results.len(), 1);
        assert!(results[0].concrete());
        assert!(matches!(results[0].op(), AstOp::BoolV(true)));
    }
}
