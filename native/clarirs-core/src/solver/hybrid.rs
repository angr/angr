use std::collections::BTreeSet;

use super::batch_eval_n_packed;
use crate::prelude::*;

/// A hybrid solver that combines an approximate solver with an exact solver.
///
/// Modeled after claripy's HybridFrontend, this solver maintains two backends:
/// - An **approximate** solver (e.g., VSA) for fast but imprecise results
/// - An **exact** solver (e.g., Z3) for precise constraint solving
///
/// Constraints are added to both solvers. For evaluation, the solver first
/// tries the approximate backend and falls back to the exact backend when:
/// - The approximate solver returns an error
/// - The approximate solver returns results that need validation
///
/// For operations requiring correctness (satisfiability, is_true, is_false),
/// the exact solver is always consulted when the approximate solver cannot
/// give a definitive answer.
#[derive(Clone, Debug)]
pub struct HybridSolver<'c, A: Solver<'c>, E: Solver<'c>> {
    approximate: A,
    exact: E,
    ctx: &'c Context<'c>,
    /// When true, `eval_n` for more than two solutions asks the approximate
    /// backend first and only consults the exact backend when the
    /// approximation is inexact (claripy's `approximate_first`).
    approximate_first: bool,
}

impl<'c, A: Solver<'c>, E: Solver<'c>> HybridSolver<'c, A, E> {
    /// Create a new hybrid solver with the given approximate and exact backends.
    pub fn new(ctx: &'c Context<'c>, approximate: A, exact: E) -> Self {
        Self::new_with_options(ctx, approximate, exact, false)
    }

    /// Create a new hybrid solver, optionally preferring approximate results
    /// for multi-solution `eval_n` queries.
    pub fn new_with_options(
        ctx: &'c Context<'c>,
        approximate: A,
        exact: E,
        approximate_first: bool,
    ) -> Self {
        Self {
            approximate,
            exact,
            ctx,
            approximate_first,
        }
    }

    /// Whether this solver prefers approximate results for multi-solution
    /// `eval_n` queries.
    pub fn approximate_first(&self) -> bool {
        self.approximate_first
    }

    /// claripy's approximate-first heuristic: draw n + 1 rows from the
    /// approximate backend; the extra row tells us whether the approximation
    /// is exhaustive. If it is (<= n rows), or no constraint mentions the
    /// expressions' variables (so the approximation cannot be refined by
    /// solving), use it. Otherwise ask the exact backend too and use whichever
    /// found fewer rows.
    fn batch_eval_n_approximate_first(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
        let mut approx = match self.approximate.batch_eval_n(exprs, n + 1) {
            Ok(approx) if !approx.is_empty() => approx,
            _ => return self.exact.batch_eval_n(exprs, n),
        };

        if approx.len() > n as usize
            && self.constraints_mention(exprs)?
            && let Ok(exact) = self.exact.batch_eval_n(exprs, n + 1)
            && exact.len() < approx.len()
        {
            approx = exact;
        }

        approx.truncate(n as usize);
        Ok(approx)
    }

    /// The approximate-first heuristic for a single expression. We draw values with `eval_n`.
    fn eval_n_approximate_first(
        &mut self,
        expr: &AstRef<'c>,
        n: u32,
    ) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        let mut approx = match self.approximate.eval_n(expr, n + 1) {
            Ok(approx) if !approx.is_empty() => approx,
            _ => return self.exact.eval_n(expr, n),
        };

        if approx.len() > n as usize
            && self.constraints_mention(std::slice::from_ref(expr))?
            && let Ok(exact) = self.exact.eval_n(expr, n + 1)
            && exact.len() < approx.len()
        {
            approx = exact;
        }

        approx.truncate(n as usize);
        Ok(approx)
    }

    /// Whether any asserted constraint shares a variable with any of `exprs`.
    fn constraints_mention(&self, exprs: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        Ok(self.exact.constraints()?.iter().any(|c| {
            c.variables()
                .iter()
                .any(|v| exprs.iter().any(|expr| expr.variables().contains(v)))
        }))
    }

    /// Get a reference to the approximate solver.
    pub fn approximate(&self) -> &A {
        &self.approximate
    }

    /// Get a mutable reference to the approximate solver.
    pub fn approximate_mut(&mut self) -> &mut A {
        &mut self.approximate
    }

    /// Get a reference to the exact solver.
    pub fn exact(&self) -> &E {
        &self.exact
    }

    /// Get a mutable reference to the exact solver.
    pub fn exact_mut(&mut self) -> &mut E {
        &mut self.exact
    }
}

impl<'c, A: Solver<'c>, E: Solver<'c>> HasContext<'c> for HybridSolver<'c, A, E> {
    fn context(&self) -> &'c Context<'c> {
        self.ctx
    }
}

impl<'c, A: Solver<'c>, E: Solver<'c>> Solver<'c> for HybridSolver<'c, A, E> {
    fn add(&mut self, constraint: &AstRef<'c>) -> Result<(), ClarirsError> {
        // Add constraints to both backends. The approximate solver may ignore
        // them (as VSA does), but the exact solver tracks them.
        let _ = self.approximate.add(constraint);
        self.exact.add(constraint)
    }

    fn clear(&mut self) -> Result<(), ClarirsError> {
        let _ = self.approximate.clear();
        self.exact.clear()
    }

    fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        self.exact.constraints()
    }

    fn simplify(&mut self) -> Result<(), ClarirsError> {
        let _ = self.approximate.simplify();
        self.exact.simplify()
    }

    fn variables(&self) -> Result<BTreeSet<InternedString>, ClarirsError> {
        self.exact.variables()
    }

    fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
        // Try approximate first - if it says definitely unsat, trust it.
        // Otherwise, fall back to exact.
        if let Ok(false) = self.approximate.satisfiable() {
            return Ok(false);
        }
        self.exact.satisfiable()
    }

    fn satisfiable_with_extra(&mut self, extra: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        if let Ok(false) = self.approximate.satisfiable_with_extra(extra) {
            return Ok(false);
        }
        self.exact.satisfiable_with_extra(extra)
    }

    fn eval_n(&mut self, expr: &AstRef<'c>, n: u32) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        if self.approximate_first && n > 2 {
            return self.eval_n_approximate_first(expr, n);
        }
        if !expr.symbolic() {
            if let Ok(result) = self.approximate.eval_n(expr, n)
                && !result.is_empty()
            {
                return Ok(result);
            }
            return self.exact.eval_n(expr, n);
        }
        match self.approximate.eval_n(expr, n) {
            Ok(approx_results) if !approx_results.is_empty() => match self.exact.eval_n(expr, n) {
                Ok(exact) => Ok(exact),
                Err(_) => Ok(approx_results),
            },
            _ => self.exact.eval_n(expr, n),
        }
    }

    fn batch_eval_n(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
        if self.packed_evaluation() {
            if n != 1 || exprs.is_empty() {
                return batch_eval_n_packed(self, exprs, n);
            }
            return self.exact.batch_eval_n(exprs, 1);
        }
        if n == 0 {
            return Ok(Vec::new());
        }
        if self.approximate_first && n > 2 {
            return self.batch_eval_n_approximate_first(exprs, n);
        }
        // Try the approximate solver first; verify symbolic results against
        // the exact solver, and fall back to it whenever the approximate
        // solver fails or produces nothing.
        if exprs.iter().all(|expr| !expr.symbolic()) {
            if let Ok(result) = self.approximate.batch_eval_n(exprs, n)
                && !result.is_empty()
            {
                return Ok(result);
            }
            return self.exact.batch_eval_n(exprs, n);
        }
        match self.approximate.batch_eval_n(exprs, n) {
            Ok(approx_results) if !approx_results.is_empty() => {
                match self.exact.batch_eval_n(exprs, n) {
                    Ok(exact) => Ok(exact),
                    Err(_) => Ok(approx_results),
                }
            }
            _ => self.exact.batch_eval_n(exprs, n),
        }
    }

    fn eval_unique(&mut self, expr: &AstRef<'c>) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        if self.packed_evaluation() {
            return self.eval_n(expr, 2);
        }
        if !expr.symbolic() {
            if let Ok(result) = self.approximate.eval_n(expr, 2)
                && !result.is_empty()
            {
                return Ok(result);
            }
            return self.exact.eval_unique(expr);
        }
        match self.approximate.eval_n(expr, 2) {
            Ok(approx_results) if !approx_results.is_empty() => match self.exact.eval_unique(expr) {
                Ok(exact) => Ok(exact),
                Err(_) => Ok(approx_results),
            },
            _ => self.exact.eval_unique(expr),
        }
    }

    fn packed_evaluation(&self) -> bool {
        self.exact.packed_evaluation()
    }

    fn is_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.is_true(expr);
        }
        // For symbolic expressions, always consult exact solver
        self.exact.is_true(expr)
    }

    fn is_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.is_false(expr);
        }
        self.exact.is_false(expr)
    }

    fn has_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.has_true(expr);
        }
        // The approximation over-approximates: only its negative answers are conclusive.
        match self.approximate.has_true(expr) {
            Ok(false) => Ok(false),
            _ => self.exact.has_true(expr),
        }
    }

    fn has_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.has_false(expr);
        }
        match self.approximate.has_false(expr) {
            Ok(false) => Ok(false),
            _ => self.exact.has_false(expr),
        }
    }

    fn min_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.min_unsigned(expr);
        }
        self.exact.min_unsigned(expr)
    }

    fn max_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.max_unsigned(expr);
        }
        self.exact.max_unsigned(expr)
    }

    fn min_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.min_signed(expr);
        }
        self.exact.min_signed(expr)
    }

    fn max_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if !expr.symbolic() {
            return self.approximate.max_signed(expr);
        }
        self.exact.max_signed(expr)
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::AstFactory;
    use crate::prelude::*;

    #[test]
    fn test_hybrid_solver_concrete() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let approx = ConcreteSolver::new(&ctx);
        let exact = ConcreteSolver::new(&ctx);
        let mut solver = HybridSolver::new(&ctx, approx, exact);

        let t = ctx.true_()?;
        let f = ctx.false_()?;
        assert!(solver.is_true(&t)?);
        assert!(solver.is_false(&f)?);
        assert!(!solver.is_true(&f)?);
        assert!(!solver.is_false(&t)?);

        let a = ctx.bvv(BitVec::from((10, 8)))?;
        let b = ctx.bvv(BitVec::from((20, 8)))?;
        let sum = ctx.add(&a, &b)?;
        let result = solver.eval(&sum)?;
        assert_eq!(result, ctx.bvv(BitVec::from((30, 8)))?);

        assert!(solver.satisfiable()?);

        Ok(())
    }

    #[derive(Clone)]
    struct Fixed<'c> {
        ctx: &'c Context<'c>,
        answer: bool,
    }

    impl<'c> HasContext<'c> for Fixed<'c> {
        fn context(&self) -> &'c Context<'c> {
            self.ctx
        }
    }

    impl<'c> Solver<'c> for Fixed<'c> {
        fn add(&mut self, _: &AstRef<'c>) -> Result<(), ClarirsError> {
            Ok(())
        }

        fn clear(&mut self) -> Result<(), ClarirsError> {
            Ok(())
        }

        fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
            Ok(Vec::new())
        }

        fn simplify(&mut self) -> Result<(), ClarirsError> {
            Ok(())
        }

        fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
            Ok(true)
        }

        fn batch_eval_n(
            &mut self,
            exprs: &[AstRef<'c>],
            _: u32,
        ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
            Ok(vec![exprs.to_vec()])
        }

        fn is_true(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            Ok(self.answer)
        }

        fn is_false(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            Ok(self.answer)
        }

        fn has_true(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            Ok(self.answer)
        }

        fn has_false(&mut self, _: &AstRef<'c>) -> Result<bool, ClarirsError> {
            Ok(self.answer)
        }

        fn min_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            Ok(expr.clone())
        }

        fn max_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            Ok(expr.clone())
        }

        fn min_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            Ok(expr.clone())
        }

        fn max_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
            Ok(expr.clone())
        }
    }

    #[test]
    fn test_hybrid_witness_queries_confirm_with_exact() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let x = ctx.bools("x")?;

        // A witness claimed by the over-approximation is only a "maybe" and
        // must be confirmed by the exact solver.
        let approximate = Fixed {
            ctx: &ctx,
            answer: true,
        };
        let exact = Fixed {
            ctx: &ctx,
            answer: false,
        };
        let mut solver = HybridSolver::new(&ctx, approximate, exact);
        assert!(!solver.has_true(&x)?);
        assert!(!solver.has_false(&x)?);

        // No witness in the over-approximation means none exists.
        let approximate = Fixed {
            ctx: &ctx,
            answer: false,
        };
        let exact = Fixed {
            ctx: &ctx,
            answer: true,
        };
        let mut solver = HybridSolver::new(&ctx, approximate, exact);
        assert!(!solver.has_true(&x)?);
        assert!(!solver.has_false(&x)?);

        Ok(())
    }
}
