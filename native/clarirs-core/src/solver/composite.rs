use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use smallvec::SmallVec;

use crate::prelude::*;

/// A comparison on one bitvector variable, with its name erased. The literal
/// includes the bit width. Operand order matters for ordered comparisons.
#[derive(Hash, PartialEq, Eq)]
struct Comparison<'c> {
    op: std::mem::Discriminant<AstOp<'c>>,
    literal: BitVec,
    reversed: bool,
}

/// Only rename a *single* bare variable, consistently across all assertions.
/// In particular, merged partitions and expressions like x + 1 don't qualify.
fn unary_comparisons<'c>(constraints: &[AstRef<'c>]) -> Option<SmallVec<[Comparison<'c>; 1]>> {
    use AstOp::*;
    let mut variable = None;
    let mut result = SmallVec::new();
    for constraint in constraints {
        if !constraint.annotations().is_empty() {
            return None;
        }
        let terms = match constraint.op() {
            And(terms) => terms.as_slice(),
            _ => std::slice::from_ref(constraint),
        };
        for term in terms {
            let (a, b) = match term.op() {
                Eq(a, b)
                | Neq(a, b)
                | ULT(a, b)
                | UGT(a, b)
                | ULE(a, b)
                | UGE(a, b)
                | SLT(a, b)
                | SGT(a, b)
                | SLE(a, b)
                | SGE(a, b) => (a, b),
                _ => return None,
            };
            let (v, literal, reversed) = match (a.op(), b.op()) {
                (BVS(..), BVV(value)) => (a, value, false),
                (BVV(value), BVS(..)) => (b, value, true),
                _ => return None,
            };
            if !term.annotations().is_empty()
                || !a.annotations().is_empty()
                || !b.annotations().is_empty()
                || v.size() == 0
                || v.size() != literal.len()
                || *variable.get_or_insert(v) != v
            {
                return None;
            }
            result.push(Comparison {
                op: std::mem::discriminant(term.op()),
                literal: literal.clone(),
                reversed,
            });
        }
    }
    (!result.is_empty()).then_some(result)
}

/// Branches share untouched partitions, including their verified satisfiability.
/// An ordinary check must not detach a solver just to retrieve a cached answer.
#[derive(Clone, Debug)]
struct Child<S> {
    solver: Arc<S>,
    known_sat: bool,
}

impl<S: Clone> Child<S> {
    fn solver_mut(&mut self) -> &mut S {
        self.known_sat = false;
        Arc::make_mut(&mut self.solver)
    }
}

/// A composite solver that partitions constraints by their variables.
///
/// Independent constraint sets are solved in separate child solver instances,
/// which can significantly improve performance when constraints involve
/// disjoint variable sets. This mirrors the design of claripy's
/// `CompositeFrontend`.
///
/// The solver is parameterized over `S`, the backing solver type (e.g., Z3).
/// A fresh `template` solver is cloned whenever a new child is needed.
#[derive(Debug)]
pub struct CompositeSolver<'c, S: Solver<'c>> {
    ctx: &'c Context<'c>,
    template: S,
    /// By id, which is creation order. A `BTreeMap` so that `constraints`
    /// and every walk over the children are in the same order in every run.
    /// Copy the index only when a branch first uses it mutably. The solvers
    /// inside the index detach individually, even after a write to another child.
    children: Arc<BTreeMap<usize, Child<S>>>,
    var_to_child: Arc<HashMap<InternedString, usize>>,
    /// A queried child can own a live incremental solver. Its caches must
    /// stay with this branch, even when the original branch is dropped.
    active: BTreeSet<usize>,
    next_id: usize,
    /// Set when a concretely-false constraint is added. claripy's
    /// CompositeFrontend records the unsat state instead of raising from
    /// add(); unsat is reported by satisfiable() and value queries.
    unsat: bool,
}

impl<'c, S: Solver<'c>> Clone for CompositeSolver<'c, S> {
    fn clone(&self) -> Self {
        let mut children = Arc::clone(&self.children);
        if !self.active.is_empty() {
            let map = Arc::make_mut(&mut children);
            for id in &self.active {
                // S::clone keeps the constraints but gives the branch a fresh
                // backend. Unqueried children can wait until their first write.
                Arc::make_mut(&mut map.get_mut(id).unwrap().solver);
            }
        }
        Self {
            ctx: self.ctx,
            template: self.template.clone(),
            children,
            var_to_child: Arc::clone(&self.var_to_child),
            active: BTreeSet::new(),
            next_id: self.next_id,
            unsat: self.unsat,
        }
    }
}

impl<'c, S: Solver<'c>> HasContext<'c> for CompositeSolver<'c, S> {
    fn context(&self) -> &'c Context<'c> {
        self.ctx
    }
}

impl<'c, S: Solver<'c>> CompositeSolver<'c, S> {
    pub fn new(ctx: &'c Context<'c>, template: S) -> Self {
        Self {
            ctx,
            template,
            children: Arc::default(),
            var_to_child: Arc::default(),
            active: BTreeSet::new(),
            next_id: 0,
            unsat: false,
        }
    }

    /// Number of independent constraint sets currently held by this solver.
    pub fn num_children(&self) -> usize {
        self.children.len()
    }

    /// Iterate over the child solvers (one per independent constraint set).
    pub fn children_mut(&mut self) -> impl Iterator<Item = &mut S> {
        Arc::make_mut(&mut self.children)
            .iter_mut()
            .map(|(&id, child)| {
                self.active.insert(id);
                child.solver_mut()
            })
    }

    /// Return the child IDs that own any of the given variables (deduplicated).
    fn child_ids_for_vars(&self, vars: &BTreeSet<InternedString>) -> Vec<usize> {
        let mut ids: Vec<_> = vars
            .iter()
            .filter_map(|v| self.var_to_child.get(v).copied())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Allocate a new child by cloning the template. Returns its ID.
    fn new_child(&mut self) -> usize {
        let id = self.next_id;
        self.next_id += 1;
        Arc::make_mut(&mut self.children).insert(
            id,
            Child {
                solver: Arc::new(self.template.clone()),
                known_sat: false,
            },
        );
        id
    }

    /// Merge all children in `ids[1..]` into `ids[0]`, updating variable
    /// mappings. Returns the surviving child ID.
    fn merge_children(&mut self, ids: &[usize]) -> Result<usize, ClarirsError> {
        debug_assert!(ids.len() >= 2);
        let target = ids[0];

        let children = Arc::make_mut(&mut self.children);
        for &other_id in &ids[1..] {
            self.active.remove(&other_id);
            let other = children.remove(&other_id).expect("child id must exist");
            let target_solver = children.get_mut(&target).unwrap().solver_mut();
            for constraint in other.solver.constraints()? {
                target_solver.add(&constraint)?;
            }
        }

        // Repoint variable mappings from removed children to `target`.
        let removed: HashSet<usize> = ids[1..].iter().copied().collect();
        for v in Arc::make_mut(&mut self.var_to_child).values_mut() {
            if removed.contains(v) {
                *v = target;
            }
        }

        Ok(target)
    }

    fn child_mut(&mut self, id: usize) -> &mut S {
        Arc::make_mut(&mut self.children)
            .get_mut(&id)
            .expect("child id from child_ids_for_vars")
            .solver_mut()
    }

    /// Symbolic reads often give each byte identical restrictions. Solve one
    /// representative of each set of unary comparisons. Its *verdict* is valid
    /// under renaming. The other variables still need independent models.
    /// `except` lists the sorted ids handled by the scoped query itself.
    fn check_other_children(&mut self, except: &[usize]) -> Result<bool, ClarirsError> {
        if self.children.len() == except.len() {
            return Ok(true);
        }
        let mut unchecked = self
            .children
            .iter()
            .filter(|(id, child)| !child.known_sat && except.binary_search(id).is_err());
        // Don't detach the index for a read-only hit, or collect signatures
        // when there is no other pending child that could reuse a verdict.
        if unchecked.next().is_none() {
            return Ok(true);
        }
        let reuse = unchecked.next().is_some();
        let mut seen = HashSet::new();
        for (&id, child) in Arc::make_mut(&mut self.children).iter_mut() {
            if child.known_sat || except.binary_search(&id).is_ok() {
                continue;
            }
            // A failed check returns immediately, so all earlier signatures
            // in this call denote satisfiable constraint sets.
            let repeated = reuse
                && child
                    .solver
                    .plain_constraints()
                    .and_then(unary_comparisons)
                    .is_some_and(|signature| !seen.insert(signature));
            if !repeated {
                self.active.insert(id);
                if !child.solver_mut().satisfiable()? {
                    return Ok(false);
                }
            }
            child.known_sat = true;
        }
        Ok(true)
    }

    /// Execute `f` on the solver that contains the relevant variables for a
    /// query. When the variables span zero or one child the existing child is
    /// used directly; when they span multiple children a temporary merged
    /// solver is created.
    fn with_solver_for<T>(
        &mut self,
        vars: &BTreeSet<InternedString>,
        f: impl FnOnce(&mut S) -> Result<T, ClarirsError>,
    ) -> Result<T, ClarirsError> {
        let ids = self.child_ids_for_vars(vars);

        match ids.len() {
            0 => {
                // Variables not constrained — use a fresh solver.
                let mut solver = self.template.clone();
                f(&mut solver)
            }
            1 => {
                self.active.insert(ids[0]);
                f(self.child_mut(ids[0]))
            }
            _ => {
                // Build a temporary merged solver for the query.
                let mut merged = self.template.clone();
                for &id in &ids {
                    for constraint in self.children[&id].solver.constraints()? {
                        merged.add(&constraint)?;
                    }
                }
                f(&mut merged)
            }
        }
    }
}

impl<'c, S: Solver<'c>> Solver<'c> for CompositeSolver<'c, S> {
    fn add(&mut self, constraint: &AstRef<'c>) -> Result<(), ClarirsError> {
        let vars = constraint.variables();

        if vars.is_empty() {
            // Concrete constraint — record unsat if false. claripy does not
            // raise from add(); the unsat state surfaces on later queries.
            if constraint.is_false() {
                self.unsat = true;
            }
            return Ok(());
        }

        let ids = self.child_ids_for_vars(vars);

        let target_id = match ids.len() {
            0 => self.new_child(),
            1 => ids[0],
            _ => self.merge_children(&ids)?,
        };

        self.child_mut(target_id).add(constraint)?;

        // Merges already repointed existing variables. A branch that just
        // constrains a known symbol can continue sharing the entire map.
        for v in vars {
            if !self.var_to_child.contains_key(v) {
                Arc::make_mut(&mut self.var_to_child).insert(v.clone(), target_id);
            }
        }

        Ok(())
    }

    fn clear(&mut self) -> Result<(), ClarirsError> {
        self.active.clear();
        self.children = Arc::default();
        self.var_to_child = Arc::default();
        self.unsat = false;
        Ok(())
    }

    fn constraints(&self) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        let mut all = Vec::new();
        for child in self.children.values() {
            all.extend(child.solver.constraints()?);
        }
        Ok(all)
    }

    fn simplify(&mut self) -> Result<(), ClarirsError> {
        for child in self.children_mut() {
            child.simplify()?;
        }
        Ok(())
    }

    fn satisfiable(&mut self) -> Result<bool, ClarirsError> {
        if self.unsat {
            return Ok(false);
        }
        self.check_other_children(&[])
    }

    fn satisfiable_with_extra(&mut self, extra: &[AstRef<'c>]) -> Result<bool, ClarirsError> {
        if self.unsat {
            return Ok(false);
        }
        if extra.is_empty() {
            return self.satisfiable();
        }

        let mut vars: BTreeSet<InternedString> = BTreeSet::new();
        for constraint in extra {
            if constraint.variables().is_empty() {
                if constraint.is_false() {
                    return Ok(false);
                }
                continue;
            }
            vars.extend(constraint.variables().iter().cloned());
        }

        let ids = self.child_ids_for_vars(&vars);
        match ids.len() {
            0 => {
                // The extras are independent of all current constraints.
                let mut solver = self.template.clone();
                for constraint in extra {
                    solver.add(constraint)?;
                }
                if !solver.satisfiable()? {
                    return Ok(false);
                }
                self.satisfiable()
            }
            1 => {
                // Hot path: the extras only touch one child; that child's
                // scoped check is incremental, and the other children's plain
                // checks hit their persistent solvers.
                let id = ids[0];
                if !self.check_other_children(&ids)? {
                    return Ok(false);
                }
                self.active.insert(id);
                self.child_mut(id).satisfiable_with_extra(extra)
            }
            _ => {
                // The extras span several children: merge them temporarily.
                let mut merged = self.template.clone();
                for &id in &ids {
                    for constraint in self.children[&id].solver.constraints()? {
                        merged.add(&constraint)?;
                    }
                }
                for constraint in extra {
                    merged.add(constraint)?;
                }
                if !merged.satisfiable()? {
                    return Ok(false);
                }
                self.check_other_children(&ids)
            }
        }
    }

    fn batch_eval_n(
        &mut self,
        exprs: &[AstRef<'c>],
        n: u32,
    ) -> Result<Vec<Vec<AstRef<'c>>>, ClarirsError> {
        if self.unsat {
            return Ok(Vec::new());
        }
        // Every value in a row must come from one model, so the query runs on
        // the (possibly merged) child that constrains all of the expressions.
        let vars: BTreeSet<InternedString> = exprs
            .iter()
            .flat_map(|expr| expr.variables().iter().cloned())
            .collect();
        self.with_solver_for(&vars, |s| s.batch_eval_n(exprs, n))
    }

    fn is_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.with_solver_for(expr.variables(), |s| s.is_true(expr))
    }

    fn is_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.with_solver_for(expr.variables(), |s| s.is_false(expr))
    }

    fn has_true(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.with_solver_for(expr.variables(), |s| s.has_true(expr))
    }

    fn has_false(&mut self, expr: &AstRef<'c>) -> Result<bool, ClarirsError> {
        self.with_solver_for(expr.variables(), |s| s.has_false(expr))
    }

    fn min_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if self.unsat {
            return Err(ClarirsError::Unsat);
        }
        self.with_solver_for(expr.variables(), |s| s.min_unsigned(expr))
    }

    fn max_unsigned(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if self.unsat {
            return Err(ClarirsError::Unsat);
        }
        self.with_solver_for(expr.variables(), |s| s.max_unsigned(expr))
    }

    fn min_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if self.unsat {
            return Err(ClarirsError::Unsat);
        }
        self.with_solver_for(expr.variables(), |s| s.min_signed(expr))
    }

    fn max_signed(&mut self, expr: &AstRef<'c>) -> Result<AstRef<'c>, ClarirsError> {
        if self.unsat {
            return Err(ClarirsError::Unsat);
        }
        self.with_solver_for(expr.variables(), |s| s.max_signed(expr))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::ast::AstFactory;
    use crate::prelude::*;

    #[test]
    fn test_composite_solver_independent_constraints() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let template = ConcreteSolver::new(&ctx);
        let mut solver = CompositeSolver::new(&ctx, template);

        // Add concrete constraints (no variables) — should succeed
        solver.add(&ctx.true_()?)?;
        assert!(solver.satisfiable()?);
        assert_eq!(solver.constraints()?.len(), 0); // concrete true is dropped

        Ok(())
    }

    #[test]
    fn test_composite_solver_unsat_concrete() {
        let ctx = Context::new();
        let template = ConcreteSolver::new(&ctx);
        let mut solver = CompositeSolver::new(&ctx, template);

        // Adding false succeeds (claripy does not raise from add); the unsat
        // state is reported by satisfiable().
        solver.add(&ctx.false_().unwrap()).unwrap();
        assert!(!solver.satisfiable().unwrap());

        // clear() resets the unsat state.
        solver.clear().unwrap();
        assert!(solver.satisfiable().unwrap());
    }

    #[test]
    fn test_composite_solver_partitioning() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let template = ConcreteSolver::new(&ctx);
        let mut solver = CompositeSolver::new(&ctx, template);

        let x = ctx.bools("x")?;
        let y = ctx.bools("y")?;
        solver.add(&x)?;
        solver.add(&y)?;
        assert_eq!(solver.children.len(), 2);
        let branch = solver.clone();
        assert!(Arc::ptr_eq(&branch.children, &solver.children));
        assert!(solver.satisfiable()?);
        let warm = solver.clone();
        assert!(!Arc::ptr_eq(
            &solver.children[&0].solver,
            &warm.children[&0].solver
        ));
        assert!(Arc::ptr_eq(&warm.children, &warm.clone().children));
        let mut branch = warm.clone();
        branch.add(&ctx.not(&x)?)?;
        assert!(Arc::ptr_eq(&branch.var_to_child, &solver.var_to_child));
        assert!(!branch.children[&0].known_sat);
        assert!(solver.children[&0].known_sat);
        assert!(branch.satisfiable()?);
        assert!(!Arc::ptr_eq(
            &branch.children[&0].solver,
            &warm.children[&0].solver
        ));
        assert!(Arc::ptr_eq(
            &branch.children[&1].solver,
            &warm.children[&1].solver
        ));

        // A merge must detach the variable index too.
        branch.add(&ctx.eq_(&x, &y)?)?;
        assert_eq!(branch.children.len(), 1);
        assert_eq!(solver.children.len(), 2);
        assert!(!Arc::ptr_eq(&branch.var_to_child, &solver.var_to_child));

        Ok(())
    }

    #[test]
    fn test_composite_solver_clear() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let template = ConcreteSolver::new(&ctx);
        let mut solver = CompositeSolver::new(&ctx, template);
        solver.clear()?;
        assert!(solver.children.is_empty());
        assert!(solver.var_to_child.is_empty());
        Ok(())
    }
}
