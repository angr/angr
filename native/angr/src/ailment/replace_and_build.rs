//! Application of the replacements of `SPropagator` to a block.
//!
//! `replace_and_build` is the implementation of `BlockSimplifier.replace_and_build`.
//! `BlockSimplifier._replace_and_build_py` is the Python implementation, which no longer runs.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use indexmap::IndexMap;
use pyo3::exceptions::PyValueError;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList, PyTuple};

use crate::ailment::ail_expr::{AilExpression, ExprInner, Expression, PhiEntry};
use crate::ailment::ail_stmt::{AilStatement, Statement, StmtHeader, StmtInner};
use crate::ailment::block::Block;
use crate::ailment::const_value::ConstValue;
use crate::ailment::ops::AilUnaryOp;
use crate::ailment::spropagator::{ResultAndReason, Stop, Walk, int_equals_float, walk_stmt};

/// A statement of the block under construction.
enum Current<'py> {
    /// A statement that no replacement changed.
    Original(Bound<'py, Statement>, PyRef<'py, Statement>),
    Rebuilt(Statement),
}

impl Current<'_> {
    fn statement(&self) -> &Statement {
        match self {
            Current::Original(_, s) => s,
            Current::Rebuilt(s) => s,
        }
    }

    fn stmt(&self) -> &AilStatement {
        &self.statement().stmt
    }
}

/// One replacement of an expression in a statement.
struct Item<'py> {
    /// Index of the replacements dict of the location that the replacement belongs to.
    group: usize,
    old_obj: Bound<'py, Expression>,
    old: PyRef<'py, Expression>,
    new: PyRef<'py, Expression>,
}

/// Python `len(str(...))`.
fn rendering_size(text: &str) -> i64 {
    text.chars().count() as i64
}

/// Port of `has_reference_to_vvar`.
fn has_reference_to_vvar(stmt: &AilStatement, varid: i64) -> bool {
    walk_stmt(stmt, &mut |node| match node {
        Some(AilExpression {
            inner:
                ExprInner::UnaryOp {
                    op: AilUnaryOp::Reference,
                    operand,
                },
            ..
        }) if matches!(&operand.inner, ExprInner::VirtualVariable { varid: v, .. } if *v == varid) => {
            Walk::Stop
        }
        _ => Walk::Descend,
    })
}

/// Python `a == b` for the values of two constants.
fn const_values_equal(a: &ConstValue, b: &ConstValue) -> bool {
    match (a, b) {
        (ConstValue::Int(x), ConstValue::Int(y)) => x == y,
        (ConstValue::BigInt(x), ConstValue::BigInt(y)) => x == y,
        (ConstValue::Float(x), ConstValue::Float(y)) => x == y,
        (ConstValue::Int(x), ConstValue::Float(y)) | (ConstValue::Float(y), ConstValue::Int(x)) => {
            int_equals_float(*x, *y)
        }
        _ => false,
    }
}

/// Port of `BlockSimplifier._phi_collapses_to_const`.
fn phi_collapses_to_const(
    src_and_vvars: &[PhiEntry],
    repls: &Bound<'_, PyDict>,
    constant: &AilExpression,
) -> ResultAndReason<bool> {
    let ExprInner::Const { value } = &constant.inner else {
        return Ok(false);
    };
    let mut const_by_varid: HashMap<i64, PyRef<'_, Expression>> = HashMap::new();
    for (k, v) in repls.iter() {
        let (Ok(k), Ok(v)) = (k.cast_into::<Expression>(), v.cast_into::<Expression>()) else {
            return Err(Stop::Unsupported("a replacement is not an Expression"));
        };
        let k = k.borrow();
        let v = v.borrow();
        if let ExprInner::VirtualVariable { varid, .. } = &k.expr.inner
            && matches!(v.expr.inner, ExprInner::Const { .. })
        {
            const_by_varid.insert(*varid, v);
        }
    }
    for entry in src_and_vvars {
        let Some(ExprInner::VirtualVariable { varid, .. }) = entry.vvar.as_ref().map(|v| &v.inner)
        else {
            return Ok(false);
        };
        let Some(c) = const_by_varid.get(varid) else {
            return Ok(false);
        };
        let ExprInner::Const { value: c_value } = &c.expr.inner else {
            return Ok(false);
        };
        if !c.expr.likes(constant) || !const_values_equal(c_value, value) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The order of a block's statements once the statements at `moved`, phis that collapsed to a constant, go to the end
/// of the block's head, as `angr.utils.ssa.place_after_phis` does. The head is the block's phis and labels before its
/// first statement that is neither: every phi comes before every statement that is neither a label nor a phi, and
/// the assignment that stands for a phi must follow the labels, which in SSA form come after the phis, so that a jump
/// to a label runs it. `kinds[i]` is `(is_label_or_noop, is_phi)` of statement `i`: a NoOp is the placeholder
/// dead-assignment removal leaves until it rebuilds the graph, and counts as part of the head like a label. Only
/// statements inside the head move.
fn order_after_phis(kinds: &[(bool, bool)], moved: &[usize]) -> Vec<usize> {
    let n = kinds.len();
    let is_moved = |i: usize| moved.contains(&i);
    let head_end = (0..n)
        .find(|&i| !is_moved(i) && !kinds[i].0 && !kinds[i].1)
        .unwrap_or(n);
    let mut moving: Vec<usize> = moved.iter().copied().filter(|&i| i < head_end).collect();
    moving.sort_unstable();
    moving.dedup();
    let mut order: Vec<usize> = (0..head_end).filter(|&i| !is_moved(i)).collect();
    order.extend(moving);
    order.extend(head_end..n);
    order
}

fn assignment(stmt: &AilStatement, dst: &Arc<AilExpression>, src: AilExpression) -> Statement {
    Statement::wrap(AilStatement {
        header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
        inner: StmtInner::Assignment {
            dst: dst.clone(),
            src: Arc::new(src),
        },
    })
}

/// Apply the replacements of `SPropagator` to a block.
///
/// Returns `(replaced, block)`, where the block is a new block if a replacement was applied. Raises ValueError on an
/// input that the implementation does not support.
///
/// `limit_rejections` records `(location, old expression)` of each replacement that the depth limit or the statement
/// size limit rejects.
#[pyfunction]
#[pyo3(signature = (block, replacements, ail_manager, replace_assignment_dsts, replace_loads, gp, replace_registers, max_expr_depth, max_stmt_size, growth_watch_min_replacements, limit_rejections=None))]
#[expect(clippy::too_many_arguments)]
pub fn replace_and_build<'py>(
    py: Python<'py>,
    block: &Bound<'py, PyAny>,
    replacements: &Bound<'py, PyAny>,
    ail_manager: &Bound<'py, PyAny>,
    replace_assignment_dsts: bool,
    replace_loads: bool,
    gp: Option<&Bound<'py, PyAny>>,
    replace_registers: bool,
    max_expr_depth: Option<i64>,
    max_stmt_size: i64,
    growth_watch_min_replacements: usize,
    limit_rejections: Option<&Bound<'py, PyList>>,
) -> PyResult<Bound<'py, PyTuple>> {
    match run(
        py,
        block,
        replacements,
        ail_manager,
        replace_assignment_dsts,
        replace_loads,
        gp,
        replace_registers,
        max_expr_depth,
        max_stmt_size,
        growth_watch_min_replacements,
        limit_rejections,
    ) {
        Ok(r) => Ok(r),
        Err(Stop::Err(e)) => Err(e),
        Err(Stop::Unsupported(reason)) => Err(PyValueError::new_err(format!(
            "replace_and_build does not support this input: {reason}"
        ))),
    }
}

#[expect(clippy::too_many_arguments)]
fn run<'py>(
    py: Python<'py>,
    block: &Bound<'py, PyAny>,
    replacements: &Bound<'py, PyAny>,
    ail_manager: &Bound<'py, PyAny>,
    replace_assignment_dsts: bool,
    replace_loads: bool,
    gp: Option<&Bound<'py, PyAny>>,
    replace_registers: bool,
    max_expr_depth: Option<i64>,
    max_stmt_size: i64,
    growth_watch_min_replacements: usize,
    limit_rejections: Option<&Bound<'py, PyList>>,
) -> ResultAndReason<Bound<'py, PyTuple>> {
    let Ok(rust_block) = block.cast::<Block>() else {
        return Err(Stop::Unsupported("the block is not a Block"));
    };
    let Ok(replacements) = replacements.cast::<PyDict>() else {
        return Err(Stop::Unsupported("the replacements are not a dict"));
    };
    let gp: Option<i128> = match gp {
        None => None,
        Some(v) => match v.extract::<i128>() {
            Ok(v) => Some(v),
            Err(_) => return Err(Stop::Unsupported("gp is not a small integer")),
        },
    };

    let mut stmts: Vec<Current<'py>> = Vec::new();
    for item in rust_block.borrow().statements.bind(py).iter() {
        let Ok(s) = item.cast_into::<Statement>() else {
            return Err(Stop::Unsupported("a statement is not a Statement"));
        };
        let r = s.borrow();
        stmts.push(Current::Original(s, r));
    }

    // the replacements of each statement, in the order of the first replacement of each statement
    let mut groups: Vec<Bound<'py, PyDict>> = Vec::new();
    let mut codelocs: Vec<Bound<'py, PyAny>> = Vec::new();
    let mut by_stmt: IndexMap<usize, Vec<Item<'py>>> = IndexMap::new();
    for (codeloc, repls) in replacements.iter() {
        let Ok(repls) = repls.cast_into::<PyDict>() else {
            return Err(Stop::Unsupported(
                "the replacements of a location are not a dict",
            ));
        };
        let stmt_idx = match codeloc.getattr(intern!(py, "stmt_idx"))?.extract::<usize>() {
            Ok(i) if i < stmts.len() => i,
            _ => {
                return Err(Stop::Unsupported(
                    "a location is not a statement of the block",
                ));
            }
        };
        for (old, new) in repls.iter() {
            let (Ok(old), Ok(new)) = (old.cast_into::<Expression>(), new.cast_into::<Expression>())
            else {
                return Err(Stop::Unsupported("a replacement is not an Expression"));
            };
            let old_ref = old.borrow();
            by_stmt.entry(stmt_idx).or_default().push(Item {
                group: groups.len(),
                old_obj: old,
                old: old_ref,
                new: new.borrow(),
            });
        }
        groups.push(repls);
        codelocs.push(codeloc);
    }

    let mut replaced = false;
    // the statements of phis that collapsed to a constant
    let mut collapsed: Vec<usize> = Vec::new();
    let mut sizes: HashMap<usize, i64> = HashMap::new();
    // the statements that have rejected a replacement
    let mut saturated: HashSet<usize> = HashSet::new();
    let reject = |item: &Item<'py>| -> PyResult<()> {
        match limit_rejections {
            Some(rejections) => rejections.append((&codelocs[item.group], &item.old_obj)),
            None => Ok(()),
        }
    };

    for (stmt_idx, items) in &by_stmt {
        let stmt_idx = *stmt_idx;
        let watch_growth = items.len() >= growth_watch_min_replacements;
        macro_rules! size_of_stmt {
            () => {
                match sizes.get(&stmt_idx) {
                    Some(v) => *v,
                    None => {
                        let v = rendering_size(&stmts[stmt_idx].statement().__str__(py)?);
                        sizes.insert(stmt_idx, v);
                        v
                    }
                }
            };
        }
        if watch_growth && size_of_stmt!() > max_stmt_size {
            // the statement is too large
            for item in items {
                reject(item)?;
            }
            continue;
        }

        for (item_idx, item) in items.iter().enumerate() {
            if watch_growth && (saturated.contains(&stmt_idx) || size_of_stmt!() > max_stmt_size) {
                for item in &items[item_idx..] {
                    reject(item)?;
                }
                break;
            }
            let old = &item.old.expr;
            let new = item.new.expr.deep_copy_ail(ail_manager)?;
            let stmt = stmts[stmt_idx].stmt();
            let side_effect = match &stmt.inner {
                StmtInner::SideEffectStatement {
                    expr,
                    ret_expr,
                    fp_ret_expr,
                } => Some((expr, ret_expr, fp_ret_expr)),
                _ => None,
            };
            let new_is_gp = match (&new.inner, gp) {
                (ExprInner::Const { value }, Some(gp)) => match value {
                    ConstValue::Int(v) => *v == gp,
                    ConstValue::Float(f) => int_equals_float(gp, *f),
                    ConstValue::BigInt(_) => false,
                },
                _ => false,
            };
            if !replace_loads
                && matches!(old.inner, ExprInner::Load { .. })
                && side_effect.is_none()
                && !new_is_gp
            {
                // skip memory-based replacement for non-call and non-gp-loading statements
                continue;
            }

            // the `Call` marker class also matches macros
            let new_is_call = matches!(
                new.inner,
                ExprInner::Call { .. }
                    | ExprInner::Macro { .. }
                    | ExprInner::FunctionLikeMacro { .. }
            );
            let new_stmt: Option<Statement>;
            if let Some((expr, ret_expr, fp_ret_expr)) = side_effect
                && expr.eq_ail(old)
            {
                if !new_is_call {
                    return Err(Stop::Unsupported("the replacement of a call is not a call"));
                }
                new_stmt = Some(Statement::wrap(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::SideEffectStatement {
                        expr: Arc::new(new.clone()),
                        ret_expr: ret_expr.clone(),
                        fp_ret_expr: fp_ret_expr.clone(),
                    },
                }));
            } else if !replace_registers && matches!(old.inner, ExprInner::Register { .. }) {
                new_stmt = None;
            } else if let ExprInner::VirtualVariable { varid, .. } = &old.inner
                && has_reference_to_vvar(stmt, *varid)
            {
                // never replace an l-value with an r-value
                new_stmt = None;
            } else if let Some((_, Some(ret_expr), _)) = side_effect
                && new_is_call
                && old.eq_ail(ret_expr)
            {
                // do not replace the ret_expr of a call statement to another call statement
                new_stmt = None;
            } else if let StmtInner::Assignment { dst, src } = &stmt.inner
                && !replace_assignment_dsts
            {
                // do not replace the dst
                if src.eq_ail(old) {
                    new_stmt = Some(assignment(stmt, dst, new.clone()));
                } else if let ExprInner::Phi { src_and_vvars } = &src.inner
                    && matches!(new.inner, ExprInner::Const { .. })
                    && phi_collapses_to_const(src_and_vvars, &groups[item.group], &new)?
                {
                    // a phi collapses when every source is rewritten to the same constant
                    replaced = true;
                    let s = assignment(stmt, dst, new);
                    stmts[stmt_idx] = Current::Rebuilt(s);
                    collapsed.push(stmt_idx);
                    break;
                } else {
                    let (mut r, new_src) = src.replace_ail(old, &new);
                    if r && let Some(max) = max_expr_depth
                        && new.header.depth > 1
                        && new_src.header.depth >= old.header.depth
                        && new_src.header.depth as i64 > max
                    {
                        // a replacement that is too deep is not applied, to prevent exponential blowup
                        r = false;
                        reject(item)?;
                    }
                    new_stmt = r.then(|| assignment(stmt, dst, new_src));
                }
            } else {
                let (mut r, rebuilt) = stmt.replace_ail_stmt(old, &new);
                let rebuilt = Statement::wrap(rebuilt);
                if r && let Some(max) = max_expr_depth
                    && new.header.depth > 1
                {
                    let (Ok(new_depth), Ok(depth)) =
                        (rebuilt.depth(), stmts[stmt_idx].statement().depth())
                    else {
                        return Err(Stop::Unsupported("a statement has no depth"));
                    };
                    if new_depth >= depth && new_depth as i64 > max - 1 {
                        r = false;
                        reject(item)?;
                    }
                }
                new_stmt = r.then_some(rebuilt);
            }

            let Some(new_stmt) = new_stmt else {
                continue;
            };
            if watch_growth {
                let grown = size_of_stmt!() + rendering_size(&Expression::wrap(new).__str__(py)?);
                if grown > max_stmt_size {
                    // the statement rejects the replacement and takes no more replacements
                    saturated.insert(stmt_idx);
                    reject(item)?;
                    continue;
                }
                sizes.insert(stmt_idx, grown);
            }
            replaced = true;
            stmts[stmt_idx] = Current::Rebuilt(new_stmt);
        }
    }

    if !replaced {
        return Ok(PyTuple::new(
            py,
            [PyBool::new(py, false).to_owned().into_any(), block.clone()],
        )?);
    }
    // a phi that collapsed to a constant goes behind the phis that are left and the labels
    let kinds: Vec<(bool, bool)> = stmts
        .iter()
        .map(|s| {
            let st = s.stmt();
            (
                matches!(st.inner, StmtInner::Label { .. } | StmtInner::NoOp),
                st.is_phi_assignment(),
            )
        })
        .collect();
    let order = order_after_phis(&kinds, &collapsed);
    let mut slots: Vec<Option<Current<'py>>> = stmts.into_iter().map(Some).collect();
    let new_statements = PyList::empty(py);
    for i in order {
        match slots[i].take() {
            Some(Current::Original(obj, _)) => new_statements.append(obj)?,
            Some(Current::Rebuilt(s)) => new_statements.append(Bound::new(py, s)?)?,
            None => return Err(Stop::Unsupported("a statement is placed twice")),
        }
    }
    let new_block = block.call_method0(intern!(py, "copy"))?;
    new_block.setattr(intern!(py, "statements"), new_statements)?;
    Ok(PyTuple::new(
        py,
        [PyBool::new(py, true).to_owned().into_any(), new_block],
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ailment::ail_expr::{ExprHeader, OIdent};
    use crate::ailment::enums::VirtualVariableCategory;
    use crate::ailment::tags::Tags;

    fn expr(depth: u32, inner: ExprInner) -> AilExpression {
        AilExpression {
            header: ExprHeader::new(0, depth, 32, Tags::default()),
            inner,
        }
    }

    fn vvar(varid: i64) -> AilExpression {
        expr(
            0,
            ExprInner::VirtualVariable {
                varid,
                category: VirtualVariableCategory::Register,
                oident: OIdent::Int(16),
                reg_vvars: None,
            },
        )
    }

    fn unary(op: AilUnaryOp, operand: AilExpression) -> AilExpression {
        expr(
            1,
            ExprInner::UnaryOp {
                op,
                operand: Arc::new(operand),
            },
        )
    }

    fn ret(e: AilExpression) -> AilStatement {
        AilStatement {
            header: StmtHeader::new(0, Tags::default()),
            inner: StmtInner::Return { ret_exprs: vec![e] },
        }
    }

    #[test]
    fn reference_to_a_vvar_is_found() {
        let stmt = ret(unary(
            AilUnaryOp::Not,
            unary(AilUnaryOp::Reference, vvar(3)),
        ));
        assert!(has_reference_to_vvar(&stmt, 3));
        assert!(!has_reference_to_vvar(&stmt, 4));
        assert!(!has_reference_to_vvar(
            &ret(unary(AilUnaryOp::Not, vvar(3))),
            3
        ));
    }

    #[test]
    fn constant_values_compare_like_python() {
        assert!(const_values_equal(
            &ConstValue::Int(2),
            &ConstValue::Float(2.0)
        ));
        assert!(!const_values_equal(
            &ConstValue::Int(2),
            &ConstValue::Float(2.5)
        ));
        assert!(!const_values_equal(
            &ConstValue::Float(f64::NAN),
            &ConstValue::Float(f64::NAN)
        ));
    }

    #[test]
    fn a_collapsed_phi_goes_behind_the_remaining_phis() {
        const LABEL: (bool, bool) = (true, false);
        const PHI: (bool, bool) = (false, true);
        const OTHER: (bool, bool) = (false, false);
        // label, phi, collapsed phi, phi, other: the collapsed phi follows the last phi
        assert_eq!(
            order_after_phis(&[LABEL, PHI, OTHER, PHI, OTHER], &[2]),
            vec![0, 1, 3, 2, 4]
        );
        // a collapsed phi that already follows every phi stays where it is
        assert_eq!(
            order_after_phis(&[LABEL, PHI, OTHER, OTHER], &[2]),
            vec![0, 1, 2, 3]
        );
        // nothing collapsed
        assert_eq!(order_after_phis(&[PHI, OTHER], &[]), vec![0, 1]);
        // a statement behind the head of the block never moves
        assert_eq!(
            order_after_phis(&[PHI, OTHER, OTHER, PHI], &[2]),
            vec![0, 1, 2, 3]
        );
        // two collapsed phis keep their order behind the last phi
        assert_eq!(
            order_after_phis(&[OTHER, OTHER, PHI, OTHER], &[0, 1]),
            vec![2, 0, 1, 3]
        );
        // in SSA form the label follows the phis; a collapsed phi goes behind the label too
        assert_eq!(
            order_after_phis(&[OTHER, PHI, LABEL, OTHER], &[0]),
            vec![1, 2, 0, 3]
        );
        // with no phi left, a collapsed phi ahead of the label still goes behind it
        assert_eq!(
            order_after_phis(&[OTHER, LABEL, OTHER], &[0]),
            vec![1, 0, 2]
        );
    }

    #[test]
    fn rendering_size_counts_characters() {
        assert_eq!(rendering_size("𝜙@32b"), 5);
    }
}
