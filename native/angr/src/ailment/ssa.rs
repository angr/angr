//! Per-block SSA def/use lists.
//!
//! Each [`Block`] memoizes the vvar/tmp definitions and uses of its statements (`BlockDefUse`) as plain Rust
//! data. `Block.statements` is a [`StatementList`], which takes a new version on every mutation, and
//! statements are immutable from Python, so the memo is valid for as long as the list keeps the version it was
//! scanned at: a read checks one integer.
//!
//! `collect_uses_defs` builds the Python values of a block sequence into the caller's containers with exactly
//! the insertion order and overwrite semantics of the original whole-graph scan in `angr.utils.ssa`.
//!
//! [`UsesDefs`] holds the sites of a block sequence for consumers to query, and builds Python values only for
//! what a query returns.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use indexmap::IndexMap;
use pyo3::exceptions::{PyAssertionError, PyTypeError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyList, PySet, PyTuple};

use crate::ailment::ail_expr::{
    AilExpression, CFGTarget, ExprHeader, ExprInner, Expression, OIdent, RoundingModeOrExpr,
};
use crate::ailment::ail_stmt::{AilStatement, Statement, StmtInner};
use crate::ailment::block::Block;
use crate::ailment::const_value::ConstValue;
use crate::ailment::enums::VirtualVariableCategory;
use crate::ailment::ops::{AilBinaryOp, AilUnaryOp};
use crate::ailment::stmt_list::StatementList;
use crate::ailment::tags::{TagExtra, TagKey, Tags};

fn py_class<'py>(
    py: Python<'py>,
    cell: &'static PyOnceLock<Py<PyAny>>,
    module: &str,
    name: &str,
) -> PyResult<Bound<'py, PyAny>> {
    let cls = cell.get_or_try_init(py, || -> PyResult<Py<PyAny>> {
        Ok(py.import(module)?.getattr(name)?.unbind())
    })?;
    Ok(cls.bind(py).clone())
}

pub(crate) fn ail_code_location(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    static CLS: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    py_class(py, &CLS, "angr.code_location", "AILCodeLocation")
}

fn tmp_atom(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    static CLS: PyOnceLock<Py<PyAny>> = PyOnceLock::new();
    py_class(
        py,
        &CLS,
        "angr.knowledge_plugins.key_definitions.atoms",
        "Tmp",
    )
}

fn tag_extra<'a>(tags: &'a Tags, key: &TagKey) -> Option<&'a TagExtra> {
    tags.extras.as_ref().and_then(|m| m.get(key))
}

/// Python truthiness of ``tags.get(key, False)``.
pub(crate) fn tag_truthy(py: Python<'_>, tags: &Tags, key: &TagKey) -> bool {
    match tag_extra(tags, key) {
        None => false,
        Some(TagExtra::Bool(b)) => *b,
        Some(TagExtra::Int(i)) => *i != 0,
        Some(TagExtra::Float(f)) => *f != 0.0,
        Some(TagExtra::Str(s)) => !s.is_empty(),
        Some(TagExtra::IntList(v)) => !v.is_empty(),
        Some(TagExtra::StrList(v)) => !v.is_empty(),
        Some(TagExtra::Opaque(o)) => o.bind(py).is_truthy().unwrap_or(false),
    }
}

/// Read an int-list tag, which is `extra_defs`, `clobber_defs` or `clobber_stack_defs`.
/// Return `None` when the tag is absent or falsy.
fn tag_int_list(py: Python<'_>, tags: &Tags, key: &TagKey) -> PyResult<Option<Vec<i64>>> {
    Ok(match tag_extra(tags, key) {
        Some(TagExtra::IntList(v)) if !v.is_empty() => Some(v.clone()),
        Some(TagExtra::Opaque(o)) => {
            let o = o.bind(py);
            if o.is_truthy()? {
                Some(o.extract::<Vec<i64>>()?)
            } else {
                None
            }
        }
        _ => None,
    })
}

fn varid_of(expr: &AilExpression) -> Option<i64> {
    match &expr.inner {
        ExprInner::VirtualVariable { varid, .. } => Some(*varid),
        _ => None,
    }
}

/// Build `VirtualVariable(None, varid, bits, category, oident=offset)`. See `angr.utils.ssa.clobber_def_vvars`.
fn clobber_vvar(varid: i64, offset: i64, bits: i64, category: VirtualVariableCategory) -> AilExpression {
    AilExpression {
        header: ExprHeader::new(0, 0, bits as u32, Tags::default()),
        inner: ExprInner::VirtualVariable {
            varid,
            category,
            oident: OIdent::Int(offset),
            reg_vvars: None,
        },
    }
}

// ---------------------------------------------------------------------------
// Raw scan (pure Rust walk; mirrors the AILBlockViewer traversal order)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct VVarSite {
    pub(crate) varid: i64,
    pub(crate) stmt_idx: usize,
    pub(crate) expr: AilExpression,
}

#[derive(Debug)]
pub(crate) struct TmpSite {
    tmp_idx: i64,
    pub(crate) stmt_idx: usize,
    /// header of the ``Tmp`` expression; with ``tmp_idx`` it is the whole expression
    header: ExprHeader,
}

impl TmpSite {
    pub(crate) fn expr(&self) -> AilExpression {
        AilExpression {
            header: self.header.clone(),
            inner: ExprInner::Tmp {
                tmp_idx: self.tmp_idx,
            },
        }
    }
}

#[derive(Default)]
struct Raw {
    vvar_defs: Vec<VVarSite>,
    phis: Vec<(i64, Vec<Option<i64>>)>,
    /// varids every ``extra_defs`` statement tag declares (checked against the merged defs by the caller)
    extra_declared: Vec<i64>,
    vvar_uses: Vec<VVarSite>,
    tmp_defs: Vec<(i64, u32, usize)>,
    tmp_uses: Vec<TmpSite>,
}

/// ``angr.analyses.decompiler.block_walkers.PURE_INTRINSIC_CALLS``
const PURE_INTRINSIC_CALLS: [&str; 1] = ["__fxam"];

/// Port of ``HasCallExprWalker.walk_statement``.
fn stmt_has_call(stmt: &AilStatement) -> bool {
    let target = |t: &CFGTarget| matches!(t, CFGTarget::Expr(e) if expr_has_call(e));
    match &stmt.inner {
        StmtInner::SideEffectStatement { .. } => true,
        StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
            expr_has_call(dst) || expr_has_call(src)
        }
        StmtInner::CAS {
            addr,
            data_lo,
            data_hi,
            expd_lo,
            expd_hi,
            old_lo,
            old_hi,
            ..
        } => [
            Some(addr),
            Some(data_lo),
            data_hi.as_ref(),
            Some(expd_lo),
            expd_hi.as_ref(),
            Some(old_lo),
            old_hi.as_ref(),
        ]
        .into_iter()
        .flatten()
        .any(|e| expr_has_call(e)),
        StmtInner::Store {
            addr, data, guard, ..
        } => {
            expr_has_call(addr)
                || expr_has_call(data)
                || guard.as_ref().is_some_and(|g| expr_has_call(g))
        }
        StmtInner::Jump { target: t, .. } => target(t),
        StmtInner::ConditionalJump {
            condition,
            true_target,
            false_target,
            ..
        } => {
            expr_has_call(condition)
                || true_target.as_ref().is_some_and(target)
                || false_target.as_ref().is_some_and(target)
        }
        StmtInner::Return { ret_exprs } => ret_exprs.iter().any(expr_has_call),
        StmtInner::DirtyStatement { dirty } => expr_has_call(dirty),
        StmtInner::IncompleteSwitchCaseHeadStatement {
            switch_variable, ..
        } => expr_has_call(switch_variable),
        StmtInner::Label { .. } | StmtInner::NoOp => false,
    }
}

/// Port of ``HasCallExprWalker.walk_expression``: the default viewer traversal, stopping at the first call.
fn expr_has_call(e: &AilExpression) -> bool {
    match &e.inner {
        ExprInner::Call { target, args, .. } => {
            match target {
                CFGTarget::Symbol(name) if PURE_INTRINSIC_CALLS.contains(&name.as_str()) => {}
                _ => return true,
            }
            args.as_ref().is_some_and(|a| a.iter().any(expr_has_call))
        }
        ExprInner::FunctionLikeMacro { .. } => true,
        ExprInner::Const { .. }
        | ExprInner::Tmp { .. }
        | ExprInner::Register { .. }
        | ExprInner::VirtualVariable { .. }
        | ExprInner::StringLiteral { .. }
        | ExprInner::BasePointerOffset { .. }
        | ExprInner::StackBaseOffset { .. }
        | ExprInner::Macro { .. }
        | ExprInner::Let { .. } => false,
        ExprInner::ComboRegister { registers } => registers.iter().any(expr_has_call),
        ExprInner::Phi { src_and_vvars } => src_and_vvars
            .iter()
            .any(|entry| entry.vvar.as_ref().is_some_and(|v| expr_has_call(v))),
        ExprInner::UnaryOp { operand, .. }
        | ExprInner::Convert { operand, .. }
        | ExprInner::Reinterpret { operand, .. } => expr_has_call(operand),
        ExprInner::BinaryOp { operands, .. } => {
            expr_has_call(&operands[0]) || expr_has_call(&operands[1])
        }
        ExprInner::Load { addr, .. } => expr_has_call(addr),
        ExprInner::DirtyExpression(d) => {
            d.operands.iter().any(expr_has_call)
                || d.guard.as_ref().is_some_and(|g| expr_has_call(g))
        }
        ExprInner::VEXCCallExpression { operands, .. } => operands.iter().any(expr_has_call),
        ExprInner::MultiStatementExpression { stmts, expr } => {
            stmts.iter().any(stmt_has_call) || expr_has_call(expr)
        }
        ExprInner::Struct(s) => s.fields.values().any(|f| expr_has_call(f)),
        ExprInner::RustEnum { fields, .. } => fields.iter().any(|f| expr_has_call(f)),
        ExprInner::Array { elements } => elements.iter().any(|f| expr_has_call(f)),
        ExprInner::ITE {
            cond,
            iftrue,
            iffalse,
        } => expr_has_call(cond) || expr_has_call(iftrue) || expr_has_call(iffalse),
        ExprInner::Extract { base, offset, .. } => expr_has_call(base) || expr_has_call(offset),
        ExprInner::Insert {
            base,
            offset,
            value,
            ..
        } => expr_has_call(base) || expr_has_call(offset) || expr_has_call(value),
        ExprInner::IRegister { reg_offset, .. } => expr_has_call(reg_offset),
    }
}

/// Port of ``_is_flags_read_expr``: computed only from constants and argless ``__readeflags()`` calls.
fn is_flags_read(e: &AilExpression) -> bool {
    match &e.inner {
        ExprInner::Call { target, args, .. } => {
            matches!(target, CFGTarget::Symbol(name) if name == "__readeflags")
                && args.as_ref().is_none_or(|a| a.is_empty())
        }
        ExprInner::Convert { operand, .. } | ExprInner::UnaryOp { operand, .. } => {
            is_flags_read(operand)
        }
        ExprInner::BinaryOp { operands, .. } => {
            let is_const = |op: &AilExpression| matches!(op.inner, ExprInner::Const { .. });
            operands.iter().all(|op| is_const(op) || is_flags_read(op))
                && !operands.iter().all(|op| is_const(op))
        }
        _ => false,
    }
}

/// Port of ``VVarAndTmpUsesCollector``: explicit vvar uses (skipped inside nested ``MultiStatementExpression``
/// statements, where the Python walker has no block) and tmp uses.
struct Uses<'py> {
    py: Python<'py>,
    vvar_uses: Vec<VVarSite>,
    tmp_uses: Vec<TmpSite>,
    phi_dst_varid: Option<i64>,
}

impl Uses<'_> {
    fn stmt(&mut self, stmt_idx: usize, stmt: &AilStatement, in_block: bool) {
        match &stmt.inner {
            StmtInner::Assignment { dst, src } => {
                let prev = self.phi_dst_varid;
                self.phi_dst_varid = match (varid_of(dst), &src.inner) {
                    (Some(v), ExprInner::Phi { .. }) => Some(v),
                    _ => None,
                };
                self.expr(src, stmt_idx, in_block);
                self.phi_dst_varid = prev;
            }
            StmtInner::WeakAssignment { dst, src } => {
                self.expr(dst, stmt_idx, in_block);
                self.expr(src, stmt_idx, in_block);
            }
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                ..
            } => {
                self.expr(addr, stmt_idx, in_block);
                self.expr(data_lo, stmt_idx, in_block);
                if let Some(e) = data_hi {
                    self.expr(e, stmt_idx, in_block);
                }
                self.expr(expd_lo, stmt_idx, in_block);
                if let Some(e) = expd_hi {
                    self.expr(e, stmt_idx, in_block);
                }
                self.expr(old_lo, stmt_idx, in_block);
                if let Some(e) = old_hi {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::SideEffectStatement { expr, .. } => self.expr(expr, stmt_idx, in_block),
            StmtInner::Store {
                addr, data, guard, ..
            } => {
                self.expr(addr, stmt_idx, in_block);
                self.expr(data, stmt_idx, in_block);
                if let Some(e) = guard {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::Jump { target, .. } => {
                if let CFGTarget::Expr(e) = target {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                self.expr(condition, stmt_idx, in_block);
                if let Some(CFGTarget::Expr(e)) = true_target {
                    self.expr(e, stmt_idx, in_block);
                }
                if let Some(CFGTarget::Expr(e)) = false_target {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::Return { ret_exprs } => {
                for e in ret_exprs {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::DirtyStatement { dirty } => self.expr(dirty, stmt_idx, in_block),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => self.expr(switch_variable, stmt_idx, in_block),
            StmtInner::Label { .. } | StmtInner::NoOp => {}
        }
    }

    fn expr(&mut self, e: &AilExpression, stmt_idx: usize, in_block: bool) {
        if tag_truthy(self.py, &e.header.tags, &TagKey::ExtraDef) {
            return;
        }
        match &e.inner {
            ExprInner::VirtualVariable { varid, .. } => {
                if Some(*varid) == self.phi_dst_varid {
                    return;
                }
                if in_block {
                    self.vvar_uses.push(VVarSite {
                        varid: *varid,
                        stmt_idx,
                        expr: e.clone(),
                    });
                }
            }
            ExprInner::Tmp { tmp_idx } => {
                self.tmp_uses.push(TmpSite {
                    tmp_idx: *tmp_idx,
                    stmt_idx,
                    header: e.header.clone(),
                });
            }
            ExprInner::Const { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. }
            | ExprInner::Let { .. } => {}
            ExprInner::ComboRegister { registers } => {
                for r in registers {
                    self.expr(r, stmt_idx, in_block);
                }
            }
            ExprInner::Phi { src_and_vvars } => {
                for entry in src_and_vvars {
                    if let Some(v) = &entry.vvar {
                        self.expr(v, stmt_idx, in_block);
                    }
                }
            }
            ExprInner::UnaryOp { operand, .. }
            | ExprInner::Convert { operand, .. }
            | ExprInner::Reinterpret { operand, .. } => self.expr(operand, stmt_idx, in_block),
            ExprInner::BinaryOp { operands, .. } => {
                self.expr(&operands[0], stmt_idx, in_block);
                self.expr(&operands[1], stmt_idx, in_block);
            }
            ExprInner::Load { addr, .. } => self.expr(addr, stmt_idx, in_block),
            ExprInner::Call { target, args, .. } => {
                if let CFGTarget::Expr(t) = target {
                    self.expr(t, stmt_idx, in_block);
                }
                if let Some(args) = args {
                    for a in args {
                        self.expr(a, stmt_idx, in_block);
                    }
                }
            }
            ExprInner::DirtyExpression(d) => {
                for o in &d.operands {
                    self.expr(o, stmt_idx, in_block);
                }
                if let Some(g) = &d.guard {
                    self.expr(g, stmt_idx, in_block);
                }
            }
            ExprInner::VEXCCallExpression { operands, .. } => {
                for o in operands {
                    self.expr(o, stmt_idx, in_block);
                }
            }
            ExprInner::MultiStatementExpression { stmts, expr } => {
                // nested statements are walked without a block: their vvar uses are not recorded and their tmp
                // uses carry the nested statement index
                for (i, s) in stmts.iter().enumerate() {
                    self.stmt(i, s, false);
                }
                self.expr(expr, stmt_idx, in_block);
            }
            ExprInner::Struct(s) => {
                for f in s.fields.values() {
                    self.expr(f, stmt_idx, in_block);
                }
            }
            ExprInner::RustEnum { fields, .. } => {
                for f in fields {
                    self.expr(f, stmt_idx, in_block);
                }
            }
            ExprInner::Array { elements } => {
                for f in elements {
                    self.expr(f, stmt_idx, in_block);
                }
            }
            ExprInner::FunctionLikeMacro { args, .. } => {
                if let Some(args) = args {
                    for a in args {
                        self.expr(a, stmt_idx, in_block);
                    }
                }
            }
            ExprInner::ITE {
                cond,
                iftrue,
                iffalse,
            } => {
                self.expr(cond, stmt_idx, in_block);
                self.expr(iftrue, stmt_idx, in_block);
                self.expr(iffalse, stmt_idx, in_block);
            }
            ExprInner::Extract { base, offset, .. } => {
                self.expr(base, stmt_idx, in_block);
                self.expr(offset, stmt_idx, in_block);
            }
            ExprInner::Insert {
                base,
                offset,
                value,
                ..
            } => {
                self.expr(base, stmt_idx, in_block);
                self.expr(offset, stmt_idx, in_block);
                self.expr(value, stmt_idx, in_block);
            }
            ExprInner::IRegister { reg_offset, .. } => self.expr(reg_offset, stmt_idx, in_block),
        }
    }
}

/// Port of ``FindExtraDefs``: default viewer traversal; every ``Reference`` tagged ``extra_def`` defines its vvar.
struct ExtraDefs<'py> {
    py: Python<'py>,
    found: Vec<VVarSite>,
    error: Option<PyErr>,
}

impl ExtraDefs<'_> {
    fn stmt(&mut self, stmt_idx: usize, stmt: &AilStatement, in_block: bool) {
        match &stmt.inner {
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                self.expr(dst, stmt_idx, in_block);
                self.expr(src, stmt_idx, in_block);
            }
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                ..
            } => {
                for e in [
                    Some(addr),
                    Some(data_lo),
                    data_hi.as_ref(),
                    Some(expd_lo),
                    expd_hi.as_ref(),
                    Some(old_lo),
                    old_hi.as_ref(),
                ]
                .into_iter()
                .flatten()
                {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::SideEffectStatement { expr, .. } => self.expr(expr, stmt_idx, in_block),
            StmtInner::Store {
                addr, data, guard, ..
            } => {
                self.expr(addr, stmt_idx, in_block);
                self.expr(data, stmt_idx, in_block);
                if let Some(e) = guard {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::Jump { target, .. } => {
                if let CFGTarget::Expr(e) = target {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                self.expr(condition, stmt_idx, in_block);
                if let Some(CFGTarget::Expr(e)) = true_target {
                    self.expr(e, stmt_idx, in_block);
                }
                if let Some(CFGTarget::Expr(e)) = false_target {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::Return { ret_exprs } => {
                for e in ret_exprs {
                    self.expr(e, stmt_idx, in_block);
                }
            }
            StmtInner::DirtyStatement { dirty } => self.expr(dirty, stmt_idx, in_block),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => self.expr(switch_variable, stmt_idx, in_block),
            StmtInner::Label { .. } | StmtInner::NoOp => {}
        }
    }

    fn expr(&mut self, e: &AilExpression, stmt_idx: usize, in_block: bool) {
        match &e.inner {
            ExprInner::UnaryOp { op, operand, .. } => {
                if *op == AilUnaryOp::Reference
                    && tag_truthy(self.py, &e.header.tags, &TagKey::ExtraDef)
                {
                    if !in_block {
                        self.error = Some(PyAssertionError::new_err(
                            "extra_def Reference inside a nested statement",
                        ));
                        return;
                    }
                    match varid_of(operand) {
                        Some(varid) => self.found.push(VVarSite {
                            varid,
                            stmt_idx,
                            expr: (**operand).clone(),
                        }),
                        None => {
                            self.error = Some(PyAssertionError::new_err(
                                "extra_def Reference operand is not a vvar",
                            ));
                            return;
                        }
                    }
                }
                self.expr(operand, stmt_idx, in_block);
            }
            ExprInner::VirtualVariable { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Const { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. }
            | ExprInner::Let { .. } => {}
            ExprInner::ComboRegister { registers } => {
                for r in registers {
                    self.expr(r, stmt_idx, in_block);
                }
            }
            ExprInner::Phi { src_and_vvars } => {
                for entry in src_and_vvars {
                    if let Some(v) = &entry.vvar {
                        self.expr(v, stmt_idx, in_block);
                    }
                }
            }
            ExprInner::Convert { operand, .. } | ExprInner::Reinterpret { operand, .. } => {
                self.expr(operand, stmt_idx, in_block)
            }
            ExprInner::BinaryOp { operands, .. } => {
                self.expr(&operands[0], stmt_idx, in_block);
                self.expr(&operands[1], stmt_idx, in_block);
            }
            ExprInner::Load { addr, .. } => self.expr(addr, stmt_idx, in_block),
            ExprInner::Call { target, args, .. } => {
                if let CFGTarget::Expr(t) = target {
                    self.expr(t, stmt_idx, in_block);
                }
                if let Some(args) = args {
                    for a in args {
                        self.expr(a, stmt_idx, in_block);
                    }
                }
            }
            ExprInner::DirtyExpression(d) => {
                for o in &d.operands {
                    self.expr(o, stmt_idx, in_block);
                }
                if let Some(g) = &d.guard {
                    self.expr(g, stmt_idx, in_block);
                }
            }
            ExprInner::VEXCCallExpression { operands, .. } => {
                for o in operands {
                    self.expr(o, stmt_idx, in_block);
                }
            }
            ExprInner::MultiStatementExpression { stmts, expr } => {
                for (i, s) in stmts.iter().enumerate() {
                    self.stmt(i, s, false);
                }
                self.expr(expr, stmt_idx, in_block);
            }
            ExprInner::Struct(s) => {
                for f in s.fields.values() {
                    self.expr(f, stmt_idx, in_block);
                }
            }
            ExprInner::RustEnum { fields, .. } => {
                for f in fields {
                    self.expr(f, stmt_idx, in_block);
                }
            }
            ExprInner::Array { elements } => {
                for f in elements {
                    self.expr(f, stmt_idx, in_block);
                }
            }
            ExprInner::FunctionLikeMacro { args, .. } => {
                if let Some(args) = args {
                    for a in args {
                        self.expr(a, stmt_idx, in_block);
                    }
                }
            }
            ExprInner::ITE {
                cond,
                iftrue,
                iffalse,
            } => {
                self.expr(cond, stmt_idx, in_block);
                self.expr(iftrue, stmt_idx, in_block);
                self.expr(iffalse, stmt_idx, in_block);
            }
            ExprInner::Extract { base, offset, .. } => {
                self.expr(base, stmt_idx, in_block);
                self.expr(offset, stmt_idx, in_block);
            }
            ExprInner::Insert {
                base,
                offset,
                value,
                ..
            } => {
                self.expr(base, stmt_idx, in_block);
                self.expr(offset, stmt_idx, in_block);
                self.expr(value, stmt_idx, in_block);
            }
            ExprInner::IRegister { reg_offset, .. } => self.expr(reg_offset, stmt_idx, in_block),
        }
    }
}

/// Statement-level definitions, in the order the Python scan records them: primary def(s), extra defs, clobber
/// defs.
fn stmt_defs(py: Python<'_>, raw: &mut Raw, stmt_idx: usize, stmt: &AilStatement) -> PyResult<()> {
    match &stmt.inner {
        StmtInner::Assignment { dst, src } => {
            if let Some(varid) = varid_of(dst) {
                raw.vvar_defs.push(VVarSite {
                    varid,
                    stmt_idx,
                    expr: (**dst).clone(),
                });
                if let ExprInner::Phi { src_and_vvars } = &src.inner {
                    raw.phis.push((
                        varid,
                        src_and_vvars
                            .iter()
                            .map(|e| e.vvar.as_ref().and_then(|v| varid_of(v)))
                            .collect(),
                    ));
                }
            } else if let ExprInner::Tmp { tmp_idx } = &dst.inner {
                raw.tmp_defs.push((*tmp_idx, dst.header.bits, stmt_idx));
            }
        }
        StmtInner::SideEffectStatement {
            ret_expr,
            fp_ret_expr,
            ..
        } => {
            for slot in [ret_expr, fp_ret_expr].into_iter().flatten() {
                if let Some(varid) = varid_of(slot) {
                    raw.vvar_defs.push(VVarSite {
                        varid,
                        stmt_idx,
                        expr: (**slot).clone(),
                    });
                }
            }
        }
        StmtInner::CAS { old_lo, old_hi, .. } => {
            for slot in [Some(old_lo), old_hi.as_ref()].into_iter().flatten() {
                if let ExprInner::Tmp { tmp_idx } = &slot.inner {
                    raw.tmp_defs.push((*tmp_idx, slot.header.bits, stmt_idx));
                }
            }
        }
        _ => {}
    }
    let tags = &stmt.header.tags;
    if let Some(declared) = tag_int_list(py, tags, &TagKey::ExtraDefs)? {
        let mut w = ExtraDefs {
            py,
            found: Vec::new(),
            error: None,
        };
        w.stmt(stmt_idx, stmt, true);
        if let Some(e) = w.error {
            return Err(e);
        }
        raw.vvar_defs.append(&mut w.found);
        raw.extra_declared.extend(declared);
    }
    for (key, category) in [
        ("clobber_defs", VirtualVariableCategory::Register),
        ("clobber_stack_defs", VirtualVariableCategory::Stack),
    ] {
        if tags.has(key)
            && let Some(triples) = tag_int_list(py, tags, &TagKey::from_key(key))?
        {
            for t in triples.as_chunks::<3>().0 {
                raw.vvar_defs.push(VVarSite {
                    varid: t[0],
                    stmt_idx,
                    expr: clobber_vvar(t[0], t[1], t[2], category),
                });
            }
        }
    }
    Ok(())
}

/// The expression is a source of ``_KnownBitsEvaluator`` in ``angr.analyses.decompiler.x87_fsw``: ``CmpF``,
/// ``__fxam``, an fprem helper, a C2 boolean or an unrewritten fxam ccall.
const FP_STATUS_SOURCE: u8 = 1;
/// The expression is a float comparison or a NaN test, which ``fold_fp_logic`` combines.
const FP_PREDICATE: u8 = 2;

/// ``x87_fsw._FPREM_SOURCES``
const FPREM_CALLEES: [&str; 2] = ["x87_fprem_c3210", "x87_fprem1_c3210"];

/// ``Conv(1->N, cond) * 0x400`` or ``Conv(1->N, cond) << 10``. ``_KnownBitsEvaluator._c2_bool`` also checks ``cond``.
fn is_c2_bool(op: &AilBinaryOp, operands: &[Arc<AilExpression>; 2]) -> bool {
    let amount = match op {
        AilBinaryOp::Mul => 0x400,
        AilBinaryOp::Shl => 10,
        _ => return false,
    };
    matches!(&operands[1].inner, ExprInner::Const { value: ConstValue::Int(v) } if *v == amount)
        && matches!(&operands[0].inner, ExprInner::Convert { from_bits: 1, .. })
}

/// The ``FP_*`` flags of one expression, without its operands.
fn fp_flags(e: &AilExpression) -> u8 {
    match &e.inner {
        ExprInner::BinaryOp { op, operands, .. } => match op {
            AilBinaryOp::CmpF => FP_STATUS_SOURCE,
            AilBinaryOp::CmpUN
            | AilBinaryOp::CmpEQF
            | AilBinaryOp::CmpNEF
            | AilBinaryOp::CmpLTF
            | AilBinaryOp::CmpLEF
            | AilBinaryOp::CmpGTF
            | AilBinaryOp::CmpGEF => FP_PREDICATE,
            _ if is_c2_bool(op, operands) => FP_STATUS_SOURCE,
            _ => 0,
        },
        ExprInner::UnaryOp {
            op: AilUnaryOp::IsNaN,
            ..
        } => FP_PREDICATE,
        ExprInner::DirtyExpression(d) if FPREM_CALLEES.contains(&d.callee.as_str()) => {
            FP_STATUS_SOURCE
        }
        ExprInner::Call {
            target: CFGTarget::Symbol(name),
            ..
        } if name == "__fxam" => FP_STATUS_SOURCE,
        // a ccall that no rewriter handled is renamed to ``_ccall`` and keeps its callee in a tag
        ExprInner::VEXCCallExpression { callee, .. }
            if callee == "_ccall" || callee.ends_with("_calculate_FXAM") =>
        {
            FP_STATUS_SOURCE
        }
        _ => 0,
    }
}

/// Finds VEX ccalls, dirty helpers and ``Reinterpret`` expressions anywhere in a statement, and the ``FP_*`` flags of
/// the statement.
#[derive(Default)]
struct VexHelperFinder {
    ccall: bool,
    dirty_or_reinterpret: bool,
    /// the ``FP_*`` flags of the statement; the caller resets it per statement
    fp: u8,
}

impl VexHelperFinder {
    fn target(&mut self, target: &CFGTarget) {
        if let CFGTarget::Expr(e) = target {
            self.expr(e);
        }
    }

    fn rounding_mode(&mut self, rm: &Option<RoundingModeOrExpr>) {
        if let Some(RoundingModeOrExpr::Expr(e)) = rm {
            self.expr(e);
        }
    }

    fn stmt(&mut self, stmt: &AilStatement) {
        match &stmt.inner {
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                self.expr(dst);
                self.expr(src);
            }
            StmtInner::Store {
                addr, data, guard, ..
            } => {
                self.expr(addr);
                self.expr(data);
                if let Some(e) = guard {
                    self.expr(e);
                }
            }
            StmtInner::Jump { target, .. } => self.target(target),
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                self.expr(condition);
                for t in [true_target, false_target].into_iter().flatten() {
                    self.target(t);
                }
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                self.expr(expr);
                for e in [ret_expr, fp_ret_expr].into_iter().flatten() {
                    self.expr(e);
                }
            }
            StmtInner::Return { ret_exprs } => {
                for e in ret_exprs {
                    self.expr(e);
                }
            }
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                ..
            } => {
                for e in [addr, data_lo, expd_lo, old_lo] {
                    self.expr(e);
                }
                for e in [data_hi, expd_hi, old_hi].into_iter().flatten() {
                    self.expr(e);
                }
            }
            StmtInner::DirtyStatement { dirty } => {
                self.dirty_or_reinterpret = true;
                self.expr(dirty);
            }
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => self.expr(switch_variable),
            StmtInner::Label { .. } | StmtInner::NoOp => {}
        }
    }

    fn expr(&mut self, e: &AilExpression) {
        self.fp |= fp_flags(e);
        match &e.inner {
            ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. } => {}
            ExprInner::ComboRegister { registers } => {
                for r in registers {
                    self.expr(r);
                }
            }
            ExprInner::Phi { src_and_vvars } => {
                for entry in src_and_vvars {
                    if let Some(v) = &entry.vvar {
                        self.expr(v);
                    }
                }
            }
            ExprInner::VirtualVariable { reg_vvars, .. } => {
                for v in reg_vvars.iter().flatten() {
                    self.expr(v);
                }
            }
            ExprInner::UnaryOp { operand, .. } => self.expr(operand),
            ExprInner::Convert {
                operand,
                rounding_mode,
                ..
            } => {
                self.expr(operand);
                self.rounding_mode(rounding_mode);
            }
            ExprInner::Reinterpret { operand, .. } => {
                self.dirty_or_reinterpret = true;
                self.expr(operand);
            }
            ExprInner::BinaryOp {
                operands,
                rounding_mode,
                ..
            } => {
                self.expr(&operands[0]);
                self.expr(&operands[1]);
                self.rounding_mode(rounding_mode);
            }
            ExprInner::Load {
                addr, guard, alt, ..
            } => {
                self.expr(addr);
                for x in [guard, alt].into_iter().flatten() {
                    self.expr(x);
                }
            }
            ExprInner::Call {
                target,
                args,
                arg_vvars,
            } => {
                self.target(target);
                for a in [args, arg_vvars].into_iter().flatten().flatten() {
                    self.expr(a);
                }
            }
            ExprInner::DirtyExpression(d) => {
                self.dirty_or_reinterpret = true;
                for o in &d.operands {
                    self.expr(o);
                }
                for x in [&d.guard, &d.maddr].into_iter().flatten() {
                    self.expr(x);
                }
            }
            ExprInner::VEXCCallExpression { operands, .. } => {
                self.ccall = true;
                for o in operands {
                    self.expr(o);
                }
            }
            ExprInner::MultiStatementExpression { stmts, expr } => {
                for s in stmts {
                    self.stmt(s);
                }
                self.expr(expr);
            }
            ExprInner::Struct(s) => {
                for f in s.fields.values() {
                    self.expr(f);
                }
            }
            ExprInner::RustEnum { fields, .. } => {
                for f in fields {
                    self.expr(f);
                }
            }
            ExprInner::Array { elements } => {
                for f in elements {
                    self.expr(f);
                }
            }
            ExprInner::Let { defs, src } => {
                for s in defs {
                    self.stmt(s);
                }
                self.expr(src);
            }
            ExprInner::FunctionLikeMacro { args, .. } => {
                for a in args.iter().flatten() {
                    self.expr(a);
                }
            }
            ExprInner::ITE {
                cond,
                iftrue,
                iffalse,
            } => {
                self.expr(cond);
                self.expr(iftrue);
                self.expr(iffalse);
            }
            ExprInner::Extract { base, offset, .. } => {
                self.expr(base);
                self.expr(offset);
            }
            ExprInner::Insert {
                base,
                offset,
                value,
                ..
            } => {
                self.expr(base);
                self.expr(offset);
                self.expr(value);
            }
            ExprInner::IRegister { reg_offset, .. } => self.expr(reg_offset),
        }
    }
}

// ---------------------------------------------------------------------------
// Memoized per-block result
// ---------------------------------------------------------------------------

/// The def/use sites of one block, as plain data: nothing here is a Python object, so a memo adds nothing for the
/// garbage collector to track. ``collect_uses_defs`` builds the Python values on each request.
#[derive(Debug)]
pub struct BlockDefUse {
    pub(crate) addr: i64,
    pub(crate) idx: i64,
    /// version of the statements list the sites were taken from
    version: u64,
    /// ``ins_addr`` of every statement
    pub(crate) ins_addrs: Vec<Option<i64>>,
    /// vvar definitions in traversal order
    pub(crate) vvar_defs: Vec<VVarSite>,
    /// vvar uses in traversal order
    pub(crate) vvar_uses: Vec<VVarSite>,
    /// ``(phi varid, [src varid or None, ...])`` in phi-entry order
    pub(crate) phis: Vec<(i64, Vec<Option<i64>>)>,
    /// varids declared by ``extra_defs`` tags
    pub(crate) extra_declared: Vec<i64>,
    /// ``(tmp_idx, bits, stmt_idx)`` of every tmp definition
    pub(crate) tmp_defs: Vec<(i64, u32, usize)>,
    /// tmp uses grouped by ``(tmp_idx, bits)`` in first-use order
    pub(crate) tmp_use_groups: Vec<((i64, u32), Vec<TmpSite>)>,
    /// indices of the statements that are a call without ``args``
    argless_calls: Vec<usize>,
    /// per statement: the varid an ``Assignment`` writes to, if its destination is a vvar
    assign_dsts: Vec<Option<i64>>,
    /// per statement: whether ``HasCallExprWalker`` finds a call in it
    has_call: Vec<bool>,
    /// per statement: whether dead assignment removal keeps it for its side effects
    has_effects: Vec<bool>,
    /// per statement: the stack offset of the stack vvar an ``Assignment`` copies
    stack_copy_srcs: Vec<Option<i64>>,
    /// destinations of the assignments of a dirty expression or a ccall to a register or tmp vvar
    dirty_dsts: Vec<i64>,
    /// per statement: whether dead assignment removal keeps the statement for its side effects
    kept_for_side_effects: Vec<bool>,
    /// whether any statement holds a VEX ccall
    has_ccall: bool,
    /// whether any statement holds a dirty helper or a ``Reinterpret``
    has_dirty_or_reinterpret: bool,
    /// ``(statement index, FP_* flags)`` of the statements with nonzero flags
    fp_stmts: Vec<(usize, u8)>,
}

impl BlockDefUse {
    /// True iff the block still holds the statements that were scanned.
    fn matches(&self, addr: i64, idx: i64, stmts: &Bound<'_, PyList>) -> bool {
        addr == self.addr && idx == self.idx && StatementList::version_of(stmts) == self.version
    }
}

/// The ``AILCodeLocation`` of each statement of one block: built on first use, shared by every site in the statement.
struct Locs<'a, 'py> {
    du: &'a BlockDefUse,
    cls: Bound<'py, PyAny>,
    locs: Vec<Option<Bound<'py, PyAny>>>,
}

impl<'a, 'py> Locs<'a, 'py> {
    fn new(py: Python<'py>, du: &'a BlockDefUse) -> PyResult<Self> {
        Ok(Self {
            du,
            cls: ail_code_location(py)?,
            locs: vec![None; du.ins_addrs.len()],
        })
    }

    fn get(&mut self, stmt_idx: usize) -> PyResult<Bound<'py, PyAny>> {
        if let Some(l) = &self.locs[stmt_idx] {
            return Ok(l.clone());
        }
        let loc = self.cls.call1((
            self.du.addr,
            self.du.idx,
            stmt_idx,
            self.du.ins_addrs[stmt_idx],
        ))?;
        self.locs[stmt_idx] = Some(loc.clone());
        Ok(loc)
    }

    /// ``(VirtualVariable, AILCodeLocation)`` of a site.
    fn entry(&mut self, site: &VVarSite) -> PyResult<Bound<'py, PyTuple>> {
        let loc = self.get(site.stmt_idx)?;
        let py = loc.py();
        let vvar = Bound::new(py, Expression::wrap(site.expr.clone()))?;
        PyTuple::new(py, [vvar.into_any(), loc])
    }
}

/// A call whose arguments are not known yet: a call statement, an assignment of a call, or a return of a call.
fn is_argless_call(stmt: &AilStatement) -> bool {
    let callee: Option<&AilExpression> = match &stmt.inner {
        StmtInner::SideEffectStatement { expr, .. } => Some(expr),
        StmtInner::Assignment { src, .. } => Some(src),
        StmtInner::Return { ret_exprs } => ret_exprs.first(),
        _ => None,
    };
    matches!(
        callee.map(|e| &e.inner),
        Some(ExprInner::Call { args: None, .. })
    )
}

/// `angr.utils.ail._PURE_DIRTY_HELPERS`
const PURE_DIRTY_HELPERS: [&str; 2] =
    ["x86g_dirtyhelper_loadF80le", "amd64g_dirtyhelper_loadF80le"];

/// Check if dead assignment removal keeps a statement for its side effects when the vvar that the statement defines
/// is dead. Dead assignment removal keeps a statement with a call that is not a flags read, and an assignment of a
/// dirty helper with side effects. `has_call` is what `HasCallExprWalker` finds in the statement.
fn is_kept_for_side_effects(stmt: &AilStatement, has_call: bool) -> bool {
    let StmtInner::Assignment { src, .. } = &stmt.inner else {
        return has_call;
    };
    if has_call && !is_flags_read(src) {
        return true;
    }
    matches!(
        &src.inner,
        ExprInner::DirtyExpression(dirty)
            if dirty.mfx.is_some() && !PURE_DIRTY_HELPERS.contains(&dirty.callee.as_str())
    )
}

/// Scan a block from scratch. ``cacheable`` is false for a statements list that has no version. A non-``Statement``
/// entry contributes nothing.
fn scan_block(
    py: Python<'_>,
    addr: i64,
    idx: i64,
    stmts: &Bound<'_, PyList>,
) -> PyResult<(BlockDefUse, bool)> {
    let version = StatementList::version_of(stmts);
    let mut raw = Raw::default();
    let mut uses = Uses {
        py,
        vvar_uses: Vec::new(),
        tmp_uses: Vec::new(),
        phi_dst_varid: None,
    };
    let cacheable = version != 0;
    let mut ins_addrs: Vec<Option<i64>> = Vec::with_capacity(stmts.len());
    let mut argless_calls = Vec::new();
    let mut assign_dsts: Vec<Option<i64>> = Vec::with_capacity(stmts.len());
    let mut has_call: Vec<bool> = Vec::with_capacity(stmts.len());
    let mut has_effects: Vec<bool> = Vec::with_capacity(stmts.len());
    let mut stack_copy_srcs: Vec<Option<i64>> = Vec::with_capacity(stmts.len());
    let mut dirty_dsts = Vec::new();
    let mut kept_for_side_effects: Vec<bool> = Vec::with_capacity(stmts.len());
    let mut vex_helpers = VexHelperFinder::default();
    let mut fp_stmts = Vec::new();
    for (stmt_idx, item) in stmts.iter().enumerate() {
        let Ok(cell) = item.cast::<Statement>() else {
            ins_addrs.push(None);
            assign_dsts.push(None);
            has_call.push(false);
            kept_for_side_effects.push(false);
            has_effects.push(false);
            stack_copy_srcs.push(None);
            continue;
        };
        let guard = cell.borrow();
        let stmt = &guard.stmt;
        ins_addrs.push(stmt.header.tags.ins_addr);
        stmt_defs(py, &mut raw, stmt_idx, stmt)?;
        vex_helpers.fp = 0;
        vex_helpers.stmt(stmt);
        if vex_helpers.fp != 0 {
            fp_stmts.push((stmt_idx, vex_helpers.fp));
        }
        uses.stmt(stmt_idx, stmt, true);
        let stmt_has_call = stmt_has_call(stmt);
        has_call.push(stmt_has_call);
        kept_for_side_effects.push(is_kept_for_side_effects(stmt, stmt_has_call));
        let mut assign_dst = None;
        let mut stack_copy_src = None;
        let mut flags_read = false;
        if let StmtInner::Assignment { src, .. } = &stmt.inner {
            flags_read = is_flags_read(src);
            if let ExprInner::VirtualVariable {
                category: VirtualVariableCategory::Stack,
                oident: OIdent::Int(offset),
                ..
            } = &src.inner
            {
                stack_copy_src = Some(*offset);
            }
        }
        stack_copy_srcs.push(stack_copy_src);
        has_effects.push(
            (stmt_has_call && !flags_read)
                || matches!(
                    stmt.inner,
                    StmtInner::SideEffectStatement { .. } | StmtInner::DirtyStatement { .. }
                ),
        );
        if let StmtInner::Assignment { dst, src } = &stmt.inner
            && let ExprInner::VirtualVariable {
                varid, category, ..
            } = &dst.inner
        {
            assign_dst = Some(*varid);
            if matches!(
                category,
                VirtualVariableCategory::Register | VirtualVariableCategory::Tmp
            ) && matches!(
                src.inner,
                ExprInner::DirtyExpression(..) | ExprInner::VEXCCallExpression { .. }
            ) {
                dirty_dsts.push(*varid);
            }
        }
        assign_dsts.push(assign_dst);
        if is_argless_call(stmt) {
            argless_calls.push(stmt_idx);
        }
    }
    raw.vvar_uses = uses.vvar_uses;
    raw.tmp_uses = uses.tmp_uses;

    // group tmp uses by (tmp_idx, bits), first-use order, like the ``defaultdict(set)`` of the Python collector
    let mut tmp_use_groups: Vec<((i64, u32), Vec<TmpSite>)> = Vec::new();
    for site in raw.tmp_uses {
        let key = (site.tmp_idx, site.header.bits);
        match tmp_use_groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(site),
            None => tmp_use_groups.push((key, vec![site])),
        }
    }

    Ok((
        BlockDefUse {
            addr,
            idx,
            version,
            ins_addrs,
            vvar_defs: raw.vvar_defs,
            vvar_uses: raw.vvar_uses,
            phis: raw.phis,
            extra_declared: raw.extra_declared,
            tmp_defs: raw.tmp_defs,
            tmp_use_groups,
            argless_calls,
            assign_dsts,
            has_call,
            has_effects,
            stack_copy_srcs,
            dirty_dsts,
            kept_for_side_effects,
            has_ccall: vex_helpers.ccall,
            has_dirty_or_reinterpret: vex_helpers.dirty_or_reinterpret,
            fp_stmts,
        },
        cacheable,
    ))
}

/// The block's current def/use lists: the memo when the statements list is unchanged, else a fresh scan.
pub fn block_defuse(block: &Bound<'_, Block>) -> PyResult<Arc<BlockDefUse>> {
    let py = block.py();
    let b = block.borrow();
    let stmts = b.statements.bind(py);
    {
        let cached = b.defuse.lock().expect("defuse lock");
        if let Some(c) = cached.as_ref()
            && c.matches(b.addr, b.idx, stmts)
        {
            return Ok(c.clone());
        }
    }
    let (scan, cacheable) = scan_block(py, b.addr, b.idx, stmts)?;
    let scan = Arc::new(scan);
    if cacheable {
        *b.defuse.lock().expect("defuse lock") = Some(scan.clone());
    }
    Ok(scan)
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

/// How tmp uses are regrouped by ``atoms.Tmp`` (which compares on ``tmp_idx`` only):
/// 0 -- ``get_uses_defs``: union into an existing entry, and every block gets a (possibly empty) entry;
/// 1 -- ``get_tmp_uselocs``: a later group replaces an existing entry, blocks without tmp uses get no entry.
const TMP_MODE_USES_DEFS: u8 = 0;

/// Merge the per-block def/use lists of ``blocks`` into whichever containers are given, reproducing the insertion
/// order and overwrite semantics of the original whole-graph scan.
#[pyfunction]
#[pyo3(signature = (blocks, vvar_deflocs=None, phi_vvars=None, vvar_uselocs=None, tmp_deflocs=None, tmp_uselocs=None, tmp_mode=0))]
#[expect(clippy::too_many_arguments)]
pub fn collect_uses_defs<'py>(
    py: Python<'py>,
    blocks: &Bound<'py, PyAny>,
    vvar_deflocs: Option<&Bound<'py, PyDict>>,
    phi_vvars: Option<&Bound<'py, PyDict>>,
    vvar_uselocs: Option<&Bound<'py, PyDict>>,
    tmp_deflocs: Option<&Bound<'py, PyDict>>,
    tmp_uselocs: Option<&Bound<'py, PyDict>>,
    tmp_mode: u8,
) -> PyResult<()> {
    for item in blocks.try_iter()? {
        let item = item?;
        let block = item.cast::<Block>().map_err(|_| {
            PyTypeError::new_err(format!(
                "collect_uses_defs: expected Block, got {}",
                item.get_type()
            ))
        })?;
        let du = block_defuse(block)?;
        let mut locs = Locs::new(py, &du)?;
        if let Some(d) = vvar_deflocs {
            for site in &du.vvar_defs {
                d.set_item(site.varid, locs.entry(site)?)?;
            }
            for varid in &du.extra_declared {
                if !d.contains(*varid)? {
                    return Err(PyAssertionError::new_err("extra_def tag was dropped"));
                }
            }
            if let Some(p) = phi_vvars {
                for (dst, srcs) in &du.phis {
                    let s = PySet::empty(py)?;
                    for v in srcs {
                        s.add(*v)?;
                    }
                    p.set_item(*dst, s)?;
                }
            }
        }
        if let Some(u) = vvar_uselocs {
            for site in &du.vvar_uses {
                let entry = locs.entry(site)?;
                match u.get_item(site.varid)? {
                    Some(existing) => existing.cast::<PyList>()?.append(entry)?,
                    None => u.set_item(site.varid, PyList::new(py, [entry])?)?,
                }
            }
        }
        if tmp_deflocs.is_some() || tmp_uselocs.is_some() {
            let tmp_cls = tmp_atom(py)?;
            let block_loc = PyTuple::new(py, [du.addr, du.idx])?;
            if let Some(td) = tmp_deflocs
                && !du.tmp_defs.is_empty()
            {
                let defs = PyDict::new(py);
                for (tmp_idx, bits, stmt_idx) in &du.tmp_defs {
                    defs.set_item(tmp_cls.call1((*tmp_idx, *bits))?, *stmt_idx)?;
                }
                td.set_item(&block_loc, defs)?;
            }
            if let Some(tu) = tmp_uselocs
                && (tmp_mode == TMP_MODE_USES_DEFS || !du.tmp_use_groups.is_empty())
            {
                let block_map = match tu.get_item(&block_loc)? {
                    Some(m) => m.cast_into::<PyDict>()?,
                    None => {
                        let m = PyDict::new(py);
                        tu.set_item(&block_loc, &m)?;
                        m
                    }
                };
                for ((tmp_idx, bits), sites) in &du.tmp_use_groups {
                    let key = tmp_cls.call1((*tmp_idx, *bits))?;
                    let s = tmp_use_set(py, sites)?;
                    match (tmp_mode, block_map.get_item(&key)?) {
                        (TMP_MODE_USES_DEFS, Some(existing)) => {
                            existing
                                .cast::<PySet>()?
                                .call_method1("__ior__", (s,))
                                .map(|_| ())?;
                        }
                        _ => block_map.set_item(key, s)?,
                    }
                }
            }
        }
    }
    Ok(())
}

/// The ``set`` of ``(Tmp, stmt_idx)`` of one tmp-use group.
pub(crate) fn tmp_use_set<'py>(py: Python<'py>, sites: &[TmpSite]) -> PyResult<Bound<'py, PySet>> {
    let s = PySet::empty(py)?;
    for site in sites {
        let tmp = Bound::new(py, Expression::wrap(site.expr()))?;
        s.add((tmp, site.stmt_idx))?;
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

/// ``(block, site)`` position of a vvar site.
type SiteRef = (u32, u32);
/// (base register offset, size) -> (statement index, varid)
type RegDefs = IndexMap<(i64, u32), (usize, i64)>;

/// The def/use sites of a sequence of blocks, merged like ``collect_uses_defs`` merges them (a later definition of
/// a vvar replaces an earlier one; uses are in block order). It is a snapshot: editing the blocks afterwards does
/// not change it. Blocks are expected to have distinct ``(addr, idx)``.
#[pyclass(name = "UsesDefs", module = "angr.rustylib.ailment")]
pub struct UsesDefs {
    blocks: Vec<Arc<BlockDefUse>>,
    /// ``(addr, idx)`` of each block -> its index in ``blocks``
    block_index: HashMap<(i64, i64), u32>,
    defs: IndexMap<i64, SiteRef>,
    uses: IndexMap<i64, Vec<SiteRef>>,
    /// ``AILCodeLocation`` of the statements asked about so far, per block
    locs: Vec<Vec<Option<Py<PyAny>>>>,
    /// varid -> the list ``vvar_uses`` returned
    use_lists: Py<PyDict>,
    /// phi varid -> ``(block, index in the phis of the block)``, built on the first phi query
    phi_index: OnceLock<IndexMap<i64, SiteRef>>,
}

impl UsesDefs {
    fn loc<'py>(
        &mut self,
        py: Python<'py>,
        block: u32,
        stmt_idx: usize,
    ) -> PyResult<Bound<'py, PyAny>> {
        let du = &self.blocks[block as usize];
        let locs = &mut self.locs[block as usize];
        if locs.is_empty() {
            locs.resize_with(du.ins_addrs.len(), || None);
        }
        if let Some(l) = &locs[stmt_idx] {
            return Ok(l.bind(py).clone());
        }
        let loc =
            ail_code_location(py)?.call1((du.addr, du.idx, stmt_idx, du.ins_addrs[stmt_idx]))?;
        locs[stmt_idx] = Some(loc.clone().unbind());
        Ok(loc)
    }

    /// ``(VirtualVariable, AILCodeLocation)`` of a site.
    fn entry<'py>(
        &mut self,
        py: Python<'py>,
        at: SiteRef,
        is_def: bool,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let du = self.blocks[at.0 as usize].clone();
        let site = if is_def {
            &du.vvar_defs[at.1 as usize]
        } else {
            &du.vvar_uses[at.1 as usize]
        };
        let loc = self.loc(py, at.0, site.stmt_idx)?;
        let vvar = Bound::new(py, Expression::wrap(site.expr.clone()))?;
        PyTuple::new(py, [vvar.into_any(), loc])
    }

    /// A later phi of a varid replaces an earlier one and keeps its position.
    fn phis(&self) -> &IndexMap<i64, SiteRef> {
        self.phi_index.get_or_init(|| {
            let mut index = IndexMap::new();
            for (bi, du) in self.blocks.iter().enumerate() {
                for (i, (dst, _)) in du.phis.iter().enumerate() {
                    index.insert(*dst, (bi as u32, i as u32));
                }
            }
            index
        })
    }

    fn phi_source_set<'py>(
        &self,
        py: Python<'py>,
        at: SiteRef,
        with_unknown: bool,
    ) -> PyResult<Bound<'py, PySet>> {
        let s = PySet::empty(py)?;
        for v in &self.blocks[at.0 as usize].phis[at.1 as usize].1 {
            if with_unknown || v.is_some() {
                s.add(*v)?;
            }
        }
        Ok(s)
    }

    fn fill_phi_vvars<'py>(
        &self,
        py: Python<'py>,
        phi_vvars: &Bound<'py, PyDict>,
        with_unknown: bool,
    ) -> PyResult<()> {
        for (dst, at) in self.phis() {
            phi_vvars.set_item(*dst, self.phi_source_set(py, *at, with_unknown)?)?;
        }
        Ok(())
    }

    fn use_list<'py>(
        &mut self,
        py: Python<'py>,
        sites: &[SiteRef],
    ) -> PyResult<Bound<'py, PyList>> {
        let list = PyList::empty(py);
        for at in sites {
            list.append(self.entry(py, *at, false)?)?;
        }
        Ok(list)
    }
}

impl UsesDefs {
    /// Merge the sites of a sequence of blocks.
    fn from_sites(py: Python<'_>, sites: Vec<Arc<BlockDefUse>>) -> PyResult<Self> {
        let mut this = Self {
            blocks: Vec::with_capacity(sites.len()),
            block_index: HashMap::with_capacity(sites.len()),
            defs: IndexMap::new(),
            uses: IndexMap::new(),
            locs: Vec::new(),
            use_lists: PyDict::new(py).unbind(),
            phi_index: OnceLock::new(),
        };
        for du in sites {
            let bi = this.blocks.len() as u32;
            for (i, site) in du.vvar_defs.iter().enumerate() {
                this.defs.insert(site.varid, (bi, i as u32));
            }
            if du
                .extra_declared
                .iter()
                .any(|varid| !this.defs.contains_key(varid))
            {
                return Err(PyAssertionError::new_err("extra_def tag was dropped"));
            }
            for (i, site) in du.vvar_uses.iter().enumerate() {
                this.uses
                    .entry(site.varid)
                    .or_default()
                    .push((bi, i as u32));
            }
            this.block_index.insert((du.addr, du.idx), bi);
            this.blocks.push(du);
        }
        this.locs.resize_with(this.blocks.len(), Vec::new);
        Ok(this)
    }
}

impl UsesDefs {
    /// Port of ``AILSimplifier._find_cyclic_dependent_phis_and_dirty_vvars``: the vvars of every cycle of phi,
    /// dirty/ccall and call-free register or temporary assignments that nothing outside the cycle uses. ``is_dead``
    /// tells the varids to leave out, ``has_implicit_use`` the varids that are used without an expression.
    ///
    /// A cycle is not dead when a statement that is kept for its side effects defines a member of the cycle, because
    /// the kept statement reads the other members. A cycle is not dead either when `is_frame_read` holds for a
    /// member.
    fn cyclic_vvars(
        &self,
        is_dead: &mut dyn FnMut(i64) -> PyResult<bool>,
        has_implicit_use: &dyn Fn(i64) -> PyResult<bool>,
        is_frame_read: &dyn Fn(i64) -> PyResult<bool>,
    ) -> PyResult<Vec<i64>> {
        let was_reg_or_tmp = |varid: i64| -> bool {
            self.defs.get(&varid).is_some_and(|(bi, i)| {
                matches!(
                    self.blocks[*bi as usize].vvar_defs[*i as usize].expr.inner,
                    ExprInner::VirtualVariable {
                        category: VirtualVariableCategory::Register | VirtualVariableCategory::Tmp,
                        ..
                    }
                )
            })
        };

        // node ids: an index into ``nodes``; node 0 stands for a use that is not an assignment to a vvar
        const OTHER: u32 = 0;
        let mut nodes: Vec<i64> = vec![-1];
        let mut node_of: HashMap<i64, u32> = HashMap::new();
        // successors of the nodes that have a "used by" set; None for the others
        let mut succs: Vec<Option<Vec<u32>>> = vec![None];
        let mut in_roots: Vec<bool> = vec![false];
        let mut node = |varid: i64,
                        nodes: &mut Vec<i64>,
                        succs: &mut Vec<Option<Vec<u32>>>,
                        in_roots: &mut Vec<bool>|
         -> u32 {
            *node_of.entry(varid).or_insert_with(|| {
                nodes.push(varid);
                succs.push(None);
                in_roots.push(false);
                (nodes.len() - 1) as u32
            })
        };

        // phi and dirty vvars that are alive
        let mut phi_srcs: HashMap<i64, &Vec<Option<i64>>> = HashMap::new();
        let mut roots: Vec<i64> = Vec::new();
        for du in &self.blocks {
            for (dst, srcs) in &du.phis {
                if phi_srcs.insert(*dst, srcs).is_none() {
                    roots.push(*dst);
                }
            }
        }
        for du in &self.blocks {
            for dst in &du.dirty_dsts {
                if !phi_srcs.contains_key(dst) {
                    roots.push(*dst);
                }
            }
        }

        // the "used by" set of a vvar, as nodes: the destinations of the assignments that use it
        macro_rules! used_by {
            ($varid:expr) => {{
                let varid: i64 = $varid;
                let mut out: Vec<u32> = Vec::new();
                if has_implicit_use(varid)? {
                    out.push(OTHER);
                }
                if let Some(sites) = self.uses.get(&varid) {
                    for (bi, i) in sites {
                        let du = &self.blocks[*bi as usize];
                        match du.assign_dsts[du.vvar_uses[*i as usize].stmt_idx] {
                            Some(dst) => {
                                if !is_dead(dst)? {
                                    let n = node(dst, &mut nodes, &mut succs, &mut in_roots);
                                    out.push(n);
                                }
                            }
                            None => out.push(OTHER),
                        }
                    }
                }
                out
            }};
        }

        let mut worklist: Vec<u32> = Vec::new();
        for root in &roots {
            if is_dead(*root)? {
                continue;
            }
            let n = node(*root, &mut nodes, &mut succs, &mut in_roots);
            in_roots[n as usize] = true;
            if succs[n as usize].is_none() {
                let used_by = used_by!(*root);
                worklist.extend_from_slice(&used_by);
                succs[n as usize] = Some(used_by);
            }
            let Some(srcs) = phi_srcs.get(root) else {
                continue;
            };
            for src in srcs.iter().flatten() {
                if is_dead(*src)? {
                    continue;
                }
                let m = node(*src, &mut nodes, &mut succs, &mut in_roots);
                if succs[m as usize].is_none() {
                    let used_by = used_by!(*src);
                    worklist.extend_from_slice(&used_by);
                    succs[m as usize] = Some(used_by);
                }
                succs[m as usize].as_mut().expect("just set").push(n);
            }
        }

        // close the cycles that pass through register and temporary assignments without calls
        while let Some(n) = worklist.pop() {
            if n == OTHER || succs[n as usize].is_some() {
                continue;
            }
            let varid = nodes[n as usize];
            let Some((bi, i)) = self.defs.get(&varid) else {
                continue;
            };
            let du = &self.blocks[*bi as usize];
            let site = &du.vvar_defs[*i as usize];
            let is_reg_or_tmp = matches!(
                site.expr.inner,
                ExprInner::VirtualVariable {
                    category: VirtualVariableCategory::Register | VirtualVariableCategory::Tmp,
                    ..
                }
            );
            if !is_reg_or_tmp || du.has_call[site.stmt_idx] {
                continue;
            }
            let used_by = used_by!(varid);
            worklist.extend_from_slice(&used_by);
            succs[n as usize] = Some(used_by);
        }

        // Tarjan's algorithm, iterative
        const UNSEEN: u32 = u32::MAX;
        let n_nodes = nodes.len();
        let mut index = vec![UNSEEN; n_nodes];
        let mut lowlink = vec![0u32; n_nodes];
        let mut on_stack = vec![false; n_nodes];
        let mut scc_of = vec![UNSEEN; n_nodes];
        let mut stack: Vec<u32> = Vec::new();
        let mut work: Vec<(u32, usize)> = Vec::new();
        let mut counter = 0u32;
        let mut scc_count = 0u32;
        let mut out: Vec<i64> = Vec::new();
        let no_succs: Vec<u32> = Vec::new();
        for start in 0..n_nodes as u32 {
            if index[start as usize] != UNSEEN {
                continue;
            }
            index[start as usize] = counter;
            lowlink[start as usize] = counter;
            counter += 1;
            stack.push(start);
            on_stack[start as usize] = true;
            work.push((start, 0));
            while let Some((n, pos)) = work.last().copied() {
                let n_succs = succs[n as usize].as_ref().unwrap_or(&no_succs);
                if let Some(&m) = n_succs.get(pos) {
                    work.last_mut().expect("not empty").1 += 1;
                    if index[m as usize] == UNSEEN {
                        index[m as usize] = counter;
                        lowlink[m as usize] = counter;
                        counter += 1;
                        stack.push(m);
                        on_stack[m as usize] = true;
                        work.push((m, 0));
                    } else if on_stack[m as usize] && index[m as usize] < lowlink[n as usize] {
                        lowlink[n as usize] = index[m as usize];
                    }
                    continue;
                }
                work.pop();
                if let Some((parent, _)) = work.last() {
                    let p = *parent as usize;
                    lowlink[p] = lowlink[p].min(lowlink[n as usize]);
                }
                if lowlink[n as usize] != index[n as usize] {
                    continue;
                }
                let mut members: Vec<u32> = Vec::new();
                loop {
                    let m = stack.pop().expect("the root is on the stack");
                    on_stack[m as usize] = false;
                    scc_of[m as usize] = scc_count;
                    members.push(m);
                    if m == n {
                        break;
                    }
                }
                scc_count += 1;
                if members.len() == 1 {
                    continue;
                }
                // nothing outside the cycle may use a member, and every member is a phi, dirty, register or
                // temporary vvar
                let closed = members.iter().all(|m| {
                    succs[*m as usize]
                        .as_ref()
                        .unwrap_or(&no_succs)
                        .iter()
                        .all(|t| scc_of[*t as usize] == scc_count - 1)
                });
                // We keep a cycle when a statement that is kept for its side effects defines a member
                let mut kept = members.iter().any(|m| {
                    self.defs.get(&nodes[*m as usize]).is_some_and(|(bi, i)| {
                        let du = &self.blocks[*bi as usize];
                        du.kept_for_side_effects[du.vvar_defs[*i as usize].stmt_idx]
                    })
                });
                if closed && !kept {
                    for m in &members {
                        if is_frame_read(nodes[*m as usize])? {
                            kept = true;
                            break;
                        }
                    }
                }
                if closed
                    && !kept
                    && members
                        .iter()
                        .all(|m| in_roots[*m as usize] || was_reg_or_tmp(nodes[*m as usize]))
                {
                    for m in &members {
                        out.push(nodes[*m as usize]);
                    }
                }
            }
        }
        Ok(out)
    }
}

#[pymethods]
impl UsesDefs {
    #[new]
    fn new(py: Python<'_>, blocks: &Bound<'_, PyAny>) -> PyResult<Self> {
        let mut sites = Vec::new();
        for item in blocks.try_iter()? {
            let item = item?;
            let block = item.cast::<Block>().map_err(|_| {
                PyTypeError::new_err(format!("UsesDefs: expected Block, got {}", item.get_type()))
            })?;
            sites.push(block_defuse(block)?);
        }
        Self::from_sites(py, sites)
    }

    /// ``{varid: (VirtualVariable, AILCodeLocation)}`` of every definition; fills ``phi_vvars`` with
    /// ``{phi varid: {source varid or None}}`` when given.
    #[pyo3(signature = (phi_vvars=None))]
    fn vvar_defs<'py>(
        &mut self,
        py: Python<'py>,
        phi_vvars: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for i in 0..self.defs.len() {
            let (varid, at) = self
                .defs
                .get_index(i)
                .map(|(k, v)| (*k, *v))
                .expect("in range");
            d.set_item(varid, self.entry(py, at, true)?)?;
        }
        if let Some(p) = phi_vvars {
            self.fill_phi_vvars(py, p, true)?;
        }
        Ok(d)
    }

    /// ``[((addr, idx), stmt_idx)]`` of the calls without ``args``: call statements, assignments of a call and
    /// returns of a call.
    fn argless_call_stmts<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for du in &self.blocks {
            if du.argless_calls.is_empty() {
                continue;
            }
            let block_loc = PyTuple::new(py, [du.addr, du.idx])?;
            for stmt_idx in &du.argless_calls {
                out.append((&block_loc, *stmt_idx))?;
            }
        }
        Ok(out)
    }

    /// ``{(addr, idx): {(base register offset, size): varid}}``: the last definition of each register in each
    /// block. ``base_of(reg_offset, size)`` gives the base register offset.
    fn block_reg_defs<'py>(
        &self,
        py: Python<'py>,
        base_of: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let mut bases: HashMap<(i64, u32), i64> = HashMap::new();
        // block -> (base, size) -> (stmt_idx, varid), both in first-seen order
        let mut by_block: IndexMap<u32, RegDefs> = IndexMap::new();
        for (varid, (bi, i)) in &self.defs {
            let site = &self.blocks[*bi as usize].vvar_defs[*i as usize];
            let ExprInner::VirtualVariable {
                category: VirtualVariableCategory::Register,
                oident: OIdent::Int(reg_offset),
                ..
            } = &site.expr.inner
            else {
                continue;
            };
            let size = site.expr.header.bits / 8;
            let base = match bases.get(&(*reg_offset, size)) {
                Some(b) => *b,
                None => {
                    let b: i64 = base_of.call1((*reg_offset, size))?.extract()?;
                    bases.insert((*reg_offset, size), b);
                    b
                }
            };
            let defs = by_block.entry(*bi).or_default();
            match defs.get_mut(&(base, size)) {
                Some(cur) => {
                    if site.stmt_idx > cur.0 {
                        *cur = (site.stmt_idx, *varid);
                    }
                }
                None => {
                    defs.insert((base, size), (site.stmt_idx, *varid));
                }
            }
        }
        let out = PyDict::new(py);
        for (bi, defs) in by_block {
            let du = &self.blocks[bi as usize];
            let d = PyDict::new(py);
            for ((base, size), (_, varid)) in defs {
                d.set_item((base, size), varid)?;
            }
            out.set_item((du.addr, du.idx), d)?;
        }
        Ok(out)
    }

    /// The varids that are used, in first-use order.
    fn vvar_use_ids(&self) -> Vec<i64> {
        self.uses.keys().copied().collect()
    }

    fn has_vvar_uses(&self, varid: i64) -> bool {
        self.uses.contains_key(&varid)
    }

    fn has_vvar_def(&self, varid: i64) -> bool {
        self.defs.contains_key(&varid)
    }

    fn vvar_def_count(&self) -> usize {
        self.defs.len()
    }

    /// The varids that are defined, in definition order.
    fn vvar_def_ids(&self) -> Vec<i64> {
        self.defs.keys().copied().collect()
    }

    /// The varids that are used and not defined, in first-use order.
    fn undefined_vvar_use_ids(&self) -> Vec<i64> {
        self.uses
            .keys()
            .filter(|varid| !self.defs.contains_key(*varid))
            .copied()
            .collect()
    }

    /// The varids whose definitions are in one block.
    fn vvar_def_ids_in_block(&self, addr: i64, idx: i64) -> Vec<i64> {
        let Some(bi) = self.block_index.get(&(addr, idx)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (i, site) in self.blocks[*bi as usize].vvar_defs.iter().enumerate() {
            if self.defs.get(&site.varid) == Some(&(*bi, i as u32)) {
                out.push(site.varid);
            }
        }
        out
    }

    /// ``VirtualVariable`` at the definition of one vvar. None if no block defines it.
    fn vvar<'py>(&self, py: Python<'py>, varid: i64) -> PyResult<Option<Bound<'py, Expression>>> {
        let Some(at) = self.defs.get(&varid) else {
            return Ok(None);
        };
        let site = &self.blocks[at.0 as usize].vvar_defs[at.1 as usize];
        Bound::new(py, Expression::wrap(site.expr.clone())).map(Some)
    }

    /// ``VirtualVariable`` at the first use of one vvar. None if no block uses it.
    fn first_vvar_use<'py>(
        &self,
        py: Python<'py>,
        varid: i64,
    ) -> PyResult<Option<Bound<'py, Expression>>> {
        let Some(at) = self.uses.get(&varid).and_then(|sites| sites.first()) else {
            return Ok(None);
        };
        let site = &self.blocks[at.0 as usize].vvar_uses[at.1 as usize];
        Bound::new(py, Expression::wrap(site.expr.clone())).map(Some)
    }

    /// ``(VirtualVariable, AILCodeLocation)`` of the definition of one vvar. None if no block defines it.
    fn vvar_def<'py>(
        &mut self,
        py: Python<'py>,
        varid: i64,
    ) -> PyResult<Option<Bound<'py, PyTuple>>> {
        match self.defs.get(&varid).copied() {
            Some(at) => self.entry(py, at, true).map(Some),
            None => Ok(None),
        }
    }

    /// ``AILCodeLocation`` of the definition of one vvar. None if no block defines it.
    fn vvar_def_loc<'py>(
        &mut self,
        py: Python<'py>,
        varid: i64,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        let Some(at) = self.defs.get(&varid).copied() else {
            return Ok(None);
        };
        let stmt_idx = self.blocks[at.0 as usize].vvar_defs[at.1 as usize].stmt_idx;
        self.loc(py, at.0, stmt_idx).map(Some)
    }

    /// ``[AILCodeLocation]`` of the uses of one vvar, in the order of ``vvar_uses``.
    fn vvar_use_locs<'py>(&mut self, py: Python<'py>, varid: i64) -> PyResult<Bound<'py, PyList>> {
        let sites = self.uses.get(&varid).cloned().unwrap_or_default();
        let list = PyList::empty(py);
        for at in sites {
            let stmt_idx = self.blocks[at.0 as usize].vvar_uses[at.1 as usize].stmt_idx;
            list.append(self.loc(py, at.0, stmt_idx)?)?;
        }
        Ok(list)
    }

    /// The varids used at one statement, once per use.
    fn uses_at(&self, addr: i64, idx: i64, stmt_idx: usize) -> Vec<i64> {
        let Some(bi) = self.block_index.get(&(addr, idx)) else {
            return Vec::new();
        };
        // the uses of a block are in statement order
        let uses = &self.blocks[*bi as usize].vvar_uses;
        let start = uses.partition_point(|site| site.stmt_idx < stmt_idx);
        uses[start..]
            .iter()
            .take_while(|site| site.stmt_idx == stmt_idx)
            .map(|site| site.varid)
            .collect()
    }

    /// The varids defined at one statement.
    fn defs_at(&self, addr: i64, idx: i64, stmt_idx: usize) -> Vec<i64> {
        let Some(bi) = self.block_index.get(&(addr, idx)) else {
            return Vec::new();
        };
        // the definitions of a block are in statement order
        let defs = &self.blocks[*bi as usize].vvar_defs;
        let start = defs.partition_point(|site| site.stmt_idx < stmt_idx);
        let mut out = Vec::new();
        for (i, site) in defs.iter().enumerate().skip(start) {
            if site.stmt_idx != stmt_idx {
                break;
            }
            if self.defs.get(&site.varid) == Some(&(*bi, i as u32)) && !out.contains(&site.varid) {
                out.push(site.varid);
            }
        }
        out
    }

    /// ``{phi varid: {source varid or None}}`` of every phi. The unknown sources are left out when
    /// ``with_unknown`` is false.
    #[pyo3(signature = (with_unknown=true))]
    fn phi_vvars<'py>(&self, py: Python<'py>, with_unknown: bool) -> PyResult<Bound<'py, PyDict>> {
        let phi_vvars = PyDict::new(py);
        self.fill_phi_vvars(py, &phi_vvars, with_unknown)?;
        Ok(phi_vvars)
    }

    fn is_phi(&self, varid: i64) -> bool {
        self.phis().contains_key(&varid)
    }

    fn phi_count(&self) -> usize {
        self.phis().len()
    }

    /// The varids of the phis, in the order of ``phi_vvars``.
    fn phi_ids(&self) -> Vec<i64> {
        self.phis().keys().copied().collect()
    }

    /// ``{source varid or None}`` of one phi. None if the varid is not a phi. The unknown sources are left out
    /// when ``with_unknown`` is false.
    #[pyo3(signature = (varid, with_unknown=true))]
    fn phi_sources<'py>(
        &self,
        py: Python<'py>,
        varid: i64,
        with_unknown: bool,
    ) -> PyResult<Option<Bound<'py, PySet>>> {
        match self.phis().get(&varid) {
            Some(at) => self.phi_source_set(py, *at, with_unknown).map(Some),
            None => Ok(None),
        }
    }

    /// ``[(VirtualVariable, AILCodeLocation)]`` of the uses of one vvar; the same list on every call.
    fn vvar_uses<'py>(&mut self, py: Python<'py>, varid: i64) -> PyResult<Bound<'py, PyList>> {
        if let Some(list) = self.use_lists.bind(py).get_item(varid)? {
            return Ok(list.cast_into::<PyList>()?);
        }
        let sites = self.uses.get(&varid).cloned().unwrap_or_default();
        let list = self.use_list(py, &sites)?;
        self.use_lists.bind(py).set_item(varid, &list)?;
        Ok(list)
    }

    /// ``{varid: [(VirtualVariable, AILCodeLocation)]}`` of every use.
    fn all_vvar_uses<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for i in 0..self.uses.len() {
            let (varid, sites) = self
                .uses
                .get_index(i)
                .map(|(k, v)| (*k, v.clone()))
                .expect("in range");
            d.set_item(varid, self.use_list(py, &sites)?)?;
        }
        Ok(d)
    }

    /// The sites of the same blocks with each of ``edited_blocks`` put in place of the block with its
    /// ``(addr, idx)``. An edited block that is not one of the blocks is added after the blocks.
    fn with_edited_blocks(
        &self,
        py: Python<'_>,
        edited_blocks: &Bound<'_, PyAny>,
    ) -> PyResult<Self> {
        let mut blocks = self.blocks.clone();
        let mut added: HashMap<(i64, i64), usize> = HashMap::new();
        for item in edited_blocks.try_iter()? {
            let item = item?;
            let block = item.cast::<Block>().map_err(|_| {
                PyTypeError::new_err(format!("UsesDefs: expected Block, got {}", item.get_type()))
            })?;
            let du = block_defuse(block)?;
            let key = (du.addr, du.idx);
            let known = match self.block_index.get(&key) {
                Some(i) => Some(*i as usize),
                None => added.get(&key).copied(),
            };
            match known {
                Some(i) => blocks[i] = du,
                None => {
                    added.insert(key, blocks.len());
                    blocks.push(du);
                }
            }
        }
        Self::from_sites(py, blocks)
    }

    /// The vvars of every cycle of phi, dirty/ccall and call-free register or temporary assignments that nothing
    /// outside the cycle uses. ``dead`` holds the varids to leave out, ``implicit_uses`` the varids that are used
    /// without an expression.
    ///
    /// A cycle is not dead when a statement that is kept for its side effects defines a member of the cycle, because
    /// the kept statement reads the other members. A cycle with a member in `frame_reads` is not dead either.
    #[pyo3(signature = (dead, implicit_uses, frame_reads=None))]
    fn cyclic_phi_and_dirty_vvars<'py>(
        &self,
        py: Python<'py>,
        dead: &Bound<'py, PySet>,
        implicit_uses: &Bound<'py, PySet>,
        frame_reads: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PySet>> {
        let mut memo: HashMap<i64, bool> = HashMap::new();
        let mut is_dead = |varid: i64| -> PyResult<bool> {
            if let Some(d) = memo.get(&varid) {
                return Ok(*d);
            }
            let d = dead.contains(varid)?;
            memo.insert(varid, d);
            Ok(d)
        };
        let vvars = self.cyclic_vvars(
            &mut is_dead,
            &|varid| implicit_uses.contains(varid),
            &|varid| match frame_reads {
                Some(frame_reads) => frame_reads.contains(varid),
                None => Ok(false),
            },
        )?;
        PySet::new(py, vvars)
    }

    /// Port of the detection half of ``AILSimplifier._remove_dead_assignments``: the use-count worklist of
    /// ``_find_dead_vvars``, the phis with removed sources and the cyclic vvars. Returns
    /// ``({(addr, idx): {stmt_idx}}`` of the statements to remove, the same of the statements to keep, and the
    /// dead varids``)``.
    ///
    /// ``implicit_uses`` holds ``(varid, block addr, block idx, stmt_idx)`` of the uses without an expression.
    /// ``stackarg_vvars`` is None when there is no stack argument manager.
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (removed, propagator_dead, func_args, implicit_uses, retpoints, stackarg_vvars, remove_dead_memdefs))]
    fn dead_statements<'py>(
        &self,
        py: Python<'py>,
        removed: &Bound<'py, PySet>,
        propagator_dead: &Bound<'py, PySet>,
        func_args: Option<&Bound<'py, PyAny>>,
        implicit_uses: Vec<(i64, i64, i64, usize)>,
        retpoints: &Bound<'py, PySet>,
        stackarg_vvars: Option<&Bound<'py, PySet>>,
        remove_dead_memdefs: bool,
    ) -> PyResult<(Bound<'py, PyDict>, Bound<'py, PyDict>, Bound<'py, PySet>)> {
        const REMOVE: u8 = 1;
        const KEEP: u8 = 2;
        const DEAD_SITE: u8 = 4;
        const NOT_A_CANDIDATE: u32 = u32::MAX;

        fn vvar_info(expr: &AilExpression) -> (VirtualVariableCategory, Option<i64>) {
            match &expr.inner {
                ExprInner::VirtualVariable {
                    category, oident, ..
                } => {
                    let stack_offset = match (category, oident) {
                        (VirtualVariableCategory::Stack, OIdent::Int(offset)) => Some(*offset),
                        _ => None,
                    };
                    (*category, stack_offset)
                }
                _ => (VirtualVariableCategory::Unknown, None),
            }
        }

        // the vvars the model has definitions for: the ones defined in blocks, then the extern ones
        let n_block_defs = self.defs.len();
        let mut varids: Vec<i64> = Vec::with_capacity(n_block_defs);
        let mut infos: Vec<(VirtualVariableCategory, Option<i64>)> =
            Vec::with_capacity(n_block_defs);
        for (varid, (bi, i)) in &self.defs {
            varids.push(*varid);
            infos.push(vvar_info(
                &self.blocks[*bi as usize].vvar_defs[*i as usize].expr,
            ));
        }
        let mut externs: HashMap<i64, usize> = HashMap::new();
        if let Some(func_args) = func_args {
            for arg in func_args.try_iter()? {
                let arg = arg?;
                let arg = arg.cast::<Expression>()?.borrow();
                let ExprInner::VirtualVariable { varid, .. } = &arg.expr.inner else {
                    continue;
                };
                if self.defs.contains_key(varid) || externs.contains_key(varid) {
                    continue;
                }
                externs.insert(*varid, varids.len());
                varids.push(*varid);
                infos.push(vvar_info(&arg.expr));
            }
        }
        for (varid, sites) in &self.uses {
            if self.defs.contains_key(varid) || externs.contains_key(varid) {
                continue;
            }
            let Some((bi, i)) = sites.first() else {
                continue;
            };
            externs.insert(*varid, varids.len());
            varids.push(*varid);
            infos.push(vvar_info(
                &self.blocks[*bi as usize].vvar_uses[*i as usize].expr,
            ));
        }
        let var_of = |varid: i64| -> Option<usize> {
            self.defs
                .get_index_of(&varid)
                .or_else(|| externs.get(&varid).copied())
        };
        // the statement that defines a vvar in a block
        let site_of = |var: usize| -> Option<(usize, usize)> {
            let (bi, i) = self.defs.get_index(var)?.1;
            Some((
                *bi as usize,
                self.blocks[*bi as usize].vvar_defs[*i as usize].stmt_idx,
            ))
        };

        // statements are numbered across blocks
        let mut stmt_base: Vec<usize> = Vec::with_capacity(self.blocks.len());
        let mut n_stmts = 0;
        for du in &self.blocks {
            stmt_base.push(n_stmts);
            n_stmts += du.ins_addrs.len();
        }
        let mut flags: Vec<u8> = vec![0; n_stmts];

        let mut implicit_counts: Vec<u32> = vec![0; varids.len()];
        let mut implicit_at: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut implicit_ids: HashSet<i64> = HashSet::new();
        if !implicit_uses.is_empty() {
            let block_of: HashMap<(i64, i64), usize> = self
                .blocks
                .iter()
                .enumerate()
                .map(|(bi, du)| ((du.addr, du.idx), bi))
                .collect();
            for (varid, addr, idx, stmt_idx) in &implicit_uses {
                implicit_ids.insert(*varid);
                let Some(var) = var_of(*varid) else {
                    continue;
                };
                implicit_counts[var] += 1;
                if let Some(bi) = block_of.get(&(*addr, *idx))
                    && *stmt_idx < self.blocks[*bi].ins_addrs.len()
                {
                    implicit_at
                        .entry(stmt_base[*bi] + *stmt_idx)
                        .or_default()
                        .push(var);
                }
            }
        }

        let mut removed_memo: HashMap<i64, bool> = HashMap::new();
        let no_removed = removed.is_empty();
        let mut in_removed = |varid: i64| -> PyResult<bool> {
            if no_removed {
                return Ok(false);
            }
            if let Some(r) = removed_memo.get(&varid) {
                return Ok(*r);
            }
            let r = removed.contains(varid)?;
            removed_memo.insert(varid, r);
            Ok(r)
        };

        let mut phi_srcs: HashMap<i64, &Vec<Option<i64>>> = HashMap::new();
        for du in &self.blocks {
            for (dst, srcs) in &du.phis {
                phi_srcs.insert(*dst, srcs);
            }
        }

        // count the uses of every vvar that may be removed
        let mut dead: Vec<bool> = vec![false; varids.len()];
        let mut counts: Vec<u32> = vec![NOT_A_CANDIDATE; varids.len()];
        let mut worklist: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
        let no_propagator_dead = propagator_dead.is_empty();
        for (var, varid) in varids.iter().enumerate() {
            if in_removed(*varid)? {
                continue;
            }
            let (category, stack_offset) = infos[var];
            let site = site_of(var);
            let mut counted = !no_propagator_dead && propagator_dead.contains(*varid)?;
            if !counted {
                counted = matches!(
                    category,
                    VirtualVariableCategory::Tmp
                        | VirtualVariableCategory::Register
                        | VirtualVariableCategory::Parameter
                ) || (category == VirtualVariableCategory::Stack
                    && stack_offset.is_some()
                    && site.is_some_and(|(bi, stmt_idx)| {
                        self.blocks[bi].stack_copy_srcs[stmt_idx] == stack_offset
                    }));
            }
            let count = if counted {
                true
            } else if category == VirtualVariableCategory::Stack {
                if !remove_dead_memdefs && !phi_srcs.contains_key(varid) {
                    let at_retpoint = match site {
                        Some((bi, _)) => {
                            let du = &self.blocks[bi];
                            retpoints.contains((du.addr, du.idx))?
                        }
                        None => false,
                    };
                    if !at_retpoint {
                        match stackarg_vvars {
                            Some(stackarg_vvars) if stackarg_vvars.contains(*varid)? => {}
                            _ => continue,
                        }
                    }
                }
                true
            } else {
                false
            };
            let n = if count {
                self.uses.get(varid).map_or(0, |sites| sites.len() as u32) + implicit_counts[var]
            } else {
                0
            };
            counts[var] = n;
            if n == 0 {
                worklist.push_back(var);
            }
        }

        // retire the vvars without uses. A dead definition no longer uses the vvars its statement reads
        let mut users_by_block: Vec<Option<Vec<(usize, i64)>>> = vec![None; self.blocks.len()];
        while let Some(var) = worklist.pop_front() {
            if dead[var] {
                continue;
            }
            dead[var] = true;
            let Some((bi, stmt_idx)) = site_of(var) else {
                continue;
            };
            let stmt = stmt_base[bi] + stmt_idx;
            flags[stmt] |= REMOVE;
            if flags[stmt] & DEAD_SITE != 0 {
                continue;
            }
            flags[stmt] |= DEAD_SITE;
            let du = &self.blocks[bi];
            if du.has_effects[stmt_idx] {
                continue;
            }
            let users = users_by_block[bi].get_or_insert_with(|| {
                let mut users: Vec<(usize, i64)> = du
                    .vvar_uses
                    .iter()
                    .map(|site| (site.stmt_idx, site.varid))
                    .collect();
                users.sort_by_key(|(stmt_idx, _)| *stmt_idx);
                users
            });
            let start = users.partition_point(|(s, _)| *s < stmt_idx);
            let explicit = users[start..]
                .iter()
                .take_while(|(s, _)| *s == stmt_idx)
                .filter_map(|(_, varid)| var_of(*varid));
            let implicit = implicit_at.get(&stmt).into_iter().flatten().copied();
            for used in explicit.chain(implicit) {
                // a vvar with a zero count is already in the worklist
                if dead[used] || counts[used] == NOT_A_CANDIDATE || counts[used] == 0 {
                    continue;
                }
                counts[used] -= 1;
                if counts[used] == 0 {
                    worklist.push_back(used);
                }
            }
        }
        for var in 0..n_block_defs {
            if counts[var] != NOT_A_CANDIDATE
                && !dead[var]
                && let Some((bi, stmt_idx)) = site_of(var)
            {
                flags[stmt_base[bi] + stmt_idx] |= KEEP;
            }
        }

        // the phi vvars with removed sources
        if !no_removed {
            let mut newly_removed: Option<HashSet<i64>> = None;
            loop {
                let mut found: HashSet<i64> = HashSet::new();
                for (dst, srcs) in &phi_srcs {
                    let Some(var) = var_of(*dst) else {
                        continue;
                    };
                    if dead[var] || in_removed(*dst)? {
                        continue;
                    }
                    let mut hit = false;
                    for src in srcs.iter().flatten() {
                        hit = match &newly_removed {
                            Some(newly_removed) => newly_removed.contains(src),
                            None => in_removed(*src)?,
                        };
                        if hit {
                            break;
                        }
                    }
                    if !hit {
                        continue;
                    }
                    let Some((bi, stmt_idx)) = site_of(var) else {
                        continue;
                    };
                    let stmt = stmt_base[bi] + stmt_idx;
                    if flags[stmt] & REMOVE == 0 {
                        flags[stmt] |= REMOVE;
                        found.insert(*dst);
                        dead[var] = true;
                    }
                }
                if found.is_empty() {
                    break;
                }
                newly_removed = Some(found);
            }
        }

        // the vvars on cycles that nothing outside the cycles uses
        let mut is_dead = |varid: i64| -> PyResult<bool> {
            Ok(var_of(varid).is_some_and(|var| dead[var]) || in_removed(varid)?)
        };
        let cyclic = self.cyclic_vvars(
            &mut is_dead,
            &|varid| Ok(implicit_ids.contains(&varid)),
            &|_| Ok(false),
        )?;
        for varid in cyclic {
            let Some((bi, stmt_idx)) = var_of(varid).and_then(site_of) else {
                continue;
            };
            let stmt = stmt_base[bi] + stmt_idx;
            if flags[stmt] & REMOVE == 0 {
                flags[stmt] = (flags[stmt] | REMOVE) & !KEEP;
            }
        }

        let to_remove = PyDict::new(py);
        let to_keep = PyDict::new(py);
        for (bi, du) in self.blocks.iter().enumerate() {
            let block_flags = &flags[stmt_base[bi]..stmt_base[bi] + du.ins_addrs.len()];
            for (bit, out) in [(REMOVE, &to_remove), (KEEP, &to_keep)] {
                if block_flags.iter().any(|f| f & bit != 0) {
                    let stmts = PySet::new(
                        py,
                        block_flags
                            .iter()
                            .enumerate()
                            .filter(|(_, f)| *f & bit != 0)
                            .map(|(stmt_idx, _)| stmt_idx),
                    )?;
                    out.set_item((du.addr, du.idx), stmts)?;
                }
            }
        }
        let dead_ids = removed.call_method0("copy")?.cast_into::<PySet>()?;
        for (var, varid) in varids.iter().enumerate() {
            if dead[var] {
                dead_ids.add(*varid)?;
            }
        }
        Ok((to_remove, to_keep, dead_ids))
    }
    /// The used varids, in first-use order, that are in ``also`` or whose definition or first use is a register vvar
    /// of one of ``reg_offsets``.
    fn register_use_ids(&self, reg_offsets: Vec<i64>, also: HashSet<i64>) -> Vec<i64> {
        let is_reg = |site: &VVarSite| {
            matches!(
                &site.expr.inner,
                ExprInner::VirtualVariable {
                    category: VirtualVariableCategory::Register,
                    oident: OIdent::Int(offset),
                    ..
                } if reg_offsets.contains(offset)
            )
        };
        let mut ids = Vec::new();
        for (varid, sites) in &self.uses {
            let (bi, i) = sites[0];
            let hit = also.contains(varid)
                || is_reg(&self.blocks[bi as usize].vvar_uses[i as usize])
                || self.defs.get(varid).is_some_and(|(bi, i)| {
                    is_reg(&self.blocks[*bi as usize].vvar_defs[*i as usize])
                });
            if hit {
                ids.push(*varid);
            }
        }
        ids
    }

    /// ``[((addr, idx), def stmt_idx, {(Tmp, use stmt_idx)})]`` of every tmp that is defined and used in the same
    /// block. ``Tmp`` atoms compare on ``tmp_idx`` alone: the last definition counts, and uses of every width are
    /// one entry.
    fn tmp_defs_uses<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let out = PyList::empty(py);
        for du in &self.blocks {
            if du.tmp_defs.is_empty() || du.tmp_use_groups.is_empty() {
                continue;
            }
            let defs: HashMap<i64, usize> = du.tmp_defs.iter().map(|(t, _, s)| (*t, *s)).collect();
            let mut merged: IndexMap<i64, Bound<'py, PySet>> = IndexMap::new();
            for ((tmp_idx, _), sites) in &du.tmp_use_groups {
                if !defs.contains_key(tmp_idx) {
                    continue;
                }
                let s = tmp_use_set(py, sites)?;
                match merged.get(tmp_idx) {
                    Some(existing) => {
                        existing.call_method1("__ior__", (s,))?;
                    }
                    None => {
                        merged.insert(*tmp_idx, s);
                    }
                }
            }
            let block_loc = PyTuple::new(py, [du.addr, du.idx])?;
            for (tmp_idx, s) in merged {
                out.append((&block_loc, defs[&tmp_idx], s))?;
            }
        }
        Ok(out)
    }
}

/// ``({tmp_idx: def stmt_idx}, {tmp_idx: {use stmt_idx}})`` of one block; None when it defines no tmp. Matches
/// ``get_tmp_deflocs`` / ``get_tmp_uselocs``: the last definition of a tmp counts, and of the uses of a tmp at
/// several widths, those of the last width.
#[pyfunction]
pub fn block_tmp_defs_uses<'py>(
    block: &Bound<'py, Block>,
) -> PyResult<Option<(Bound<'py, PyDict>, Bound<'py, PyDict>)>> {
    let py = block.py();
    let du = block_defuse(block)?;
    if du.tmp_defs.is_empty() {
        return Ok(None);
    }
    let defs = PyDict::new(py);
    for (tmp_idx, _, stmt_idx) in &du.tmp_defs {
        defs.set_item(*tmp_idx, *stmt_idx)?;
    }
    let uses = PyDict::new(py);
    for ((tmp_idx, _), sites) in &du.tmp_use_groups {
        let s = PySet::empty(py)?;
        for site in sites {
            s.add(site.stmt_idx)?;
        }
        uses.set_item(*tmp_idx, s)?;
    }
    Ok(Some((defs, uses)))
}

/// Whether the block's memoized def/use lists are present and still valid (test hook).
#[pyfunction]
pub fn block_defuse_is_cached(block: &Bound<'_, Block>) -> bool {
    let py = block.py();
    let b = block.borrow();
    let cached = b.defuse.lock().expect("defuse lock");
    cached
        .as_ref()
        .is_some_and(|c| c.matches(b.addr, b.idx, b.statements.bind(py)))
}

/// Whether any statement of the block holds a VEX ccall, including nested statements and expressions.
#[pyfunction]
pub fn block_has_ccalls(block: &Bound<'_, Block>) -> PyResult<bool> {
    Ok(block_defuse(block)?.has_ccall)
}

/// Whether any statement of the block holds a dirty statement, a dirty expression or a ``Reinterpret``, including
/// nested statements and expressions.
#[pyfunction]
pub fn block_has_dirty_or_reinterpret(block: &Bound<'_, Block>) -> PyResult<bool> {
    Ok(block_defuse(block)?.has_dirty_or_reinterpret)
}

/// ``(statement index, flags)`` of the statements of a block that hold an x87 status word source (flag 1) or a float
/// comparison or NaN test (flag 2), including nested statements and expressions.
#[pyfunction]
pub fn block_fp_source_stmts(block: &Bound<'_, Block>) -> PyResult<Vec<(usize, u8)>> {
    Ok(block_defuse(block)?.fp_stmts.clone())
}

/// Whether an expression holds an x87 status word source, a float comparison or a NaN test, including nested
/// statements and expressions.
#[pyfunction]
pub fn expr_has_fp_source(expr: &Bound<'_, Expression>) -> bool {
    let mut finder = VexHelperFinder::default();
    finder.expr(&expr.borrow().expr);
    finder.fp != 0
}
