//! Fat-enum design for AIL Statements.
//!
//! Mirror of [`super::ail_expr`] for the Statement side of AIL. A single
//! [`Statement`] pyclass wraps an [`AilStatement`] which embeds an
//! [`StmtInner`] enum carrying per-variant data inline. Operand
//! subtrees are AIL expressions (modelled as
//! [`super::ail_expr::AilExpression`]), so the entire AIL tree is plain
//! Rust under the surface.
//!
//! The Python-side marker classes (``Assignment``, ``Store``, ...)
//! override ``__new__`` to construct [`Statement`] instances and use a
//! metaclass ``__instancecheck__`` that dispatches on the variant kind.
//! See ``angr/ailment/statement.py`` for the marker classes.

use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use pyo3::exceptions::{PyAttributeError, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

use crate::ailment::ail_expr::{AilExpression, CFGTarget, Expression};
use crate::ailment::block::Block;
use crate::ailment::enums::StatementKind;
use crate::ailment::tags::{Tags, TagsView};
use crate::ailment::{CmpMode, hash_of};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// StmtHeader -- shared header carried by every variant
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct StmtHeader {
    pub idx: i64,
    pub tags: Tags,
    #[serde(skip)]
    pub cached_hash: OnceLock<i64>,
    /// Runtime-only marker: true once a peephole-optimization pass has run this statement to
    /// fixpoint, letting later passes skip it. Never serialized, ignored by
    /// `Hash`/`PartialEq`/`likes`, and conservatively reset on clone (shared references -- the
    /// common case, since block copies share statement objects -- keep it).
    pub peephole_optimized: std::sync::atomic::AtomicBool,
}

impl Clone for StmtHeader {
    fn clone(&self) -> Self {
        Self {
            idx: self.idx,
            tags: self.tags.clone(),
            cached_hash: OnceLock::new(),
            peephole_optimized: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl StmtHeader {
    pub fn new(idx: i64, tags: Tags) -> Self {
        Self {
            idx,
            tags,
            cached_hash: OnceLock::new(),
            peephole_optimized: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

// ---------------------------------------------------------------------------
// Switch cases
// ---------------------------------------------------------------------------

/// A case label: the compared constant (unsigned, so a 64-bit ``case -2`` is
/// ``0xfffffffffffffffe``) or a symbolic label (``"default"``).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, FromPyObject, IntoPyObject)]
pub enum SwitchCaseValue {
    Int(i128),
    Symbol(String),
}

/// The comparison block a case was recovered from. It is a live Python object that is usually
/// no longer in the graph; the structurer puts it back when it has to undo the switch. It
/// serializes as the block itself and takes no part in statement comparison.
#[derive(Clone, Debug, FromPyObject, IntoPyObject)]
pub struct SwitchCmpNode(Py<Block>);

impl Serialize for SwitchCmpNode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Python::attach(|py| {
            let bytes = self.0.borrow(py).to_bytes(py);
            bytes
                .map_err(serde::ser::Error::custom)?
                .as_bytes()
                .serialize(s)
        })
    }
}

impl<'de> Deserialize<'de> for SwitchCmpNode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let data = Vec::<u8>::deserialize(d)?;
        Python::attach(|py| Block::from_bytes(&py.get_type::<Block>(), py, &data))
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// ``(cmp_node, value, target_addr, target_idx, next_addr)``: the original comparison node, the
/// case label, the address and index of the case node, and the address of the next comparison
/// node.
pub type SwitchCase = (
    Option<SwitchCmpNode>,
    SwitchCaseValue,
    i64,
    Option<i64>,
    Option<i64>,
);

// ---------------------------------------------------------------------------
// StmtInner -- fat enum, one arm per legacy Statement subclass
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StmtInner {
    Assignment {
        dst: Arc<AilExpression>,
        src: Arc<AilExpression>,
    },
    WeakAssignment {
        dst: Arc<AilExpression>,
        src: Arc<AilExpression>,
    },
    Label {
        name: String,
    },
    Store {
        addr: Arc<AilExpression>,
        data: Arc<AilExpression>,
        /// Signed so that callers passing a negative size get a faithful value back.
        size: i32,
        endness: String,
        guard: Option<Arc<AilExpression>>,
    },
    Jump {
        /// Typically a Const expression (resolved target) but may be a
        /// symbolic ``str`` for unresolved indirect jumps. Stored as the
        /// typed ``CFGTarget`` sum -- see ``ail_expr.rs::CFGTarget`` for
        /// rationale.
        target: CFGTarget,
        target_idx: i64,
    },
    ConditionalJump {
        condition: Arc<AilExpression>,
        true_target: Option<CFGTarget>,
        false_target: Option<CFGTarget>,
        true_target_idx: i64,
        false_target_idx: i64,
    },
    SideEffectStatement {
        expr: Arc<AilExpression>,
        ret_expr: Option<Arc<AilExpression>>,
        fp_ret_expr: Option<Arc<AilExpression>>,
    },
    Return {
        ret_exprs: Vec<AilExpression>,
    },
    CAS {
        addr: Arc<AilExpression>,
        data_lo: Arc<AilExpression>,
        data_hi: Option<Arc<AilExpression>>,
        expd_lo: Arc<AilExpression>,
        expd_hi: Option<Arc<AilExpression>>,
        old_lo: Arc<AilExpression>,
        old_hi: Option<Arc<AilExpression>>,
        endness: String,
    },
    DirtyStatement {
        /// Wraps a DirtyExpression AIL expression.
        dirty: Arc<AilExpression>,
    },
    /// In-place placeholder for a removed statement. Defines and uses
    /// no atoms; primarily used by the AIL simplifier's dead-assignment
    /// removal so the indices of surrounding statements stay stable
    /// until the block is compacted.
    NoOp,
    /// The head of a switch-case that ``LoweredSwitchSimplifier`` recovered from a cascade of
    /// comparisons, and that the structurer has yet to turn into a switch-case node.
    IncompleteSwitchCaseHeadStatement {
        switch_variable: Arc<AilExpression>,
        cases: Vec<SwitchCase>,
    },
}

impl StmtInner {
    pub fn kind(&self) -> StatementKind {
        match self {
            StmtInner::Assignment { .. } => StatementKind::Assignment,
            StmtInner::WeakAssignment { .. } => StatementKind::WeakAssignment,
            StmtInner::Label { .. } => StatementKind::Label,
            StmtInner::Store { .. } => StatementKind::Store,
            StmtInner::Jump { .. } => StatementKind::Jump,
            StmtInner::ConditionalJump { .. } => StatementKind::ConditionalJump,
            StmtInner::SideEffectStatement { .. } => StatementKind::SideEffectStatement,
            StmtInner::Return { .. } => StatementKind::Return,
            StmtInner::CAS { .. } => StatementKind::CAS,
            StmtInner::DirtyStatement { .. } => StatementKind::DirtyStatement,
            StmtInner::NoOp => StatementKind::NoOp,
            StmtInner::IncompleteSwitchCaseHeadStatement { .. } => {
                StatementKind::IncompleteSwitchCaseHeadStatement
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AilStatement -- pure Rust, not exposed
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AilStatement {
    pub header: StmtHeader,
    pub inner: StmtInner,
}

/// Structural hash. Cached on [`StmtHeader::cached_hash`] via
/// [`AilStatement::cached_hash_or_compute`], which is what callers
/// should normally use.
impl Hash for AilStatement {
    fn hash<H: Hasher>(&self, h: &mut H) {
        // Kind first so no two variants can alias, then idx -- folded in
        // uniformly here, once, to stay consistent with the idx-aware
        // ``__eq__`` (a new variant cannot forget it). Operand
        // expressions contribute their memoized hash via
        // ``cached_hash_or_compute``; they are never re-walked.
        self.kind().hash(h);
        self.header.idx.hash(h);
        match &self.inner {
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                dst.cached_hash_or_compute().hash(h);
                src.cached_hash_or_compute().hash(h);
            }
            StmtInner::Label { name } => {
                name.hash(h);
            }
            StmtInner::Store {
                addr,
                data,
                size,
                endness,
                guard,
            } => {
                addr.cached_hash_or_compute().hash(h);
                data.cached_hash_or_compute().hash(h);
                size.hash(h);
                endness.hash(h);
                guard.as_ref().map(|g| g.cached_hash_or_compute()).hash(h);
            }
            StmtInner::Jump { target, target_idx } => {
                target.hash(h);
                target_idx.hash(h);
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                true_target_idx,
                false_target_idx,
            } => {
                condition.cached_hash_or_compute().hash(h);
                true_target.hash(h);
                false_target.hash(h);
                true_target_idx.hash(h);
                false_target_idx.hash(h);
            }
            StmtInner::SideEffectStatement { expr, .. } => {
                expr.cached_hash_or_compute().hash(h);
            }
            StmtInner::Return { ret_exprs } => {
                ret_exprs.len().hash(h);
                for e in ret_exprs {
                    e.cached_hash_or_compute().hash(h);
                }
            }
            StmtInner::CAS {
                addr,
                data_lo,
                expd_lo,
                old_lo,
                endness,
                ..
            } => {
                addr.cached_hash_or_compute().hash(h);
                data_lo.cached_hash_or_compute().hash(h);
                expd_lo.cached_hash_or_compute().hash(h);
                old_lo.cached_hash_or_compute().hash(h);
                endness.hash(h);
            }
            StmtInner::DirtyStatement { dirty } => {
                dirty.cached_hash_or_compute().hash(h);
            }
            StmtInner::NoOp => {}
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => switch_variable.cached_hash_or_compute().hash(h),
        }
    }
}

impl AilStatement {
    pub fn kind(&self) -> StatementKind {
        self.inner.kind()
    }

    pub fn cached_hash_or_compute(&self) -> i64 {
        if let Some(&h) = self.header.cached_hash.get() {
            return h;
        }
        let h = hash_of(self);
        let _ = self.header.cached_hash.set(h);
        h
    }

    /// Recursive deep-copy with fresh idx from
    /// ``manager.next_atom()``. Mirrors the expression-side helper;
    /// MultiStatementExpression's stmts are walked through this when
    /// the parent Expression's ``deep_copy_ail`` recurses.
    pub fn deep_copy_ail_stmt(&self, manager: &Bound<'_, PyAny>) -> PyResult<AilStatement> {
        let new_idx: i64 = manager.call_method0("next_atom")?.extract()?;
        let vmap = manager.getattr("variable_map")?;
        if !vmap.is_none() {
            vmap.call_method1("transfer", (self.header.idx, new_idx))?;
        }
        let new_header = StmtHeader::new(new_idx, self.header.tags.clone());
        let recurse = |child: &AilExpression| -> PyResult<Arc<AilExpression>> {
            Ok(Arc::new(child.deep_copy_ail(manager)?))
        };
        let recurse_opt = |o: &Option<Arc<AilExpression>>| -> PyResult<Option<Arc<AilExpression>>> {
            match o {
                None => Ok(None),
                Some(c) => Ok(Some(Arc::new(c.deep_copy_ail(manager)?))),
            }
        };
        let recurse_vec = |v: &Vec<AilExpression>| -> PyResult<Vec<AilExpression>> {
            v.iter().map(|x| x.deep_copy_ail(manager)).collect()
        };
        // Deep copy a CFGTarget: recursively deep-copy the inner
        // expression for ``Expr``, clone the string for ``Symbol``.
        let dc_target = |t: &CFGTarget| -> PyResult<CFGTarget> {
            match t {
                CFGTarget::Expr(e) => Ok(CFGTarget::Expr(Arc::new(e.deep_copy_ail(manager)?))),
                CFGTarget::Symbol(s) => Ok(CFGTarget::Symbol(s.clone())),
            }
        };
        let inner = match &self.inner {
            StmtInner::Assignment { dst, src } => StmtInner::Assignment {
                dst: recurse(dst)?,
                src: recurse(src)?,
            },
            StmtInner::WeakAssignment { dst, src } => StmtInner::WeakAssignment {
                dst: recurse(dst)?,
                src: recurse(src)?,
            },
            StmtInner::Label { name } => StmtInner::Label { name: name.clone() },
            StmtInner::Store {
                addr,
                data,
                size,
                endness,
                guard,
            } => StmtInner::Store {
                addr: recurse(addr)?,
                data: recurse(data)?,
                size: *size,
                endness: endness.clone(),
                guard: recurse_opt(guard)?,
            },
            StmtInner::Jump { target, target_idx } => StmtInner::Jump {
                target: dc_target(target)?,
                target_idx: *target_idx,
            },
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                true_target_idx,
                false_target_idx,
            } => StmtInner::ConditionalJump {
                condition: recurse(condition)?,
                true_target: match true_target {
                    Some(t) => Some(dc_target(t)?),
                    None => None,
                },
                false_target: match false_target {
                    Some(t) => Some(dc_target(t)?),
                    None => None,
                },
                true_target_idx: *true_target_idx,
                false_target_idx: *false_target_idx,
            },
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => StmtInner::SideEffectStatement {
                expr: recurse(expr)?,
                ret_expr: recurse_opt(ret_expr)?,
                fp_ret_expr: recurse_opt(fp_ret_expr)?,
            },
            StmtInner::Return { ret_exprs } => StmtInner::Return {
                ret_exprs: recurse_vec(ret_exprs)?,
            },
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                endness,
            } => StmtInner::CAS {
                addr: recurse(addr)?,
                data_lo: recurse(data_lo)?,
                data_hi: recurse_opt(data_hi)?,
                expd_lo: recurse(expd_lo)?,
                expd_hi: recurse_opt(expd_hi)?,
                old_lo: recurse(old_lo)?,
                old_hi: recurse_opt(old_hi)?,
                endness: endness.clone(),
            },
            StmtInner::DirtyStatement { dirty } => StmtInner::DirtyStatement {
                dirty: recurse(dirty)?,
            },
            StmtInner::NoOp => StmtInner::NoOp,
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable,
                cases,
            } => StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable: recurse(switch_variable)?,
                cases: cases.clone(),
            },
        };
        Ok(AilStatement {
            header: new_header,
            inner,
        })
    }

    /// Recursive ``replace`` -- mirrors expression-side semantics.
    /// Walks operand subtrees and substitutes any expression node that
    /// ``__eq__``-matches ``old_expr``. Polymorphic Python-typed slots
    /// (e.g. Jump.target) are NOT walked into; replacement is for AIL
    /// expression substitution only.
    pub fn replace_ail_stmt(
        &self,
        old_expr: &AilExpression,
        new_expr: &AilExpression,
    ) -> (bool, AilStatement) {
        let walk = |child: &AilExpression| -> (bool, Arc<AilExpression>) {
            let (c, r) = child.replace_ail(old_expr, new_expr);
            (c, Arc::new(r))
        };
        let walk_opt = |o: &Option<Arc<AilExpression>>| -> (bool, Option<Arc<AilExpression>>) {
            match o {
                None => (false, None),
                Some(c) => {
                    let (changed, r) = c.replace_ail(old_expr, new_expr);
                    (changed, Some(Arc::new(r)))
                }
            }
        };
        let walk_vec = |v: &Vec<AilExpression>| -> (bool, Vec<AilExpression>) {
            let mut changed = false;
            let mut out = Vec::with_capacity(v.len());
            for x in v {
                let (c, r) = x.replace_ail(old_expr, new_expr);
                changed |= c;
                out.push(r);
            }
            (changed, out)
        };
        match &self.inner {
            StmtInner::Assignment { dst, src } => {
                let (cd, rd) = walk(dst);
                let (cs, rs) = walk(src);
                if !cd && !cs {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::Assignment { dst: rd, src: rs },
                    },
                )
            }
            StmtInner::WeakAssignment { dst, src } => {
                let (cd, rd) = walk(dst);
                let (cs, rs) = walk(src);
                if !cd && !cs {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::WeakAssignment { dst: rd, src: rs },
                    },
                )
            }
            StmtInner::Store {
                addr,
                data,
                size,
                endness,
                guard,
            } => {
                let (ca, ra) = walk(addr);
                let (cd, rd) = walk(data);
                let (cg, rg) = walk_opt(guard);
                if !ca && !cd && !cg {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::Store {
                            addr: ra,
                            data: rd,
                            size: *size,
                            endness: endness.clone(),
                            guard: rg,
                        },
                    },
                )
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                true_target_idx,
                false_target_idx,
            } => {
                let (cc, rc) = walk(condition);
                let walk_target = |slot: &Option<CFGTarget>| -> (bool, Option<CFGTarget>) {
                    match slot {
                        None => (false, None),
                        Some(t) => {
                            let (c, r) = t.replace_ail(old_expr, new_expr);
                            (c, Some(r))
                        }
                    }
                };
                let (ct_ch, ct_new) = walk_target(true_target);
                let (cf_ch, cf_new) = walk_target(false_target);
                if !cc && !ct_ch && !cf_ch {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::ConditionalJump {
                            condition: rc,
                            true_target: ct_new,
                            false_target: cf_new,
                            true_target_idx: *true_target_idx,
                            false_target_idx: *false_target_idx,
                        },
                    },
                )
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                let (ce, re) = walk(expr);
                let (cr, rr) = walk_opt(ret_expr);
                let (cf, rf) = walk_opt(fp_ret_expr);
                if !ce && !cr && !cf {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::SideEffectStatement {
                            expr: re,
                            ret_expr: rr,
                            fp_ret_expr: rf,
                        },
                    },
                )
            }
            StmtInner::Return { ret_exprs } => {
                let (c, r) = walk_vec(ret_exprs);
                if !c {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::Return { ret_exprs: r },
                    },
                )
            }
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                endness,
            } => {
                let (ca, ra) = walk(addr);
                let (cdl, rdl) = walk(data_lo);
                let (cdh, rdh) = walk_opt(data_hi);
                let (cel, rel) = walk(expd_lo);
                let (ceh, reh) = walk_opt(expd_hi);
                let (col, rol) = walk(old_lo);
                let (coh, roh) = walk_opt(old_hi);
                if !ca && !cdl && !cdh && !cel && !ceh && !col && !coh {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::CAS {
                            addr: ra,
                            data_lo: rdl,
                            data_hi: rdh,
                            expd_lo: rel,
                            expd_hi: reh,
                            old_lo: rol,
                            old_hi: roh,
                            endness: endness.clone(),
                        },
                    },
                )
            }
            StmtInner::DirtyStatement { dirty } => {
                let (c, r) = walk(dirty);
                if !c {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::DirtyStatement { dirty: r },
                    },
                )
            }
            // Jump and ConditionalJump store target slots as
            // ``Py<PyAny>`` because callers occasionally place non-AIL
            // values there (plain ``int`` or ``str`` for unresolved
            // indirect targets), but the common case is an AIL
            // ``Expression`` and a propagator that wants to fold a vvar
            // into the target -- e.g. lowering ``Goto vvar_X`` into
            // ``Goto(Conv(Load(...)))`` so the structurer can recognize
            // a jumptable -- has to be able to walk into it. Recurse if
            // the slot wraps an ``Expression``.
            StmtInner::Jump { target, target_idx } => {
                let (changed, new_target) = target.replace_ail(old_expr, new_expr);
                if !changed {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::Jump {
                            target: new_target,
                            target_idx: *target_idx,
                        },
                    },
                )
            }
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable,
                cases,
            } => {
                let (c, r) = walk(switch_variable);
                if !c {
                    return (false, self.clone());
                }
                (
                    true,
                    AilStatement {
                        header: self.header.clone(),
                        inner: StmtInner::IncompleteSwitchCaseHeadStatement {
                            switch_variable: r,
                            cases: cases.clone(),
                        },
                    },
                )
            }
            // Label and NoOp have no expression subtrees to walk.
            _ => (false, self.clone()),
        }
    }

    /// The single comparison walk backing ``__eq__`` / ``likes`` /
    /// ``matches`` on statements -- the statement-level counterpart of
    /// [`AilExpression::cmp_ail`]. See [`CmpMode`] for the mode hierarchy.
    ///
    /// No arm here branches on `MODE`: statements carry no SSA
    /// identifying info of their own, so the three relations differ only
    /// in how their sub-expressions are compared, and `MODE` simply
    /// passes through to [`AilExpression::cmp_ail`].
    pub fn cmp_ail<const MODE: u8>(&self, other: &AilStatement) -> bool {
        let mode = CmpMode::from_u8(MODE);
        if self.kind() != other.kind() {
            return false;
        }
        // Same uniform idx guard as the expression side -- see
        // ``AilExpression::cmp_ail``.
        if mode == CmpMode::Eq && self.header.idx != other.header.idx {
            return false;
        }
        match (&self.inner, &other.inner) {
            (
                StmtInner::Assignment { dst: a_d, src: a_s },
                StmtInner::Assignment { dst: b_d, src: b_s },
            )
            | (
                StmtInner::WeakAssignment { dst: a_d, src: a_s },
                StmtInner::WeakAssignment { dst: b_d, src: b_s },
            ) => a_d.cmp_ail::<MODE>(b_d) && a_s.cmp_ail::<MODE>(b_s),
            (StmtInner::Label { name: a }, StmtInner::Label { name: b }) => a == b,
            (
                StmtInner::Store {
                    addr: a_a,
                    data: a_d,
                    size: a_s,
                    endness: a_e,
                    guard: a_g,
                },
                StmtInner::Store {
                    addr: b_a,
                    data: b_d,
                    size: b_s,
                    endness: b_e,
                    guard: b_g,
                },
            ) => {
                a_s == b_s
                    && a_e == b_e
                    && a_a.cmp_ail::<MODE>(b_a)
                    && a_d.cmp_ail::<MODE>(b_d)
                    && match (a_g, b_g) {
                        (None, None) => true,
                        (Some(x), Some(y)) => x.cmp_ail::<MODE>(y),
                        _ => false,
                    }
            }
            (
                StmtInner::Jump {
                    target: a_t,
                    target_idx: a_ti,
                },
                StmtInner::Jump {
                    target: b_t,
                    target_idx: b_ti,
                },
            ) => a_ti == b_ti && a_t.cmp_ail::<MODE>(b_t),
            (
                StmtInner::ConditionalJump {
                    condition: a_c,
                    true_target: a_t,
                    false_target: a_f,
                    true_target_idx: a_ti,
                    false_target_idx: a_fi,
                },
                StmtInner::ConditionalJump {
                    condition: b_c,
                    true_target: b_t,
                    false_target: b_f,
                    true_target_idx: b_ti,
                    false_target_idx: b_fi,
                },
            ) => {
                if a_ti != b_ti || a_fi != b_fi {
                    return false;
                }
                if !a_c.cmp_ail::<MODE>(b_c) {
                    return false;
                }
                let opt_cmp = |a: &Option<CFGTarget>, b: &Option<CFGTarget>| match (a, b) {
                    (None, None) => true,
                    (Some(x), Some(y)) => x.cmp_ail::<MODE>(y),
                    _ => false,
                };
                opt_cmp(a_t, b_t) && opt_cmp(a_f, b_f)
            }
            (
                StmtInner::SideEffectStatement {
                    expr: a_e,
                    ret_expr: a_r,
                    fp_ret_expr: a_f,
                },
                StmtInner::SideEffectStatement {
                    expr: b_e,
                    ret_expr: b_r,
                    fp_ret_expr: b_f,
                },
            ) => {
                let opt_cmp =
                    |a: &Option<Arc<AilExpression>>, b: &Option<Arc<AilExpression>>| match (a, b) {
                        (None, None) => true,
                        (Some(x), Some(y)) => x.cmp_ail::<MODE>(y),
                        _ => false,
                    };
                a_e.cmp_ail::<MODE>(b_e) && opt_cmp(a_r, b_r) && opt_cmp(a_f, b_f)
            }
            (StmtInner::Return { ret_exprs: a }, StmtInner::Return { ret_exprs: b }) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.cmp_ail::<MODE>(y))
            }
            (
                StmtInner::CAS {
                    addr: a_a,
                    data_lo: a_dl,
                    data_hi: a_dh,
                    expd_lo: a_el,
                    expd_hi: a_eh,
                    old_lo: a_ol,
                    old_hi: a_oh,
                    endness: a_e,
                },
                StmtInner::CAS {
                    addr: b_a,
                    data_lo: b_dl,
                    data_hi: b_dh,
                    expd_lo: b_el,
                    expd_hi: b_eh,
                    old_lo: b_ol,
                    old_hi: b_oh,
                    endness: b_e,
                },
            ) => {
                let opt_cmp =
                    |a: &Option<Arc<AilExpression>>, b: &Option<Arc<AilExpression>>| match (a, b) {
                        (None, None) => true,
                        (Some(x), Some(y)) => x.cmp_ail::<MODE>(y),
                        _ => false,
                    };
                a_e == b_e
                    && a_a.cmp_ail::<MODE>(b_a)
                    && a_dl.cmp_ail::<MODE>(b_dl)
                    && opt_cmp(a_dh, b_dh)
                    && a_el.cmp_ail::<MODE>(b_el)
                    && opt_cmp(a_eh, b_eh)
                    && a_ol.cmp_ail::<MODE>(b_ol)
                    && opt_cmp(a_oh, b_oh)
            }
            (StmtInner::DirtyStatement { dirty: a }, StmtInner::DirtyStatement { dirty: b }) => {
                a.cmp_ail::<MODE>(b)
            }
            (
                StmtInner::IncompleteSwitchCaseHeadStatement {
                    switch_variable: a_v,
                    cases: a_c,
                },
                StmtInner::IncompleteSwitchCaseHeadStatement {
                    switch_variable: b_v,
                    cases: b_c,
                },
            ) => {
                let key = |c: &'_ SwitchCase| (c.1.clone(), c.2, c.3, c.4);
                a_v.cmp_ail::<MODE>(b_v) && a_c.iter().map(key).eq(b_c.iter().map(key))
            }
            _ => false,
        }
    }

    /// Structural-with-identity equality on statements. ``likes`` is the
    /// statement-level analogue of ``AilExpression::likes``: two statements
    /// like each other when they are the same variant, every sub-expression
    /// like-matches, and every plain-Python slot (Jump targets,
    /// SimCC/SimType payloads, etc.) compares equal via Python ``==``.
    /// Sub-expressions are compared via ``AilExpression::likes``, so SSA
    /// ``varid`` differences propagate up and cause two structurally
    /// identical statements to not ``likes`` each other.
    ///
    /// Backs Python ``Statement.__eq__`` (after an idx-first short-circuit)
    /// and is used by rewriting passes that replace one statement with an
    /// SSA-equivalent one. For the structural-only variant that dedup /
    /// similarity passes want, see ``matches`` below.
    pub fn likes(&self, other: &AilStatement) -> bool {
        self.cmp_ail::<{ CmpMode::Likes.as_u8() }>(other)
    }

    /// Structural-only equality on statements. The statement-level
    /// counterpart of ``AilExpression::matches``: sub-expressions are
    /// compared via ``AilExpression::matches`` rather than ``likes``,
    /// so SSA ``varid`` differences are intentionally not observed.
    ///
    /// In master's Python AIL every statement class declares an explicit
    /// ``matches`` that mirrors ``likes`` but recurses through ``matches``
    /// on sub-expressions; we preserve that contract here. Plain
    /// Python-object slots (Jump targets, CC/SimType payloads, label
    /// names, dirty-statement payloads) keep their Python ``==`` (or
    /// structural ``.matches()`` for slots that wrap Expression).
    ///
    /// The deduplication / similarity passes
    /// (``block_similarity.is_similar``, ``DuplicationReverter``) call
    /// this to recognize that the same source-level statement compiled
    /// into two SSA branches should be treated as duplicates even
    /// though SSA renumbering gave their dst/src vvars different
    /// ``varid``s. Without this relaxation those passes never find
    /// merge candidates.
    pub fn matches(&self, other: &AilStatement) -> bool {
        self.cmp_ail::<{ CmpMode::Matches.as_u8() }>(other)
    }

    /// ``__eq__`` semantics: ``likes`` plus ``idx`` equality at every
    /// node of the statement and of its operand subtrees. Backs Python
    /// ``Statement.__eq__``. See [`AilExpression::eq_ail`] for why the
    /// idx-awareness has to be recursive rather than root-only.
    pub fn eq_ail(&self, other: &AilStatement) -> bool {
        self.cmp_ail::<{ CmpMode::Eq.as_u8() }>(other)
    }
}

// ---------------------------------------------------------------------------
// Statement pyclass -- the only Python-facing class
// ---------------------------------------------------------------------------

impl AilStatement {
    /// Whether this is an ``Assignment`` of a ``Phi`` to a ``VirtualVariable``.
    pub fn is_phi_assignment(&self) -> bool {
        match &self.inner {
            StmtInner::Assignment { dst, src } => {
                matches!(
                    dst.inner,
                    crate::ailment::ail_expr::ExprInner::VirtualVariable { .. }
                ) && matches!(src.inner, crate::ailment::ail_expr::ExprInner::Phi { .. })
            }
            _ => false,
        }
    }
}

#[pyclass(name = "Statement", module = "angr.rustylib.ailment")]
#[derive(Debug)]
pub struct Statement {
    pub stmt: AilStatement,
    /// Cached ``Py<int>``. See ``Expression::pykind``.
    pykind: Py<pyo3::types::PyAny>,
}

impl Clone for Statement {
    fn clone(&self) -> Self {
        Python::attach(|py| Self {
            stmt: self.stmt.clone(),
            pykind: self.pykind.clone_ref(py),
        })
    }
}

/// See ``ail_expr::EXPR_PYKINDS`` for rationale.
static STMT_PYKINDS: pyo3::sync::PyOnceLock<[Py<pyo3::types::PyAny>; 12]> =
    pyo3::sync::PyOnceLock::new();

fn stmt_pykind_for(py: Python<'_>, kind: StatementKind) -> Py<pyo3::types::PyAny> {
    use pyo3::IntoPyObjectExt;
    let arr = STMT_PYKINDS.get_or_init(py, || {
        std::array::from_fn(|i| {
            (i as u8)
                .into_py_any(py)
                .expect("u8 -> Py<int> cannot fail")
        })
    });
    arr[kind as usize].clone_ref(py)
}

impl Statement {
    pub fn wrap(stmt: AilStatement) -> Self {
        let pykind = Python::attach(|py| stmt_pykind_for(py, stmt.kind()));
        Self { stmt, pykind }
    }
}

/// Field updates behind ``Statement.copy_with``. Not exposed to Python: statements are immutable there.
impl Statement {
    fn set_tags(&mut self, value: Tags) -> PyResult<()> {
        self.stmt.header.tags = value;
        self.stmt.header.cached_hash.take();
        Ok(())
    }

    fn set_target(&mut self, value: CFGTarget) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::Jump { target, .. } => {
                self.stmt.header.cached_hash.take();
                *target = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err("no 'target' on this Statement")),
        }
    }

    fn set_target_idx(&mut self, value: i64) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::Jump { target_idx, .. } => {
                self.stmt.header.cached_hash.take();
                *target_idx = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'target_idx' on this Statement",
            )),
        }
    }

    fn set_condition(&mut self, value: AilExpression) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::ConditionalJump { condition, .. } => {
                self.stmt.header.cached_hash.take();
                *condition = Arc::new(value);
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'condition' on this Statement",
            )),
        }
    }

    fn set_true_target(&mut self, value: Option<CFGTarget>) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::ConditionalJump { true_target, .. } => {
                self.stmt.header.cached_hash.take();
                *true_target = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'true_target' on this Statement",
            )),
        }
    }

    fn set_false_target(&mut self, value: Option<CFGTarget>) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::ConditionalJump { false_target, .. } => {
                self.stmt.header.cached_hash.take();
                *false_target = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'false_target' on this Statement",
            )),
        }
    }

    fn set_true_target_idx(&mut self, value: i64) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::ConditionalJump {
                true_target_idx, ..
            } => {
                self.stmt.header.cached_hash.take();
                *true_target_idx = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'true_target_idx' on this Statement",
            )),
        }
    }

    fn set_false_target_idx(&mut self, value: i64) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::ConditionalJump {
                false_target_idx, ..
            } => {
                self.stmt.header.cached_hash.take();
                *false_target_idx = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'false_target_idx' on this Statement",
            )),
        }
    }

    fn set_expr(&mut self, value: AilExpression) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::SideEffectStatement { expr, .. } => {
                self.stmt.header.cached_hash.take();
                *expr = Arc::new(value);
                Ok(())
            }
            _ => Err(PyAttributeError::new_err("no 'expr' on this Statement")),
        }
    }

    fn set_ret_exprs(&mut self, value: Vec<AilExpression>) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::Return { ret_exprs } => {
                self.stmt.header.cached_hash.take();
                *ret_exprs = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'ret_exprs' on this Statement",
            )),
        }
    }

    fn set_ret_expr(&mut self, value: Option<AilExpression>) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::SideEffectStatement { ret_expr, .. } => {
                self.stmt.header.cached_hash.take();
                *ret_expr = value.map(Arc::new);
                Ok(())
            }
            _ => Err(PyAttributeError::new_err("no 'ret_expr' on this Statement")),
        }
    }

    fn set_fp_ret_expr(&mut self, value: Option<AilExpression>) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::SideEffectStatement { fp_ret_expr, .. } => {
                self.stmt.header.cached_hash.take();
                *fp_ret_expr = value.map(Arc::new);
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'fp_ret_expr' on this Statement",
            )),
        }
    }

    fn set_dst(&mut self, value: AilExpression) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::Assignment { dst, .. } | StmtInner::WeakAssignment { dst, .. } => {
                self.stmt.header.cached_hash.take();
                *dst = Arc::new(value);
                Ok(())
            }
            _ => Err(PyAttributeError::new_err("no 'dst' on this Statement")),
        }
    }

    fn set_src(&mut self, value: AilExpression) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::Assignment { src, .. } | StmtInner::WeakAssignment { src, .. } => {
                self.stmt.header.cached_hash.take();
                *src = Arc::new(value);
                Ok(())
            }
            _ => Err(PyAttributeError::new_err("no 'src' on this Statement")),
        }
    }

    /// The ``copy_with`` fields that never had a setter.
    fn set_other_field(&mut self, field: &str, value: &Bound<'_, PyAny>) -> PyResult<()> {
        let expr = || value.extract::<AilExpression>().map(Arc::new);
        let opt_expr = || PyResult::Ok(value.extract::<Option<AilExpression>>()?.map(Arc::new));
        match (&mut self.stmt.inner, field) {
            (_, "idx") => self.stmt.header.idx = value.extract()?,
            (StmtInner::Label { name }, "name") => *name = value.extract()?,
            (StmtInner::Store { addr, .. } | StmtInner::CAS { addr, .. }, "addr") => {
                *addr = expr()?;
            }
            (StmtInner::Store { data, .. }, "data") => *data = expr()?,
            (StmtInner::Store { size, .. }, "size") => *size = value.extract()?,
            (StmtInner::Store { endness, .. } | StmtInner::CAS { endness, .. }, "endness") => {
                *endness = value.extract()?;
            }
            (StmtInner::Store { guard, .. }, "guard") => *guard = opt_expr()?,
            (StmtInner::CAS { data_lo, .. }, "data_lo") => *data_lo = expr()?,
            (StmtInner::CAS { data_hi, .. }, "data_hi") => *data_hi = opt_expr()?,
            (StmtInner::CAS { expd_lo, .. }, "expd_lo") => *expd_lo = expr()?,
            (StmtInner::CAS { expd_hi, .. }, "expd_hi") => *expd_hi = opt_expr()?,
            (StmtInner::CAS { old_lo, .. }, "old_lo") => *old_lo = expr()?,
            (StmtInner::CAS { old_hi, .. }, "old_hi") => *old_hi = opt_expr()?,
            (StmtInner::DirtyStatement { dirty }, "dirty") => *dirty = expr()?,
            (
                StmtInner::IncompleteSwitchCaseHeadStatement {
                    switch_variable, ..
                },
                "switch_variable",
            ) => *switch_variable = expr()?,
            _ => {
                return Err(PyTypeError::new_err(format!(
                    "copy_with() got an unexpected field '{field}' for this Statement"
                )));
            }
        }
        self.stmt.header.cached_hash.take();
        Ok(())
    }

    fn set_case_addrs(&mut self, value: Vec<SwitchCase>) -> PyResult<()> {
        match &mut self.stmt.inner {
            StmtInner::IncompleteSwitchCaseHeadStatement { cases, .. } => {
                *cases = value;
                Ok(())
            }
            _ => Err(PyAttributeError::new_err(
                "no 'case_addrs' on this Statement",
            )),
        }
    }
}

#[pymethods]
impl Statement {
    // --- Per-variant constructor factories ----------------------------

    #[staticmethod]
    #[pyo3(signature = (idx, dst, src, **kwargs))]
    fn _new_assignment(
        idx: i64,
        dst: AilExpression,
        src: AilExpression,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::Assignment {
                dst: Arc::new(dst),
                src: Arc::new(src),
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, dst, src, **kwargs))]
    fn _new_weak_assignment(
        idx: i64,
        dst: AilExpression,
        src: AilExpression,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::WeakAssignment {
                dst: Arc::new(dst),
                src: Arc::new(src),
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, name, **kwargs))]
    fn _new_label(idx: i64, name: String, kwargs: Option<Tags>) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::Label { name },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, addr, data, size, endness, guard=None, **kwargs))]
    fn _new_store(
        idx: i64,
        addr: AilExpression,
        data: AilExpression,
        size: i32,
        endness: String,
        guard: Option<AilExpression>,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::Store {
                addr: Arc::new(addr),
                data: Arc::new(data),
                size,
                endness,
                guard: guard.map(Arc::new),
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, target, target_idx=0, **kwargs))]
    fn _new_jump(
        idx: i64,
        target: CFGTarget,
        target_idx: i64,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::Jump { target, target_idx },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (
        idx, condition, true_target, false_target, *,
        true_target_idx=0, false_target_idx=0, **kwargs
    ))]
    fn _new_conditional_jump(
        idx: i64,
        condition: AilExpression,
        true_target: Option<CFGTarget>,
        false_target: Option<CFGTarget>,
        true_target_idx: i64,
        false_target_idx: i64,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::ConditionalJump {
                condition: Arc::new(condition),
                true_target,
                false_target,
                true_target_idx,
                false_target_idx,
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, expr, ret_expr=None, fp_ret_expr=None, **kwargs))]
    fn _new_side_effect_statement(
        idx: i64,
        expr: AilExpression,
        ret_expr: Option<AilExpression>,
        fp_ret_expr: Option<AilExpression>,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::SideEffectStatement {
                expr: Arc::new(expr),
                ret_expr: ret_expr.map(Arc::new),
                fp_ret_expr: fp_ret_expr.map(Arc::new),
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, ret_exprs, **kwargs))]
    fn _new_return(
        idx: i64,
        ret_exprs: Option<Vec<AilExpression>>,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::Return {
                ret_exprs: ret_exprs.unwrap_or_default(),
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (
        idx, addr, data_lo, data_hi, expd_lo, expd_hi, old_lo, old_hi, endness, **kwargs
    ))]
    #[expect(clippy::too_many_arguments)]
    fn _new_cas(
        idx: i64,
        addr: AilExpression,
        data_lo: AilExpression,
        data_hi: Option<AilExpression>,
        expd_lo: AilExpression,
        expd_hi: Option<AilExpression>,
        old_lo: AilExpression,
        old_hi: Option<AilExpression>,
        endness: String,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::CAS {
                addr: Arc::new(addr),
                data_lo: Arc::new(data_lo),
                data_hi: data_hi.map(Arc::new),
                expd_lo: Arc::new(expd_lo),
                expd_hi: expd_hi.map(Arc::new),
                old_lo: Arc::new(old_lo),
                old_hi: old_hi.map(Arc::new),
                endness,
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, dirty, **kwargs))]
    fn _new_dirty_statement(
        idx: i64,
        dirty: AilExpression,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::DirtyStatement {
                dirty: Arc::new(dirty),
            },
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, **kwargs))]
    fn _new_no_op(idx: i64, kwargs: Option<Tags>) -> PyResult<Self> {
        let tags = kwargs.unwrap_or_default();
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, tags),
            inner: StmtInner::NoOp,
        }))
    }

    #[staticmethod]
    #[pyo3(signature = (idx, switch_variable, case_addrs, **kwargs))]
    fn _new_incomplete_switch_case_head_statement(
        idx: i64,
        switch_variable: AilExpression,
        case_addrs: Vec<SwitchCase>,
        kwargs: Option<Tags>,
    ) -> PyResult<Self> {
        Ok(Self::wrap(AilStatement {
            header: StmtHeader::new(idx, kwargs.unwrap_or_default()),
            inner: StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable: Arc::new(switch_variable),
                cases: case_addrs,
            },
        }))
    }

    // --- Universal header accessors -----------------------------------

    #[getter]
    fn idx(&self) -> i64 {
        self.stmt.header.idx
    }
    #[getter]
    fn tags(&self) -> TagsView {
        let inner = self.stmt.header.tags.clone();
        TagsView::read_only(inner)
    }
    /// Variant discriminator. Python-side metaclass uses this for
    /// ``isinstance(x, Assignment)`` dispatch.
    #[getter]
    fn kind(&self) -> StatementKind {
        self.stmt.kind()
    }

    /// String name of the variant, for repr/debug.
    #[getter]
    fn kind_name(&self) -> &'static str {
        self.stmt.kind().as_str()
    }

    /// Cached ``Py<int>`` form of the kind tag. Pre-materialized at
    /// construction; access is a single ``clone_ref``.
    #[getter]
    fn pykind(&self, py: Python<'_>) -> Py<pyo3::types::PyAny> {
        self.pykind.clone_ref(py)
    }

    fn clear_hash(&mut self) {
        self.stmt.header.cached_hash.take();
    }

    /// True once a peephole-optimization pass has run this statement to fixpoint, letting later
    /// passes skip it. Runtime-only: never serialized, ignored by ``__eq__``/``__hash__``/
    /// ``likes()``, and reset when the statement is cloned.
    #[getter]
    fn peephole_optimized(&self) -> bool {
        self.stmt
            .header
            .peephole_optimized
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    #[setter]
    fn set_peephole_optimized(&self, value: bool) {
        self.stmt
            .header
            .peephole_optimized
            .store(value, std::sync::atomic::Ordering::Relaxed);
    }

    // --- Per-variant accessors ----------------------------------------

    /// True iff this is an SSA phi assignment: an ``Assignment`` whose
    /// ``dst`` is a ``VirtualVariable`` and whose ``src`` is a ``Phi``.
    ///
    /// Cheap projection for the hot ``is_phi_assignment`` helpers in
    /// ``angr.utils.ail`` / ``angr.utils.ssa``: answers the question in
    /// one FFI call without materializing ``dst`` / ``src`` wrappers
    /// (each of which deep-clones its whole subtree).
    #[getter]
    fn is_phi_assignment(&self) -> bool {
        self.stmt.is_phi_assignment()
    }

    /// Assignment.dst / WeakAssignment.dst (operand subtree)
    #[getter]
    fn dst(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::Assignment { dst, .. } | StmtInner::WeakAssignment { dst, .. } => Ok(&**dst),
            _ => Err(PyAttributeError::new_err("no 'dst' on this Statement")),
        }
    }

    /// Store.addr / CAS.addr
    #[getter]
    fn addr(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::Store { addr, .. } | StmtInner::CAS { addr, .. } => Ok(&**addr),
            _ => Err(PyAttributeError::new_err("no 'addr' on this Statement")),
        }
    }

    /// Store.data
    #[getter]
    fn data(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::Store { data, .. } => Ok(&**data),
            _ => Err(PyAttributeError::new_err("no 'data' on this Statement")),
        }
    }

    /// Store.size
    #[getter]
    fn size(&self) -> PyResult<i32> {
        match &self.stmt.inner {
            StmtInner::Store { size, .. } => Ok(*size),
            _ => Err(PyAttributeError::new_err("no 'size' on this Statement")),
        }
    }

    /// Store.endness / CAS.endness
    #[getter]
    fn endness(&self) -> PyResult<String> {
        match &self.stmt.inner {
            StmtInner::Store { endness, .. } | StmtInner::CAS { endness, .. } => {
                Ok(endness.clone())
            }
            _ => Err(PyAttributeError::new_err("no 'endness' on this Statement")),
        }
    }

    /// Store.guard
    #[getter]
    fn guard(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::Store { guard, .. } => Ok(guard.as_deref()),
            _ => Err(PyAttributeError::new_err("no 'guard' on this Statement")),
        }
    }

    /// Jump.target / ConditionalJump callers reach for true_target/false_target
    /// (distinct getters below)
    #[getter]
    fn target(&self) -> PyResult<&CFGTarget> {
        match &self.stmt.inner {
            StmtInner::Jump { target, .. } => Ok(target),
            _ => Err(PyAttributeError::new_err("no 'target' on this Statement")),
        }
    }

    /// Jump.target_idx
    #[getter]
    fn target_idx(&self) -> PyResult<i64> {
        match &self.stmt.inner {
            StmtInner::Jump { target_idx, .. } => Ok(*target_idx),
            _ => Err(PyAttributeError::new_err(
                "no 'target_idx' on this Statement",
            )),
        }
    }

    /// ConditionalJump.condition
    #[getter]
    fn condition(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::ConditionalJump { condition, .. } => Ok(&**condition),
            _ => Err(PyAttributeError::new_err(
                "no 'condition' on this Statement",
            )),
        }
    }

    /// ConditionalJump.true_target
    #[getter]
    fn true_target(&self) -> PyResult<Option<&CFGTarget>> {
        match &self.stmt.inner {
            StmtInner::ConditionalJump { true_target, .. } => Ok(true_target.as_ref()),
            _ => Err(PyAttributeError::new_err(
                "no 'true_target' on this Statement",
            )),
        }
    }

    /// ConditionalJump.false_target
    #[getter]
    fn false_target(&self) -> PyResult<Option<&CFGTarget>> {
        match &self.stmt.inner {
            StmtInner::ConditionalJump { false_target, .. } => Ok(false_target.as_ref()),
            _ => Err(PyAttributeError::new_err(
                "no 'false_target' on this Statement",
            )),
        }
    }

    /// ConditionalJump.true_target_idx
    #[getter]
    fn true_target_idx(&self) -> PyResult<i64> {
        match &self.stmt.inner {
            StmtInner::ConditionalJump {
                true_target_idx, ..
            } => Ok(*true_target_idx),
            _ => Err(PyAttributeError::new_err(
                "no 'true_target_idx' on this Statement",
            )),
        }
    }

    /// ConditionalJump.false_target_idx
    #[getter]
    fn false_target_idx(&self) -> PyResult<i64> {
        match &self.stmt.inner {
            StmtInner::ConditionalJump {
                false_target_idx, ..
            } => Ok(*false_target_idx),
            _ => Err(PyAttributeError::new_err(
                "no 'false_target_idx' on this Statement",
            )),
        }
    }

    /// SideEffectStatement.expr
    #[getter]
    fn expr(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::SideEffectStatement { expr, .. } => Ok(&**expr),
            _ => Err(PyAttributeError::new_err("no 'expr' on this Statement")),
        }
    }

    /// SideEffectStatement.ret_expr
    #[getter]
    fn ret_expr(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::SideEffectStatement { ret_expr, .. } => Ok(ret_expr.as_deref()),
            _ => Err(PyAttributeError::new_err("no 'ret_expr' on this Statement")),
        }
    }

    /// SideEffectStatement.fp_ret_expr
    #[getter]
    fn fp_ret_expr(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::SideEffectStatement { fp_ret_expr, .. } => Ok(fp_ret_expr.as_deref()),
            _ => Err(PyAttributeError::new_err(
                "no 'fp_ret_expr' on this Statement",
            )),
        }
    }

    /// Return.ret_exprs
    #[getter]
    fn ret_exprs(&self) -> PyResult<&[AilExpression]> {
        match &self.stmt.inner {
            StmtInner::Return { ret_exprs } => Ok(ret_exprs),
            _ => Err(PyAttributeError::new_err(
                "no 'ret_exprs' on this Statement",
            )),
        }
    }

    /// CAS.data_lo / data_hi / expd_lo / expd_hi / old_lo / old_hi
    #[getter]
    fn data_lo(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::CAS { data_lo, .. } => Ok(&**data_lo),
            _ => Err(PyAttributeError::new_err("no 'data_lo' on this Statement")),
        }
    }
    #[getter]
    fn data_hi(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::CAS { data_hi, .. } => Ok(data_hi.as_deref()),
            _ => Err(PyAttributeError::new_err("no 'data_hi' on this Statement")),
        }
    }
    #[getter]
    fn expd_lo(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::CAS { expd_lo, .. } => Ok(&**expd_lo),
            _ => Err(PyAttributeError::new_err("no 'expd_lo' on this Statement")),
        }
    }
    #[getter]
    fn expd_hi(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::CAS { expd_hi, .. } => Ok(expd_hi.as_deref()),
            _ => Err(PyAttributeError::new_err("no 'expd_hi' on this Statement")),
        }
    }
    #[getter]
    fn old_lo(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::CAS { old_lo, .. } => Ok(&**old_lo),
            _ => Err(PyAttributeError::new_err("no 'old_lo' on this Statement")),
        }
    }
    #[getter]
    fn old_hi(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::CAS { old_hi, .. } => Ok(old_hi.as_deref()),
            _ => Err(PyAttributeError::new_err("no 'old_hi' on this Statement")),
        }
    }

    /// DirtyStatement.dirty
    #[getter]
    fn dirty(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::DirtyStatement { dirty } => Ok(&**dirty),
            _ => Err(PyAttributeError::new_err("no 'dirty' on this Statement")),
        }
    }
    /// Assignment.src / WeakAssignment.src
    #[getter]
    fn src(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::Assignment { src, .. } | StmtInner::WeakAssignment { src, .. } => Ok(&**src),
            _ => Err(PyAttributeError::new_err("no 'src' on this Statement")),
        }
    }
    /// Label.name
    #[getter]
    fn name(&self) -> PyResult<String> {
        match &self.stmt.inner {
            StmtInner::Label { name } => Ok(name.clone()),
            _ => Err(PyAttributeError::new_err("no 'name' on this Statement")),
        }
    }

    /// IncompleteSwitchCaseHeadStatement.switch_variable
    #[getter]
    fn switch_variable(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => Ok(&**switch_variable),
            _ => Err(PyAttributeError::new_err(
                "no 'switch_variable' on this Statement",
            )),
        }
    }

    /// IncompleteSwitchCaseHeadStatement.case_addrs -- materializes a fresh list on each read,
    /// so update a case by assigning a whole new list.
    #[getter]
    fn case_addrs(&self) -> PyResult<Vec<SwitchCase>> {
        match &self.stmt.inner {
            StmtInner::IncompleteSwitchCaseHeadStatement { cases, .. } => Ok(cases.clone()),
            _ => Err(PyAttributeError::new_err(
                "no 'case_addrs' on this Statement",
            )),
        }
    }

    /// SideEffectStatement.bits (derived from ``expr.bits``) /
    /// CAS.bits (sum of ``old_lo.bits`` + ``old_hi.bits``).
    #[getter]
    fn bits(&self) -> PyResult<u32> {
        match &self.stmt.inner {
            StmtInner::SideEffectStatement { expr, .. } => Ok(expr.header.bits),
            StmtInner::CAS { old_lo, old_hi, .. } => {
                let hi = old_hi.as_ref().map(|h| h.header.bits).unwrap_or(0);
                Ok(old_lo.header.bits + hi)
            }
            _ => Err(PyAttributeError::new_err("no 'bits' on this Statement")),
        }
    }

    /// Assignment/WeakAssignment/Store/CJump/SES/Return/CAS/Dirty depth
    #[getter]
    pub fn depth(&self) -> PyResult<u32> {
        match &self.stmt.inner {
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                Ok(dst.header.depth.max(src.header.depth) + 1)
            }
            StmtInner::Store { addr, data, .. } => Ok(addr.header.depth.max(data.header.depth) + 1),
            StmtInner::ConditionalJump { condition, .. } => Ok(condition.header.depth + 1),
            StmtInner::SideEffectStatement { expr, .. } => Ok(expr.header.depth + 1),
            StmtInner::Return { ret_exprs } => {
                Ok(ret_exprs.iter().map(|e| e.header.depth).max().unwrap_or(0) + 1)
            }
            StmtInner::CAS {
                addr,
                data_lo,
                expd_lo,
                old_lo,
                ..
            } => Ok(addr
                .header
                .depth
                .max(data_lo.header.depth)
                .max(expd_lo.header.depth)
                .max(old_lo.header.depth)
                + 1),
            StmtInner::DirtyStatement { dirty } => Ok(dirty.header.depth + 1),
            StmtInner::Jump { target, .. } => Ok(match target {
                CFGTarget::Expr(e) => e.header.depth + 1,
                CFGTarget::Symbol(_) => 1,
            }),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => Ok(switch_variable.header.depth + 1),
            _ => Err(PyAttributeError::new_err("no 'depth' on this Statement")),
        }
    }

    // --- Equality / hash ---------------------------------------------

    fn __hash__(&self) -> i64 {
        self.stmt.cached_hash_or_compute()
    }

    /// Structural-with-identity equality. See ``AilStatement::likes``
    /// for the full contract. Backs Python ``Statement.__eq__`` after
    /// the idx-first short-circuit and is used by rewriting passes
    /// that swap a statement for an SSA-equivalent one; in particular,
    /// two statements that operate on the same source-level register
    /// through different SSA ``varid``s will *not* ``likes`` each other.
    fn likes(&self, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(o) = other.cast::<Statement>() else {
            return Ok(false);
        };
        Ok(self.stmt.likes(&o.borrow().stmt))
    }

    /// Structural-only equality. See ``AilStatement::matches`` for the
    /// full contract. In one line: ``matches`` is ``likes`` with SSA
    /// identifying info on sub-expressions stripped, so two statements
    /// that compile from the same source but landed in different SSA
    /// numberings compare equal. Primary callers are dedup / similarity
    /// passes; not used by Python ``__eq__``.
    fn matches(&self, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let Ok(o) = other.cast::<Statement>() else {
            return Ok(false);
        };
        Ok(self.stmt.matches(&o.borrow().stmt))
    }

    /// ``replace(old, new)`` -- substitute any expression node in
    /// operand subtrees that ``__eq__``-matches ``old``.
    fn replace<'py>(
        slf: PyRef<'py, Self>,
        old_expr: PyRef<'py, Expression>,
        new_expr: PyRef<'py, Expression>,
    ) -> PyResult<(bool, Py<PyAny>)> {
        let py = slf.py();
        let (changed, rebuilt) = slf.stmt.replace_ail_stmt(&old_expr.expr, &new_expr.expr);
        if !changed {
            return Ok((false, slf.into_pyobject(py)?.into_any().unbind()));
        }
        Ok((true, Py::new(py, Statement::wrap(rebuilt))?.into_any()))
    }

    /// ``copy_with(**fields)`` -- a copy with the given fields replaced: ``idx``, ``tags`` (all of
    /// them) or any constructor field of the variant. Statements are immutable, so this is how a
    /// changed statement is made.
    #[pyo3(signature = (**fields))]
    fn copy_with(&self, fields: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let mut new = self.clone();
        if let Some(fields) = fields {
            for (key, value) in fields.iter() {
                let name: String = key.extract()?;
                match name.as_str() {
                    "tags" => new.set_tags(value.extract()?)?,
                    "target" => new.set_target(value.extract()?)?,
                    "target_idx" => new.set_target_idx(value.extract()?)?,
                    "condition" => new.set_condition(value.extract()?)?,
                    "true_target" => new.set_true_target(value.extract()?)?,
                    "false_target" => new.set_false_target(value.extract()?)?,
                    "true_target_idx" => new.set_true_target_idx(value.extract()?)?,
                    "false_target_idx" => new.set_false_target_idx(value.extract()?)?,
                    "expr" => new.set_expr(value.extract()?)?,
                    "ret_exprs" => new.set_ret_exprs(value.extract()?)?,
                    "ret_expr" => new.set_ret_expr(value.extract()?)?,
                    "fp_ret_expr" => new.set_fp_ret_expr(value.extract()?)?,
                    "dst" => new.set_dst(value.extract()?)?,
                    "src" => new.set_src(value.extract()?)?,
                    "case_addrs" => new.set_case_addrs(value.extract()?)?,
                    _ => new.set_other_field(&name, &value)?,
                }
            }
        }
        Ok(new)
    }

    /// ``copy()`` -- shallow clone (same idx).
    fn copy(&self) -> Self {
        self.clone()
    }

    /// ``deep_copy(manager)`` -- recursive clone with fresh idx.
    fn deep_copy(&self, manager: &Bound<'_, PyAny>) -> PyResult<AilStatement> {
        self.stmt.deep_copy_ail_stmt(manager)
    }

    fn __copy__(&self) -> Self {
        self.copy()
    }

    /// Python ``pickle`` protocol via ``to_bytes`` / ``from_bytes``.
    /// Same lossy-field caveat as ``Expression.__reduce__``.
    fn __reduce__<'py>(
        slf: Bound<'py, Self>,
    ) -> PyResult<(Bound<'py, PyAny>, (Bound<'py, PyBytes>,))> {
        let py = slf.py();
        let bytes = slf.borrow().to_bytes(py)?;
        let from_bytes = py.get_type::<Statement>().getattr("from_bytes")?;
        Ok((from_bytes, (bytes,)))
    }

    fn __eq__(slf: Bound<'_, Self>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        if slf.is(other) {
            return Ok(true);
        }
        let Ok(o) = other.cast::<Statement>() else {
            return Ok(false);
        };
        let s = slf.borrow();
        let o = o.borrow();
        Ok(s.stmt.eq_ail(&o.stmt))
    }

    // --- Repr ---------------------------------------------------------

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        self.__str__(py)
    }

    pub fn __str__(&self, py: Python<'_>) -> PyResult<String> {
        match &self.stmt.inner {
            StmtInner::Assignment { dst, src } => {
                let d = Expression::wrap((**dst).clone()).__str__(py)?;
                let s = Expression::wrap((**src).clone()).__str__(py)?;
                Ok(format!("{} = {}", d, s))
            }
            StmtInner::WeakAssignment { dst, src } => {
                let d = Expression::wrap((**dst).clone()).__str__(py)?;
                let s = Expression::wrap((**src).clone()).__str__(py)?;
                Ok(format!("{} =w {}", d, s))
            }
            StmtInner::Label { name } => Ok(format!("Label {}:", name)),
            StmtInner::Store {
                addr,
                data,
                size,
                endness,
                guard,
                ..
            } => {
                let a = Expression::wrap((**addr).clone()).__str__(py)?;
                let d = Expression::wrap((**data).clone()).__str__(py)?;
                let g = match guard {
                    Some(gx) => format!(
                        " (guarded by {})",
                        Expression::wrap((**gx).clone()).__str__(py)?
                    ),
                    None => String::new(),
                };
                Ok(format!(
                    "STORE(addr={}, data={}, size={}, endness={}){}",
                    a, d, size, endness, g
                ))
            }
            StmtInner::Jump { target, .. } => {
                let s = match target {
                    CFGTarget::Expr(e) => Expression::wrap((**e).clone()).__str__(py)?,
                    CFGTarget::Symbol(name) => name.clone(),
                };
                Ok(format!("Goto({})", s))
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                let c = Expression::wrap((**condition).clone()).__str__(py)?;
                let render = |opt: &Option<CFGTarget>| -> PyResult<String> {
                    Ok(match opt {
                        Some(CFGTarget::Expr(e)) => Expression::wrap((**e).clone()).__str__(py)?,
                        Some(CFGTarget::Symbol(s)) => s.clone(),
                        None => "None".into(),
                    })
                };
                let t = render(true_target)?;
                let f = render(false_target)?;
                Ok(format!("if ({}) {{ Goto {} }} else {{ Goto {} }}", c, t, f))
            }
            StmtInner::SideEffectStatement { expr, .. } => {
                Ok(Expression::wrap((**expr).clone()).__str__(py)?)
            }
            StmtInner::Return { ret_exprs } => {
                let parts = ret_exprs
                    .iter()
                    .map(|e| Expression::wrap(e.clone()).__str__(py))
                    .collect::<PyResult<Vec<String>>>()?;
                Ok(format!("Return ({})", parts.join(", ")))
            }
            StmtInner::CAS {
                addr,
                data_lo,
                data_hi,
                expd_lo,
                expd_hi,
                old_lo,
                old_hi,
                endness,
            } => {
                let a = Expression::wrap((**addr).clone()).__str__(py)?;
                let dl = Expression::wrap((**data_lo).clone()).__str__(py)?;
                let dh = match data_hi {
                    Some(x) => Expression::wrap((**x).clone()).__str__(py)?,
                    None => "None".into(),
                };
                let el = Expression::wrap((**expd_lo).clone()).__str__(py)?;
                let eh = match expd_hi {
                    Some(x) => Expression::wrap((**x).clone()).__str__(py)?,
                    None => "None".into(),
                };
                let ol = Expression::wrap((**old_lo).clone()).__str__(py)?;
                let oh = match old_hi {
                    Some(x) => Expression::wrap((**x).clone()).__str__(py)?,
                    None => "None".into(),
                };
                Ok(format!(
                    "({}, {}) = CAS({}, ({}, {}), ({}, {}), {})",
                    ol, oh, a, el, eh, dl, dh, endness
                ))
            }
            StmtInner::DirtyStatement { dirty } => {
                Ok(Expression::wrap((**dirty).clone()).__str__(py)?)
            }
            StmtInner::NoOp => Ok("NoOp".to_string()),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable,
                cases,
            } => {
                let v = Expression::wrap((**switch_variable).clone()).__str__(py)?;
                Ok(format!("switch ({}): {} cases", v, cases.len()))
            }
        }
    }

    // --- Byte serialization --------------------------------------------

    fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = postcard::to_stdvec(&self.stmt)
            .map_err(|e| PyTypeError::new_err(format!("serialize: {}", e)))?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Inverse of ``to_bytes``; the pickle path (``__reduce__``) restores
    /// through this classmethod.
    #[classmethod]
    fn from_bytes(_cls: &Bound<'_, pyo3::types::PyType>, data: &[u8]) -> PyResult<AilStatement> {
        postcard::from_bytes(data).map_err(|e| PyTypeError::new_err(format!("deserialize: {}", e)))
    }
}

// ---------------------------------------------------------------------------
// Conversions
// ---------------------------------------------------------------------------

/// Extract an [`AilStatement`] from a Python object that must be a
/// ``Statement`` instance. Used by stmt-bearing expressions
/// (e.g. MultiStatementExpression).
impl<'py> FromPyObject<'_, 'py> for AilStatement {
    type Error = PyErr;

    fn extract(obj: pyo3::Borrowed<'_, 'py, PyAny>) -> Result<Self, Self::Error> {
        let s: PyRef<'_, Statement> = obj
            .cast::<Statement>()
            .map_err(|_| PyTypeError::new_err("expected a Statement"))?
            .borrow();
        Ok(s.stmt.clone())
    }
}

/// Materialize as a fresh ``Statement`` wrapper.
impl<'py> IntoPyObject<'py> for AilStatement {
    type Target = Statement;
    type Output = Bound<'py, Statement>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Bound::new(py, Statement::wrap(self))
    }
}

impl<'py> IntoPyObject<'py> for &AilStatement {
    type Target = Statement;
    type Output = Bound<'py, Statement>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Bound::new(py, Statement::wrap(self.clone()))
    }
}
