//! Fat-enum design for AIL Statements.
//!
//! Mirror of [`super::ail_expr`] for the Statement side of AIL. A single
//! [`Statement`] pyclass wraps an [`AilStatement`] which embeds an
//! [`StmtInner`] enum carrying per-variant data inline. Operand
//! subtrees are AIL expressions (modelled as
//! [`super::ail_expr::AilExpression`]), so the entire AIL tree is plain
//! Rust under the surface.
//!
//! The per-variant classes (``Assignment``, ``Store``, ...) are data-less
//! subclasses of [`Statement`].

use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use pyo3::PyClassInitializer;
use pyo3::exceptions::{PyAttributeError, PyTypeError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::ailment::ail_expr::{AilExpression, Expression};
use crate::ailment::block::Block;
use crate::ailment::enums::StatementKind;
use crate::ailment::tags::{Tags, TagsView};
use crate::ailment::{CmpMode, hash_of};
use serde::{Deserialize, Serialize};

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
        /// Typically a ``Const`` (resolved target); a ``Symbol`` when the
        /// target has a name but no address.
        target: Arc<AilExpression>,
        target_idx: i64,
    },
    ConditionalJump {
        condition: Arc<AilExpression>,
        true_target: Option<Arc<AilExpression>>,
        false_target: Option<Arc<AilExpression>>,
        true_target_idx: i64,
        false_target_idx: i64,
    },
    SideEffectStatement {
        expr: Arc<AilExpression>,
        ret_expr: Option<Arc<AilExpression>>,
        fp_ret_expr: Option<Arc<AilExpression>>,
    },
    Return {
        ret_exprs: Vec<Arc<AilExpression>>,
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

#[derive(Debug, Serialize, Deserialize)]
pub struct AilStatement {
    pub idx: i64,
    pub tags: Tags,
    #[serde(skip)]
    pub cached_hash: OnceLock<i64>,
    /// Runtime-only marker: true once a peephole-optimization pass has run this statement to
    /// fixpoint, letting later passes skip it. Ignored by `Hash`/`PartialEq`/`likes`, and
    /// conservatively reset on clone (shared references -- the common case, since block copies
    /// share statement objects -- keep it).
    pub peephole_optimized: std::sync::atomic::AtomicBool,
    pub inner: StmtInner,
}

impl Clone for AilStatement {
    fn clone(&self) -> Self {
        Self::new(self.idx, self.tags.clone(), self.inner.clone())
    }
}

/// Structural hash. Cached on [`AilStatement::cached_hash`] via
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
        self.idx.hash(h);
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
                ..
            } => {
                addr.cached_hash_or_compute().hash(h);
                data.cached_hash_or_compute().hash(h);
                size.hash(h);
                endness.hash(h);
            }
            StmtInner::Jump { target, target_idx } => {
                target.cached_hash_or_compute().hash(h);
                target_idx.hash(h);
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                condition.cached_hash_or_compute().hash(h);
                for t in [true_target, false_target] {
                    t.as_ref().map(|t| t.cached_hash_or_compute()).hash(h);
                }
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
    pub fn new(idx: i64, tags: Tags, inner: StmtInner) -> Self {
        Self {
            idx,
            tags,
            cached_hash: OnceLock::new(),
            peephole_optimized: std::sync::atomic::AtomicBool::new(false),
            inner,
        }
    }

    pub fn kind(&self) -> StatementKind {
        self.inner.kind()
    }

    pub fn cached_hash_or_compute(&self) -> i64 {
        if let Some(&h) = self.cached_hash.get() {
            return h;
        }
        let h = hash_of(self);
        let _ = self.cached_hash.set(h);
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
            vmap.call_method1("transfer", (self.idx, new_idx))?;
        }
        let recurse = |child: &AilExpression| -> PyResult<Arc<AilExpression>> {
            Ok(Arc::new(child.deep_copy_ail(manager)?))
        };
        let recurse_opt = |o: &Option<Arc<AilExpression>>| -> PyResult<Option<Arc<AilExpression>>> {
            match o {
                None => Ok(None),
                Some(c) => Ok(Some(Arc::new(c.deep_copy_ail(manager)?))),
            }
        };
        let recurse_vec = |v: &Vec<Arc<AilExpression>>| -> PyResult<Vec<Arc<AilExpression>>> {
            v.iter().map(|x| recurse(x)).collect()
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
                target: recurse(target)?,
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
                    Some(t) => Some(recurse(t)?),
                    None => None,
                },
                false_target: match false_target {
                    Some(t) => Some(recurse(t)?),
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
        Ok(AilStatement::new(new_idx, self.tags.clone(), inner))
    }

    /// Recursive ``replace`` -- mirrors expression-side semantics.
    /// Walks operand subtrees and substitutes any expression node that
    /// ``__eq__``-matches ``old_expr``, jump targets included. Returns the
    /// rebuilt statement, or ``None`` when nothing changed.
    pub fn replace_ail_stmt(
        &self,
        old_expr: &AilExpression,
        new_expr: &AilExpression,
    ) -> Option<AilStatement> {
        // Each walker yields the rebuilt child, or ``None`` when the child
        // is unchanged; an unchanged child is then shared with the original
        // rather than copied.
        let walk = |child: &Arc<AilExpression>| child.replace_ail(old_expr, new_expr).map(Arc::new);
        let walk_opt = |o: &Option<Arc<AilExpression>>| o.as_ref().and_then(walk);
        let inner = match &self.inner {
            StmtInner::Assignment { dst, src } => {
                let rd = walk(dst);
                let rs = walk(src);
                if rd.is_none() && rs.is_none() {
                    return None;
                }
                StmtInner::Assignment {
                    dst: rd.unwrap_or_else(|| dst.clone()),
                    src: rs.unwrap_or_else(|| src.clone()),
                }
            }
            StmtInner::WeakAssignment { dst, src } => {
                let rd = walk(dst);
                let rs = walk(src);
                if rd.is_none() && rs.is_none() {
                    return None;
                }
                StmtInner::WeakAssignment {
                    dst: rd.unwrap_or_else(|| dst.clone()),
                    src: rs.unwrap_or_else(|| src.clone()),
                }
            }
            StmtInner::Store {
                addr,
                data,
                size,
                endness,
                guard,
            } => {
                let ra = walk(addr);
                let rd = walk(data);
                let rg = walk_opt(guard);
                if ra.is_none() && rd.is_none() && rg.is_none() {
                    return None;
                }
                StmtInner::Store {
                    addr: ra.unwrap_or_else(|| addr.clone()),
                    data: rd.unwrap_or_else(|| data.clone()),
                    size: *size,
                    endness: endness.clone(),
                    guard: rg.or_else(|| guard.clone()),
                }
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                true_target_idx,
                false_target_idx,
            } => {
                let rc = walk(condition);
                let rt = walk_opt(true_target);
                let rf = walk_opt(false_target);
                if rc.is_none() && rt.is_none() && rf.is_none() {
                    return None;
                }
                StmtInner::ConditionalJump {
                    condition: rc.unwrap_or_else(|| condition.clone()),
                    true_target: rt.or_else(|| true_target.clone()),
                    false_target: rf.or_else(|| false_target.clone()),
                    true_target_idx: *true_target_idx,
                    false_target_idx: *false_target_idx,
                }
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                let re = walk(expr);
                let rr = walk_opt(ret_expr);
                let rf = walk_opt(fp_ret_expr);
                if re.is_none() && rr.is_none() && rf.is_none() {
                    return None;
                }
                StmtInner::SideEffectStatement {
                    expr: re.unwrap_or_else(|| expr.clone()),
                    ret_expr: rr.or_else(|| ret_expr.clone()),
                    fp_ret_expr: rf.or_else(|| fp_ret_expr.clone()),
                }
            }
            StmtInner::Return { ret_exprs } => {
                let replaced: Vec<_> = ret_exprs.iter().map(walk).collect();
                if replaced.iter().all(Option::is_none) {
                    return None;
                }
                StmtInner::Return {
                    ret_exprs: replaced
                        .into_iter()
                        .zip(ret_exprs)
                        .map(|(r, x)| r.unwrap_or_else(|| x.clone()))
                        .collect(),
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
                endness,
            } => {
                let ra = walk(addr);
                let rdl = walk(data_lo);
                let rdh = walk_opt(data_hi);
                let rel = walk(expd_lo);
                let reh = walk_opt(expd_hi);
                let rol = walk(old_lo);
                let roh = walk_opt(old_hi);
                if ra.is_none()
                    && rdl.is_none()
                    && rdh.is_none()
                    && rel.is_none()
                    && reh.is_none()
                    && rol.is_none()
                    && roh.is_none()
                {
                    return None;
                }
                StmtInner::CAS {
                    addr: ra.unwrap_or_else(|| addr.clone()),
                    data_lo: rdl.unwrap_or_else(|| data_lo.clone()),
                    data_hi: rdh.or_else(|| data_hi.clone()),
                    expd_lo: rel.unwrap_or_else(|| expd_lo.clone()),
                    expd_hi: reh.or_else(|| expd_hi.clone()),
                    old_lo: rol.unwrap_or_else(|| old_lo.clone()),
                    old_hi: roh.or_else(|| old_hi.clone()),
                    endness: endness.clone(),
                }
            }
            StmtInner::DirtyStatement { dirty } => StmtInner::DirtyStatement {
                dirty: walk(dirty)?,
            },
            // A propagator that folds a vvar into the target -- e.g.
            // lowering ``Goto vvar_X`` into ``Goto(Conv(Load(...)))`` so
            // the structurer can recognize a jumptable -- has to be able
            // to walk into it.
            StmtInner::Jump { target, target_idx } => StmtInner::Jump {
                target: walk(target)?,
                target_idx: *target_idx,
            },
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable,
                cases,
            } => StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable: walk(switch_variable)?,
                cases: cases.clone(),
            },
            // Label and NoOp have no expression subtrees to walk.
            _ => return None,
        };
        Some(AilStatement::new(self.idx, self.tags.clone(), inner))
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
        if mode == CmpMode::Eq && self.idx != other.idx {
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
            (StmtInner::NoOp, StmtInner::NoOp) => true,
            (
                StmtInner::Store {
                    addr: a_a,
                    data: a_d,
                    size: a_s,
                    endness: a_e,
                    ..
                },
                StmtInner::Store {
                    addr: b_a,
                    data: b_d,
                    size: b_s,
                    endness: b_e,
                    ..
                },
            ) => a_s == b_s && a_e == b_e && a_a.cmp_ail::<MODE>(b_a) && a_d.cmp_ail::<MODE>(b_d),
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
                    ..
                },
                StmtInner::ConditionalJump {
                    condition: b_c,
                    true_target: b_t,
                    false_target: b_f,
                    ..
                },
            ) => {
                if !a_c.cmp_ail::<MODE>(b_c) {
                    return false;
                }
                let opt_cmp =
                    |a: &Option<Arc<AilExpression>>, b: &Option<Arc<AilExpression>>| match (a, b) {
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

// ``extends``: see ``Expression``.
#[pyclass(name = "Statement", module = "angr.rustylib.ailment", frozen, subclass, extends = PyAny)]
#[derive(Clone, Debug)]
pub struct Statement {
    pub stmt: AilStatement,
}

impl Statement {
    pub fn wrap(stmt: AilStatement) -> Self {
        Self { stmt }
    }
}

// --- Per-variant constructor factories ----------------------------

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct Assignment;

#[pymethods]
impl Assignment {
    #[new]
    #[pyo3(signature = (idx, dst, src, **kwargs))]
    fn new(
        idx: Option<i64>,
        dst: AilExpression,
        src: AilExpression,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::Assignment {
                dst: Arc::new(dst),
                src: Arc::new(src),
            },
        )))
        .add_subclass(Assignment))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct WeakAssignment;

#[pymethods]
impl WeakAssignment {
    #[new]
    #[pyo3(signature = (idx, dst, src, **kwargs))]
    fn new(
        idx: Option<i64>,
        dst: AilExpression,
        src: AilExpression,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::WeakAssignment {
                dst: Arc::new(dst),
                src: Arc::new(src),
            },
        )))
        .add_subclass(WeakAssignment))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct Label;

#[pymethods]
impl Label {
    #[new]
    #[pyo3(signature = (idx, name, **kwargs))]
    fn new(
        idx: Option<i64>,
        name: String,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::Label { name },
        )))
        .add_subclass(Label))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct Store;

#[pymethods]
impl Store {
    #[new]
    #[pyo3(signature = (idx, addr, data, size, endness, guard=None, **kwargs))]
    fn new(
        idx: Option<i64>,
        addr: AilExpression,
        data: AilExpression,
        size: i32,
        endness: String,
        guard: Option<AilExpression>,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::Store {
                addr: Arc::new(addr),
                data: Arc::new(data),
                size,
                endness,
                guard: guard.map(Arc::new),
            },
        )))
        .add_subclass(Store))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct Jump;

#[pymethods]
impl Jump {
    #[new]
    #[pyo3(signature = (idx, target, target_idx=0, **kwargs))]
    fn new(
        idx: Option<i64>,
        target: AilExpression,
        target_idx: i64,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::Jump {
                target: Arc::new(target),
                target_idx,
            },
        )))
        .add_subclass(Jump))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct ConditionalJump;

#[pymethods]
impl ConditionalJump {
    #[new]
    #[pyo3(signature = (
        idx, condition, true_target, false_target, *,
        true_target_idx=0, false_target_idx=0, **kwargs
    ))]
    fn new(
        idx: Option<i64>,
        condition: AilExpression,
        true_target: Option<AilExpression>,
        false_target: Option<AilExpression>,
        true_target_idx: i64,
        false_target_idx: i64,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::ConditionalJump {
                condition: Arc::new(condition),
                true_target: true_target.map(Arc::new),
                false_target: false_target.map(Arc::new),
                true_target_idx,
                false_target_idx,
            },
        )))
        .add_subclass(ConditionalJump))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct SideEffectStatement;

#[pymethods]
impl SideEffectStatement {
    #[new]
    #[pyo3(signature = (idx, expr, ret_expr=None, fp_ret_expr=None, **kwargs))]
    fn new(
        idx: Option<i64>,
        expr: AilExpression,
        ret_expr: Option<AilExpression>,
        fp_ret_expr: Option<AilExpression>,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::SideEffectStatement {
                expr: Arc::new(expr),
                ret_expr: ret_expr.map(Arc::new),
                fp_ret_expr: fp_ret_expr.map(Arc::new),
            },
        )))
        .add_subclass(SideEffectStatement))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct Return;

#[pymethods]
impl Return {
    #[new]
    #[pyo3(signature = (idx, ret_exprs, **kwargs))]
    fn new(
        idx: Option<i64>,
        ret_exprs: Option<Vec<AilExpression>>,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::Return {
                ret_exprs: ret_exprs
                    .unwrap_or_default()
                    .into_iter()
                    .map(Arc::new)
                    .collect(),
            },
        )))
        .add_subclass(Return))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct CAS;

#[pymethods]
impl CAS {
    #[new]
    #[pyo3(signature = (
        idx, addr, data_lo, data_hi, expd_lo, expd_hi, old_lo, old_hi, endness, **kwargs
    ))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        idx: Option<i64>,
        addr: AilExpression,
        data_lo: AilExpression,
        data_hi: Option<AilExpression>,
        expd_lo: AilExpression,
        expd_hi: Option<AilExpression>,
        old_lo: AilExpression,
        old_hi: Option<AilExpression>,
        endness: String,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::CAS {
                addr: Arc::new(addr),
                data_lo: Arc::new(data_lo),
                data_hi: data_hi.map(Arc::new),
                expd_lo: Arc::new(expd_lo),
                expd_hi: expd_hi.map(Arc::new),
                old_lo: Arc::new(old_lo),
                old_hi: old_hi.map(Arc::new),
                endness,
            },
        )))
        .add_subclass(CAS))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct DirtyStatement;

#[pymethods]
impl DirtyStatement {
    #[new]
    #[pyo3(signature = (idx, dirty, **kwargs))]
    fn new(
        idx: Option<i64>,
        dirty: AilExpression,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::DirtyStatement {
                dirty: Arc::new(dirty),
            },
        )))
        .add_subclass(DirtyStatement))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct NoOp;

#[pymethods]
impl NoOp {
    #[new]
    #[pyo3(signature = (idx, **kwargs))]
    fn new(idx: Option<i64>, kwargs: Option<Tags>) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        let tags = kwargs.unwrap_or_default();
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            tags,
            StmtInner::NoOp,
        )))
        .add_subclass(NoOp))
    }
}

#[pyclass(module = "angr.rustylib.ailment", extends = Statement, frozen)]
pub struct IncompleteSwitchCaseHeadStatement;

#[pymethods]
impl IncompleteSwitchCaseHeadStatement {
    #[new]
    #[pyo3(signature = (idx, switch_variable, case_addrs, **kwargs))]
    fn new(
        idx: Option<i64>,
        switch_variable: AilExpression,
        case_addrs: Vec<SwitchCase>,
        kwargs: Option<Tags>,
    ) -> PyResult<PyClassInitializer<Self>> {
        let idx = idx.unwrap_or(0);
        Ok(PyClassInitializer::from(Statement::wrap(AilStatement::new(
            idx,
            kwargs.unwrap_or_default(),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable: Arc::new(switch_variable),
                cases: case_addrs,
            },
        )))
        .add_subclass(IncompleteSwitchCaseHeadStatement))
    }
}

#[pymethods]
impl Statement {
    // --- Universal accessors ------- -----------------------------------

    #[getter]
    fn idx(&self) -> i64 {
        self.stmt.idx
    }
    #[getter]
    fn tags(&self) -> TagsView {
        let inner = self.stmt.tags.clone();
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

    /// True once a peephole-optimization pass has run this statement to fixpoint, letting later
    /// passes skip it. Runtime-only: never serialized, ignored by ``__eq__``/``__hash__``/
    /// ``likes()``, and reset when the statement is cloned.
    #[getter]
    fn peephole_optimized(&self) -> bool {
        self.stmt
            .peephole_optimized
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    #[setter]
    fn set_peephole_optimized(&self, value: bool) {
        self.stmt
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
    fn target(&self) -> PyResult<&AilExpression> {
        match &self.stmt.inner {
            StmtInner::Jump { target, .. } => Ok(&**target),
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
    fn true_target(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::ConditionalJump { true_target, .. } => Ok(true_target.as_deref()),
            _ => Err(PyAttributeError::new_err(
                "no 'true_target' on this Statement",
            )),
        }
    }

    /// ConditionalJump.false_target
    #[getter]
    fn false_target(&self) -> PyResult<Option<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::ConditionalJump { false_target, .. } => Ok(false_target.as_deref()),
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
    fn ret_exprs(&self) -> PyResult<Vec<&AilExpression>> {
        match &self.stmt.inner {
            StmtInner::Return { ret_exprs } => Ok(ret_exprs.iter().map(|e| &**e).collect()),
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
            StmtInner::SideEffectStatement { expr, .. } => Ok(expr.bits),
            StmtInner::CAS { old_lo, old_hi, .. } => {
                let hi = old_hi.as_ref().map(|h| h.bits).unwrap_or(0);
                Ok(old_lo.bits + hi)
            }
            _ => Err(PyAttributeError::new_err("no 'bits' on this Statement")),
        }
    }

    /// Assignment/WeakAssignment/Store/CJump/SES/Return/CAS/Dirty depth
    #[getter]
    pub fn depth(&self) -> PyResult<u32> {
        match &self.stmt.inner {
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                Ok(dst.depth.max(src.depth) + 1)
            }
            StmtInner::Store { addr, data, .. } => Ok(addr.depth.max(data.depth) + 1),
            StmtInner::ConditionalJump { condition, .. } => Ok(condition.depth + 1),
            StmtInner::SideEffectStatement { expr, .. } => Ok(expr.depth + 1),
            StmtInner::Return { ret_exprs } => {
                Ok(ret_exprs.iter().map(|e| e.depth).max().unwrap_or(0) + 1)
            }
            StmtInner::CAS {
                addr,
                data_lo,
                expd_lo,
                old_lo,
                ..
            } => Ok(addr
                .depth
                .max(data_lo.depth)
                .max(expd_lo.depth)
                .max(old_lo.depth)
                + 1),
            StmtInner::DirtyStatement { dirty } => Ok(dirty.depth + 1),
            StmtInner::Jump { target, .. } => Ok(target.depth + 1),
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => Ok(switch_variable.depth + 1),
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
        Ok(self.stmt.likes(&o.get().stmt))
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
        Ok(self.stmt.matches(&o.get().stmt))
    }

    /// ``replace(old, new)`` -- substitute any expression node in
    /// operand subtrees that ``__eq__``-matches ``old``.
    fn replace<'py>(
        slf: &Bound<'py, Self>,
        old_expr: &Bound<'py, Expression>,
        new_expr: &Bound<'py, Expression>,
    ) -> PyResult<(bool, Py<PyAny>)> {
        let py = slf.py();
        match slf
            .get()
            .stmt
            .replace_ail_stmt(&old_expr.get().expr, &new_expr.get().expr)
        {
            Some(rebuilt) => Ok((
                true,
                Statement::wrap(rebuilt)
                    .into_pyobject(py)?
                    .unbind()
                    .into_any(),
            )),
            None => Ok((false, slf.clone().into_any().unbind())),
        }
    }

    /// ``with_tags(tags)`` -- a copy that carries ``tags`` in place of its own. Statements are immutable, tags
    /// included, so this is how a statement gets different tags.
    fn with_tags(&self, tags: Tags) -> Self {
        let mut new = self.clone();
        new.stmt.tags = tags;
        new.stmt.cached_hash.take();
        new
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
        let bytes = slf.get().to_bytes(py)?;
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
        Ok(slf.get().stmt.eq_ail(&o.get().stmt))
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
            StmtInner::Jump { target, .. } => Ok(format!(
                "Goto({})",
                Expression::wrap((**target).clone()).__str__(py)?
            )),
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                let c = Expression::wrap((**condition).clone()).__str__(py)?;
                let render = |opt: &Option<Arc<AilExpression>>| -> PyResult<String> {
                    match opt {
                        Some(t) => Expression::wrap((**t).clone()).__str__(py),
                        None => Ok("None".into()),
                    }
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
                    .map(|e| Expression::wrap((**e).clone()).__str__(py))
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
        let s = obj
            .cast::<Statement>()
            .map_err(|_| PyTypeError::new_err("expected a Statement"))?;
        Ok(s.get().stmt.clone())
    }
}

/// Materialize as a fresh ``Statement`` wrapper.
impl<'py> IntoPyObject<'py> for AilStatement {
    type Target = Statement;
    type Output = Bound<'py, Statement>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Statement::wrap(self).into_pyobject(py)
    }
}

impl<'py> IntoPyObject<'py> for &AilStatement {
    type Target = Statement;
    type Output = Bound<'py, Statement>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Statement::wrap(self.clone()).into_pyobject(py)
    }
}

impl Statement {
    /// Add the class and its per-variant subclasses to the module.
    pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<Statement>()?;
        m.add_class::<Assignment>()?;
        m.add_class::<WeakAssignment>()?;
        m.add_class::<Label>()?;
        m.add_class::<Store>()?;
        m.add_class::<Jump>()?;
        m.add_class::<ConditionalJump>()?;
        m.add_class::<SideEffectStatement>()?;
        m.add_class::<Return>()?;
        m.add_class::<CAS>()?;
        m.add_class::<DirtyStatement>()?;
        m.add_class::<NoOp>()?;
        m.add_class::<IncompleteSwitchCaseHeadStatement>()?;
        // `_kind` on a variant's class is the variant
        for kind in (0..).map_while(StatementKind::from_int) {
            m.getattr(kind.as_str())?.setattr("_kind", kind)?;
        }
        Ok(())
    }
}

impl<'py> IntoPyObject<'py> for Statement {
    type Target = Self;
    type Output = Bound<'py, Self>;
    type Error = PyErr;

    /// Hand to Python as an instance of the class for the variant. A node's
    /// variant never changes, so the class stays right.
    fn into_pyobject(self, py: Python<'py>) -> PyResult<Self::Output> {
        let kind = self.stmt.kind();
        let init = PyClassInitializer::from(self);
        let obj = match kind {
            StatementKind::Assignment => Bound::new(py, init.add_subclass(Assignment))?.into_any(),
            StatementKind::WeakAssignment => {
                Bound::new(py, init.add_subclass(WeakAssignment))?.into_any()
            }
            StatementKind::Label => Bound::new(py, init.add_subclass(Label))?.into_any(),
            StatementKind::Store => Bound::new(py, init.add_subclass(Store))?.into_any(),
            StatementKind::Jump => Bound::new(py, init.add_subclass(Jump))?.into_any(),
            StatementKind::ConditionalJump => {
                Bound::new(py, init.add_subclass(ConditionalJump))?.into_any()
            }
            StatementKind::SideEffectStatement => {
                Bound::new(py, init.add_subclass(SideEffectStatement))?.into_any()
            }
            StatementKind::Return => Bound::new(py, init.add_subclass(Return))?.into_any(),
            StatementKind::CAS => Bound::new(py, init.add_subclass(CAS))?.into_any(),
            StatementKind::DirtyStatement => {
                Bound::new(py, init.add_subclass(DirtyStatement))?.into_any()
            }
            StatementKind::NoOp => Bound::new(py, init.add_subclass(NoOp))?.into_any(),
            StatementKind::IncompleteSwitchCaseHeadStatement => {
                Bound::new(py, init.add_subclass(IncompleteSwitchCaseHeadStatement))?.into_any()
            }
        };
        // SAFETY: every arm makes an instance of a subclass of `Statement`.
        Ok(unsafe { obj.cast_into_unchecked() })
    }
}
