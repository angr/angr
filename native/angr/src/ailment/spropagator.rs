//! The SSA constant and expression propagator of the decompiler.
//!
//! `spropagator_run` is the implementation of `SPropagator`.
//!
//! The order of use sites follows the iteration order of Python sets, so we build Python sets when a propagation has
//! more than one use site.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use indexmap::IndexMap;
use pyo3::exceptions::PyValueError;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyDict, PyList, PySet, PyString, PyTuple};

use crate::ailment::Addr;
use crate::ailment::ail_expr::{
    AilExpression, CFGTarget, ExprHeader, ExprInner, Expression, OIdent,
};
use crate::ailment::ail_stmt::{AilStatement, Statement, StmtInner};
use crate::ailment::block::Block;
use crate::ailment::const_value::ConstValue;
use crate::ailment::enums::{ConvertType, ExpressionKind, VirtualVariableCategory};
use crate::ailment::manager::Manager;
use crate::ailment::ops::{AilBinaryOp, AilUnaryOp};
use crate::ailment::ssa::{
    BlockDefUse, TmpSite, VVarSite, ail_code_location, block_defuse, tag_truthy, tmp_use_set,
};
use crate::ailment::tags::{TagKey, Tags};

/// Why a run ends early.
pub(crate) enum Stop {
    /// The run meets an input that the implementation does not support.
    Unsupported(&'static str),
    Err(PyErr),
}

impl From<PyErr> for Stop {
    fn from(e: PyErr) -> Self {
        Stop::Err(e)
    }
}

pub(crate) type ResultAndReason<T> = Result<T, Stop>;

/// `(block, site)` position of a vvar use site.
type SiteRef = (u32, u32);
/// `(block, statement index)`.
type StmtRef = (u32, usize);

// ---------------------------------------------------------------------------
// Tables that Python owns
// ---------------------------------------------------------------------------

/// Constants that we read from Python once.
struct Tables {
    const_vvar: u32,
    const_vvar_tmp: u32,
    const_vvar_load: u32,
    const_vvar_load_dirty: u32,
    float_binops: HashSet<AilBinaryOp>,
    float_unops: HashSet<AilUnaryOp>,
    pure_dirty_helpers: HashSet<String>,
    nonphi_src_varids: Py<PyAny>,
}

fn kind_bit(kind: ExpressionKind) -> u32 {
    1u32 << (kind as u32)
}

fn kind_mask(module: &Bound<'_, PyAny>, name: &str) -> PyResult<u32> {
    let mut mask = 0;
    for cls in module.getattr(name)?.try_iter()? {
        // a marker class matches every kind in `_match_kinds`
        for kind in cls?.getattr("_match_kinds")?.try_iter()? {
            mask |= kind_bit(kind?.extract::<ExpressionKind>()?);
        }
    }
    Ok(mask)
}

fn tables(py: Python<'_>) -> PyResult<&'static Tables> {
    static TABLES: PyOnceLock<Tables> = PyOnceLock::new();
    TABLES.get_or_try_init(py, || -> PyResult<Tables> {
        let ssa = py.import("angr.utils.ssa")?;
        let ssa = ssa.as_any();
        let mut float_binops = HashSet::new();
        let mut float_unops = HashSet::new();
        for op in py
            .import("angr.ailment.expression")?
            .getattr("FLOAT_OPS")?
            .try_iter()?
        {
            let op = op?;
            if let Ok(b) = op.extract::<AilBinaryOp>() {
                float_binops.insert(b);
            } else {
                float_unops.insert(op.extract::<AilUnaryOp>()?);
            }
        }
        let mut pure_dirty_helpers = HashSet::new();
        for name in py
            .import("angr.utils.ail")?
            .getattr("_PURE_DIRTY_HELPERS")?
            .try_iter()?
        {
            pure_dirty_helpers.insert(name?.extract::<String>()?);
        }
        Ok(Tables {
            const_vvar: kind_mask(ssa, "CONST_VVAR_WHITELIST")?,
            const_vvar_tmp: kind_mask(ssa, "CONST_VVAR_TMP_WHITELIST")?,
            const_vvar_load: kind_mask(ssa, "CONST_VVAR_LOAD_WHITELIST")?,
            const_vvar_load_dirty: kind_mask(ssa, "CONST_VVAR_LOAD_DIRTY_WHITELIST")?,
            float_binops,
            float_unops,
            pure_dirty_helpers,
            nonphi_src_varids: py
                .import("angr.analyses.s_propagator")?
                .getattr("SPropagator")?
                .getattr("_nonphi_src_varids")?
                .unbind(),
        })
    })
}

// ---------------------------------------------------------------------------
// Walkers
// ---------------------------------------------------------------------------

/// What a visitor asks the walk to do after a node.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Walk {
    Descend,
    Stop,
}

/// Port of the traversal of `AILBlockViewer` over an expression.
/// The visitor gets None for a jump target that is a symbol.
/// Returns true if the visitor stopped the walk. False otherwise.
/// Remember to update this function and `walk_stmt` when you change a handler of `AILBlockViewer`.
fn walk_expr(e: &AilExpression, f: &mut impl FnMut(Option<&AilExpression>) -> Walk) -> bool {
    if f(Some(e)) == Walk::Stop {
        return true;
    }
    match &e.inner {
        ExprInner::Const { .. }
        | ExprInner::Tmp { .. }
        | ExprInner::Register { .. }
        | ExprInner::VirtualVariable { .. }
        | ExprInner::StringLiteral { .. }
        | ExprInner::BasePointerOffset { .. }
        | ExprInner::StackBaseOffset { .. }
        | ExprInner::Macro { .. }
        | ExprInner::Let { .. } => false,
        ExprInner::ComboRegister { registers } => registers.iter().any(|r| walk_expr(r, f)),
        ExprInner::Phi { src_and_vvars } => src_and_vvars
            .iter()
            .filter_map(|entry| entry.vvar.as_ref())
            .any(|v| walk_expr(v, f)),
        ExprInner::UnaryOp { operand, .. }
        | ExprInner::Convert { operand, .. }
        | ExprInner::Reinterpret { operand, .. } => walk_expr(operand, f),
        ExprInner::BinaryOp { operands, .. } => {
            walk_expr(&operands[0], f) || walk_expr(&operands[1], f)
        }
        ExprInner::Load { addr, .. } => walk_expr(addr, f),
        ExprInner::Call { target, args, .. } => {
            if let CFGTarget::Expr(t) = target
                && walk_expr(t, f)
            {
                return true;
            }
            args.iter().flatten().any(|a| walk_expr(a, f))
        }
        ExprInner::DirtyExpression(d) => {
            d.operands.iter().any(|o| walk_expr(o, f))
                || d.guard.as_ref().is_some_and(|g| walk_expr(g, f))
        }
        ExprInner::VEXCCallExpression { operands, .. } => operands.iter().any(|o| walk_expr(o, f)),
        ExprInner::MultiStatementExpression { stmts, expr } => {
            stmts.iter().any(|s| walk_stmt(s, f)) || walk_expr(expr, f)
        }
        ExprInner::Struct(s) => s.fields.values().any(|v| walk_expr(v, f)),
        ExprInner::RustEnum { fields, .. } => fields.iter().any(|v| walk_expr(v, f)),
        ExprInner::Array { elements } => elements.iter().any(|v| walk_expr(v, f)),
        ExprInner::FunctionLikeMacro { args, .. } => args.iter().flatten().any(|a| walk_expr(a, f)),
        ExprInner::ITE {
            cond,
            iftrue,
            iffalse,
        } => walk_expr(cond, f) || walk_expr(iftrue, f) || walk_expr(iffalse, f),
        ExprInner::Extract { base, offset, .. } => walk_expr(base, f) || walk_expr(offset, f),
        ExprInner::Insert {
            base,
            offset,
            value,
            ..
        } => walk_expr(base, f) || walk_expr(offset, f) || walk_expr(value, f),
        ExprInner::IRegister { reg_offset, .. } => walk_expr(reg_offset, f),
    }
}

fn walk_target(t: &CFGTarget, f: &mut impl FnMut(Option<&AilExpression>) -> Walk) -> bool {
    match t {
        CFGTarget::Expr(e) => walk_expr(e, f),
        CFGTarget::Symbol(_) => f(None) == Walk::Stop,
    }
}

/// Port of the traversal of `AILBlockViewer` over a statement.
pub(crate) fn walk_stmt(
    s: &AilStatement,
    f: &mut impl FnMut(Option<&AilExpression>) -> Walk,
) -> bool {
    match &s.inner {
        StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
            walk_expr(dst, f) || walk_expr(src, f)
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
        .any(|e| walk_expr(e, f)),
        StmtInner::SideEffectStatement { expr, .. } => walk_expr(expr, f),
        StmtInner::Store {
            addr, data, guard, ..
        } => {
            walk_expr(addr, f)
                || walk_expr(data, f)
                || guard.as_ref().is_some_and(|g| walk_expr(g, f))
        }
        StmtInner::Jump { target, .. } => walk_target(target, f),
        StmtInner::ConditionalJump {
            condition,
            true_target,
            false_target,
            ..
        } => {
            walk_expr(condition, f)
                || true_target.as_ref().is_some_and(|t| walk_target(t, f))
                || false_target.as_ref().is_some_and(|t| walk_target(t, f))
        }
        StmtInner::Return { ret_exprs } => ret_exprs.iter().any(|e| walk_expr(e, f)),
        StmtInner::DirtyStatement { dirty } => walk_expr(dirty, f),
        StmtInner::IncompleteSwitchCaseHeadStatement {
            switch_variable, ..
        } => walk_expr(switch_variable, f),
        StmtInner::Label { .. } | StmtInner::NoOp => false,
    }
}

/// Port of `AILWhitelistExprTypeWalker` over an expression.
fn only_has_kinds(e: &AilExpression, mask: u32) -> bool {
    !walk_expr(e, &mut |node| match node {
        Some(n) if mask & kind_bit(n.kind()) != 0 => Walk::Descend,
        _ => Walk::Stop,
    })
}

fn stop_at_kind(kind: ExpressionKind) -> impl FnMut(Option<&AilExpression>) -> Walk {
    move |node| match node {
        Some(n) if n.kind() == kind => Walk::Stop,
        _ => Walk::Descend,
    }
}

/// Port of `has_tmp_expr`.
fn has_tmp_expr(e: &AilExpression) -> bool {
    walk_expr(e, &mut stop_at_kind(ExpressionKind::Tmp))
}

/// Port of `has_ite_expr`.
fn has_ite_expr(e: &AilExpression) -> bool {
    walk_expr(e, &mut stop_at_kind(ExpressionKind::ITE))
}

/// Port of `has_ite_stmt`.
fn has_ite_stmt(s: &AilStatement) -> bool {
    walk_stmt(s, &mut stop_at_kind(ExpressionKind::ITE))
}

// ---------------------------------------------------------------------------
// Small predicates
// ---------------------------------------------------------------------------

struct VVar<'a> {
    varid: i64,
    category: VirtualVariableCategory,
    oident: &'a OIdent,
}

impl VVar<'_> {
    fn is(&self, category: VirtualVariableCategory) -> bool {
        self.category == category
    }

    /// Port of `VirtualVariable.stack_offset` for a stack vvar.
    fn stack_offset(&self) -> ResultAndReason<i64> {
        match self.oident {
            OIdent::Int(v) => Ok(*v),
            _ => Err(Stop::Unsupported("stack vvar without an integer offset")),
        }
    }
}

fn vvar_of(e: &AilExpression) -> Option<VVar<'_>> {
    match &e.inner {
        ExprInner::VirtualVariable {
            varid,
            category,
            oident,
            ..
        } => Some(VVar {
            varid: *varid,
            category: *category,
            oident,
        }),
        _ => None,
    }
}

use VirtualVariableCategory::{Parameter, Register, Stack, Tmp as TmpCategory};

fn is_kind(e: &AilExpression, kind: ExpressionKind) -> bool {
    e.kind() == kind
}

/// `(dst, src)` of an assignment.
fn assignment(s: &AilStatement) -> Option<(&AilExpression, &Arc<AilExpression>)> {
    match &s.inner {
        StmtInner::Assignment { dst, src } => Some((dst, src)),
        _ => None,
    }
}

/// CmpF(a, b) over constants and vvars, possibly masked and width-converted.
fn is_cmpf_status_word(mut e: &AilExpression) -> bool {
    loop {
        match &e.inner {
            ExprInner::Convert {
                operand,
                from_type: ConvertType::TypeInt,
                to_type: ConvertType::TypeInt,
                ..
            } => e = operand,
            ExprInner::BinaryOp {
                op: AilBinaryOp::And,
                operands,
                ..
            } if is_kind(&operands[1], ExpressionKind::Const) => e = &operands[0],
            _ => break,
        }
    }
    match &e.inner {
        ExprInner::BinaryOp {
            op: AilBinaryOp::CmpF,
            operands,
            ..
        } => operands.iter().all(|o| {
            matches!(
                o.inner,
                ExprInner::Const { .. } | ExprInner::VirtualVariable { .. }
            )
        }),
        _ => false,
    }
}

/// The value of a constant jump target as an integer.
fn const_target(t: &Option<CFGTarget>) -> Option<&ConstValue> {
    match t {
        Some(CFGTarget::Expr(e)) => match &e.inner {
            ExprInner::Const { value } => Some(value),
            _ => None,
        },
        _ => None,
    }
}

/// Python `x == y` for an int and a float.
pub(crate) fn int_equals_float(x: i128, y: f64) -> bool {
    y.fract() == 0.0 && y.abs() < 1e38 && y as i128 == x
}

/// Python `value == addr` for the value of a constant.
fn const_equals(value: &ConstValue, addr: Addr) -> bool {
    match value {
        ConstValue::Int(v) => *v == addr as i128,
        ConstValue::Float(f) => int_equals_float(addr as i128, *f),
        ConstValue::BigInt(_) => false,
    }
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

struct BlockInfo<'py> {
    du: Arc<BlockDefUse>,
    list: Bound<'py, PyList>,
    stmts: OnceCell<Vec<PyRef<'py, Statement>>>,
    /// Indices of the store statements.
    stores: OnceCell<Vec<usize>>,
}

impl<'py> BlockInfo<'py> {
    fn stmts(&self) -> ResultAndReason<&[PyRef<'py, Statement>]> {
        if self.stmts.get().is_none() {
            let mut v = Vec::with_capacity(self.list.len());
            for item in self.list.iter() {
                match item.cast_into::<Statement>() {
                    Ok(s) => v.push(s.borrow()),
                    Err(_) => return Err(Stop::Unsupported("a statement is not a Statement")),
                }
            }
            if v.len() != self.du.ins_addrs.len() {
                return Err(Stop::Unsupported("the statements changed during the scan"));
            }
            let _ = self.stmts.set(v);
        }
        Ok(self.stmts.get().expect("set above"))
    }

    fn stmt(&self, idx: usize) -> ResultAndReason<&AilStatement> {
        Ok(&self.stmts()?[idx].stmt)
    }

    fn len(&self) -> usize {
        self.du.ins_addrs.len()
    }

    fn stores(&self) -> ResultAndReason<&[usize]> {
        if self.stores.get().is_none() {
            let v = self
                .stmts()?
                .iter()
                .enumerate()
                .filter(|(_, s)| matches!(s.stmt.inner, StmtInner::Store { .. }))
                .map(|(i, _)| i)
                .collect();
            let _ = self.stores.set(v);
        }
        Ok(self.stores.get().expect("set above"))
    }

    /// Whether a store statement exists in `[start, end)`.
    fn has_store(&self, start: usize, end: usize) -> ResultAndReason<bool> {
        if start >= end {
            return Ok(false);
        }
        let stores = self.stores()?;
        let i = stores.partition_point(|s| *s < start);
        Ok(i < stores.len() && stores[i] < end)
    }
}

struct Graph {
    preds: Vec<Vec<u32>>,
    succs: Vec<Vec<u32>>,
}

/// A constant that a vvar holds.
struct ConstVal<'py> {
    expr: Arc<AilExpression>,
    obj: Option<Bound<'py, PyAny>>,
}

/// Stack pointer information of the architecture.
#[derive(FromPyObject)]
pub struct ArchInfo(Option<i64>, Option<i64>, Option<u32>, Option<u32>, u32);

struct Run<'a, 'py> {
    py: Python<'py>,
    tables: &'static Tables,
    blocks: Vec<BlockInfo<'py>>,
    function_mode: bool,
    func_graph: Option<&'a Bound<'py, PyAny>>,
    block_objs: Vec<Bound<'py, PyAny>>,
    graph: Option<Graph>,
    /// Definitions in the blocks. A later definition of a vvar replaces an earlier one.
    site_defs: IndexMap<i64, SiteRef>,
    /// Function arguments. They are defined outside the blocks.
    arg_defs: HashMap<i64, AilExpression>,
    uses: IndexMap<i64, Vec<SiteRef>>,
    only_consts: bool,
    stack_arg_offsets: Option<HashSet<i64>>,
    const_vvars: HashMap<i64, ConstVal<'py>>,
    dead_vvar_ids: Vec<i64>,
    // output
    out: &'a Bound<'py, PyDict>,
    inner: HashMap<StmtRef, Bound<'py, PyDict>>,
    locs: HashMap<StmtRef, Bound<'py, PyAny>>,
    loc_cls: Bound<'py, PyAny>,
    set_cls: Bound<'py, PyAny>,
}

/// The definition of a vvar.
enum Def<'a> {
    /// A definition outside the blocks.
    Extern(&'a AilExpression),
    Site(u32, &'a VVarSite),
}

impl<'a> Def<'a> {
    fn vvar(&self) -> &'a AilExpression {
        match self {
            Def::Extern(e) => e,
            Def::Site(_, site) => &site.expr,
        }
    }
}

fn wrap<'py>(py: Python<'py>, e: &AilExpression) -> PyResult<Bound<'py, PyAny>> {
    Ok(Bound::new(py, Expression::wrap(e.clone()))?.into_any())
}

impl<'a, 'py> Run<'a, 'py> {
    fn def(&self, varid: i64) -> Option<Def<'_>> {
        if let Some(arg) = self.arg_defs.get(&varid) {
            return Some(Def::Extern(arg));
        }
        self.site_defs
            .get(&varid)
            .map(|(b, i)| Def::Site(*b, &self.blocks[*b as usize].du.vvar_defs[*i as usize]))
    }

    fn use_site(&self, at: SiteRef) -> &VVarSite {
        &self.blocks[at.0 as usize].du.vvar_uses[at.1 as usize]
    }

    fn use_stmt_ref(&self, at: SiteRef) -> StmtRef {
        (at.0, self.use_site(at).stmt_idx)
    }

    fn stmt(&self, at: StmtRef) -> ResultAndReason<&AilStatement> {
        self.blocks[at.0 as usize].stmt(at.1)
    }

    /// The `AILCodeLocation` of a statement with its instruction address.
    fn loc(&mut self, at: StmtRef) -> PyResult<Bound<'py, PyAny>> {
        if let Some(l) = self.locs.get(&at) {
            return Ok(l.clone());
        }
        let du = &self.blocks[at.0 as usize].du;
        let loc = self
            .loc_cls
            .call1((du.addr, du.idx, at.1, du.ins_addrs[at.1]))?;
        self.locs.insert(at, loc.clone());
        Ok(loc)
    }

    /// `replacements[loc][key] = value`. A tmp use site has a location without an instruction address.
    fn replace(
        &mut self,
        at: StmtRef,
        key: &Bound<'py, PyAny>,
        value: &Bound<'py, PyAny>,
        tmp_loc: bool,
    ) -> PyResult<()> {
        if let Some(d) = self.inner.get(&at) {
            return d.set_item(key, value);
        }
        let loc = if tmp_loc {
            let du = &self.blocks[at.0 as usize].du;
            self.loc_cls.call1((du.addr, du.idx, at.1))?
        } else {
            self.loc(at)?
        };
        let d = PyDict::new(self.py);
        d.set_item(key, value)?;
        self.out.set_item(loc, &d)?;
        self.inner.insert(at, d);
        Ok(())
    }

    /// The number of distinct `(vvar, location)` pairs among use sites, like the length of a Python set of them.
    fn count_distinct(&self, uses: &[SiteRef]) -> usize {
        if uses.len() <= 1 {
            return uses.len();
        }
        let mut reps: Vec<(StmtRef, i64, &AilExpression)> = Vec::with_capacity(uses.len());
        for at in uses {
            let site = self.use_site(*at);
            let key = ((at.0, site.stmt_idx), site.expr.cached_hash_or_compute());
            if !reps
                .iter()
                .any(|(s, h, e)| (*s, *h) == key && e.eq_ail(&site.expr))
            {
                reps.push((key.0, key.1, &site.expr));
            }
        }
        reps.len()
    }

    /// The distinct use sites in the iteration order of the Python set of `(vvar, location)` pairs, with the Python
    /// vvar of each.
    fn ordered_uses(
        &mut self,
        uses: &[SiteRef],
        n_distinct: usize,
    ) -> ResultAndReason<Vec<(Bound<'py, PyAny>, StmtRef)>> {
        let py = self.py;
        if n_distinct == 1 {
            let at = uses[0];
            let key = wrap(py, &self.use_site(at).expr)?;
            return Ok(vec![(key, self.use_stmt_ref(at))]);
        }
        let list = PyList::empty(py);
        let mut by_ptr: HashMap<usize, StmtRef> = HashMap::with_capacity(uses.len());
        for at in uses {
            let stmt_ref = self.use_stmt_ref(*at);
            let vvar = wrap(py, &self.use_site(*at).expr)?;
            let loc = self.loc(stmt_ref)?;
            let entry = PyTuple::new(py, [vvar, loc])?;
            by_ptr.insert(entry.as_ptr() as usize, stmt_ref);
            list.append(entry)?;
        }
        let set = self.set_cls.call1((&list,))?;
        if set.len()? != n_distinct {
            return Err(Stop::Unsupported(
                "use sites do not deduplicate like a Python set",
            ));
        }
        let mut out = Vec::with_capacity(n_distinct);
        for entry in set.try_iter()? {
            let entry = entry?;
            let stmt_ref = by_ptr[&(entry.as_ptr() as usize)];
            out.push((entry.get_item(0)?, stmt_ref));
        }
        Ok(out)
    }

    /// Replace a vvar with a value at every use site, in the order of the use list.
    fn replace_at_uses(&mut self, varid: i64, value: &Bound<'py, PyAny>) -> ResultAndReason<()> {
        let Some(uses) = self.uses.get(&varid).cloned() else {
            return Ok(());
        };
        for at in uses {
            let key = wrap(self.py, &self.use_site(at).expr)?;
            let stmt_ref = self.use_stmt_ref(at);
            self.replace(stmt_ref, &key, value, false)?;
        }
        Ok(())
    }

    /// Replace a vvar with a value at every distinct use site, in the order of the Python set of use sites.
    fn replace_at_distinct_uses(
        &mut self,
        uses: &[SiteRef],
        n_distinct: usize,
        value: &AilExpression,
    ) -> ResultAndReason<()> {
        let value = wrap(self.py, value)?;
        for (key, stmt_ref) in self.ordered_uses(uses, n_distinct)? {
            self.replace(stmt_ref, &key, &value, false)?;
        }
        Ok(())
    }

    fn const_obj(&mut self, varid: i64) -> PyResult<Bound<'py, PyAny>> {
        let py = self.py;
        let c = self.const_vvars.get_mut(&varid).expect("a constant vvar");
        if c.obj.is_none() {
            c.obj = Some(wrap(py, &c.expr)?);
        }
        Ok(c.obj.clone().expect("set above"))
    }

    // -- graph ---------------------------------------------------------------

    fn graph(&mut self) -> ResultAndReason<&Graph> {
        if self.graph.is_none() {
            let func_graph = self.func_graph.expect("function mode");
            let by_ptr: HashMap<usize, u32> = self
                .block_objs
                .iter()
                .enumerate()
                .map(|(i, b)| (b.as_ptr() as usize, i as u32))
                .collect();
            let n = self.blocks.len();
            let mut graph = Graph {
                preds: vec![Vec::new(); n],
                succs: vec![Vec::new(); n],
            };
            for item in func_graph
                .call_method0(intern!(self.py, "adjacency"))?
                .try_iter()?
            {
                let (node, nbrs): (Bound<'py, PyAny>, Bound<'py, PyAny>) = item?.extract()?;
                let Some(src) = by_ptr.get(&(node.as_ptr() as usize)) else {
                    return Err(Stop::Unsupported(
                        "the graph has a node that is not a block",
                    ));
                };
                for nbr in nbrs.try_iter()? {
                    let Some(dst) = by_ptr.get(&(nbr?.as_ptr() as usize)) else {
                        return Err(Stop::Unsupported(
                            "the graph has a node that is not a block",
                        ));
                    };
                    graph.succs[*src as usize].push(*dst);
                    graph.preds[*dst as usize].push(*src);
                }
            }
            self.graph = Some(graph);
        }
        Ok(self.graph.as_ref().expect("set above"))
    }

    /// Port of `has_store_stmt_in_between_stmts`.
    fn has_store_between(&mut self, def: StmtRef, use_: StmtRef) -> ResultAndReason<bool> {
        self.graph()?;
        let graph = self.graph.as_ref().expect("built above");
        let mut seen = vec![false; self.blocks.len()];
        seen[use_.0 as usize] = true;
        let mut queue = VecDeque::from([use_.0]);
        while let Some(b) = queue.pop_front() {
            let block = &self.blocks[b as usize];
            let start = if b == def.0 { def.1 + 1 } else { 0 };
            let end = if b == use_.0 { use_.1 } else { block.len() };
            if block.has_store(start, end)? {
                return Ok(true);
            }
            if b == def.0 {
                continue;
            }
            for p in &graph.preds[b as usize] {
                if !seen[*p as usize] {
                    seen[*p as usize] = true;
                    queue.push_back(*p);
                }
            }
        }
        Ok(false)
    }

    fn is_global_variable_updated(
        &mut self,
        varid: i64,
        gv_addr: i128,
        gv_size: i128,
        def: StmtRef,
        use_: StmtRef,
    ) -> ResultAndReason<bool> {
        self.graph()?;
        let graph = self.graph.as_ref().expect("built above");
        // traverse a graph slice from the def block to the use block and check if the global variable is updated
        let mut seen = vec![false; self.blocks.len()];
        seen[def.0 as usize] = true;
        let mut queue = VecDeque::from([def.0]);
        while let Some(b) = queue.pop_front() {
            let block = &self.blocks[b as usize];
            let start = if b == def.0 { def.1 } else { 0 }; // inclusive
            let end = if b == use_.0 { use_.1 } else { block.len() }; // exclusive
            let stores = block.stores()?;
            let first = stores.partition_point(|s| *s < start);
            for idx in &stores[first..] {
                if *idx >= end {
                    break;
                }
                let StmtInner::Store { addr, size, .. } = &block.stmt(*idx)?.inner else {
                    unreachable!("a store statement");
                };
                let ExprInner::Const { value } = &addr.inner else {
                    continue;
                };
                let ConstValue::Int(store_addr) = value else {
                    return Err(Stop::Unsupported("a store address is not a small integer"));
                };
                let store_size = *size as i128;
                if (gv_addr <= *store_addr && *store_addr < gv_addr + gv_size)
                    || (*store_addr <= gv_addr && gv_addr < *store_addr + store_size)
                {
                    return Ok(true);
                }
            }
            if b == use_.0 {
                continue;
            }
            for s in &graph.succs[b as usize] {
                if seen[*s as usize] {
                    continue;
                }
                // the virtual variable is no longer live after this point
                let dies = self.blocks[*s as usize]
                    .du
                    .phis
                    .iter()
                    .any(|(_, srcs)| srcs.contains(&Some(varid)));
                if dies {
                    continue;
                }
                seen[*s as usize] = true;
                queue.push_back(*s);
            }
        }
        Ok(false)
    }

    // -- predicates over statements --------------------------------------------

    /// Check if a virtual variable is used for loading an address in a switch-case construct.
    ///
    /// `a` and `b` are the two use locations of the virtual variable.
    /// Returns true if the virtual variable is used for loading an address in a switch-case construct, false
    /// otherwise.
    fn is_switch_case_use(&self, a: StmtRef, b: StmtRef) -> ResultAndReason<bool> {
        let (mut s0, mut s1, mut b1) = (self.stmt(a)?, self.stmt(b)?, b.0);
        if matches!(s0.inner, StmtInner::Jump { .. }) {
            std::mem::swap(&mut s0, &mut s1);
            b1 = a.0;
        }
        let StmtInner::ConditionalJump {
            true_target,
            false_target,
            true_target_idx,
            false_target_idx,
            ..
        } = &s0.inner
        else {
            return Ok(false);
        };
        if !matches!(s1.inner, StmtInner::Jump { .. }) {
            return Ok(false);
        }
        // check if s0 jumps to b1
        let (Some(t), Some(f)) = (const_target(true_target), const_target(false_target)) else {
            return Ok(false);
        };
        let du = &self.blocks[b1 as usize].du;
        Ok((const_equals(t, du.addr) && *true_target_idx == du.idx)
            || (const_equals(f, du.addr) && *false_target_idx == du.idx))
    }

    fn is_fp_valued(&self, e: &AilExpression) -> bool {
        match &e.inner {
            ExprInner::Convert { to_type, .. } => *to_type == ConvertType::TypeFp,
            ExprInner::Reinterpret { to_type, .. } => to_type == "F",
            ExprInner::BinaryOp { op, .. } => self.tables.float_binops.contains(op),
            ExprInner::UnaryOp { op, .. } => self.tables.float_unops.contains(op),
            _ => false,
        }
    }

    /// Whether propagating `def_src` into `use_stmt`, a phi, would give the phi a source it cannot have: a non-vvar
    /// expression, or a stack vvar holding a floating-point value in a register phi (dephication would coalesce the
    /// register with the stack slot, which an integer reload of a float slot must not share a variable with).
    fn is_phi_source_mismatch(
        &self,
        def_src: &AilExpression,
        use_stmt: &AilStatement,
    ) -> ResultAndReason<bool> {
        if !use_stmt.is_phi_assignment() {
            return Ok(false);
        }
        let (use_dst, _) = assignment(use_stmt).expect("a phi assignment");
        let Some(src) = vvar_of(def_src) else {
            return Ok(true);
        };
        let use_dst = vvar_of(use_dst).expect("a phi assignment");
        if !(src.is(Stack) && !use_dst.is(Stack)) {
            return Ok(false);
        }
        // other slots (spills of integer registers, call results, loads) are reloaded as what they hold
        let Some(Def::Site(b, site)) = self.def(src.varid) else {
            return Ok(true);
        };
        let slot_def = self.blocks[b as usize].stmt(site.stmt_idx)?;
        Ok(match assignment(slot_def) {
            Some((_, slot_src)) => self.is_fp_valued(slot_src),
            None => true,
        })
    }

    /// Port of `is_vvar_propagatable` for an assignment to the vvar.
    fn is_vvar_propagatable(&self, vvar: &VVar<'_>, src: &AilExpression) -> ResultAndReason<bool> {
        if is_kind(src, ExpressionKind::Insert) {
            return Ok(false);
        }
        if vvar.is(TmpCategory) || vvar.is(Register) || vvar.is(Parameter) {
            return Ok(true);
        }
        if vvar.is(Stack) {
            let offset = vvar.stack_offset()?;
            if let Some(offsets) = &self.stack_arg_offsets
                && offsets.contains(&offset)
                && !is_kind(src, ExpressionKind::Phi)
            {
                return Ok(true);
            }
            if let Some(src_vvar) = vvar_of(src)
                && src_vvar.is(Stack)
                && src_vvar.stack_offset()? == offset
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // -- the passes ------------------------------------------------------------

    /// Propagate constants. Returns the phi vvars with the varids of their sources.
    fn propagate_constants(&mut self) -> ResultAndReason<IndexMap<i64, Vec<Option<i64>>>> {
        let py = self.py;
        // find constant and other propagatable assignments
        // mapping from phi_varid to source var IDs
        let mut phi_varids: IndexMap<i64, Vec<Option<i64>>> = IndexMap::new();
        for i in 0..self.site_defs.len() {
            let (varid, (b, site_idx)) = self
                .site_defs
                .get_index(i)
                .map(|(k, v)| (*k, *v))
                .expect("in range");
            if self.arg_defs.contains_key(&varid) {
                continue;
            }
            let block = &self.blocks[b as usize];
            let site = &block.du.vvar_defs[site_idx as usize];
            let Some(vvar) = vvar_of(&site.expr) else {
                continue;
            };
            if !(vvar.is(Register) || vvar.is(Parameter) || vvar.is(TmpCategory)) {
                continue;
            }
            let stmt = block.stmt(site.stmt_idx)?;
            let assign = assignment(stmt);
            if let Some((dst, src)) = assign {
                if vvar_of(dst).is_none_or(|d| d.varid != varid) {
                    // come back later, this is not the def you're looking for
                    continue;
                }
                if is_kind(src, ExpressionKind::Insert) {
                    // Do not propagate Inserts
                    // if this is not acceptable, just make sure we don't proagate inserts into the base of other
                    // inserts...
                    continue;
                }
                if let ExprInner::Phi { src_and_vvars } = &src.inner {
                    phi_varids.insert(
                        varid,
                        src_and_vvars
                            .iter()
                            .map(|e| e.vvar.as_ref().and_then(|v| vvar_of(v)).map(|v| v.varid))
                            .collect(),
                    );
                }
            }
            // is_const_assignment
            let const_value = assign.map(|(_, src)| src).filter(|src| {
                matches!(
                    src.inner,
                    ExprInner::Const { .. } | ExprInner::StackBaseOffset { .. }
                )
            });
            let mut value = const_value;
            if let Some(c) = const_value
                && tag_truthy(py, &c.header.tags, &TagKey::AlwaysPropagate)
            {
                // constant propagation
            } else if let Some(offsets) = &self.stack_arg_offsets
                && let Some((dst, src)) = assign
                && let Some(d) = vvar_of(dst)
                && d.is(Stack)
                && offsets.contains(&d.stack_offset()?)
                && !matches!(
                    src.inner,
                    ExprInner::Phi { .. }
                        | ExprInner::Call { .. }
                        | ExprInner::Macro { .. }
                        | ExprInner::FunctionLikeMacro { .. }
                )
            {
                // force propagation of stack variables to callsites; we set value to src, but const_value stays None
                // (never a call: a result slot in the argument area must not re-issue the call at every use)
                value = Some(src);
            } else if !vvar.is(Register) && !vvar.is(Parameter) {
                continue;
            }

            let Some(value) = value else {
                continue;
            };
            // replace wherever it's used
            let value = value.clone();
            let obj = wrap(py, &value)?;
            if let Some(c) = const_value {
                self.const_vvars.insert(
                    varid,
                    ConstVal {
                        expr: c.clone(),
                        obj: Some(obj.clone()),
                    },
                );
            }
            self.replace_at_uses(varid, &obj)?;
        }
        Ok(phi_varids)
    }

    /// The source varid whose constant a phi vvar takes, when the sources of the phi vvar all hold one constant.
    fn phi_const_source(
        &self,
        varid: i64,
        phi_varids: &IndexMap<i64, Vec<Option<i64>>>,
        py_phi_varids: &mut Option<Bound<'py, PyDict>>,
    ) -> ResultAndReason<Option<i64>> {
        let srcs = &phi_varids[&varid];
        if srcs.contains(&None) {
            return Ok(None);
        }
        // port of `_nonphi_src_varids` as a set
        let mut leaves: Vec<i64> = Vec::new();
        let mut seen: HashSet<i64> = HashSet::new(); // sufficient if we only store phi var IDs here
        let mut queue: Vec<i64> = srcs.iter().flatten().copied().collect();
        while let Some(v) = queue.pop() {
            match phi_varids.get(&v) {
                Some(inner) => {
                    if seen.insert(v) {
                        queue.extend(inner.iter().flatten().filter(|x| !seen.contains(*x)));
                    }
                }
                None => {
                    if !leaves.contains(&v) {
                        leaves.push(v);
                    }
                }
            }
        }
        if leaves.is_empty() || !leaves.iter().all(|v| self.const_vvars.contains_key(v)) {
            return Ok(None);
        }
        if leaves.len() == 1 {
            return Ok(Some(leaves[0]));
        }
        // the sources must hold the same constant
        let first = &self.const_vvars[&leaves[0]].expr.inner;
        for v in &leaves[1..] {
            let same = match (first, &self.const_vvars[v].expr.inner) {
                (ExprInner::Const { value: a }, ExprInner::Const { value: b }) => match (a, b) {
                    (ConstValue::Int(x), ConstValue::Int(y)) => x == y,
                    (ConstValue::BigInt(x), ConstValue::BigInt(y)) => x == y,
                    (ConstValue::Float(x), ConstValue::Float(y)) => x == y,
                    (ConstValue::Int(x), ConstValue::Float(y))
                    | (ConstValue::Float(y), ConstValue::Int(x)) => int_equals_float(*x, *y),
                    (ConstValue::Int(_), ConstValue::BigInt(_))
                    | (ConstValue::BigInt(_), ConstValue::Int(_)) => false,
                    _ => return Err(Stop::Unsupported("a phi source is a big float constant")),
                },
                (
                    ExprInner::StackBaseOffset { offset: a },
                    ExprInner::StackBaseOffset { offset: b },
                ) => a == b,
                _ => false,
            };
            if !same {
                return Ok(None);
            }
        }
        // The constant is the one of the first source in the iteration order of a Python set of varids, so we build
        // the sets with the Python helper.
        let py = self.py;
        if py_phi_varids.is_none() {
            let d = PyDict::new(py);
            for (k, v) in phi_varids {
                let s = PySet::empty(py)?;
                for x in v {
                    s.add(*x)?;
                }
                d.set_item(*k, s)?;
            }
            *py_phi_varids = Some(d);
        }
        let d = py_phi_varids.as_ref().expect("set above");
        let src_set = d.get_item(varid)?.expect("a phi vvar");
        let expanded = self.tables.nonphi_src_varids.bind(py).call1((src_set, d))?;
        let ints = PySet::empty(py)?;
        for x in expanded.try_iter()? {
            let x = x?;
            if !x.is_none() {
                ints.add(x)?;
            }
        }
        let first = ints
            .try_iter()?
            .next()
            .expect("a non-empty set")?
            .extract::<i64>()?;
        if !leaves.contains(&first) {
            return Err(Stop::Unsupported(
                "the phi sources do not expand like in Python",
            ));
        }
        Ok(Some(first))
    }

    /// Propagate constants through phi vvars until nothing changes.
    fn propagate_phi_constants(
        &mut self,
        phi_varids: &IndexMap<i64, Vec<Option<i64>>>,
    ) -> ResultAndReason<()> {
        let mut py_phi_varids = None;
        // find phi assignments whose source vvars are all constants/stackptrs
        // iterate until it reaches a fixed point
        let mut changed = true;
        while changed {
            changed = false;
            for varid in phi_varids.keys() {
                if self.const_vvars.contains_key(varid) {
                    continue;
                }
                let Some(Def::Site(_, site)) = self.def(*varid) else {
                    continue;
                };
                let vvar = vvar_of(&site.expr).expect("a vvar definition");
                if !vvar.is(Register) && !vvar.is(Parameter) {
                    continue;
                }
                let Some(src) = self.phi_const_source(*varid, phi_varids, &mut py_phi_varids)?
                else {
                    continue;
                };
                // replace it!
                let obj = self.const_obj(src)?;
                let expr = self.const_vvars[&src].expr.clone();
                self.const_vvars.insert(
                    *varid,
                    ConstVal {
                        expr,
                        obj: Some(obj.clone()),
                    },
                );
                self.replace_at_uses(*varid, &obj)?;
                changed = true;
            }
        }
        Ok(())
    }

    /// Propagate the expressions that a vvar is assigned across the function.
    fn propagate_expressions(&mut self) -> ResultAndReason<()> {
        // find all ret sites and indirect jump sites
        let mut exit_sites: HashSet<StmtRef> = HashSet::new();
        for (b, block) in self.blocks.iter().enumerate() {
            let n = block.len();
            if n > 0
                && matches!(
                    block.stmt(n - 1)?.inner,
                    StmtInner::Return { .. } | StmtInner::Jump { .. }
                )
            {
                exit_sites.insert((b as u32, n - 1));
            }
        }

        for i in 0..self.site_defs.len() {
            let (varid, (b, site_idx)) = self
                .site_defs
                .get_index(i)
                .map(|(k, v)| (*k, *v))
                .expect("in range");
            let Some(uses) = self.uses.get(&varid) else {
                continue;
            };
            if self.const_vvars.contains_key(&varid) || self.arg_defs.contains_key(&varid) {
                continue;
            }
            let uses = uses.clone();
            let du = self.blocks[b as usize].du.clone();
            let site = &du.vvar_defs[site_idx as usize];
            let def_ref: StmtRef = (b, site.stmt_idx);
            let (src, stmt_is_phi) = {
                let stmt = self.stmt(def_ref)?;
                let Some((dst, src)) = assignment(stmt) else {
                    continue;
                };
                if vvar_of(dst).is_none_or(|d| d.varid != varid) {
                    // come back later, this is not the def you're looking for
                    continue;
                }
                (src.clone(), stmt.is_phi_assignment())
            };
            let src: &AilExpression = &src;
            let vvar = vvar_of(&site.expr).expect("a vvar definition");
            let reg = vvar.is(Register);
            let param = vvar.is(Parameter);

            let n_distinct = self.count_distinct(&uses); // deduplicate
            // the distinct use statements, in the order of the use list
            let mut use_stmts: Vec<StmtRef> = Vec::new();
            for at in &uses {
                let s = self.use_stmt_ref(*at);
                if !use_stmts.contains(&s) {
                    use_stmts.push(s);
                }
            }
            let src_has_tmp = has_tmp_expr(src);

            if (reg || param)
                && uses.len() <= 2
                && is_kind(src, ExpressionKind::Load)
                && !src_has_tmp
            {
                // do we want to propagate this Load expression if it's used for less than twice?
                // it's often seen in the following pattern, where propagation will be beneficial:
                //    v0 = Load(...)
                //    if (!v0) {
                //       v1 = v0 + 1;
                //    }
                let mut can_replace = true;
                for s in &use_stmts {
                    if self.has_store_between(def_ref, *s)? {
                        can_replace = false;
                    }
                }
                if can_replace {
                    // we can propagate this load because there is no store between its def and use
                    self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                    continue;
                }
            }

            // a special case: in a typical switch-case construct, a variable may be used once for comparison
            // for the default case and then used again for constructing the jump target. we can propagate this
            // variable for such cases.
            if (reg || vvar.is(Stack))
                && n_distinct == 2
                && !stmt_is_phi
                && use_stmts.len() == 2
                && self.is_switch_case_use(use_stmts[0], use_stmts[1])?
                && !src_has_tmp
            {
                self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                // mark the vvar as dead and should be removed
                self.dead_vvar_ids.push(varid);
                continue;
            }

            if reg && is_cmpf_status_word(src) {
                // each use tests the status word on its own (e.g., ZF in one block and PF in another); copy it to
                // every use so that the peephole optimizer sees the comparison it tests
                let mut any_phi = false;
                for s in &use_stmts {
                    any_phi |= self.stmt(*s)?.is_phi_assignment();
                }
                if !any_phi {
                    self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                    continue;
                }
            }

            if self.is_vvar_propagatable(&vvar, src)? {
                if n_distinct == 1 {
                    let use_ref = use_stmts[0];
                    let (mismatch, use_is_phi, same_slot) = {
                        let use_stmt = self.stmt(use_ref)?;
                        let use_is_phi = use_stmt.is_phi_assignment();
                        let same_slot = use_is_phi
                            && match (vvar_of(src), assignment(use_stmt)) {
                                (Some(s), Some((use_dst, _))) => {
                                    let d = vvar_of(use_dst).expect("a phi assignment");
                                    s.oident == d.oident && s.category == d.category
                                }
                                _ => false,
                            };
                        (
                            self.is_phi_source_mismatch(src, use_stmt)?,
                            use_is_phi,
                            same_slot,
                        )
                    };
                    if !mismatch
                        && only_has_kinds(src, self.tables.const_vvar_load)
                        && !self.has_store_between(def_ref, use_ref)?
                        && !src_has_tmp
                    {
                        // we can propagate this load because there is no store between its def and use
                        self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                        continue;
                    }
                    if only_has_kinds(src, self.tables.const_vvar) && !src_has_tmp {
                        // if the useloc is a phi assignment statement, ensure that src is the same as the phi
                        // variable
                        if !use_is_phi || same_slot {
                            self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                        }
                        continue;
                    }
                } else if only_has_kinds(src, self.tables.const_vvar) {
                    let mut non_exit: Vec<StmtRef> = Vec::new();
                    let mut exit_counts: HashMap<StmtRef, usize> = HashMap::new();
                    for at in &uses {
                        let s = self.use_stmt_ref(*at);
                        if exit_sites.contains(&s) {
                            *exit_counts.entry(s).or_default() += 1;
                        } else {
                            non_exit.push(s);
                        }
                    }
                    if exit_counts.values().all(|c| *c == 1) {
                        if non_exit.len() == 1 {
                            // this vvar is used once if we exclude its uses at ret sites or jump sites, and
                            // used at most once at every exit site. we can propagate it
                            self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                            continue;
                        }
                        if !non_exit.is_empty()
                            && non_exit.iter().all(|s| *s == non_exit[0])
                            && !has_ite_expr(src)
                            && !src_has_tmp
                            && src.header.depth <= 3
                            && !has_ite_stmt(self.stmt(non_exit[0])?)
                        {
                            // remove duplicate use locs (e.g., if the variable is used multiple times by the
                            // same statement) - but ensure stmt is simple enough
                            self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                            continue;
                        }
                    }
                }
            }

            // special logic for global variables: if it's used once or multiple times, and the variable is never
            // updated before it's used, we will propagate the load
            if (reg || param) && !src_has_tmp {
                let mut inner = src;
                // unpack conversions
                while let ExprInner::Convert { operand, .. } = &inner.inner {
                    inner = operand;
                }
                if let ExprInner::Load { addr, .. } = &inner.inner
                    && let ExprInner::Const { value } = &addr.inner
                {
                    let gv_addr = match value {
                        ConstValue::Int(v) => *v,
                        ConstValue::BigInt(_) => {
                            return Err(Stop::Unsupported("a global address is a big integer"));
                        }
                        ConstValue::Float(_) => continue,
                    };
                    let gv_size = (inner.header.bits / 8) as i128;
                    let mut updated = false;
                    for s in &use_stmts {
                        updated |=
                            self.is_global_variable_updated(varid, gv_addr, gv_size, def_ref, *s)?;
                    }
                    if !updated {
                        self.replace_at_distinct_uses(&uses, n_distinct, src)?;
                        continue;
                    }
                }
            }
        }
        Ok(())
    }

    /// The used varids, in first-use order, that are function arguments or that a register in `reg_offsets` holds.
    /// Port of `UsesDefs.register_use_ids`.
    fn register_use_ids(&self, reg_offsets: &[i64]) -> Vec<i64> {
        let is_reg = |site: &VVarSite| {
            matches!(
                &site.expr.inner,
                ExprInner::VirtualVariable {
                    category: Register,
                    oident: OIdent::Int(offset),
                    ..
                } if reg_offsets.contains(offset)
            )
        };
        let mut ids = Vec::new();
        for (varid, sites) in &self.uses {
            let hit = self.arg_defs.contains_key(varid)
                || is_reg(self.use_site(sites[0]))
                || self.site_defs.get(varid).is_some_and(|(b, i)| {
                    is_reg(&self.blocks[*b as usize].du.vvar_defs[*i as usize])
                });
            if hit {
                ids.push(*varid);
            }
        }
        ids
    }

    fn is_last_reg_write_in_insn(
        &self,
        def: StmtRef,
        ins_addr: Addr,
        reg_offset: i64,
    ) -> ResultAndReason<bool> {
        let block = &self.blocks[def.0 as usize];
        let stmts = block.stmts()?;
        match assignment(&stmts[def.1].stmt) {
            Some((_, src)) if !is_kind(src, ExpressionKind::Phi) => {}
            _ => return Ok(false),
        }
        for (i, later) in stmts.iter().enumerate().skip(def.1 + 1) {
            if block.du.ins_addrs[i] != Some(ins_addr) {
                break;
            }
            if let Some((dst, _)) = assignment(&later.stmt)
                && matches!(
                    &dst.inner,
                    ExprInner::VirtualVariable {
                        category: Register,
                        oident: OIdent::Int(offset),
                        ..
                    } if *offset == reg_offset
                )
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Stack offset held by an sp/bp vvar at one of its uses. An SSA vvar holds what its definition wrote, which is
    /// not necessarily the offset before the use's instruction: the use may have been propagated past a later sp
    /// update (`test byte [esp+1], 0x41; lea esp, [esp+4]; jne`). So take the offset after the defining instruction,
    /// or at the entry of the use's block (or function) when the vvar is defined outside the analyzed blocks.
    /// Phi sources and definitions that do not end their instruction's writes of the register (`leave` writes esp
    /// twice) fall back to the offset before the use's instruction.
    fn stack_base_offset_at_use(
        &self,
        sp: &mut SpTracker<'_, 'py>,
        varid: i64,
        use_ref: StmtRef,
        reg_offset: i64,
        func_addr: Option<Addr>,
    ) -> ResultAndReason<Option<i128>> {
        let use_block = &self.blocks[use_ref.0 as usize];
        let use_ins = use_block.du.ins_addrs[use_ref.1];
        if use_block.stmt(use_ref.1)?.is_phi_assignment() {
            return sp.offset(use_ins, reg_offset, false);
        }
        let mut sb_offset = None;
        match self.def(varid) {
            None | Some(Def::Extern(_)) => {
                if self.function_mode && func_addr.is_some() {
                    // live-in at function entry
                    sb_offset = sp.offset(func_addr, reg_offset, false)?;
                } else {
                    // defined in another block: live-in at the entry of the use's block
                    let entry_ins = use_block.du.ins_addrs.iter().flatten().next().copied();
                    if entry_ins.is_some() {
                        sb_offset = sp.offset(entry_ins, reg_offset, false)?;
                    }
                }
            }
            Some(Def::Site(b, site)) => {
                let def_ins = self.blocks[b as usize].du.ins_addrs[site.stmt_idx];
                if let Some(ins) = def_ins
                    && def_ins != use_ins
                    && self.is_last_reg_write_in_insn((b, site.stmt_idx), ins, reg_offset)?
                {
                    sb_offset = sp.offset(def_ins, reg_offset, true)?;
                }
            }
        }
        if sb_offset.is_some() {
            return Ok(sb_offset);
        }
        sp.offset(use_ins, reg_offset, false)
    }

    /// Replace the uses of the stack pointer and the base pointer with stack base offsets.
    fn propagate_stack_pointers(
        &mut self,
        tracker: &Bound<'py, PyAny>,
        arch: &ArchInfo,
        bp_as_gpr: &Bound<'py, PyAny>,
        func_addr: Option<Addr>,
        manager: &Bound<'py, Manager>,
    ) -> ResultAndReason<()> {
        let py = self.py;
        let ArchInfo(sp_offset, bp_offset, sp_bits, bp_bits, arch_bits) = *arch;
        let reg_offsets: Vec<i64> = [sp_offset, bp_offset].into_iter().flatten().collect();
        let mut sp = SpTracker {
            tracker,
            memo: HashMap::new(),
        };
        let mut bp_as_gpr_value: Option<bool> = None;
        // only uses of sp and bp are rewritten. function arguments are looked at as well: they replace the
        // definitions in the blocks
        for varid in self.register_use_ids(&reg_offsets) {
            let uses = self.uses[&varid].clone();
            let known = self.def(varid).map(|d| d.vvar()).filter(|e| {
                vvar_of(e).is_some_and(|v| v.is(Register) || v.is(Parameter) || v.is(TmpCategory))
            });
            let vvar_expr = match known {
                Some(e) => e,
                None => &self.use_site(uses[0]).expr,
            };
            let vvar = vvar_of(vvar_expr).expect("a vvar");
            if !vvar.is(Register) {
                continue;
            }
            let OIdent::Int(offset) = vvar.oident else {
                continue;
            };
            let offset = *offset;
            let vvar_bits = vvar_expr.header.bits;
            let (reg_offset, reg_bits) = if Some(offset) == sp_offset {
                (offset, sp_bits)
            } else if Some(offset) == bp_offset {
                let as_gpr = match bp_as_gpr_value {
                    Some(v) => v,
                    None => {
                        let v = bp_as_gpr.call0()?.is_truthy()?;
                        bp_as_gpr_value = Some(v);
                        v
                    }
                };
                if as_gpr {
                    continue;
                }
                (offset, bp_bits)
            } else {
                continue;
            };
            let n_distinct = self.count_distinct(&uses);
            for (key, use_ref) in self.ordered_uses(&uses, n_distinct)? {
                let Some(sb_offset) =
                    self.stack_base_offset_at_use(&mut sp, varid, use_ref, reg_offset, func_addr)?
                else {
                    continue;
                };
                if arch_bits > u8::MAX as u32 {
                    return Err(Stop::Unsupported("the architecture is wider than 255 bits"));
                }
                let mut value = AilExpression {
                    header: ExprHeader::new(
                        manager.borrow_mut().next_atom(),
                        1,
                        arch_bits,
                        Tags::default(),
                    ),
                    inner: ExprInner::StackBaseOffset {
                        offset: crate::ailment::to_signed_i(sb_offset, arch_bits) as i64,
                    },
                };
                if let Some(reg_bits) = reg_bits
                    && vvar_bits < reg_bits
                {
                    // truncation needed
                    value = AilExpression {
                        header: ExprHeader::new(
                            manager.borrow_mut().next_atom(),
                            value.header.depth + 1,
                            vvar_bits,
                            Tags::default(),
                        ),
                        inner: ExprInner::Convert {
                            operand: Arc::new(value),
                            from_bits: reg_bits,
                            to_bits: vvar_bits,
                            is_signed: false,
                            from_type: ConvertType::TypeInt,
                            to_type: ConvertType::TypeInt,
                            rounding_mode: None,
                            vector_count: None,
                        },
                    };
                }
                let value = wrap(py, &value)?;
                self.replace(use_ref, &key, &value, false)?;
            }
        }
        Ok(())
    }

    /// The distinct uses of a tmp in the iteration order of the Python set of `(Tmp, statement index)` pairs.
    fn ordered_tmp_uses(
        &self,
        groups: &[&Vec<TmpSite>],
        n_distinct: usize,
    ) -> ResultAndReason<Vec<(Bound<'py, PyAny>, usize)>> {
        let py = self.py;
        if n_distinct == 1 {
            let site = &groups[0][0];
            return Ok(vec![(wrap(py, &site.expr())?, site.stmt_idx)]);
        }
        let set = tmp_use_set(py, groups[0])?;
        for g in &groups[1..] {
            set.call_method1(intern!(py, "__ior__"), (tmp_use_set(py, g)?,))?;
        }
        if set.len() != n_distinct {
            return Err(Stop::Unsupported(
                "tmp uses do not deduplicate like a Python set",
            ));
        }
        let mut out = Vec::with_capacity(n_distinct);
        for entry in set.iter() {
            out.push((entry.get_item(0)?, entry.get_item(1)?.extract::<usize>()?));
        }
        Ok(out)
    }

    /// Propagate the definitions of tmps inside each block.
    fn propagate_tmps(&mut self) -> ResultAndReason<()> {
        let py = self.py;
        for b in 0..self.blocks.len() {
            let du = self.blocks[b].du.clone();
            if du.tmp_defs.is_empty() || du.tmp_use_groups.is_empty() {
                continue;
            }
            // the last definition of a tmp counts, and the uses of a tmp of every width are one entry
            let defs: HashMap<i64, usize> = du.tmp_defs.iter().map(|(t, _, s)| (*t, *s)).collect();
            let mut merged: IndexMap<i64, Vec<&Vec<TmpSite>>> = IndexMap::new();
            for ((tmp_idx, _), sites) in &du.tmp_use_groups {
                if defs.contains_key(tmp_idx) {
                    merged.entry(*tmp_idx).or_default().push(sites);
                }
            }
            for (tmp_idx, groups) in merged {
                // take a look at the definition and propagate the definition if supported
                let def_idx = defs[&tmp_idx];
                let src = {
                    let Some((_, src)) = assignment(self.blocks[b].stmt(def_idx)?) else {
                        continue;
                    };
                    src.clone()
                };
                let src: &AilExpression = &src;

                // the number of distinct uses
                let mut reps: Vec<(usize, AilExpression)> = Vec::new();
                for site in groups.iter().flat_map(|g| g.iter()) {
                    let e = site.expr();
                    if !reps.iter().any(|(s, r)| {
                        *s == site.stmt_idx
                            && r.cached_hash_or_compute() == e.cached_hash_or_compute()
                            && r.eq_ail(&e)
                    }) {
                        reps.push((site.stmt_idx, e));
                    }
                }
                let n_uses = reps.len();

                let value: Bound<'py, PyAny>;
                let mut check_stores = false;
                if is_kind(src, ExpressionKind::Const)
                    || (!self.only_consts && is_kind(src, ExpressionKind::StackBaseOffset))
                {
                    // we can propagate it!
                    value = wrap(py, src)?;
                } else if only_has_kinds(src, self.tables.const_vvar_tmp) {
                    if n_uses > 1 && src.header.depth > 4 {
                        // duplicating a deep expression into every use overfolds (e.g., a rewritten adc carry
                        // feeding the result, DEP2, and NDEP of the next adc); keep it as a variable instead
                        continue;
                    }
                    // we can propagate it!
                    value = match vvar_of(src) {
                        Some(v) if self.const_vvars.contains_key(&v.varid) => {
                            self.const_obj(v.varid)?
                        }
                        _ => wrap(py, src)?,
                    };
                } else if n_uses <= 2 && only_has_kinds(src, self.tables.const_vvar_load_dirty) {
                    // port of `get_dirty_exprs` and `dirty_has_side_effects`
                    let mut n_dirty = 0;
                    let mut side_effects = false;
                    let pure = &self.tables.pure_dirty_helpers;
                    walk_stmt(self.blocks[b].stmt(def_idx)?, &mut |node| {
                        if let Some(AilExpression {
                            inner: ExprInner::DirtyExpression(d),
                            ..
                        }) = node
                        {
                            n_dirty += 1;
                            side_effects |= d.mfx.is_some() && !pure.contains(&d.callee);
                        }
                        Walk::Descend
                    });
                    if n_dirty > 0 && (n_uses > 1 || side_effects) {
                        // a dirty helper is never duplicated (rdtsc), and one with side effects (fldenv) stays
                        // where it is
                        continue;
                    }
                    value = wrap(py, src)?;
                    check_stores = true;
                } else {
                    continue;
                }

                for (key, use_idx) in self.ordered_tmp_uses(&groups, n_uses)? {
                    if check_stores {
                        let (Some(def_ins), Some(use_ins)) =
                            (du.ins_addrs[def_idx], du.ins_addrs[use_idx])
                        else {
                            return Err(Stop::Unsupported(
                                "a statement has no instruction address",
                            ));
                        };
                        // we can propagate this load because either we do not consider memory aliasing problem
                        // within the same instruction (blocks must be originally lifted with
                        // CROSS_INSN_OPT=False), or there is no store between its def and use.
                        if def_ins != use_ins && self.blocks[b].has_store(def_idx + 1, use_idx)? {
                            continue;
                        }
                    }
                    self.replace((b as u32, use_idx), &key, &value, true)?;
                }
            }
        }
        Ok(())
    }
}

/// The stack pointer tracker of the caller. We ask it once for each instruction and register.
struct SpTracker<'a, 'py> {
    tracker: &'a Bound<'py, PyAny>,
    memo: HashMap<(Option<Addr>, i64, bool), Option<i128>>,
}

impl<'py> SpTracker<'_, 'py> {
    /// `offset_after(ins_addr, reg_offset)` if `after`, else `offset_before(ins_addr, reg_offset)`.
    fn offset(
        &mut self,
        ins_addr: Option<Addr>,
        reg_offset: i64,
        after: bool,
    ) -> ResultAndReason<Option<i128>> {
        let key = (ins_addr, reg_offset, after);
        if let Some(v) = self.memo.get(&key) {
            return Ok(*v);
        }
        let py = self.tracker.py();
        let name: &Bound<'py, PyString> = if after {
            intern!(py, "offset_after")
        } else {
            intern!(py, "offset_before")
        };
        let r = self.tracker.call_method1(name, (ins_addr, reg_offset))?;
        let v = if r.is_none() {
            None
        } else {
            match r.extract::<i128>() {
                Ok(v) => Some(v),
                Err(_) => return Err(Stop::Unsupported("a stack offset is not a small integer")),
            }
        };
        self.memo.insert(key, v);
        Ok(v)
    }
}

/// Run `SPropagator` over blocks and fill `replacements`.
///
/// `blocks` is the block of block mode, or the blocks of `func_graph` in function mode. `arch_info` is
/// `(sp_offset, bp_offset, sp_bits, bp_bits, arch.bits)`. `bp_as_gpr` is called at most once.
///
/// Returns the set of dead vvar IDs. Raises ValueError on an input that the implementation does not support.
#[pyfunction]
#[pyo3(signature = (blocks, func_graph, func_args, only_consts, stack_arg_offsets, sp_tracker, arch_info, bp_as_gpr, func_addr, ail_manager, replacements))]
#[expect(clippy::too_many_arguments)]
pub fn spropagator_run<'py>(
    py: Python<'py>,
    blocks: &Bound<'py, PyAny>,
    func_graph: Option<&Bound<'py, PyAny>>,
    func_args: Option<&Bound<'py, PyAny>>,
    only_consts: bool,
    stack_arg_offsets: Option<&Bound<'py, PyAny>>,
    sp_tracker: Option<&Bound<'py, PyAny>>,
    arch_info: Option<ArchInfo>,
    bp_as_gpr: &Bound<'py, PyAny>,
    func_addr: Option<Addr>,
    ail_manager: &Bound<'py, PyAny>,
    replacements: &Bound<'py, PyDict>,
) -> PyResult<Bound<'py, PySet>> {
    let manager = ail_manager.cast::<Manager>().ok();
    match run(
        py,
        blocks,
        func_graph,
        func_args,
        only_consts,
        stack_arg_offsets,
        sp_tracker,
        arch_info,
        bp_as_gpr,
        func_addr,
        manager,
        replacements,
    ) {
        Ok(dead) => Ok(dead),
        Err(Stop::Err(e)) => Err(e),
        Err(Stop::Unsupported(reason)) => Err(PyValueError::new_err(format!(
            "SPropagator does not support this input: {reason}"
        ))),
    }
}

#[expect(clippy::too_many_arguments)]
fn run<'py>(
    py: Python<'py>,
    blocks: &Bound<'py, PyAny>,
    func_graph: Option<&Bound<'py, PyAny>>,
    func_args: Option<&Bound<'py, PyAny>>,
    only_consts: bool,
    stack_arg_offsets: Option<&Bound<'py, PyAny>>,
    sp_tracker: Option<&Bound<'py, PyAny>>,
    arch_info: Option<ArchInfo>,
    bp_as_gpr: &Bound<'py, PyAny>,
    func_addr: Option<Addr>,
    manager: Option<&Bound<'py, Manager>>,
    replacements: &Bound<'py, PyDict>,
) -> ResultAndReason<Bound<'py, PySet>> {
    let mut this = Run {
        py,
        tables: tables(py)?,
        blocks: Vec::new(),
        function_mode: func_graph.is_some(),
        func_graph,
        block_objs: Vec::new(),
        graph: None,
        site_defs: IndexMap::new(),
        arg_defs: HashMap::new(),
        uses: IndexMap::new(),
        only_consts,
        stack_arg_offsets: None,
        const_vvars: HashMap::new(),
        dead_vvar_ids: Vec::new(),
        out: replacements,
        inner: HashMap::new(),
        locs: HashMap::new(),
        loc_cls: ail_code_location(py)?,
        set_cls: py.get_type::<PySet>().into_any(),
    };

    // the blocks and their def/use sites
    let mut index: HashSet<(Addr, i64)> = HashSet::new();
    for item in blocks.try_iter()? {
        let item = item?;
        let Ok(block) = item.cast::<Block>() else {
            return Err(Stop::Unsupported("a block is not a Block"));
        };
        let du = block_defuse(block)?;
        if !index.insert((du.addr, du.idx)) {
            return Err(Stop::Unsupported(
                "two blocks have the same address and index",
            ));
        }
        let list = block.borrow().statements.bind(py).clone();
        let bi = this.blocks.len() as u32;
        for (i, site) in du.vvar_defs.iter().enumerate() {
            this.site_defs.insert(site.varid, (bi, i as u32));
        }
        if du
            .extra_declared
            .iter()
            .any(|varid| !this.site_defs.contains_key(varid))
        {
            return Err(Stop::Unsupported("an extra_def tag was dropped"));
        }
        for (i, site) in du.vvar_uses.iter().enumerate() {
            this.uses
                .entry(site.varid)
                .or_default()
                .push((bi, i as u32));
        }
        this.blocks.push(BlockInfo {
            du,
            list,
            stmts: OnceCell::new(),
            stores: OnceCell::new(),
        });
        this.block_objs.push(item);
    }

    // update vvar definitions using function arguments
    if let Some(func_args) = func_args {
        for arg in func_args.try_iter()? {
            let arg = arg?;
            let Ok(arg) = arg.cast::<Expression>() else {
                return Err(Stop::Unsupported(
                    "a function argument is not an Expression",
                ));
            };
            let expr = arg.borrow().expr.clone();
            let Some(vvar) = vvar_of(&expr) else {
                return Err(Stop::Unsupported("a function argument is not a vvar"));
            };
            let varid = vvar.varid;
            if let Some(prev) = this.arg_defs.get(&varid)
                && !prev.eq_ail(&expr)
            {
                return Err(Stop::Unsupported(
                    "two function arguments have the same varid",
                ));
            }
            this.arg_defs.insert(varid, expr);
        }
    }
    if let Some(offsets) = stack_arg_offsets {
        match offsets.extract::<HashSet<i64>>() {
            Ok(v) => this.stack_arg_offsets = Some(v),
            Err(_) => {
                return Err(Stop::Unsupported(
                    "stack argument offsets are not small integers",
                ));
            }
        }
    }

    let phi_varids = this.propagate_constants()?;
    // function mode only
    if this.function_mode {
        this.propagate_phi_constants(&phi_varids)?;
        this.propagate_expressions()?;
    }
    if let Some(tracker) = sp_tracker {
        let Some(arch) = &arch_info else {
            return Err(Stop::Unsupported("no architecture information"));
        };
        let Some(manager) = manager else {
            return Err(Stop::Unsupported("the manager is not a Manager"));
        };
        this.propagate_stack_pointers(tracker, arch, bp_as_gpr, func_addr, manager)?;
    }
    this.propagate_tmps()?;

    let dead = PySet::empty(py)?;
    for varid in &this.dead_vvar_ids {
        dead.add(*varid)?;
    }
    Ok(dead)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expr(bits: u32, depth: u32, inner: ExprInner) -> AilExpression {
        AilExpression {
            header: ExprHeader::new(0, depth, bits, Tags::default()),
            inner,
        }
    }

    fn constant(v: i128) -> AilExpression {
        expr(
            32,
            0,
            ExprInner::Const {
                value: ConstValue::Int(v),
            },
        )
    }

    fn vvar(varid: i64) -> AilExpression {
        expr(
            32,
            0,
            ExprInner::VirtualVariable {
                varid,
                category: Register,
                oident: OIdent::Int(16),
                reg_vvars: None,
            },
        )
    }

    fn tmp(tmp_idx: i64) -> AilExpression {
        expr(32, 0, ExprInner::Tmp { tmp_idx })
    }

    fn binop(op: AilBinaryOp, a: AilExpression, b: AilExpression) -> AilExpression {
        expr(
            32,
            1,
            ExprInner::BinaryOp {
                op,
                operands: [Arc::new(a), Arc::new(b)],
                signed: false,
                rounding_mode: None,
                vector_count: None,
                vector_size: None,
            },
        )
    }

    fn load(addr: AilExpression) -> AilExpression {
        expr(
            32,
            1,
            ExprInner::Load {
                addr: Arc::new(addr),
                endness: "Iend_LE".to_string(),
                guard: None,
                alt: None,
            },
        )
    }

    const CONST_VVAR: u32 = (1 << ExpressionKind::Const as u32)
        | (1 << ExpressionKind::VirtualVariable as u32)
        | (1 << ExpressionKind::BinaryOp as u32);

    #[test]
    fn whitelist_rejects_other_kinds() {
        let e = binop(AilBinaryOp::Add, vvar(1), constant(4));
        assert!(only_has_kinds(&e, CONST_VVAR));
        let e = binop(AilBinaryOp::Add, load(vvar(1)), constant(4));
        assert!(!only_has_kinds(&e, CONST_VVAR));
        assert!(only_has_kinds(
            &e,
            CONST_VVAR | (1 << ExpressionKind::Load as u32)
        ));
    }

    #[test]
    fn whitelist_rejects_a_symbol_target() {
        let jump = AilStatement {
            header: crate::ailment::ail_stmt::StmtHeader::new(0, Tags::default()),
            inner: StmtInner::Jump {
                target: CFGTarget::Symbol("exit".to_string()),
                target_idx: 0,
            },
        };
        let e = expr(
            32,
            1,
            ExprInner::MultiStatementExpression {
                stmts: vec![jump],
                expr: Arc::new(constant(1)),
            },
        );
        let mask = CONST_VVAR | (1 << ExpressionKind::MultiStatementExpression as u32);
        assert!(!only_has_kinds(&e, mask));
        assert!(!has_tmp_expr(&e));
    }

    #[test]
    fn tmp_and_ite_are_found_in_operands() {
        let e = binop(AilBinaryOp::Add, load(tmp(3)), constant(4));
        assert!(has_tmp_expr(&e));
        assert!(!has_ite_expr(&e));
        let ite = expr(
            32,
            1,
            ExprInner::ITE {
                cond: Arc::new(vvar(1)),
                iffalse: Arc::new(constant(0)),
                iftrue: Arc::new(constant(1)),
            },
        );
        assert!(has_ite_expr(&binop(AilBinaryOp::Add, ite, constant(4))));
    }

    #[test]
    fn stack_base_offset_operands_are_not_walked() {
        let e = expr(64, 1, ExprInner::StackBaseOffset { offset: -8 });
        assert!(!has_tmp_expr(&e));
        assert!(!only_has_kinds(&e, CONST_VVAR));
    }

    #[test]
    fn cmpf_status_word_through_masks_and_conversions() {
        let cmp = binop(AilBinaryOp::CmpF, vvar(1), constant(0));
        assert!(is_cmpf_status_word(&cmp));
        let masked = binop(AilBinaryOp::And, cmp.clone(), constant(0x45));
        assert!(is_cmpf_status_word(&masked));
        let converted = expr(
            8,
            2,
            ExprInner::Convert {
                operand: Arc::new(masked),
                from_bits: 32,
                to_bits: 8,
                is_signed: false,
                from_type: ConvertType::TypeInt,
                to_type: ConvertType::TypeInt,
                rounding_mode: None,
                vector_count: None,
            },
        );
        assert!(is_cmpf_status_word(&converted));
        let deep = binop(AilBinaryOp::CmpF, load(vvar(1)), constant(0));
        assert!(!is_cmpf_status_word(&deep));
        assert!(!is_cmpf_status_word(&binop(
            AilBinaryOp::Add,
            vvar(1),
            constant(0)
        )));
    }

    #[test]
    fn const_target_equality() {
        assert!(const_equals(&ConstValue::Int(0x1000), 0x1000));
        assert!(!const_equals(&ConstValue::Int(0x1000), 0x1001));
        assert!(const_equals(&ConstValue::Float(4096.0), 0x1000));
        assert!(!const_equals(&ConstValue::Float(4096.5), 0x1000));
        assert!(!int_equals_float(0, f64::NAN));
        assert!(!int_equals_float(0, f64::INFINITY));
    }
}
