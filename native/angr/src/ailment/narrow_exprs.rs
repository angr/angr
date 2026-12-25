//! Expression narrowing pass for AILSimplifier._narrow_exprs.
//!
//! Port of AILSimplifier._narrow_exprs, EffectiveSizeExtractor, and ExpressionNarrower.

use std::collections::VecDeque;
use std::sync::Arc;

use indexmap::IndexMap;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ailment::CmpMode;
use crate::ailment::ail_expr::{
    AilExpression, CFGTarget, DirtyExpr, ExprHeader, ExprInner, Expression, OIdent, PhiEntry,
    StructExpr,
};
use crate::ailment::ail_stmt::{AilStatement, Statement, StmtHeader, StmtInner};
use crate::ailment::block::Block;
use crate::ailment::const_value::ConstValue;
use crate::ailment::enums::{ConvertType, VirtualVariableCategory};
use crate::ailment::manager::Manager;
use crate::ailment::ops::AilBinaryOp;
use crate::ailment::ssa::UsesDefs;
use crate::ailment::tags::{TagExtra, TagKey};

// ---------------------------------------------------------------------------
// Helpers on AIL AST
// ---------------------------------------------------------------------------

fn expr_eq(a: &AilExpression, b: &AilExpression) -> bool {
    a.cmp_ail::<{ CmpMode::Eq.as_u8() }>(b)
}

fn is_phi_assignment(stmt: &AilStatement) -> bool {
    matches!(
        &stmt.inner,
        StmtInner::Assignment { dst, src }
            if matches!(dst.inner, ExprInner::VirtualVariable { .. })
                && matches!(src.inner, ExprInner::Phi { .. })
    )
}

fn const_as_i128(value: &ConstValue) -> Option<i128> {
    match value {
        ConstValue::Int(v) => Some(*v),
        ConstValue::BigInt(b) => b.try_into().ok(),
        ConstValue::Float(_) => None,
    }
}

fn const_eq_u128(value: &ConstValue, target: u128) -> bool {
    match value {
        ConstValue::Int(v) => *v >= 0 && (*v as u128) == target,
        ConstValue::BigInt(b) => u128::try_from(b).ok() == Some(target),
        ConstValue::Float(_) => false,
    }
}

fn is_lsb_overwrite(expr: &AilExpression) -> bool {
    let ExprInner::Insert {
        offset,
        value,
        endness,
        ..
    } = &expr.inner
    else {
        return false;
    };
    let ExprInner::Const { value: off_val } = &offset.inner else {
        return false;
    };
    let Some(off) = const_as_i128(off_val) else {
        return false;
    };
    if endness == "Iend_LE" {
        off == 0
    } else {
        off * 8 + i128::from(value.header.bits) == i128::from(expr.header.bits)
    }
}

/// Port of angr.utils.ail.is_expr_used_as_reg_base_value.
fn is_expr_used_as_reg_base_value(
    stmt: &AilStatement,
    expr: &AilExpression,
    phi_sources: &FxHashMap<i64, FxHashSet<i64>>,
) -> bool {
    let StmtInner::Assignment { dst, src } = &stmt.inner else {
        return false;
    };
    let ExprInner::VirtualVariable {
        varid: dst_varid,
        category: VirtualVariableCategory::Register,
        ..
    } = &dst.inner
    else {
        return false;
    };
    let ExprInner::VirtualVariable {
        varid: expr_varid,
        category: VirtualVariableCategory::Register,
        ..
    } = &expr.inner
    else {
        return false;
    };
    let Some(srcs) = phi_sources.get(expr_varid) else {
        return false;
    };
    if !srcs.contains(dst_varid) {
        return false;
    }
    let ExprInner::BinaryOp {
        op: AilBinaryOp::Or,
        operands,
        ..
    } = &src.inner
    else {
        return false;
    };

    for op0 in operands.iter() {
        let op1 = if op0.header.idx == operands[1].header.idx {
            &operands[0]
        } else {
            &operands[1]
        };
        if let ExprInner::Convert {
            from_type: ConvertType::TypeInt,
            to_type: ConvertType::TypeInt,
            from_bits,
            to_bits,
            ..
        } = &op1.inner
            && from_bits < to_bits
            && *to_bits <= 128
        {
            let hi_mask = if *to_bits == 128 {
                u128::MAX
            } else {
                (1u128 << *to_bits) - 1
            };
            let lo_mask = (1u128 << *from_bits) - 1;
            let expected_mask = hi_mask ^ lo_mask;
            if let ExprInner::BinaryOp {
                op: AilBinaryOp::And,
                operands: and_ops,
                ..
            } = &op0.inner
            {
                if let (ExprInner::Const { value }, ExprInner::VirtualVariable { varid, .. }) =
                    (&and_ops[0].inner, &and_ops[1].inner)
                    && const_eq_u128(value, expected_mask)
                    && varid == expr_varid
                {
                    return true;
                }
                if let (ExprInner::VirtualVariable { varid, .. }, ExprInner::Const { value }) =
                    (&and_ops[0].inner, &and_ops[1].inner)
                    && const_eq_u128(value, expected_mask)
                    && varid == expr_varid
                {
                    return true;
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// EffectiveSizeExtractor (pure Rust port)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct EffectiveSizeExtractor {
    /// varid -> {occurrence idx -> (lo_bits, hi_bits)}
    vvar_effective_bits: FxHashMap<i64, FxHashMap<i64, (u32, u32)>>,
    /// varid -> (lo_bits, hi_bits) for vvars that are (possibly narrowed) call arguments
    vvar_call_arg_effective_bits: FxHashMap<i64, (u32, u32)>,
    /// varids of vvars that are used as the base expression of an Insert
    vvars_used_as_insert_base: FxHashSet<i64>,
}

impl EffectiveSizeExtractor {
    fn from_statement(stmt: &AilStatement) -> Self {
        let mut ext = Self::default();
        ext.walk_stmt(stmt);
        ext
    }

    fn record_vvar_occurrence(
        &mut self,
        expr: &AilExpression,
        varid: i64,
        constraint: Option<(u32, u32)>,
    ) {
        let per_idx = self.vvar_effective_bits.entry(varid).or_default();
        match (per_idx.get_mut(&expr.header.idx), constraint) {
            (None, None) => {
                per_idx.insert(expr.header.idx, (0, expr.header.bits));
            }
            (Some(_), None) => {}
            (None, Some(c)) => {
                per_idx.insert(expr.header.idx, c);
            }
            (Some(existing), Some(c)) => {
                existing.0 = existing.0.min(c.0);
                existing.1 = existing.1.max(c.1);
            }
        }
    }

    fn walk_stmt(&mut self, stmt: &AilStatement) {
        match &stmt.inner {
            StmtInner::Assignment { dst, src } | StmtInner::WeakAssignment { dst, src } => {
                self.walk_expr(dst, None);
                self.walk_expr(src, None);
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
                self.walk_expr(addr, None);
                self.walk_expr(data_lo, None);
                if let Some(e) = data_hi {
                    self.walk_expr(e, None);
                }
                self.walk_expr(expd_lo, None);
                if let Some(e) = expd_hi {
                    self.walk_expr(e, None);
                }
                self.walk_expr(old_lo, None);
                if let Some(e) = old_hi {
                    self.walk_expr(e, None);
                }
            }
            StmtInner::SideEffectStatement { expr, ret_expr, .. } => {
                if let ExprInner::Call {
                    args: Some(args), ..
                } = &expr.inner
                {
                    self.walk_call_args(args);
                }
                if let Some(ret) = ret_expr {
                    self.walk_expr(ret, None);
                }
            }
            StmtInner::Store {
                addr, data, guard, ..
            } => {
                self.walk_expr(addr, None);
                self.walk_expr(data, None);
                if let Some(g) = guard {
                    self.walk_expr(g, None);
                }
            }
            StmtInner::Jump { target, .. } => {
                if let CFGTarget::Expr(e) = target {
                    self.walk_expr(e, None);
                }
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                ..
            } => {
                self.walk_expr(condition, None);
                if let Some(CFGTarget::Expr(e)) = true_target {
                    self.walk_expr(e, None);
                }
                if let Some(CFGTarget::Expr(e)) = false_target {
                    self.walk_expr(e, None);
                }
            }
            StmtInner::Return { ret_exprs } => {
                for e in ret_exprs {
                    self.walk_expr(e, None);
                }
            }
            StmtInner::DirtyStatement { dirty } => {
                self.walk_expr(dirty, None);
            }
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable, ..
            } => {
                self.walk_expr(switch_variable, None);
            }
            StmtInner::Label { .. } | StmtInner::NoOp => {}
        }
    }

    fn walk_call_args(&mut self, args: &[AilExpression]) {
        for arg in args {
            let mut handled = false;
            if let ExprInner::Convert {
                from_bits,
                to_bits,
                operand,
                ..
            } = &arg.inner
                && to_bits < from_bits
                && let ExprInner::VirtualVariable { varid, .. } = &operand.inner
            {
                handled = true;
                self.vvar_call_arg_effective_bits
                    .insert(*varid, (0, *to_bits));
            }
            if let ExprInner::Extract { base, offset, .. } = &arg.inner
                && let ExprInner::Const { value: off_val } = &offset.inner
                && let Some(off) = const_as_i128(off_val)
                && let ExprInner::VirtualVariable { varid, .. } = &base.inner
            {
                handled = true;
                let off_bits = (off * 8) as u32;
                self.vvar_call_arg_effective_bits
                    .insert(*varid, (off_bits, off_bits + arg.header.bits));
            }
            if !handled {
                self.walk_expr(arg, None);
            }
        }
    }

    fn walk_expr(&mut self, expr: &AilExpression, cur_bits: Option<(u32, u32)>) {
        match &expr.inner {
            ExprInner::VirtualVariable { varid, .. } => {
                self.record_vvar_occurrence(expr, *varid, cur_bits);
            }
            ExprInner::Insert {
                base,
                offset,
                value,
                ..
            } => {
                self.walk_expr(base, None);
                if let ExprInner::VirtualVariable { varid, .. } = &base.inner {
                    self.vvars_used_as_insert_base.insert(*varid);
                }
                self.walk_expr(offset, None);
                self.walk_expr(value, None);
            }
            ExprInner::Extract { base, offset, .. } => {
                if let ExprInner::Const { value: off_val } = &offset.inner
                    && let Some(off) = const_as_i128(off_val)
                {
                    let offset_bits = (off * 8) as u32;
                    self.walk_expr(base, Some((offset_bits, offset_bits + expr.header.bits)));
                } else {
                    self.walk_expr(base, None);
                }
                self.walk_expr(offset, None);
            }
            ExprInner::Load { addr, .. } => {
                self.walk_expr(addr, None);
            }
            ExprInner::Call { args, .. } => {
                if let Some(args) = args {
                    self.walk_call_args(args);
                }
            }
            ExprInner::BinaryOp { op, operands, .. } => {
                let effective_bits = cur_bits.unwrap_or((0, expr.header.bits));
                let mut op0_bits = None;
                let mut op1_bits = None;
                if *op == AilBinaryOp::And
                    && let ExprInner::Const { value } = &operands[1].inner
                {
                    let bits = match const_as_i128(value) {
                        Some(0xFF) => (0, 8),
                        Some(0xFFFF) => (0, 16),
                        Some(0xFFFF_FFFF) => (0, 32),
                        Some(0xFFFF_FFFF_FFFF_FFFF) => (0, 64),
                        _ => effective_bits,
                    };
                    op0_bits = Some(bits);
                } else if matches!(
                    op,
                    AilBinaryOp::Add
                        | AilBinaryOp::Sub
                        | AilBinaryOp::Mul
                        | AilBinaryOp::Xor
                        | AilBinaryOp::Or
                        | AilBinaryOp::And
                ) {
                    op0_bits = Some(effective_bits);
                    op1_bits = Some(effective_bits);
                } else if *op == AilBinaryOp::Shl {
                    op0_bits = Some(effective_bits);
                }
                self.walk_expr(&operands[0], op0_bits);
                self.walk_expr(&operands[1], op1_bits);
            }
            ExprInner::UnaryOp { operand, .. } => {
                self.walk_expr(operand, None);
            }
            ExprInner::Convert {
                operand,
                from_bits,
                to_bits,
                from_type,
                to_type,
                vector_count,
                ..
            } => {
                let effective_bits = if *from_type == ConvertType::TypeFp
                    || *to_type == ConvertType::TypeFp
                    || vector_count.is_some()
                {
                    (0, *from_bits)
                } else {
                    match cur_bits {
                        Some(cb) if cb.1 <= *to_bits => cb,
                        _ => (0, *to_bits),
                    }
                };
                self.walk_expr(operand, Some(effective_bits));
            }
            ExprInner::Reinterpret { operand, .. } => {
                self.walk_expr(operand, None);
            }
            ExprInner::ITE {
                cond,
                iftrue,
                iffalse,
            } => {
                self.walk_expr(cond, None);
                self.walk_expr(iftrue, None);
                self.walk_expr(iffalse, None);
            }
            ExprInner::DirtyExpression(d) => {
                for op in &d.operands {
                    self.walk_expr(op, None);
                }
            }
            ExprInner::VEXCCallExpression { operands, .. } => {
                for op in operands {
                    self.walk_expr(op, None);
                }
            }
            ExprInner::Phi { src_and_vvars } => {
                for entry in src_and_vvars {
                    if let Some(v) = &entry.vvar {
                        self.walk_expr(v, None);
                    }
                }
            }
            ExprInner::ComboRegister { registers } => {
                for r in registers {
                    self.walk_expr(r, None);
                }
            }
            ExprInner::IRegister { reg_offset, .. } => {
                self.walk_expr(reg_offset, None);
            }
            ExprInner::MultiStatementExpression { stmts, expr: inner } => {
                for s in stmts {
                    self.walk_stmt(s);
                }
                self.walk_expr(inner, None);
            }
            ExprInner::Struct(s) => {
                for f in s.fields.values() {
                    self.walk_expr(f, None);
                }
            }
            ExprInner::RustEnum { fields, .. } => {
                for f in fields {
                    self.walk_expr(f, None);
                }
            }
            ExprInner::Array { elements } => {
                for e in elements {
                    self.walk_expr(e, None);
                }
            }
            ExprInner::FunctionLikeMacro { args, .. } => {
                if let Some(args) = args {
                    for a in args {
                        self.walk_expr(a, None);
                    }
                }
            }
            ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. }
            | ExprInner::Let { .. } => {}
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UseType {
    Expr,
    CallArg,
    InsertBase,
    None,
}

fn get_or_build_extractor<'a>(
    cache: &'a mut FxHashMap<(usize, usize), EffectiveSizeExtractor>,
    key: (usize, usize),
    stmt: &AilStatement,
) -> &'a EffectiveSizeExtractor {
    cache
        .entry(key)
        .or_insert_with(|| EffectiveSizeExtractor::from_statement(stmt))
}

fn lsb_insert_base_dependency(
    stmt: &AilStatement,
    expr: &AilExpression,
    loc_key: (usize, usize),
    cache: &mut FxHashMap<(usize, usize), EffectiveSizeExtractor>,
    byte_width: u32,
) -> Option<(i64, u32)> {
    let ExprInner::VirtualVariable { varid, .. } = &expr.inner else {
        return None;
    };
    let StmtInner::Assignment { dst, src } = &stmt.inner else {
        return None;
    };
    let ExprInner::VirtualVariable {
        varid: dst_varid, ..
    } = &dst.inner
    else {
        return None;
    };
    let ExprInner::Insert { base, value, .. } = &src.inner else {
        return None;
    };
    if !is_lsb_overwrite(src) {
        return None;
    }
    let ExprInner::VirtualVariable {
        varid: base_varid, ..
    } = &base.inner
    else {
        return None;
    };
    if base_varid != varid || !value.header.bits.is_multiple_of(byte_width) {
        return None;
    }
    let walker = get_or_build_extractor(cache, loc_key, stmt);
    let occurrences = walker.vvar_effective_bits.get(varid);
    let only_base = match occurrences {
        Some(map) => map.len() == 1 && map.contains_key(&base.header.idx),
        None => false,
    };
    if !only_base || walker.vvar_call_arg_effective_bits.contains_key(varid) {
        return None;
    }
    Some((*dst_varid, value.header.bits / byte_width))
}

fn extract_expression_effective_size(
    stmt: &AilStatement,
    expr: &AilExpression,
    loc_key: (usize, usize),
    cache: &mut FxHashMap<(usize, usize), EffectiveSizeExtractor>,
    byte_width: u32,
) -> (Option<u32>, UseType) {
    let ExprInner::VirtualVariable { varid, .. } = &expr.inner else {
        return (None, UseType::None);
    };
    let walker = get_or_build_extractor(cache, loc_key, stmt);
    if let Some(by_occ) = walker.vvar_effective_bits.get(varid)
        && !by_occ.is_empty()
    {
        let highest_bit = by_occ.values().map(|&(_, hi)| hi).max().unwrap();
        return (Some(highest_bit / byte_width), UseType::Expr);
    }
    if let Some(&(_, hi)) = walker.vvar_call_arg_effective_bits.get(varid) {
        return (Some(hi / byte_width), UseType::CallArg);
    }
    if walker.vvars_used_as_insert_base.contains(varid) {
        return (None, UseType::InsertBase);
    }
    (None, UseType::None)
}

// ---------------------------------------------------------------------------
// Candidate analysis & phi-class fixed point
// ---------------------------------------------------------------------------

struct DefInfo {
    varid: i64,
    size: u32,
    category: VirtualVariableCategory,
    reg_offset: Option<i64>,
    /// (block_slot, stmt_idx) if defined in an active block, None if extern or missing
    loc: Option<(usize, usize)>,
}

struct NarrowCandidate {
    varid: i64,
    loc: Option<(usize, usize)>,
    to_size: u32,
    phi_vars: Vec<i64>,
    insert_deps: Vec<(i64, u32)>,
}

/// Union-Find for phi equivalence classes (matches _update_narrowing_sizes_for_phi_classes).
struct UnionFind {
    parent: FxHashMap<i64, i64>,
}

impl UnionFind {
    fn new() -> Self {
        Self {
            parent: FxHashMap::default(),
        }
    }

    fn ensure(&mut self, x: i64) {
        self.parent.entry(x).or_insert(x);
    }

    fn find(&mut self, x: i64) -> i64 {
        let mut root = x;
        while let Some(&p) = self.parent.get(&root) {
            if p == root {
                break;
            }
            root = p;
        }
        let mut cur = x;
        while let Some(&p) = self.parent.get(&cur) {
            if p == root {
                break;
            }
            self.parent.insert(cur, root);
            cur = p;
        }
        root
    }

    fn union(&mut self, a: i64, b: i64) {
        self.ensure(a);
        self.ensure(b);
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent.insert(ra, rb);
        }
    }
}

type NarrowableEntry = (i64, Option<(usize, usize)>, u32);

fn update_narrowing_sizes_for_phi_classes(
    narrowables: Vec<NarrowableEntry>,
    phi_sources: &FxHashMap<i64, FxHashSet<i64>>,
    mut vvar_to_narrowing_size: FxHashMap<i64, u32>,
) -> Vec<NarrowableEntry> {
    let mut uf = UnionFind::new();
    for (&phivarid, varids) in phi_sources {
        uf.ensure(phivarid);
        for &varid in varids {
            if vvar_to_narrowing_size.contains_key(&varid) {
                uf.union(phivarid, varid);
            }
        }
    }

    let keys: Vec<i64> = uf.parent.keys().copied().collect();
    let mut groups: FxHashMap<i64, Vec<i64>> = FxHashMap::default();
    for k in keys {
        let root = uf.find(k);
        groups.entry(root).or_default().push(k);
    }

    let mut dropped: FxHashSet<i64> = FxHashSet::default();
    for varids in groups.values() {
        if !varids
            .iter()
            .any(|v| vvar_to_narrowing_size.contains_key(v))
        {
            continue;
        }
        let mut max_size: Option<u32> = None;
        let mut has_none = false;
        for &v in varids {
            match vvar_to_narrowing_size.get(&v) {
                Some(&sz) => {
                    max_size = Some(max_size.map_or(sz, |m| m.max(sz)));
                }
                None => {
                    has_none = true;
                    break;
                }
            }
        }
        if has_none {
            for &v in varids {
                dropped.insert(v);
            }
            continue;
        }
        if let Some(max_sz) = max_size {
            for &v in varids {
                vvar_to_narrowing_size.insert(v, max_sz);
            }
        }
    }

    narrowables
        .into_iter()
        .filter(|(vid, _, _)| !dropped.contains(vid))
        .map(|(vid, loc, to_size)| {
            let final_sz = vvar_to_narrowing_size.get(&vid).copied().unwrap_or(to_size);
            (vid, loc, final_sz)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// ExpressionNarrower (pure Rust port of expression_narrower.py + AILBlockRewriter)
// ---------------------------------------------------------------------------

struct RustExpressionNarrower<'py, 'm> {
    py: Python<'py>,
    manager: &'m mut Manager,
    byte_width: u32,
    new_vvar_sizes: FxHashMap<i64, u32>,
    fp_narrowed_vvars: FxHashSet<i64>,
    translate_reg_name: &'py Bound<'py, PyAny>,
    replacement_param_vvars: Vec<AilExpression>,
    narrowed_any: bool,
}

impl<'py, 'm> RustExpressionNarrower<'py, 'm> {
    fn make_narrowed_vvar(&mut self, orig: &AilExpression, new_size: u32) -> AilExpression {
        let ExprInner::VirtualVariable {
            varid,
            category,
            oident,
            reg_vvars,
        } = &orig.inner
        else {
            unreachable!()
        };
        let new_expr = AilExpression {
            header: ExprHeader::new(
                orig.header.idx,
                0,
                new_size * self.byte_width,
                orig.header.tags.clone(),
            ),
            inner: ExprInner::VirtualVariable {
                varid: *varid,
                category: *category,
                oident: oident.clone(),
                reg_vvars: reg_vvars.clone(),
            },
        };
        if *category == VirtualVariableCategory::Parameter {
            self.replacement_param_vvars.push(new_expr.clone());
        }
        new_expr
    }

    fn rewrite_expr(&mut self, expr: &AilExpression) -> Option<AilExpression> {
        let mut cur: Option<AilExpression> = None;
        for _ in 0..16 {
            let input = cur.as_ref().unwrap_or(expr);
            let next = self.rewrite_expr_once(input);
            match next {
                None => return cur,
                Some(res) => {
                    if res.likes(input) {
                        return Some(res);
                    }
                    cur = Some(res);
                }
            }
        }
        cur
    }

    fn rewrite_expr_once(&mut self, expr: &AilExpression) -> Option<AilExpression> {
        match &expr.inner {
            ExprInner::VirtualVariable { varid, .. } => {
                let &new_size = self.new_vvar_sizes.get(varid)?;
                if new_size == expr.header.bits / 8 {
                    return None;
                }
                self.narrowed_any = true;
                let new_vvar = self.make_narrowed_vvar(expr, new_size);
                let is_fp = self.fp_narrowed_vvars.contains(varid) || expr.header.bits == 80;
                let conv_type = if is_fp {
                    ConvertType::TypeFp
                } else {
                    ConvertType::TypeInt
                };
                let conv_idx = self.manager.next_atom();
                let new_bits = new_vvar.header.bits;
                let depth = new_vvar.header.depth + 1;
                let tags = new_vvar.header.tags.clone();
                Some(AilExpression {
                    header: ExprHeader::new(conv_idx, depth, expr.header.bits, tags),
                    inner: ExprInner::Convert {
                        operand: Arc::new(new_vvar),
                        from_bits: new_bits,
                        to_bits: expr.header.bits,
                        is_signed: false,
                        from_type: conv_type,
                        to_type: conv_type,
                        rounding_mode: None,
                        vector_count: None,
                    },
                })
            }
            ExprInner::Load {
                addr,
                endness,
                guard,
                alt,
            } => {
                let new_addr = self.rewrite_expr(addr)?;
                if expr_eq(&new_addr, addr) {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Load {
                        addr: Arc::new(new_addr),
                        endness: endness.clone(),
                        guard: guard.clone(),
                        alt: alt.clone(),
                    },
                })
            }
            ExprInner::ComboRegister { registers } => {
                let mut changed = false;
                let mut new_regs = Vec::with_capacity(registers.len());
                for r in registers {
                    if let Some(nr) = self.rewrite_expr(r) {
                        changed = true;
                        new_regs.push(nr);
                    } else {
                        new_regs.push(r.clone());
                    }
                }
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::ComboRegister {
                        registers: new_regs,
                    },
                })
            }
            ExprInner::Call {
                target,
                args,
                arg_vvars,
            } => {
                let mut changed = false;
                let new_target = match target {
                    CFGTarget::Expr(e) => {
                        if let Some(ne) = self.rewrite_expr(e)
                            && !expr_eq(&ne, e)
                        {
                            changed = true;
                            CFGTarget::Expr(Arc::new(ne))
                        } else {
                            CFGTarget::Expr(e.clone())
                        }
                    }
                    other => other.clone(),
                };
                let new_args = if let Some(args) = args {
                    let mut v = Vec::with_capacity(args.len());
                    for a in args {
                        if let Some(na) = self.rewrite_expr(a) {
                            changed = true;
                            v.push(na);
                        } else {
                            v.push(a.clone());
                        }
                    }
                    Some(v)
                } else {
                    None
                };
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Call {
                        target: new_target,
                        args: new_args,
                        arg_vvars: arg_vvars.clone(),
                    },
                })
            }
            ExprInner::BinaryOp {
                op,
                operands,
                signed,
                rounding_mode,
                vector_count,
                vector_size,
            } => {
                let n0 = self.rewrite_expr(&operands[0]);
                let c0 = n0.as_ref().is_some_and(|e| !expr_eq(e, &operands[0]));
                let n1 = self.rewrite_expr(&operands[1]);
                let c1 = n1.as_ref().is_some_and(|e| !expr_eq(e, &operands[1]));
                if !(c0 || c1) {
                    return None;
                }
                let op0 = n0.map(Arc::new).unwrap_or_else(|| operands[0].clone());
                let op1 = n1.map(Arc::new).unwrap_or_else(|| operands[1].clone());
                let depth = op0.header.depth.max(op1.header.depth) + 1;
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::BinaryOp {
                        op: *op,
                        operands: [op0, op1],
                        signed: *signed,
                        rounding_mode: rounding_mode.clone(),
                        vector_count: *vector_count,
                        vector_size: *vector_size,
                    },
                })
            }
            ExprInner::UnaryOp { op, operand } => {
                let new_op = self.rewrite_expr(operand)?;
                if expr_eq(&new_op, operand) {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::UnaryOp {
                        op: *op,
                        operand: Arc::new(new_op),
                    },
                })
            }
            ExprInner::IRegister {
                reg_offset,
                array_base,
                array_bias,
                array_n_elems,
                array_shift,
            } => {
                let new_off = self.rewrite_expr(reg_offset)?;
                if expr_eq(&new_off, reg_offset) {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::IRegister {
                        reg_offset: Arc::new(new_off),
                        array_base: *array_base,
                        array_bias: *array_bias,
                        array_n_elems: *array_n_elems,
                        array_shift: *array_shift,
                    },
                })
            }
            ExprInner::Convert {
                operand,
                from_bits,
                to_bits,
                is_signed,
                from_type,
                to_type,
                rounding_mode,
                vector_count,
            } => {
                let new_op = self.rewrite_expr(operand)?;
                if expr_eq(&new_op, operand) {
                    return None;
                }
                let depth = new_op.header.depth + 1;
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        depth,
                        *to_bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Convert {
                        operand: Arc::new(new_op),
                        from_bits: *from_bits,
                        to_bits: *to_bits,
                        is_signed: *is_signed,
                        from_type: *from_type,
                        to_type: *to_type,
                        rounding_mode: rounding_mode.clone(),
                        vector_count: *vector_count,
                    },
                })
            }
            ExprInner::Reinterpret {
                operand,
                from_bits,
                from_type,
                to_bits,
                to_type,
            } => {
                let new_op = self.rewrite_expr(operand)?;
                if expr_eq(&new_op, operand) {
                    return None;
                }
                let depth = new_op.header.depth + 1;
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        depth,
                        *to_bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Reinterpret {
                        operand: Arc::new(new_op),
                        from_bits: *from_bits,
                        from_type: from_type.clone(),
                        to_bits: *to_bits,
                        to_type: to_type.clone(),
                    },
                })
            }
            ExprInner::ITE {
                cond,
                iftrue,
                iffalse,
            } => {
                let nc = self.rewrite_expr(cond);
                let cc = nc.as_ref().is_some_and(|e| !expr_eq(e, cond));
                let nt = self.rewrite_expr(iftrue);
                let ct = nt.as_ref().is_some_and(|e| !expr_eq(e, iftrue));
                let nf = self.rewrite_expr(iffalse);
                let cf = nf.as_ref().is_some_and(|e| !expr_eq(e, iffalse));
                if !(cc || ct || cf) {
                    return None;
                }
                let c_arc = nc.map(Arc::new).unwrap_or_else(|| cond.clone());
                let t_arc = nt.map(Arc::new).unwrap_or_else(|| iftrue.clone());
                let f_arc = nf.map(Arc::new).unwrap_or_else(|| iffalse.clone());

                // Unwrap symmetric FP-widening converts on both branches (ExpressionNarrower._handle_ITE)
                if let (
                    ExprInner::Convert {
                        operand: t_op,
                        from_bits: t_from,
                        to_bits: t_to,
                        from_type: ConvertType::TypeFp,
                        to_type: ConvertType::TypeFp,
                        ..
                    },
                    ExprInner::Convert {
                        operand: f_op,
                        from_bits: f_from,
                        to_bits: f_to,
                        from_type: ConvertType::TypeFp,
                        to_type: ConvertType::TypeFp,
                        ..
                    },
                ) = (&t_arc.inner, &f_arc.inner)
                    && t_from < t_to
                    && f_from < f_to
                    && t_from == f_from
                {
                    let depth = c_arc
                        .header
                        .depth
                        .max(t_op.header.depth)
                        .max(f_op.header.depth)
                        + 1;
                    return Some(AilExpression {
                        header: ExprHeader::new(
                            expr.header.idx,
                            depth,
                            *t_from,
                            expr.header.tags.clone(),
                        ),
                        inner: ExprInner::ITE {
                            cond: c_arc,
                            iftrue: t_op.clone(),
                            iffalse: f_op.clone(),
                        },
                    });
                }

                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::ITE {
                        cond: c_arc,
                        iftrue: t_arc,
                        iffalse: f_arc,
                    },
                })
            }
            ExprInner::DirtyExpression(d) => {
                let mut changed = false;
                let mut new_ops = Vec::with_capacity(d.operands.len());
                for op in &d.operands {
                    if let Some(nop) = self.rewrite_expr(op)
                        && !expr_eq(&nop, op)
                    {
                        changed = true;
                        new_ops.push(nop);
                    } else {
                        new_ops.push(op.clone());
                    }
                }
                let new_guard = if let Some(g) = &d.guard {
                    if let Some(ng) = self.rewrite_expr(g)
                        && !expr_eq(&ng, g)
                    {
                        changed = true;
                        Some(Arc::new(ng))
                    } else {
                        Some(g.clone())
                    }
                } else {
                    None
                };
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::DirtyExpression(Box::new(DirtyExpr {
                        callee: d.callee.clone(),
                        operands: new_ops,
                        guard: new_guard,
                        mfx: d.mfx.clone(),
                        maddr: d.maddr.clone(),
                        msize: d.msize,
                    })),
                })
            }
            ExprInner::VEXCCallExpression { callee, operands } => {
                let mut changed = false;
                let mut new_ops = Vec::with_capacity(operands.len());
                for op in operands {
                    if let Some(nop) = self.rewrite_expr(op) {
                        changed = true;
                        new_ops.push(nop);
                    } else {
                        new_ops.push(op.clone());
                    }
                }
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::VEXCCallExpression {
                        callee: callee.clone(),
                        operands: new_ops,
                    },
                })
            }
            ExprInner::MultiStatementExpression { stmts, expr: inner } => {
                let mut changed = false;
                let mut new_stmts = Vec::with_capacity(stmts.len());
                for s in stmts {
                    if let Ok(Some(ns)) = self.rewrite_stmt(s) {
                        changed = true;
                        new_stmts.push(ns);
                    } else {
                        new_stmts.push(s.clone());
                    }
                }
                let new_inner = if let Some(ni) = self.rewrite_expr(inner)
                    && !expr_eq(&ni, inner)
                {
                    changed = true;
                    Arc::new(ni)
                } else {
                    inner.clone()
                };
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::MultiStatementExpression {
                        stmts: new_stmts,
                        expr: new_inner,
                    },
                })
            }
            ExprInner::Extract {
                base,
                offset,
                endness,
            } => {
                let nb = self.rewrite_expr(base);
                let cb = nb.as_ref().is_some_and(|e| !expr_eq(e, base));
                let no = self.rewrite_expr(offset);
                let co = no.as_ref().is_some_and(|e| !expr_eq(e, offset));
                if !(cb || co) {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Extract {
                        base: nb.map(Arc::new).unwrap_or_else(|| base.clone()),
                        offset: no.map(Arc::new).unwrap_or_else(|| offset.clone()),
                        endness: endness.clone(),
                    },
                })
            }
            ExprInner::Insert {
                base,
                offset,
                value,
                endness,
            } => {
                let nb = self.rewrite_expr(base);
                let cb = nb.as_ref().is_some_and(|e| !expr_eq(e, base));
                let no = self.rewrite_expr(offset);
                let co = no.as_ref().is_some_and(|e| !expr_eq(e, offset));
                let nv = self.rewrite_expr(value);
                let cv = nv.as_ref().is_some_and(|e| !expr_eq(e, value));
                if !(cb || co || cv) {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Insert {
                        base: nb.map(Arc::new).unwrap_or_else(|| base.clone()),
                        offset: no.map(Arc::new).unwrap_or_else(|| offset.clone()),
                        value: nv.map(Arc::new).unwrap_or_else(|| value.clone()),
                        endness: endness.clone(),
                    },
                })
            }
            ExprInner::RustEnum { name, fields } => {
                let mut changed = false;
                let mut new_fields = Vec::with_capacity(fields.len());
                for f in fields {
                    if let Some(nf) = self.rewrite_expr(f) {
                        changed = true;
                        new_fields.push(Arc::new(nf));
                    } else {
                        new_fields.push(f.clone());
                    }
                }
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::RustEnum {
                        name: name.clone(),
                        fields: new_fields,
                    },
                })
            }
            ExprInner::Struct(s) => {
                let mut changed = false;
                let mut new_fields: IndexMap<i64, Arc<AilExpression>> =
                    IndexMap::with_capacity(s.fields.len());
                for (&k, f) in &s.fields {
                    if let Some(nf) = self.rewrite_expr(f) {
                        changed = true;
                        new_fields.insert(k, Arc::new(nf));
                    } else {
                        new_fields.insert(k, f.clone());
                    }
                }
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Struct(Box::new(StructExpr {
                        name: s.name.clone(),
                        fields: new_fields,
                        field_names: s.field_names.clone(),
                        field_offsets: s.field_offsets.clone(),
                    })),
                })
            }
            ExprInner::Array { elements } => {
                let mut changed = false;
                let mut new_elems = Vec::with_capacity(elements.len());
                for el in elements {
                    if let Some(nel) = self.rewrite_expr(el) {
                        changed = true;
                        new_elems.push(Arc::new(nel));
                    } else {
                        new_elems.push(el.clone());
                    }
                }
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::Array {
                        elements: new_elems,
                    },
                })
            }
            ExprInner::FunctionLikeMacro {
                name,
                delimiter,
                args,
            } => {
                let args = args.as_ref()?;
                let mut changed = false;
                let mut new_args = Vec::with_capacity(args.len());
                for a in args {
                    if let Some(na) = self.rewrite_expr(a) {
                        changed = true;
                        new_args.push(Arc::new(na));
                    } else {
                        new_args.push(a.clone());
                    }
                }
                if !changed {
                    return None;
                }
                Some(AilExpression {
                    header: ExprHeader::new(
                        expr.header.idx,
                        expr.header.depth,
                        expr.header.bits,
                        expr.header.tags.clone(),
                    ),
                    inner: ExprInner::FunctionLikeMacro {
                        name: name.clone(),
                        delimiter: delimiter.clone(),
                        args: Some(new_args),
                    },
                })
            }
            ExprInner::Phi { .. }
            | ExprInner::Const { .. }
            | ExprInner::Tmp { .. }
            | ExprInner::Register { .. }
            | ExprInner::StringLiteral { .. }
            | ExprInner::BasePointerOffset { .. }
            | ExprInner::StackBaseOffset { .. }
            | ExprInner::Macro { .. }
            | ExprInner::Let { .. } => None,
        }
    }

    fn rewrite_stmt(&mut self, stmt: &AilStatement) -> PyResult<Option<AilStatement>> {
        match &stmt.inner {
            StmtInner::Assignment { dst, src } => {
                let mut changed = false;
                let mut new_src: AilExpression =
                    if let ExprInner::Phi { src_and_vvars } = &src.inner {
                        let mut new_entries = Vec::with_capacity(src_and_vvars.len());
                        for entry in src_and_vvars {
                            let new_vvar = match &entry.vvar {
                                None => None,
                                Some(vvar) => {
                                    if let ExprInner::VirtualVariable { varid, .. } = &vvar.inner
                                        && let Some(&new_size) = self.new_vvar_sizes.get(varid)
                                        && new_size != vvar.header.bits / 8
                                    {
                                        self.narrowed_any = true;
                                        changed = true;
                                        Some(Arc::new(self.make_narrowed_vvar(vvar, new_size)))
                                    } else {
                                        Some(vvar.clone())
                                    }
                                }
                            };
                            new_entries.push(PhiEntry {
                                src: entry.src,
                                vvar: new_vvar,
                            });
                        }
                        AilExpression {
                            header: ExprHeader::new(
                                src.header.idx,
                                src.header.depth,
                                src.header.bits,
                                src.header.tags.clone(),
                            ),
                            inner: ExprInner::Phi {
                                src_and_vvars: new_entries,
                            },
                        }
                    } else if let Some(ns) = self.rewrite_expr(src) {
                        if !expr_eq(&ns, src) {
                            changed = true;
                        }
                        ns
                    } else {
                        (**src).clone()
                    };

                let new_dst: Arc<AilExpression> =
                    if let ExprInner::VirtualVariable { varid, .. } = &dst.inner
                        && let Some(&new_size) = self.new_vvar_sizes.get(varid)
                    {
                        changed = true;
                        let nd = self.make_narrowed_vvar(dst, new_size);
                        let target_bits = new_size * self.byte_width;
                        if matches!(new_src.inner, ExprInner::Phi { .. }) {
                            new_src.header.bits = target_bits;
                            new_src.header.cached_hash.take();
                        } else {
                            let conv_idx = self.manager.next_atom();
                            let depth = new_src.header.depth + 1;
                            let tags = new_src.header.tags.clone();
                            new_src = AilExpression {
                                header: ExprHeader::new(conv_idx, depth, target_bits, tags),
                                inner: ExprInner::Convert {
                                    operand: Arc::new(new_src),
                                    from_bits: src.header.bits,
                                    to_bits: target_bits,
                                    is_signed: false,
                                    from_type: ConvertType::TypeInt,
                                    to_type: ConvertType::TypeInt,
                                    rounding_mode: None,
                                    vector_count: None,
                                },
                            };
                        }
                        Arc::new(nd)
                    } else if let Some(nd) = self.rewrite_expr(dst) {
                        if !expr_eq(&nd, dst) {
                            changed = true;
                        }
                        Arc::new(nd)
                    } else {
                        dst.clone()
                    };

                if !changed {
                    return Ok(None);
                }
                self.narrowed_any = true;
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::Assignment {
                        dst: new_dst,
                        src: Arc::new(new_src),
                    },
                }))
            }
            StmtInner::WeakAssignment { dst, src } => {
                let nd = self.rewrite_expr(dst);
                let cd = nd.as_ref().is_some_and(|e| !expr_eq(e, dst));
                let ns = self.rewrite_expr(src);
                let cs = ns.as_ref().is_some_and(|e| !expr_eq(e, src));
                if !(cd || cs) {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::WeakAssignment {
                        dst: nd.map(Arc::new).unwrap_or_else(|| dst.clone()),
                        src: ns.map(Arc::new).unwrap_or_else(|| src.clone()),
                    },
                }))
            }
            StmtInner::SideEffectStatement {
                expr,
                ret_expr,
                fp_ret_expr,
            } => {
                let ne = self.rewrite_expr(expr);
                let mut changed = ne.as_ref().is_some_and(|e| !expr_eq(e, expr));
                let mut new_ret = if let Some(re) = ret_expr {
                    let nre = self.rewrite_expr(re);
                    if nre.as_ref().is_some_and(|e| !expr_eq(e, re)) {
                        changed = true;
                    }
                    Some(nre.map(Arc::new).unwrap_or_else(|| re.clone()))
                } else {
                    None
                };

                let new_expr = match ne {
                    Some(e)
                        if matches!(
                            e.inner,
                            ExprInner::Call { .. } | ExprInner::FunctionLikeMacro { .. }
                        ) =>
                    {
                        Arc::new(e)
                    }
                    _ => expr.clone(),
                };

                if let Some(re) = ret_expr
                    && let ExprInner::VirtualVariable {
                        varid,
                        category: VirtualVariableCategory::Register,
                        oident: OIdent::Int(reg_offset),
                        reg_vvars,
                    } = &re.inner
                    && let Some(&new_size) = self.new_vvar_sizes.get(varid)
                    && re.header.bits / 8 != new_size
                {
                    changed = true;
                    let mut tags = re.header.tags.clone();
                    let kwargs = PyDict::new(self.py);
                    kwargs.set_item(intern!(self.py, "size"), new_size)?;
                    let reg_name: String = self
                        .translate_reg_name
                        .call((*reg_offset,), Some(&kwargs))?
                        .extract()?;
                    tags.insert_extra(TagKey::RegName, TagExtra::Str(reg_name));
                    let new_re = AilExpression {
                        header: ExprHeader::new(re.header.idx, 0, new_size * self.byte_width, tags),
                        inner: ExprInner::VirtualVariable {
                            varid: *varid,
                            category: VirtualVariableCategory::Register,
                            oident: OIdent::Int(*reg_offset),
                            reg_vvars: reg_vvars.clone(),
                        },
                    };
                    new_ret = Some(Arc::new(new_re));
                }

                if !changed {
                    return Ok(None);
                }
                self.narrowed_any = true;
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::SideEffectStatement {
                        expr: new_expr,
                        ret_expr: new_ret,
                        fp_ret_expr: fp_ret_expr.clone(),
                    },
                }))
            }
            StmtInner::Store {
                addr,
                data,
                size,
                endness,
                guard,
            } => {
                let na = self.rewrite_expr(addr);
                let ca = na.as_ref().is_some_and(|e| !expr_eq(e, addr));
                let nd = self.rewrite_expr(data);
                let cd = nd.as_ref().is_some_and(|e| !expr_eq(e, data));
                let ng = guard.as_ref().and_then(|g| self.rewrite_expr(g));
                let cg = match (&ng, guard) {
                    (Some(g1), Some(g0)) => !expr_eq(g1, g0),
                    _ => false,
                };
                if !(ca || cd || cg) {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::Store {
                        addr: na.map(Arc::new).unwrap_or_else(|| addr.clone()),
                        data: nd.map(Arc::new).unwrap_or_else(|| data.clone()),
                        size: *size,
                        endness: endness.clone(),
                        guard: ng.map(Arc::new).or_else(|| guard.clone()),
                    },
                }))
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
                let na = self.rewrite_expr(addr);
                let mut changed = na.as_ref().is_some_and(|e| !expr_eq(e, addr));
                let ndl = self.rewrite_expr(data_lo);
                changed |= ndl.as_ref().is_some_and(|e| !expr_eq(e, data_lo));
                let ndh = data_hi.as_ref().and_then(|e| self.rewrite_expr(e));
                if let (Some(n), Some(o)) = (&ndh, data_hi) {
                    changed |= !expr_eq(n, o);
                }
                let nel = self.rewrite_expr(expd_lo);
                changed |= nel.as_ref().is_some_and(|e| !expr_eq(e, expd_lo));
                let neh = expd_hi.as_ref().and_then(|e| self.rewrite_expr(e));
                if let (Some(n), Some(o)) = (&neh, expd_hi) {
                    changed |= !expr_eq(n, o);
                }
                let nol = self.rewrite_expr(old_lo);
                changed |= nol.as_ref().is_some_and(|e| !expr_eq(e, old_lo));
                let noh = old_hi.as_ref().and_then(|e| self.rewrite_expr(e));
                if let (Some(n), Some(o)) = (&noh, old_hi) {
                    changed |= !expr_eq(n, o);
                }
                if !changed {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::CAS {
                        addr: na.map(Arc::new).unwrap_or_else(|| addr.clone()),
                        data_lo: ndl.map(Arc::new).unwrap_or_else(|| data_lo.clone()),
                        data_hi: ndh.map(Arc::new).or_else(|| data_hi.clone()),
                        expd_lo: nel.map(Arc::new).unwrap_or_else(|| expd_lo.clone()),
                        expd_hi: neh.map(Arc::new).or_else(|| expd_hi.clone()),
                        old_lo: nol.map(Arc::new).unwrap_or_else(|| old_lo.clone()),
                        old_hi: noh.map(Arc::new).or_else(|| old_hi.clone()),
                        endness: endness.clone(),
                    },
                }))
            }
            StmtInner::Jump { target, target_idx } => {
                let CFGTarget::Expr(e) = target else {
                    return Ok(None);
                };
                let Some(ne) = self.rewrite_expr(e) else {
                    return Ok(None);
                };
                if expr_eq(&ne, e) {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::Jump {
                        target: CFGTarget::Expr(Arc::new(ne)),
                        target_idx: *target_idx,
                    },
                }))
            }
            StmtInner::ConditionalJump {
                condition,
                true_target,
                false_target,
                true_target_idx,
                false_target_idx,
            } => {
                let nc = self.rewrite_expr(condition);
                let mut changed = nc.as_ref().is_some_and(|e| !expr_eq(e, condition));
                let nt = match true_target {
                    Some(CFGTarget::Expr(e)) => {
                        if let Some(ne) = self.rewrite_expr(e)
                            && !expr_eq(&ne, e)
                        {
                            changed = true;
                            Some(CFGTarget::Expr(Arc::new(ne)))
                        } else {
                            Some(CFGTarget::Expr(e.clone()))
                        }
                    }
                    other => other.clone(),
                };
                let nf = match false_target {
                    Some(CFGTarget::Expr(e)) => {
                        if let Some(ne) = self.rewrite_expr(e)
                            && !expr_eq(&ne, e)
                        {
                            changed = true;
                            Some(CFGTarget::Expr(Arc::new(ne)))
                        } else {
                            Some(CFGTarget::Expr(e.clone()))
                        }
                    }
                    other => other.clone(),
                };
                if !changed {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::ConditionalJump {
                        condition: nc.map(Arc::new).unwrap_or_else(|| condition.clone()),
                        true_target: nt,
                        false_target: nf,
                        true_target_idx: *true_target_idx,
                        false_target_idx: *false_target_idx,
                    },
                }))
            }
            StmtInner::Return { ret_exprs } => {
                if ret_exprs.is_empty() {
                    return Ok(None);
                }
                let mut changed = false;
                let mut new_rets = Vec::with_capacity(ret_exprs.len());
                for r in ret_exprs {
                    if let Some(nr) = self.rewrite_expr(r)
                        && !expr_eq(&nr, r)
                    {
                        changed = true;
                        new_rets.push(nr);
                    } else {
                        new_rets.push(r.clone());
                    }
                }
                if !changed {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::Return {
                        ret_exprs: new_rets,
                    },
                }))
            }
            StmtInner::DirtyStatement { dirty } => {
                let Some(nd) = self.rewrite_expr(dirty) else {
                    return Ok(None);
                };
                if expr_eq(&nd, dirty) {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::DirtyStatement {
                        dirty: Arc::new(nd),
                    },
                }))
            }
            StmtInner::IncompleteSwitchCaseHeadStatement {
                switch_variable,
                cases,
            } => {
                let Some(nsv) = self.rewrite_expr(switch_variable) else {
                    return Ok(None);
                };
                if expr_eq(&nsv, switch_variable) {
                    return Ok(None);
                }
                Ok(Some(AilStatement {
                    header: StmtHeader::new(stmt.header.idx, stmt.header.tags.clone()),
                    inner: StmtInner::IncompleteSwitchCaseHeadStatement {
                        switch_variable: Arc::new(nsv),
                        cases: cases.clone(),
                    },
                }))
            }
            StmtInner::Label { .. } | StmtInner::NoOp => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

#[pyfunction]
#[expect(clippy::too_many_arguments, clippy::type_complexity)]
pub fn narrow_exprs<'py>(
    py: Python<'py>,
    blocks: &Bound<'py, PyList>,
    sites: &UsesDefs,
    func_args: Option<&Bound<'py, PyAny>>,
    fix_undefined_vvars: bool,
    implicit_uses: &Bound<'py, PyDict>,
    skipped_reg_offsets: FxHashSet<i64>,
    byte_width: u32,
    manager: &Bound<'py, Manager>,
    translate_reg_name: &Bound<'py, PyAny>,
) -> PyResult<(bool, Vec<(Py<PyAny>, Py<PyAny>)>, Vec<Py<Expression>>)> {
    // 1. Collect active blocks and borrow all their statements once.
    let n_blocks = blocks.len();
    let mut old_blocks: Vec<Bound<'py, PyAny>> = Vec::with_capacity(n_blocks);
    let mut active_blocks: Vec<Bound<'py, Block>> = Vec::with_capacity(n_blocks);
    let mut block_stmts: Vec<Vec<(Bound<'py, Statement>, PyRef<'py, Statement>)>> =
        Vec::with_capacity(n_blocks);
    let mut addr_idx_to_slot: FxHashMap<(i64, i64), usize> =
        FxHashMap::with_capacity_and_hasher(n_blocks, Default::default());

    for (slot, item) in blocks.iter().enumerate() {
        let (old_b, act_b): (Bound<'py, PyAny>, Bound<'py, Block>) = item.extract()?;
        let (baddr, bidx) = {
            let b = act_b.borrow();
            (b.addr, b.idx)
        };
        let stmts_list = act_b.borrow().statements.bind(py).clone();
        let mut stmts = Vec::with_capacity(stmts_list.len());
        for s in stmts_list.iter() {
            let s_bound = s.cast_into::<Statement>()?;
            let s_ref = s_bound.borrow();
            stmts.push((s_bound, s_ref));
        }
        addr_idx_to_slot.insert((baddr, bidx), slot);
        old_blocks.push(old_b);
        active_blocks.push(act_b);
        block_stmts.push(stmts);
    }

    // 2. Build phi_sources map (known non-None sources) from UsesDefs.
    let mut phi_sources: FxHashMap<i64, FxHashSet<i64>> = FxHashMap::default();
    for (&phi_varid, &(bi, pi)) in sites.phis() {
        let srcs = &sites.blocks[bi as usize].phis[pi as usize].1;
        let mut set = FxHashSet::default();
        for s in srcs.iter().flatten() {
            set.insert(*s);
        }
        phi_sources.insert(phi_varid, set);
    }

    // 3. Parse func_args (extern defs).
    let mut func_args_by_id: IndexMap<i64, AilExpression> = IndexMap::new();
    if let Some(args_obj) = func_args {
        for item in args_obj.try_iter()? {
            let item = item?;
            let expr_b = item.cast::<Expression>()?;
            let expr_ref = expr_b.borrow();
            if let ExprInner::VirtualVariable { varid, .. } = &expr_ref.expr.inner {
                func_args_by_id
                    .entry(*varid)
                    .or_insert_with(|| expr_ref.expr.clone());
            }
        }
    }

    // 4. Parse implicit_uses if non-empty.
    let mut implicit_use_map: FxHashMap<i64, Vec<Option<(i64, i64, usize)>>> = FxHashMap::default();
    if !implicit_uses.is_empty() {
        for (k, v) in implicit_uses.iter() {
            let varid: i64 = k.extract()?;
            let mut locs = Vec::new();
            for loc in v.try_iter()? {
                let loc = loc?;
                let is_extern: bool = loc.getattr(intern!(py, "is_extern"))?.extract()?;
                if is_extern {
                    locs.push(None);
                } else {
                    let baddr: i64 = loc.getattr(intern!(py, "block_addr"))?.extract()?;
                    let bidx: i64 = loc.getattr(intern!(py, "block_idx"))?.extract()?;
                    let sidx: Option<usize> = loc.getattr(intern!(py, "stmt_idx"))?.extract()?;
                    locs.push(sidx.map(|si| (baddr, bidx, si)));
                }
            }
            implicit_use_map.insert(varid, locs);
        }
    }

    // 5. Collect all definitions (matching SRDAModel.all_definitions).
    let mut all_defs: Vec<DefInfo> = Vec::with_capacity(sites.defs.len() + func_args_by_id.len());
    let mut vvar_sizes: FxHashMap<i64, u32> = FxHashMap::with_capacity_and_hasher(
        sites.defs.len() + func_args_by_id.len(),
        Default::default(),
    );

    for (&varid, &(bi, si)) in &sites.defs {
        let du = &sites.blocks[bi as usize];
        let site = &du.vvar_defs[si as usize];
        let ExprInner::VirtualVariable {
            category, oident, ..
        } = &site.expr.inner
        else {
            continue;
        };
        let size = site.expr.header.bits / 8;
        let reg_offset = if *category == VirtualVariableCategory::Register {
            match oident {
                OIdent::Int(o) => Some(*o),
                _ => None,
            }
        } else {
            None
        };
        let loc = addr_idx_to_slot
            .get(&(du.addr, du.idx))
            .copied()
            .filter(|&slot| site.stmt_idx < block_stmts[slot].len())
            .map(|slot| (slot, site.stmt_idx));
        vvar_sizes.insert(varid, size);
        all_defs.push(DefInfo {
            varid,
            size,
            category: *category,
            reg_offset,
            loc,
        });
    }

    for (&varid, expr) in &func_args_by_id {
        if sites.defs.contains_key(&varid) {
            continue;
        }
        let ExprInner::VirtualVariable {
            category, oident, ..
        } = &expr.inner
        else {
            continue;
        };
        let size = expr.header.bits / 8;
        let reg_offset = if *category == VirtualVariableCategory::Register {
            match oident {
                OIdent::Int(o) => Some(*o),
                _ => None,
            }
        } else {
            None
        };
        vvar_sizes.insert(varid, size);
        all_defs.push(DefInfo {
            varid,
            size,
            category: *category,
            reg_offset,
            loc: None,
        });
    }

    if fix_undefined_vvars {
        for (&varid, use_sites) in &sites.uses {
            if sites.defs.contains_key(&varid) || func_args_by_id.contains_key(&varid) {
                continue;
            }
            let Some(&(bi, si)) = use_sites.first() else {
                continue;
            };
            let site = &sites.blocks[bi as usize].vvar_uses[si as usize];
            let ExprInner::VirtualVariable {
                category, oident, ..
            } = &site.expr.inner
            else {
                continue;
            };
            let size = site.expr.header.bits / 8;
            let reg_offset = if *category == VirtualVariableCategory::Register {
                match oident {
                    OIdent::Int(o) => Some(*o),
                    _ => None,
                }
            } else {
                None
            };
            vvar_sizes.insert(varid, size);
            all_defs.push(DefInfo {
                varid,
                size,
                category: *category,
                reg_offset,
                loc: None,
            });
        }
    }

    // 6. Compute effective sizes (_compute_effective_sizes).
    let mut effective_sizes: FxHashMap<i64, u32> = FxHashMap::default();
    for def in &all_defs {
        let Some((slot, stmt_idx)) = def.loc else {
            continue;
        };
        let def_stmt = &block_stmts[slot][stmt_idx].1.stmt;
        if let StmtInner::Assignment { src, .. } = &def_stmt.inner {
            match &src.inner {
                ExprInner::Convert {
                    from_bits,
                    to_bits,
                    is_signed: false,
                    from_type,
                    to_type,
                    ..
                } if from_type == to_type && from_bits < to_bits => {
                    effective_sizes.insert(def.varid, from_bits / byte_width);
                }
                ExprInner::Insert { offset, value, .. } if matches!(&offset.inner, ExprInner::Const { value: v } if const_as_i128(v) == Some(0)) =>
                {
                    effective_sizes.insert(def.varid, value.header.bits / byte_width);
                }
                _ => {}
            }
        }
    }
    loop {
        let mut changed = false;
        for (&phi_vvar, src_vvars) in &phi_sources {
            if effective_sizes.contains_key(&phi_vvar) || src_vvars.is_empty() {
                continue;
            }
            if src_vvars.iter().all(|s| effective_sizes.contains_key(s)) {
                let max_eff = src_vvars.iter().map(|s| effective_sizes[s]).max().unwrap();
                effective_sizes.insert(phi_vvar, max_eff);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // 7. Find narrowing candidates.
    let mut extractor_cache: FxHashMap<(usize, usize), EffectiveSizeExtractor> =
        FxHashMap::default();
    let mut narrowing_candidates: IndexMap<i64, NarrowCandidate> = IndexMap::new();

    for def in &all_defs {
        let is_eligible = match def.category {
            VirtualVariableCategory::Register | VirtualVariableCategory::Parameter => true,
            VirtualVariableCategory::Tmp => {
                if let Some((slot, stmt_idx)) = def.loc {
                    let stmt = &block_stmts[slot][stmt_idx].1.stmt;
                    matches!(
                        &stmt.inner,
                        StmtInner::Assignment { src, .. }
                            if matches!(
                                &src.inner,
                                ExprInner::Convert {
                                    is_signed: false,
                                    from_type: ConvertType::TypeInt,
                                    to_type: ConvertType::TypeInt,
                                    from_bits,
                                    to_bits,
                                    operand,
                                    ..
                                } if from_bits < to_bits && matches!(operand.inner, ExprInner::Call { .. })
                            )
                    )
                } else {
                    false
                }
            }
            _ => false,
        };
        if !is_eligible {
            continue;
        }

        if def.category != VirtualVariableCategory::Tmp
            && let Some(ro) = def.reg_offset
            && skipped_reg_offsets.contains(&ro)
        {
            continue;
        }

        if def.category == VirtualVariableCategory::Parameter && def.size == 10 {
            continue;
        }

        // _get_vvar_use_and_exprs_recursive
        let mut queue: VecDeque<(i64, u32)> = VecDeque::new();
        let mut seen: FxHashSet<(i64, u32)> = FxHashSet::default();
        let mut phi_vars: FxHashSet<i64> = FxHashSet::default();
        let mut uses_to_check: Vec<(u32, usize, usize, Option<&AilExpression>)> = Vec::new();
        let mut missing_block_or_stmt = false;

        queue.push_back((def.varid, def.size));
        seen.insert((def.varid, def.size));

        'bfs: while let Some((cur_varid, cur_size)) = queue.pop_front() {
            let shows_explicit = fix_undefined_vvars
                || sites.defs.contains_key(&cur_varid)
                || func_args_by_id.contains_key(&cur_varid);

            let mut dedup_uses: FxHashSet<(usize, usize, Option<i64>)> = FxHashSet::default();

            if shows_explicit && let Some(use_sites) = sites.uses.get(&cur_varid) {
                for &(bi, si) in use_sites {
                    let du = &sites.blocks[bi as usize];
                    let site = &du.vvar_uses[si as usize];
                    let Some(&slot) = addr_idx_to_slot.get(&(du.addr, du.idx)) else {
                        missing_block_or_stmt = true;
                        break 'bfs;
                    };
                    if site.stmt_idx >= block_stmts[slot].len() {
                        missing_block_or_stmt = true;
                        break 'bfs;
                    }
                    if !dedup_uses.insert((slot, site.stmt_idx, Some(site.expr.header.idx))) {
                        continue;
                    }
                    let stmt = &block_stmts[slot][site.stmt_idx].1.stmt;
                    if is_phi_assignment(stmt) {
                        if let StmtInner::Assignment { dst, .. } = &stmt.inner
                            && let ExprInner::VirtualVariable {
                                varid: dst_varid, ..
                            } = &dst.inner
                        {
                            phi_vars.insert(*dst_varid);
                            let dst_size = dst.header.bits / 8;
                            if seen.insert((*dst_varid, dst_size)) {
                                queue.push_back((*dst_varid, dst_size));
                            }
                        }
                    } else {
                        uses_to_check.push((cur_size, slot, site.stmt_idx, Some(&site.expr)));
                    }
                }
            }

            if let Some(imp_locs) = implicit_use_map.get(&cur_varid) {
                for loc_opt in imp_locs {
                    let Some((baddr, bidx, sidx)) = *loc_opt else {
                        missing_block_or_stmt = true;
                        break 'bfs;
                    };
                    let Some(&slot) = addr_idx_to_slot.get(&(baddr, bidx)) else {
                        missing_block_or_stmt = true;
                        break 'bfs;
                    };
                    if sidx >= block_stmts[slot].len() {
                        missing_block_or_stmt = true;
                        break 'bfs;
                    }
                    if !dedup_uses.insert((slot, sidx, None)) {
                        continue;
                    }
                    let stmt = &block_stmts[slot][sidx].1.stmt;
                    if is_phi_assignment(stmt) {
                        if let StmtInner::Assignment { dst, .. } = &stmt.inner
                            && let ExprInner::VirtualVariable {
                                varid: dst_varid, ..
                            } = &dst.inner
                        {
                            phi_vars.insert(*dst_varid);
                            let dst_size = dst.header.bits / 8;
                            if seen.insert((*dst_varid, dst_size)) {
                                queue.push_back((*dst_varid, dst_size));
                            }
                        }
                    } else {
                        uses_to_check.push((cur_size, slot, sidx, None));
                    }
                }
            }
        }

        if missing_block_or_stmt {
            continue;
        }

        // Evaluate uses (_narrowing_needed)
        let mut all_used_sizes: Vec<u32> = Vec::new();
        let mut noncall_used_sizes: Vec<u32> = Vec::new();
        let mut insert_deps: Vec<(i64, u32)> = Vec::new();
        let mut give_up = false;

        for (atom_size, slot, stmt_idx, expr_opt) in uses_to_check {
            let stmt = &block_stmts[slot][stmt_idx].1.stmt;
            if matches!(stmt.inner, StmtInner::SideEffectStatement { .. }) && expr_opt.is_none() {
                all_used_sizes.push(atom_size);
                continue;
            }
            let Some(expr) = expr_opt else {
                give_up = true;
                break;
            };
            if is_phi_assignment(stmt) {
                continue;
            }
            if is_expr_used_as_reg_base_value(stmt, expr, &phi_sources) {
                continue;
            }
            if let Some(dep) = lsb_insert_base_dependency(
                stmt,
                expr,
                (slot, stmt_idx),
                &mut extractor_cache,
                byte_width,
            ) {
                insert_deps.push(dep);
                continue;
            }
            let (expr_size, use_type) = extract_expression_effective_size(
                stmt,
                expr,
                (slot, stmt_idx),
                &mut extractor_cache,
                byte_width,
            );
            let Some(sz) = expr_size else {
                if use_type == UseType::InsertBase {
                    continue;
                }
                give_up = true;
                break;
            };
            all_used_sizes.push(sz);
            if use_type != UseType::CallArg {
                noncall_used_sizes.push(sz);
            }
        }

        if give_up {
            continue;
        }

        let mut target_size: Option<u32> = None;
        let max_all = all_used_sizes.iter().copied().max();
        if let Some(ma) = max_all
            && ma < def.size
        {
            if let Some(mnc) = noncall_used_sizes.iter().copied().max()
                && !noncall_used_sizes.contains(&ma)
            {
                target_size = Some(mnc);
            } else {
                target_size = Some(ma);
            }
        } else if let Some(&eff_size) = effective_sizes.get(&def.varid) {
            if let Some((slot, stmt_idx)) = def.loc {
                let def_stmt = &block_stmts[slot][stmt_idx].1.stmt;
                if let StmtInner::Assignment { src, .. } = &def_stmt.inner
                    && let ExprInner::Convert {
                        from_type: ConvertType::TypeFp,
                        to_type: ConvertType::TypeFp,
                        from_bits,
                        to_bits,
                        ..
                    } = &src.inner
                    && from_bits < to_bits
                {
                    target_size = Some(eff_size);
                }
            }
            if target_size.is_none()
                && all_used_sizes.iter().any(|&s| s <= eff_size)
                && noncall_used_sizes.iter().all(|&s| s <= eff_size)
            {
                target_size = Some(eff_size);
            }
        }

        if let Some(to_size) = target_size {
            narrowing_candidates.insert(
                def.varid,
                NarrowCandidate {
                    varid: def.varid,
                    loc: def.loc,
                    to_size,
                    phi_vars: phi_vars.into_iter().collect(),
                    insert_deps,
                },
            );
        }
    }

    if narrowing_candidates.is_empty() {
        return Ok((false, Vec::new(), Vec::new()));
    }

    // 8. Fixed point over phi vars, phi equivalence classes, and insert_deps.
    let vvar_to_narrowing_size: FxHashMap<i64, u32> = narrowing_candidates
        .iter()
        .map(|(&vid, c)| (vid, c.to_size))
        .collect();

    let mut blacklist_varids: FxHashSet<i64> = FxHashSet::default();
    let final_narrowables: Vec<(i64, Option<(usize, usize)>, u32)>;

    loop {
        let mut narrowables: Vec<(i64, Option<(usize, usize)>, u32)>;
        loop {
            let mut repeat = false;
            let mut narrowable_phivarids: FxHashSet<i64> = FxHashSet::default();

            for &def_vvarid in narrowing_candidates.keys() {
                if blacklist_varids.contains(&def_vvarid) {
                    continue;
                }
                if let Some(src_vvarids) = phi_sources.get(&def_vvarid) {
                    let mut narrowed_size: u32 = 0;
                    let mut failed = false;
                    for &vvarid in src_vvarids {
                        if blacklist_varids.contains(&vvarid) {
                            failed = true;
                            break;
                        }
                        let Some(&new_size) = vvar_to_narrowing_size.get(&vvarid) else {
                            blacklist_varids.insert(vvarid);
                            failed = true;
                            break;
                        };
                        narrowed_size = narrowed_size.max(new_size);
                    }
                    if !failed {
                        let def_size = vvar_sizes[&def_vvarid];
                        if narrowed_size < def_size {
                            narrowable_phivarids.insert(def_vvarid);
                        } else {
                            blacklist_varids.insert(def_vvarid);
                        }
                    }
                }
            }

            narrowables = Vec::new();
            for cand in narrowing_candidates.values() {
                if blacklist_varids.contains(&cand.varid) {
                    continue;
                }
                if !narrowable_phivarids.contains(&cand.varid)
                    && phi_sources.contains_key(&cand.varid)
                {
                    repeat = true;
                    blacklist_varids.insert(cand.varid);
                    continue;
                }
                if cand.phi_vars.is_empty()
                    || cand
                        .phi_vars
                        .iter()
                        .all(|pv| narrowable_phivarids.contains(pv))
                {
                    narrowables.push((cand.varid, cand.loc, cand.to_size));
                } else {
                    repeat = true;
                    blacklist_varids.insert(cand.varid);
                    for &pv in &cand.phi_vars {
                        blacklist_varids.insert(pv);
                    }
                }
            }

            if !repeat {
                break;
            }
        }

        if narrowables.is_empty() {
            return Ok((false, Vec::new(), Vec::new()));
        }

        narrowables = update_narrowing_sizes_for_phi_classes(
            narrowables,
            &phi_sources,
            vvar_to_narrowing_size.clone(),
        );
        if narrowables.is_empty() {
            return Ok((false, Vec::new(), Vec::new()));
        }

        let final_sizes: FxHashMap<i64, u32> =
            narrowables.iter().map(|&(vid, _, sz)| (vid, sz)).collect();
        let mut unsatisfied: Vec<i64> = Vec::new();
        for &(vid, _, _) in &narrowables {
            let cand = &narrowing_candidates[&vid];
            if !cand.insert_deps.is_empty()
                && cand.insert_deps.iter().any(|&(dep_varid, max_size)| {
                    final_sizes.get(&dep_varid).is_none_or(|&sz| sz > max_size)
                })
            {
                unsatisfied.push(vid);
            }
        }
        if unsatisfied.is_empty() {
            final_narrowables = narrowables;
            break;
        }
        for vid in unsatisfied {
            blacklist_varids.insert(vid);
        }
    }

    // 9. Rewrite blocks (ExpressionNarrower).
    let mut new_vvar_sizes: FxHashMap<i64, u32> =
        FxHashMap::with_capacity_and_hasher(final_narrowables.len(), Default::default());
    let mut fp_narrowed_vvars: FxHashSet<i64> = FxHashSet::default();

    for (vid, loc, to_size) in final_narrowables {
        new_vvar_sizes.insert(vid, to_size);
        if let Some((slot, stmt_idx)) = loc {
            let def_stmt = &block_stmts[slot][stmt_idx].1.stmt;
            if let StmtInner::Assignment { src, .. } = &def_stmt.inner
                && matches!(
                    &src.inner,
                    ExprInner::Convert {
                        from_type: ConvertType::TypeFp,
                        to_type: ConvertType::TypeFp,
                        ..
                    }
                )
            {
                fp_narrowed_vvars.insert(vid);
            }
        }
    }

    let mut mgr_ref = manager.borrow_mut();
    let mut narrower = RustExpressionNarrower {
        py,
        manager: &mut mgr_ref,
        byte_width,
        new_vvar_sizes,
        fp_narrowed_vvars,
        translate_reg_name,
        replacement_param_vvars: Vec::new(),
        narrowed_any: false,
    };

    let mut any_narrowed = false;
    let mut updated_blocks: Vec<(Py<PyAny>, Py<PyAny>)> = Vec::new();

    for slot in 0..n_blocks {
        narrower.narrowed_any = false;
        let stmts = &block_stmts[slot];
        let mut block_changed = false;
        let mut new_stmt_opts: Vec<Option<AilStatement>> = Vec::with_capacity(stmts.len());

        for (_, stmt_ref) in stmts {
            let rewritten = narrower.rewrite_stmt(&stmt_ref.stmt)?;
            if rewritten.is_some() {
                block_changed = true;
            }
            new_stmt_opts.push(rewritten);
        }

        if narrower.narrowed_any {
            any_narrowed = true;
            let new_block = if block_changed {
                let new_list = PyList::empty(py);
                for ((orig_bound, _), new_opt) in stmts.iter().zip(new_stmt_opts) {
                    match new_opt {
                        Some(ns) => new_list.append(Bound::new(py, Statement::wrap(ns))?)?,
                        None => new_list.append(orig_bound)?,
                    }
                }
                let kwargs = PyDict::new(py);
                kwargs.set_item(intern!(py, "statements"), new_list)?;
                active_blocks[slot]
                    .as_any()
                    .call_method(intern!(py, "copy"), (), Some(&kwargs))?
                    .unbind()
            } else {
                active_blocks[slot].as_any().clone().unbind()
            };
            updated_blocks.push((old_blocks[slot].clone().unbind(), new_block));
        }
    }

    let param_vvars: Vec<Py<Expression>> = narrower
        .replacement_param_vvars
        .into_iter()
        .map(|e| Py::new(py, Expression::wrap(e)))
        .collect::<PyResult<_>>()?;

    Ok((any_narrowed, updated_blocks, param_vvars))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ailment::tags::Tags;

    fn vvar(idx: i64, varid: i64, bits: u32) -> AilExpression {
        AilExpression {
            header: ExprHeader::new(idx, 0, bits, Tags::default()),
            inner: ExprInner::VirtualVariable {
                varid,
                category: VirtualVariableCategory::Register,
                oident: OIdent::Int(16),
                reg_vvars: None,
            },
        }
    }

    fn const_int(idx: i64, val: i128, bits: u32) -> AilExpression {
        AilExpression {
            header: ExprHeader::new(idx, 0, bits, Tags::default()),
            inner: ExprInner::Const {
                value: ConstValue::Int(val),
            },
        }
    }

    #[test]
    fn insert_base_is_full_width_and_recorded() {
        let base = vvar(1, 44, 64);
        let ah_vvar = vvar(4, 44, 64);
        let ah_read = AilExpression {
            header: ExprHeader::new(3, 1, 8, Tags::default()),
            inner: ExprInner::Extract {
                base: Arc::new(ah_vvar),
                offset: Arc::new(const_int(5, 1, 64)),
                endness: "Iend_LE".into(),
            },
        };
        let value = AilExpression {
            header: ExprHeader::new(2, 2, 8, Tags::default()),
            inner: ExprInner::BinaryOp {
                op: AilBinaryOp::And,
                operands: [Arc::new(ah_read), Arc::new(const_int(6, 239, 8))],
                signed: false,
                rounding_mode: None,
                vector_count: None,
                vector_size: None,
            },
        };
        let insert = AilExpression {
            header: ExprHeader::new(8, 3, 64, Tags::default()),
            inner: ExprInner::Insert {
                base: Arc::new(base),
                offset: Arc::new(const_int(10, 1, 64)),
                value: Arc::new(value),
                endness: "Iend_LE".into(),
            },
        };
        let stmt = AilStatement {
            header: StmtHeader::new(9, Tags::default()),
            inner: StmtInner::Assignment {
                dst: Arc::new(vvar(7, 48, 64)),
                src: Arc::new(insert),
            },
        };

        let ext = EffectiveSizeExtractor::from_statement(&stmt);
        let occ = &ext.vvar_effective_bits[&44];
        assert_eq!(occ[&1], (0, 64));
        assert_eq!(occ[&4], (8, 16));
        assert!(ext.vvars_used_as_insert_base.contains(&44));
    }

    #[test]
    fn shared_node_keeps_widest_use() {
        let v = vvar(1, 44, 32);
        let trunc = AilExpression {
            header: ExprHeader::new(2, 1, 8, Tags::default()),
            inner: ExprInner::Convert {
                operand: Arc::new(v.clone()),
                from_bits: 32,
                to_bits: 8,
                is_signed: false,
                from_type: ConvertType::TypeInt,
                to_type: ConvertType::TypeInt,
                rounding_mode: None,
                vector_count: None,
            },
        };
        let ext_conv = AilExpression {
            header: ExprHeader::new(3, 2, 32, Tags::default()),
            inner: ExprInner::Convert {
                operand: Arc::new(trunc),
                from_bits: 8,
                to_bits: 32,
                is_signed: false,
                from_type: ConvertType::TypeInt,
                to_type: ConvertType::TypeInt,
                rounding_mode: None,
                vector_count: None,
            },
        };
        let add = AilExpression {
            header: ExprHeader::new(4, 3, 32, Tags::default()),
            inner: ExprInner::BinaryOp {
                op: AilBinaryOp::Add,
                operands: [Arc::new(ext_conv), Arc::new(v)],
                signed: false,
                rounding_mode: None,
                vector_count: None,
                vector_size: None,
            },
        };
        let stmt = AilStatement {
            header: StmtHeader::new(6, Tags::default()),
            inner: StmtInner::Assignment {
                dst: Arc::new(vvar(5, 48, 32)),
                src: Arc::new(add),
            },
        };

        let ext = EffectiveSizeExtractor::from_statement(&stmt);
        assert_eq!(ext.vvar_effective_bits[&44][&1], (0, 32));
    }
}
