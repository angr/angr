//! The statement and expression handlers of the native engine.

use num_bigint::BigUint;
use num_traits::ToPrimitive;
use pyo3::exceptions::PyKeyError;
use pyo3::intern;

use super::engine::{
    Atom, CONST_ACCEPTED, Engine, MAX_ACCESS_SIZE, MAX_FIELD_OFFSET, PendingPhi, R,
    UNDETERMINED_SIZE, VVar, Val, VarKind, ce,
};
use super::types::{ConstKey, Constraint, Label, Ty, TyKey};
use crate::ailment::ail_expr::{AilExpression, CFGTarget, ExprInner};
use crate::ailment::ail_stmt::{AilStatement, StmtInner};
use crate::ailment::const_value::ConstValue;
use crate::ailment::enums::ConvertType;
use crate::ailment::ops::{AilBinaryOp, AilUnaryOp};
use crate::ailment::tags::{TagExtra, TagKey, Tags};
use crate::claripy::prelude::*;

fn is_float_unop(op: AilUnaryOp) -> bool {
    matches!(
        op,
        AilUnaryOp::AbsF
            | AilUnaryOp::Cos
            | AilUnaryOp::Exp2
            | AilUnaryOp::Log2
            | AilUnaryOp::NegF
            | AilUnaryOp::RSqrtEstF
            | AilUnaryOp::RoundF
            | AilUnaryOp::SignBit
            | AilUnaryOp::Sin
            | AilUnaryOp::Sqrt
            | AilUnaryOp::SqrtV
            | AilUnaryOp::Tan
    )
}

fn is_float_binop(op: AilBinaryOp) -> bool {
    matches!(
        op,
        AilBinaryOp::AddF
            | AilBinaryOp::AddFV
            | AilBinaryOp::Atan2
            | AilBinaryOp::CmpEQF
            | AilBinaryOp::CmpEQFV
            | AilBinaryOp::CmpGEF
            | AilBinaryOp::CmpGEFV
            | AilBinaryOp::CmpGTF
            | AilBinaryOp::CmpGTFV
            | AilBinaryOp::CmpLEF
            | AilBinaryOp::CmpLEFV
            | AilBinaryOp::CmpLTF
            | AilBinaryOp::CmpLTFV
            | AilBinaryOp::CmpNEF
            | AilBinaryOp::CmpNEFV
            | AilBinaryOp::CmpUN
            | AilBinaryOp::CmpUNV
            | AilBinaryOp::DivF
            | AilBinaryOp::DivFV
            | AilBinaryOp::MaxF
            | AilBinaryOp::MaxFV
            | AilBinaryOp::MinF
            | AilBinaryOp::MinFV
            | AilBinaryOp::MulF
            | AilBinaryOp::MulFV
            | AilBinaryOp::PRem
            | AilBinaryOp::PRem1
            | AilBinaryOp::Scale
            | AilBinaryOp::SubF
            | AilBinaryOp::SubFV
    )
}

fn tag<'a>(tags: &'a Tags, key: &str) -> Option<&'a TagExtra> {
    tags.extras.as_ref()?.get(&TagKey::from_key(key))
}

fn tag_truthy(tags: &Tags, key: &str) -> bool {
    match tag(tags, key) {
        None => false,
        Some(TagExtra::Bool(b)) => *b,
        Some(TagExtra::Int(i)) => *i != 0,
        Some(TagExtra::Float(f)) => *f != 0.0,
        Some(TagExtra::Str(s)) => !s.is_empty(),
        Some(TagExtra::IntList(l)) => !l.is_empty(),
        Some(TagExtra::StrList(l)) => !l.is_empty(),
        Some(TagExtra::Opaque(o)) => Python::attach(|py| o.bind(py).is_truthy().unwrap_or(false)),
    }
}

/// Read a tag that holds a list of integers. The list is empty when the tag is absent or falsy.
fn tag_int_list(py: Python<'_>, tags: &Tags, key: &str) -> PyResult<Vec<i64>> {
    Ok(match tag(tags, key) {
        Some(TagExtra::IntList(v)) => v.clone(),
        Some(TagExtra::Opaque(o)) => {
            let o = o.bind(py);
            if o.is_truthy()? {
                o.extract::<Vec<i64>>()?
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    })
}

fn tag_str<'a>(tags: &'a Tags, key: &str) -> Option<&'a str> {
    match tag(tags, key) {
        Some(TagExtra::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

/// Whether the prototype of a call is guessed. A call without the tag has a guessed prototype.
fn prototype_guessed(tags: &Tags) -> bool {
    match tag(tags, "is_prototype_guessed") {
        None => true,
        Some(_) => tag_truthy(tags, "is_prototype_guessed"),
    }
}

fn is_fp_data_type(tags: &Tags) -> bool {
    matches!(
        tag_str(tags, "data_type"),
        Some("Ity_F32" | "Ity_F64" | "Ity_F128")
    )
}

fn const_int(e: &AilExpression) -> Option<&ConstValue> {
    match &e.inner {
        ExprInner::Const { value } if !matches!(value, ConstValue::Float(_)) => Some(value),
        _ => None,
    }
}

fn const_u64(e: &AilExpression) -> Option<u64> {
    match const_int(e)? {
        ConstValue::Int(i) => u64::try_from(*i).ok(),
        ConstValue::BigInt(b) => b.to_u64(),
        ConstValue::Float(_) => None,
    }
}

fn const_is(e: &AilExpression, v: i128) -> bool {
    match &e.inner {
        ExprInner::Const {
            value: ConstValue::Int(i),
        } => *i == v,
        ExprInner::Const {
            value: ConstValue::Float(f),
        } => *f == v as f64,
        _ => false,
    }
}

fn const_i128(e: &AilExpression) -> Option<i128> {
    match &e.inner {
        ExprInner::Const {
            value: ConstValue::Int(i),
        } => Some(*i),
        _ => None,
    }
}

/// Whether an expression is an Extract that takes the least significant bits of its base.
fn is_lsb_extract(e: &AilExpression) -> bool {
    let ExprInner::Extract {
        base,
        offset,
        endness,
    } = &e.inner
    else {
        return false;
    };
    if !matches!(offset.inner, ExprInner::Const { .. }) {
        return false;
    }
    if endness == "Iend_LE" {
        return const_is(offset, 0);
    }
    match const_i128(offset) {
        Some(o) => o * 8 + e.header.bits as i128 == base.header.bits as i128,
        None => false,
    }
}

/// Whether an expression is an Insert that overwrites the least significant bits of its base.
fn is_lsb_overwrite(e: &AilExpression) -> bool {
    let ExprInner::Insert {
        offset,
        value,
        endness,
        ..
    } = &e.inner
    else {
        return false;
    };
    let Some(o) = const_int(offset) else {
        return false;
    };
    let o = match o {
        ConstValue::Int(i) => *i,
        _ => return false,
    };
    if endness == "Iend_LE" {
        return o == 0;
    }
    o * 8 + value.header.bits as i128 == e.header.bits as i128
}

fn is_x87_fp_widening(e: &AilExpression) -> Option<(&AilExpression, u32)> {
    match &e.inner {
        ExprInner::Convert {
            operand,
            from_bits,
            to_bits,
            from_type: ConvertType::TypeFp,
            to_type: ConvertType::TypeFp,
            ..
        } if to_bits > from_bits => Some((operand, *from_bits)),
        _ => None,
    }
}

fn is_parameter_vvar(e: &AilExpression) -> bool {
    VVar::of(e).is_some_and(|v| v.was_parameter())
}

/// What a callee tells about a call.
struct CallInfo<'py> {
    prototype: Option<Bound<'py, PyAny>>,
    libname: Bound<'py, PyAny>,
    func_name: Option<Bound<'py, PyAny>>,
    refinable_addr: Option<Bound<'py, PyAny>>,
    n_args: usize,
}

impl<'py> Engine<'py> {
    fn op2(
        &self,
        f: impl FnOnce(&Val, &Val) -> Result<Val, ClarirsError>,
        a: &Val,
        b: &Val,
    ) -> PyResult<Val> {
        ce(ce(f(a, b))?.simplify_ext(true, true))
    }

    fn like(&self, value: BigUint, like: &Val) -> PyResult<Val> {
        self.bvv(value, like.size())
    }

    fn is_zero(&self, v: &Val) -> PyResult<bool> {
        let zero = self.bvv(BigUint::from(0u8), v.size())?;
        let eq = ce(ce(GLOBAL_CONTEXT.eq_(v, &zero))?.simplify())?;
        Ok(ce(eq.simplify())?.is_true())
    }

    fn float80() -> Ty {
        Ty::constant(ConstKey::Float(80))
    }

    fn push_tc(r: &mut R, c: Constraint) {
        r.tcs.get_or_insert_with(Vec::new).push(c);
    }

    // Blocks and statements

    /// Process the statements of a block. `whitelist` selects statement indices.
    pub fn process_block(&mut self, block: usize, whitelist: Option<&[usize]>) -> PyResult<()> {
        self.block = block;
        self.tmps.clear();
        self.stmt_idx = 0;
        self.ins_addr = Some(0);
        let stmts: Vec<_> = self.blocks[block]
            .stmts
            .iter()
            .map(|s| s.clone_ref(self.py))
            .collect();
        for (stmt_idx, stmt) in stmts.iter().enumerate() {
            if let Some(wl) = whitelist
                && !wl.contains(&stmt_idx)
            {
                continue;
            }
            let stmt = stmt.bind(self.py).borrow();
            self.stmt_idx = stmt_idx;
            self.ins_addr = stmt.stmt.header.tags.ins_addr;
            self.stmt(&stmt.stmt)?;
        }
        Ok(())
    }

    fn stmt(&mut self, s: &AilStatement) -> PyResult<()> {
        self.stmt_inner(s)?;
        let tags = &s.header.tags;
        if tag(tags, "clobber_stack_defs").is_some() {
            // a call that may write escaped stack variables defines new versions of these variables
            let defs = tag_int_list(self.py, tags, "clobber_stack_defs")?;
            let reads = tag_int_list(self.py, tags, "clobber_stack_reads")?;
            for def in defs.chunks_exact(3) {
                self.assign_clobbered_stack_vvar(def[0], def[1], def[2], &reads)?;
            }
        }
        Ok(())
    }

    /// The call writes the variable that the ended version names, so the new version takes the value and the
    /// variable of the ended version. A version without a variable stays so until its first use.
    fn assign_clobbered_stack_vvar(
        &mut self,
        varid: i64,
        stack_offset: i64,
        bits: i64,
        reads: &[i64],
    ) -> PyResult<()> {
        for read_id in reads {
            let read_id = self.mapped_vvarid(*read_id).unwrap_or(*read_id);
            let Some(value) = self.vvar_region.get(&read_id).cloned() else {
                continue;
            };
            let found = self.extract(&value).into_iter().find(|(_, var)| {
                matches!(self.var_kind(*var), VarKind::Stack(o)
                    if o <= stack_offset && stack_offset < o + self.var_size(*var).max(1))
            });
            if let Some((off, variable)) = found {
                let mapped = self.mapped_vvarid(varid).unwrap_or(varid);
                self.vvar_region.insert(mapped, value);
                // we bind the version to the variable without recording an access at the call, because the call
                // statement writes its return value and not this variable
                let off = if off == 0 { None } else { Some(off) };
                return self.fm_bind_clobbered(variable, off, varid, stack_offset, bits);
            }
        }
        Ok(())
    }

    fn stmt_inner(&mut self, s: &AilStatement) -> PyResult<()> {
        match &s.inner {
            StmtInner::Assignment { dst, src } => self.stmt_assignment(dst, src),
            StmtInner::WeakAssignment { dst, src } => {
                let src = self.expr(src)?;
                let dst = self.expr(dst)?;
                if let (Some(s), Some(d)) = (src.tv, dst.tv) {
                    self.sub(s, d);
                }
                Ok(())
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
                self.expr(addr)?;
                self.expr(data_lo)?;
                if let Some(e) = data_hi {
                    self.expr(e)?;
                }
                self.expr(expd_lo)?;
                if let Some(e) = expd_hi {
                    self.expr(e)?;
                }
                for old in [Some(old_lo), old_hi.as_ref()].into_iter().flatten() {
                    if let Some(vv) = VVar::of(old) {
                        let top = self.top_r(vv.bits)?;
                        let mapped = self.mapped_vvarid(vv.varid);
                        self.assign_to_vvar(&vv, &top, Some(Atom::Expr(old)), true, mapped)?;
                    }
                }
                Ok(())
            }
            StmtInner::Store {
                addr, data, size, ..
            } => {
                let addr_r = self.expr(addr)?;
                let data_r = self.expr(data)?;
                let size = *size as i64;
                if tag_str(&s.header.tags, "data_type") == Some("Ity_F128")
                    && let Some(tv) = data_r.tv
                    && let Some(ft) = self.fp_type(size as u32 * 8)
                {
                    self.sub(ft, tv);
                }
                self.store(&addr_r, &data_r, size, Some(Atom::Stmt(s)))
            }
            StmtInner::Jump { target, .. } => {
                if let CFGTarget::Expr(e) = target
                    && !matches!(e.inner, ExprInner::Const { .. })
                {
                    self.expr(e)?;
                }
                Ok(())
            }
            StmtInner::ConditionalJump { condition, .. } => self.expr(condition).map(|_| ()),
            StmtInner::SideEffectStatement { expr, ret_expr, .. } => {
                self.stmt_side_effect(s, expr, ret_expr.as_deref())
            }
            StmtInner::Return { ret_exprs } => self.stmt_return(ret_exprs),
            StmtInner::DirtyStatement { .. } | StmtInner::Label { .. } => Ok(()),
            StmtInner::NoOp | StmtInner::IncompleteSwitchCaseHeadStatement { .. } => Err(
                PyKeyError::new_err("Unsupported statement kind in variable recovery"),
            ),
        }
    }

    fn is_artificial(&mut self, dst: &AilExpression) -> PyResult<bool> {
        match &dst.inner {
            ExprInner::Register { reg_offset } => {
                self.is_artificial_register(*reg_offset, (dst.header.bits / 8) as i64)
            }
            ExprInner::VirtualVariable { .. } => {
                let vv = VVar::of(dst).expect("a virtual variable");
                if vv.was_reg() {
                    self.is_artificial_register(vv.reg_offset()?, vv.size())
                } else {
                    Ok(false)
                }
            }
            _ => Ok(false),
        }
    }

    fn stmt_assignment(&mut self, dst: &AilExpression, src: &AilExpression) -> PyResult<()> {
        let dst_atom = Some(Atom::Expr(dst));
        if self.require_ssa && matches!(dst.inner, ExprInner::Register { .. }) {
            return Err(self.error(
                "VariableRecoverySSA only works on SSA AIL, but a statement assigns to a register."
                    .to_string(),
            ));
        }
        if self.is_artificial(dst)? {
            // The writes to flag thunks and other artificial registers say nothing about the types of the values
            let top = self.top_r(dst.header.bits)?;
            if let Some(vv) = VVar::of(dst) {
                let mapped = self.mapped_vvarid(vv.varid);
                self.assign_to_vvar(&vv, &top, dst_atom, true, mapped)?;
            } else if let ExprInner::Register { reg_offset } = &dst.inner {
                self.assign_to_register(
                    *reg_offset,
                    &top,
                    (dst.header.bits / 8) as i64,
                    None,
                    false,
                )?;
            }
            return Ok(());
        }

        match &dst.inner {
            ExprInner::Register { reg_offset } => {
                let data = self.expr(src)?;
                let size = (src.header.bits / 8) as i64;
                if let Some(TagExtra::Int(write_size)) = tag(&dst.header.tags, "write_size")
                    && *write_size > size
                {
                    let top = self.top_r(*write_size as u32 * 8)?;
                    self.assign_to_register(*reg_offset, &top, *write_size, None, false)?;
                }
                self.assign_to_register(*reg_offset, &data, size, dst_atom, true)
            }
            ExprInner::Tmp { tmp_idx } => {
                let data = self.expr(src)?;
                self.tmps.insert(*tmp_idx, data);
                Ok(())
            }
            ExprInner::VirtualVariable { .. } => {
                let vv = VVar::of(dst).expect("a virtual variable");
                let data = self.expr(src)?;
                let mapped = self.mapped_vvarid(vv.varid);
                let variable = self.assign_to_vvar(&vv, &data, dst_atom, true, mapped)?;

                if let Some(variable) = variable
                    && let ExprInner::Phi { src_and_vvars } = &src.inner
                {
                    for entry in src_and_vvars {
                        let Some(vvar_expr) = &entry.vvar else {
                            continue;
                        };
                        let pv = VVar::of(vvar_expr).expect("a virtual variable");
                        if self.is_pending_source(&pv) {
                            self.pending_phi_vars
                                .insert((self.block, self.stmt_idx), variable);
                        } else {
                            self.link_phi_source(variable, src, &pv)?;
                        }
                    }
                }

                if vv.was_stack() {
                    // We store the value to the stack in case a later statement references the stack variable
                    let addr = R::new(self.stack_address(vv.stack_offset()?)?);
                    let size = (dst.header.bits / self.cfg.byte_width) as i64;
                    self.store(&addr, &data, size, dst_atom)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn is_pending_source(&self, vvar: &VVar<'_>) -> bool {
        if !vvar.was_reg() {
            return false;
        }
        let id = self.mapped_vvarid(vvar.varid).unwrap_or(vvar.varid);
        !self.vvar_region.contains_key(&id)
    }

    /// Record the variable of a source of a phi node as a sub-variable of the variable that the phi node defines.
    pub fn link_phi_source(
        &mut self,
        variable: u32,
        phi: &AilExpression,
        vvar: &VVar<'_>,
    ) -> PyResult<()> {
        let mapped = self.mapped_vvarid(vvar.varid);
        let r = self.read_from_vvar(vvar, Some(Atom::Expr(phi)), mapped)?;
        if let Some(sub) = r.var {
            self.fm_phi(variable, sub)?;
        }
        Ok(())
    }

    fn eval_args(&mut self, args: &Option<Vec<AilExpression>>) -> PyResult<Vec<R>> {
        let mut out = Vec::new();
        if let Some(args) = args {
            for arg in args {
                self.reference_spoffset = true;
                let r = self.expr(arg);
                self.reference_spoffset = false;
                out.push(r?);
            }
        }
        Ok(out)
    }

    fn dynamic_target(&mut self, target: &CFGTarget) -> PyResult<()> {
        if let CFGTarget::Expr(t) = target
            && !matches!(
                t.inner,
                ExprInner::Const { .. } | ExprInner::DirtyExpression(_)
            )
        {
            let target_r = self.expr(t)?;
            if let Some(tv) = target_r.tv
                && tv.is_typevar()
            {
                let load_tv = self.access_tv(tv, false, Some(self.cfg.bytes), 0)?;
                self.sub(tv, load_tv);
            }
        }
        Ok(())
    }

    #[expect(clippy::type_complexity)]
    fn call_info(&mut self, call: &AilExpression, target: &CFGTarget) -> PyResult<CallInfo<'py>> {
        let (target_value, symbol) = match target {
            CFGTarget::Expr(t) => match &t.inner {
                ExprInner::Const {
                    value: ConstValue::Int(i),
                } => (Some(*i), None),
                _ => (None, None),
            },
            CFGTarget::Symbol(name) => (None, Some(name.as_str())),
        };
        let info = self.sup.call_method1(
            intern!(self.py, "call_info"),
            (call.header.idx, target_value, symbol),
        )?;
        let (prototype, libname, func_name, refinable_addr, n_args): (
            Option<Bound<'py, PyAny>>,
            Bound<'py, PyAny>,
            Option<Bound<'py, PyAny>>,
            Option<Bound<'py, PyAny>>,
            usize,
        ) = info.extract()?;
        Ok(CallInfo {
            prototype,
            libname,
            func_name,
            refinable_addr,
            n_args,
        })
    }

    /// Check if a call argument is the constant address of a member of a global object. We record a one-byte access
    /// at the offset of the member.
    fn member_address_argument(&mut self, arg_atom: &AilExpression) -> PyResult<bool> {
        let Some(addr) = const_int(arg_atom) else {
            return Ok(false);
        };
        let Some(addr) = (match addr {
            ConstValue::Int(i) => u64::try_from(*i).ok(),
            ConstValue::BigInt(b) => b.to_u64(),
            ConstValue::Float(_) => None,
        }) else {
            return Ok(false);
        };
        for variable in self.g_vars_at(addr)? {
            let VarKind::Mem(var_addr) = self.var_kind(variable) else {
                continue;
            };
            let size = self.var_size(variable);
            let delta = addr as i128 - var_addr;
            if size == 0 || !(0 < delta && delta < size as i128) {
                continue;
            }
            let base = self.ensure_tv(variable);
            let member_tv = self.access_tv(base, false, Some(1), delta)?;
            self.sub(member_tv, Self::top_ty());
            return Ok(true);
        }
        Ok(false)
    }

    /// Add type constraints to the arguments of a call based on the parameter types of the callee.
    #[expect(clippy::type_complexity)]
    fn call_arg_constraints(
        &mut self,
        info: &CallInfo<'py>,
        args: &[R],
        arg_atoms: &[AilExpression],
    ) -> PyResult<()> {
        let Some(prototype) = &info.prototype else {
            return Ok(());
        };
        if args.is_empty() {
            return Ok(());
        }
        let n = args.len().min(arg_atoms.len()).min(info.n_args);
        for arg_idx in 0..n {
            let arg = &args[arg_idx];
            let atom = &arg_atoms[arg_idx];
            let Some(arg_tv) = arg.tv else { continue };
            if self.member_address_argument(atom)? {
                continue;
            }
            let arg_info = self.sup.call_method1(
                intern!(self.py, "arg_info"),
                (prototype, &info.libname, arg_idx),
            )?;
            if arg_info.is_none() {
                // the call site did not set this register, so we ignore the type of the register
                continue;
            }
            let (arg_type, ptr_flags, lifted, struct_info): (
                Bound<'py, PyAny>,
                u8,
                Bound<'py, PyAny>,
                Option<(Bound<'py, PyAny>, i64, bool)>,
            ) = arg_info.extract()?;
            let is_pointer = ptr_flags & 1 != 0;
            let pointee_known = ptr_flags & 2 != 0;
            if let Some(callee) = &info.refinable_addr {
                if arg_tv.is_typevar() && is_pointer {
                    // We record the SSA identifier of the argument, because variable recovery may map SSA values
                    // that hold different objects to the same variable
                    let value_id = VVar::of(atom).map(|v| v.varid);
                    self.observations.push((
                        arg_tv,
                        callee.clone().unbind(),
                        arg_idx,
                        arg_type.unbind(),
                        value_id,
                    ));
                }
            } else if arg_tv.is_typevar() && is_pointer && pointee_known {
                self.sinks.push(arg_tv);
            }

            let (arg_ty, flags) = self.import_ty(&lifted)?;
            if flags & CONST_ACCEPTED == 0 {
                continue;
            }
            if let Some(stack_offset) = self.stack_offset(&arg.data)
                && let Some((basetype, basesize, _)) = &struct_info
            {
                let (base_ty, _) = self.import_ty(basetype)?;
                let mut existing: Vec<u32> = Vec::new();
                for (o, var) in self.stack_variables_at(stack_offset, 1).unwrap_or_default() {
                    if o == 0 && !existing.contains(&var) {
                        existing.push(var);
                    }
                }
                if existing.is_empty() {
                    let var = self.new_stack_var(stack_offset, *basesize, false)?;
                    let VarKind::Stack(off) = self.var_kind(var) else {
                        unreachable!()
                    };
                    self.fm_add_variable(0, off, var)?;
                    let tv = self.tvs.new_tv();
                    self.add_tv(var, tv, true);
                    existing.push(var);
                }
                for var in existing {
                    if !self.has_tv(var) {
                        continue;
                    }
                    let tv = self.tv_of(var);
                    if 0 < *basesize && *basesize <= self.var_size(var) {
                        self.sub(tv, base_ty);
                        continue;
                    }
                    // The stack variable is smaller than the struct. We create a second type variable for the whole
                    // stack object.
                    let obj_tv = self.tvs.new_tv();
                    self.add_tv(var, obj_tv, false);
                    self.sub(obj_tv, base_ty);
                }
            }
            if struct_info.as_ref().is_some_and(|s| s.2) {
                self.add_constraint(Constraint::Equiv(arg_tv, arg_ty));
            } else {
                self.sub(arg_tv, arg_ty);
            }
        }
        Ok(())
    }

    /// Add type constraints to the variadic arguments of a call based on its format string.
    fn format_string_constraints(
        &mut self,
        info: &CallInfo<'py>,
        args: &[R],
        call_args: &Option<Vec<AilExpression>>,
    ) -> PyResult<()> {
        let (Some(func_name), Some(call_args)) = (&info.func_name, call_args) else {
            return Ok(());
        };
        let name: String = func_name.extract()?;
        if !name.contains("scanf") && !name.contains("printf") {
            return Ok(());
        }
        let consts: Vec<Option<u64>> = call_args.iter().map(const_u64).collect();
        let found = self.sup.call_method1(
            intern!(self.py, "format_types"),
            (func_name, &info.prototype, consts),
        )?;
        if found.is_none() {
            return Ok(());
        }
        let (n_fixed, types): (usize, Vec<Bound<'py, PyAny>>) = found.extract()?;
        for (arg, fmt_ty) in args.iter().skip(n_fixed).zip(types.iter()) {
            let Some(tv) = arg.tv else { continue };
            let lifted = self.sup.call_method1(intern!(self.py, "lift"), (fmt_ty,))?;
            let (ty, flags) = self.import_ty(&lifted)?;
            if flags & CONST_ACCEPTED != 0 {
                self.sub(tv, ty);
            }
        }
        Ok(())
    }

    fn return_type(
        &mut self,
        prototype: &Bound<'py, PyAny>,
        strict: bool,
    ) -> PyResult<Option<(Ty, u8)>> {
        let lifted = self
            .sup
            .call_method1(intern!(self.py, "return_type"), (prototype, strict))?;
        if lifted.is_none() {
            return Ok(None);
        }
        Ok(Some(self.import_ty(&lifted)?))
    }

    fn stmt_side_effect(
        &mut self,
        s: &AilStatement,
        call: &AilExpression,
        ret_expr: Option<&AilExpression>,
    ) -> PyResult<()> {
        let ExprInner::Call { target, args, .. } = &call.inner else {
            return Ok(());
        };
        let arg_rs = self.eval_args(args)?;

        let mut ret_expr_bits = self.cfg.bits;
        let mut create_variable = true;
        match ret_expr.and_then(VVar::of) {
            Some(vv) => {
                if vv.was_reg() {
                    ret_expr_bits = vv.bits;
                }
            }
            None => {
                if ret_expr.is_none() {
                    create_variable = false;
                }
            }
        }

        self.dynamic_target(target)?;

        let info = self.call_info(call, target)?;
        let mut ret_ty = None;
        if let Some(prototype) = &info.prototype {
            let direct = match target {
                CFGTarget::Expr(t) => matches!(t.inner, ExprInner::Const { .. }),
                CFGTarget::Symbol(_) => true,
            };
            if direct || !prototype_guessed(&s.header.tags) {
                let empty = Vec::new();
                self.call_arg_constraints(&info, &arg_rs, args.as_ref().unwrap_or(&empty))?;
            }
            let return_ty = self.return_type(prototype, false)?;
            let tv = self.tvs.new_tv();
            if let Some((return_ty, _)) = return_ty {
                self.sub(return_ty, tv);
            }
            ret_ty = Some(tv);
        }
        self.format_string_constraints(&info, &arg_rs, args)?;
        let ret_ty = match ret_ty {
            Some(tv) => tv,
            None => self.tvs.new_tv(),
        };

        if let Some(ret_expr) = ret_expr {
            if let Some(vv) = VVar::of(ret_expr) {
                let r = R::typed(self.top(ret_expr_bits)?, Some(ret_ty));
                let mapped = self.mapped_vvarid(vv.varid);
                self.assign_to_vvar(&vv, &r, Some(Atom::Expr(ret_expr)), create_variable, mapped)?;
            } else if let ExprInner::Register { reg_offset } = &ret_expr.inner {
                let bits = self.cfg.bits;
                let r = R::typed(self.top(bits)?, Some(ret_ty));
                self.assign_to_register(
                    *reg_offset,
                    &r,
                    (bits / self.cfg.byte_width) as i64,
                    Some(Atom::Expr(ret_expr)),
                    create_variable,
                )?;
            }
        }
        Ok(())
    }

    fn expr_call(&mut self, e: &AilExpression) -> PyResult<R> {
        let ExprInner::Call { target, args, .. } = &e.inner else {
            unreachable!()
        };
        let arg_rs = self.eval_args(args)?;
        let ret_bits = e.header.bits;

        match target {
            CFGTarget::Expr(_) => self.dynamic_target(target)?,
            CFGTarget::Symbol(name) => {
                let exchange = matches!(
                    name.as_str(),
                    "InterlockedExchange8"
                        | "InterlockedExchange16"
                        | "InterlockedExchange"
                        | "InterlockedExchange64"
                        | "InterlockedCompareExchange16"
                        | "InterlockedCompareExchange"
                        | "InterlockedCompareExchange64"
                        | "InterlockedCompareExchange128"
                        | "InterlockedExchangeAdd"
                        | "InterlockedExchangeAdd64"
                );
                let increment = matches!(
                    name.as_str(),
                    "InterlockedIncrement"
                        | "InterlockedIncrement16"
                        | "InterlockedIncrement64"
                        | "InterlockedDecrement"
                        | "InterlockedDecrement16"
                        | "InterlockedDecrement64"
                );
                let arg_tv = if exchange {
                    match arg_rs.first().and_then(|a| a.tv) {
                        Some(tv) => Some(tv),
                        None => arg_rs.get(1).and_then(|a| a.tv),
                    }
                } else if increment {
                    arg_rs.first().and_then(|a| a.tv)
                } else {
                    None
                };
                if let Some(arg_tv) = arg_tv {
                    let size = (arg_rs[0].bits() / self.cfg.byte_width) as i64;
                    let ret_ty = self.access_tv(arg_tv, false, Some(size), 0)?;
                    return Ok(R::typed(self.top(ret_bits)?, Some(ret_ty)));
                }
            }
        }

        let info = self.call_info(e, target)?;
        let mut ret_ty = None;
        if let Some(prototype) = &info.prototype {
            let direct = match target {
                CFGTarget::Expr(t) => matches!(t.inner, ExprInner::Const { .. }),
                CFGTarget::Symbol(_) => true,
            };
            let guessed = prototype_guessed(&e.header.tags);
            if (direct || !guessed)
                && let Some(call_args) = args
            {
                self.call_arg_constraints(&info, &arg_rs, call_args)?;
            }
            // We trust guessed prototypes for floating-point return types
            if let Some((return_ty, _)) = self.return_type(prototype, true)?
                && (!guessed || self.is_float(&return_ty))
            {
                let tv = self.tvs.new_tv();
                let c = Constraint::Sub(tv, return_ty);
                self.add_constraint(c.clone());
                if self.is_float(&return_ty) {
                    return Ok(R {
                        data: self.top(ret_bits)?,
                        var: None,
                        tv: Some(tv),
                        tcs: Some(vec![c]),
                    });
                }
                ret_ty = Some(tv);
            }
        }
        self.format_string_constraints(&info, &arg_rs, args)?;
        let ret_ty = match ret_ty {
            Some(tv) => tv,
            None => self.tvs.new_tv(),
        };
        Ok(R::typed(self.top(ret_bits)?, Some(ret_ty)))
    }

    fn stmt_return(&mut self, ret_exprs: &[AilExpression]) -> PyResult<()> {
        if ret_exprs.is_empty() {
            return Ok(());
        }
        let ret_typevar = self.func_ret_var.map(|var| self.ensure_tv(var));

        for (i, ret_expr) in ret_exprs.iter().enumerate() {
            let src = self.eval_unwrapped_return(ret_expr)?;
            let mut word_tv = ret_typevar;
            if self.cfg.multi_value_returns {
                if i > 0 && ret_typevar.is_some() {
                    let tv = match self.extra_ret_tvs.get(&i) {
                        Some(tv) => *tv,
                        None => {
                            let tv = self.tvs.new_tv();
                            self.extra_ret_tvs.insert(i, tv);
                            tv
                        }
                    };
                    word_tv = Some(tv);
                }
            } else if ret_exprs.len() != 1 {
                // The pieces of a value split across registers do not each carry the return type
                word_tv = None;
            }
            if let (Some(stv), Some(word)) = (src.tv, word_tv) {
                for tc in src.tcs.clone().unwrap_or_default() {
                    self.add_constraint(tc);
                }
                self.sub(word, stv);
            }
        }
        Ok(())
    }

    /// Evaluate a return expression without its x87 widening conversion.
    fn eval_unwrapped_return(&mut self, e: &AilExpression) -> PyResult<R> {
        if let Some((inner, _)) = is_x87_fp_widening(e) {
            if is_parameter_vvar(inner) {
                return self.expr(e);
            }
            return self.expr(inner);
        }
        if let ExprInner::ITE {
            cond,
            iftrue,
            iffalse,
        } = &e.inner
            && let (Some((inner_true, from_true)), Some((inner_false, from_false))) =
                (is_x87_fp_widening(iftrue), is_x87_fp_widening(iffalse))
            && is_parameter_vvar(inner_true)
            && is_parameter_vvar(inner_false)
            && from_true == from_false
        {
            return self.ite(cond, inner_true, inner_false, inner_true.header.bits);
        }
        self.expr(e)
    }

    // Expressions

    fn operand(&mut self, e: &AilExpression, non_pointer: bool) -> PyResult<R> {
        if non_pointer && let Some(value) = const_int(e) {
            return self.get_const(value, e.header.bits, Atom::Expr(e), true);
        }
        self.expr(e)
    }

    fn ite(
        &mut self,
        cond: &AilExpression,
        iftrue: &AilExpression,
        iffalse: &AilExpression,
        bits: u32,
    ) -> PyResult<R> {
        self.expr(cond)?;
        let r0 = self.expr(iftrue)?;
        let r1 = self.expr(iffalse)?;
        let tv = self.tvs.new_tv();
        let mut tcs = Vec::new();
        if let Some(t) = r0.tv {
            tcs.push(Constraint::Sub(tv, t));
        }
        if let Some(t) = r1.tv {
            tcs.push(Constraint::Sub(tv, t));
        }
        Ok(R {
            data: self.top(bits)?,
            var: None,
            tv: Some(tv),
            tcs: Some(tcs),
        })
    }

    fn fresh(&mut self, bits: u32) -> PyResult<R> {
        let tv = self.tvs.new_tv();
        Ok(R::typed(self.top(bits)?, Some(tv)))
    }

    pub fn expr(&mut self, e: &AilExpression) -> PyResult<R> {
        let bits = e.header.bits;
        match &e.inner {
            ExprInner::Const { value } => self.get_const(value, bits, Atom::Expr(e), false),
            ExprInner::Tmp { tmp_idx } => match self.tmps.get(tmp_idx) {
                Some(r) => Ok(r.clone()),
                None => self.top_r(bits),
            },
            ExprInner::Register { reg_offset } => {
                if self.require_ssa {
                    return Err(self.error(format!(
                        "VariableRecoverySSA only works on SSA AIL, but found the register reg{reg_offset}<{bits}>."
                    )));
                }
                self.read_from_register(*reg_offset, (bits / 8) as i64, Some(Atom::Expr(e)), None)
            }
            ExprInner::ComboRegister { registers } => {
                for reg in registers {
                    self.expr(reg)?;
                }
                self.top_r(bits)
            }
            ExprInner::VirtualVariable { .. } => {
                let vv = VVar::of(e).expect("a virtual variable");
                let mapped = self.mapped_vvarid(vv.varid);
                let mut r = self.read_from_vvar(&vv, Some(Atom::Expr(e)), mapped)?;
                // An 80-bit virtual variable can only come from an x87 long double
                if bits == 80
                    && let Some(tv) = r.tv
                    && !tag_truthy(&e.header.tags, "int80")
                {
                    let c = Constraint::Sub(Self::float80(), tv);
                    self.add_constraint(c.clone());
                    Self::push_tc(&mut r, c);
                }
                Ok(r)
            }
            ExprInner::Phi { src_and_vvars } => {
                let mut tvs: Vec<Ty> = Vec::new();
                let mut pending = Vec::new();
                for entry in src_and_vvars {
                    let Some(vvar_expr) = &entry.vvar else {
                        continue;
                    };
                    let vv = VVar::of(vvar_expr).expect("a virtual variable");
                    if self.is_pending_source(&vv) {
                        pending.push(vvar_expr.clone());
                        continue;
                    }
                    let mapped = self.mapped_vvarid(vv.varid);
                    let r = self.read_from_vvar(&vv, Some(Atom::Expr(vvar_expr)), mapped)?;
                    if let Some(tv) = r.tv
                        && !tvs.iter().any(|t| t.key == tv.key)
                    {
                        tvs.push(tv);
                    }
                }
                let tv = self.tvs.new_tv();
                for t in tvs {
                    self.sub(tv, t);
                }
                if !pending.is_empty() {
                    self.pending_phis.push(PendingPhi {
                        block: self.block,
                        stmt_idx: self.stmt_idx,
                        ins_addr: self.ins_addr,
                        phi: std::sync::Arc::new(e.clone()),
                        tv,
                        vvars: pending,
                    });
                }
                Ok(R::typed(self.top(bits)?, Some(tv)))
            }
            ExprInner::UnaryOp { op, operand } => self.unop(e, *op, operand),
            ExprInner::BinaryOp {
                op,
                operands,
                signed,
                ..
            } => self.binop(e, *op, &operands[0], &operands[1], *signed),
            ExprInner::Convert { .. } => self.convert(e),
            ExprInner::Reinterpret {
                operand,
                to_bits,
                to_type,
                ..
            } => {
                let r = self.expr(operand)?;
                let mut typevar = None;
                if let Some(tv) = r.tv {
                    let label = Label::ReinterpretAs(to_type.clone(), *to_bits);
                    if tv.is_derived()
                        && matches!(self.tvs.one_label(&tv), Some(Label::ReinterpretAs(..)))
                    {
                        let base = super::types::TypeVars::ty_of_key(self.tvs.base_of(&tv));
                        typevar = Some(self.tvs.new_dtv_merged(base, label));
                    } else if tv.is_typevar() {
                        typevar = Some(self.tvs.new_dtv_merged(tv, label));
                    }
                }
                Ok(R::typed(self.top(*to_bits)?, typevar))
            }
            ExprInner::Load { addr, .. } => {
                let addr_r = self.expr(addr)?;
                let size = (bits / 8) as i64;
                if size != UNDETERMINED_SIZE && 0 < size && size <= MAX_ACCESS_SIZE {
                    let mut result = self.load(&addr_r, size, Some(Atom::Expr(e)))?;
                    if let Some(tv) = result.tv {
                        let ft = if tag_truthy(&e.header.tags, "long_double_load") {
                            Some(Self::float80())
                        } else if is_fp_data_type(&e.header.tags) {
                            self.fp_type(size as u32 * 8)
                        } else {
                            None
                        };
                        if let Some(ft) = ft {
                            let c = Constraint::Sub(ft, tv);
                            self.add_constraint(c.clone());
                            Self::push_tc(&mut result, c);
                        }
                    }
                    return Ok(result);
                }
                self.top_r(8)
            }
            ExprInner::Call { .. } => self.expr_call(e),
            ExprInner::DirtyExpression(dirty) => {
                for op in &dirty.operands {
                    self.expr(op)?;
                }
                if let Some(guard) = &dirty.guard {
                    self.expr(guard)?;
                }
                if let Some(maddr) = &dirty.maddr {
                    self.expr(maddr)?;
                }
                self.top_r(bits)
            }
            ExprInner::VEXCCallExpression { operands, .. } => {
                for op in operands {
                    self.expr(op)?;
                }
                self.top_r(bits)
            }
            ExprInner::MultiStatementExpression { stmts, expr } => {
                for stmt in stmts {
                    self.stmt(stmt)?;
                }
                self.expr(expr)
            }
            ExprInner::Struct(st) => {
                for field in st.fields.values() {
                    self.expr(field)?;
                }
                self.fresh(bits)
            }
            ExprInner::RustEnum { fields, .. } => {
                for field in fields {
                    self.expr(field)?;
                }
                self.fresh(bits)
            }
            ExprInner::Array { elements } => {
                for ele in elements {
                    self.expr(ele)?;
                }
                self.fresh(bits)
            }
            ExprInner::Let { src, .. } => {
                self.expr(src)?;
                self.fresh(bits)
            }
            ExprInner::FunctionLikeMacro { args, .. } => {
                if let Some(args) = args {
                    for arg in args {
                        self.expr(arg)?;
                    }
                }
                self.fresh(bits)
            }
            ExprInner::Macro { .. } => Err(PyKeyError::new_err("Macro")),
            ExprInner::ITE {
                cond,
                iffalse,
                iftrue,
            } => self.ite(cond, iftrue, iffalse, bits),
            ExprInner::Extract { base, offset, .. } => {
                let r = self.expr(base)?;
                self.expr(offset)?;
                let mut typevar = None;
                if let Some(tv) = r.tv
                    && is_lsb_extract(e)
                {
                    // We only treat an extraction at offset 0 as a truncation
                    typevar = self.convert_to(tv, bits);
                }
                Ok(R::typed(self.top(bits)?, typevar))
            }
            ExprInner::Insert {
                base,
                offset,
                value,
                ..
            } => {
                self.expr(base)?;
                self.expr(offset)?;
                let r_value = self.expr(value)?;
                if is_lsb_overwrite(e)
                    && let Some(vtv) = r_value.tv
                    && !matches!(value.inner, ExprInner::Const { .. })
                    && let Some(ft) = self.fp_type(bits)
                    && (bits == r_value.bits() || self.fp_type(r_value.bits()).is_some())
                {
                    if bits > r_value.bits() {
                        // A widened integer must not make the slot a float
                        if !self.is_fp_value(value, &r_value) {
                            return self.top_r(bits);
                        }
                        let tv = self.tvs.new_tv();
                        self.sub(ft, tv);
                        return Ok(R::typed(self.top(bits)?, Some(tv)));
                    }
                    return Ok(R::typed(self.top(bits)?, Some(vtv)));
                }
                self.top_r(bits)
            }
            ExprInner::StringLiteral { .. } => self.fresh(bits),
            ExprInner::BasePointerOffset { .. } => self.top_r(bits),
            ExprInner::StackBaseOffset { offset } => {
                let refbase = match self.stack_offset_tvs.get(offset) {
                    Some(tv) => *tv,
                    None => {
                        let tv = self.tvs.new_tv();
                        self.stack_offset_tvs.insert(*offset, tv);
                        tv
                    }
                };
                self.stack_reference(refbase, *offset, e)
            }
            ExprInner::IRegister { reg_offset, .. } => {
                self.expr(reg_offset)?;
                self.top_r(bits)
            }
        }
    }

    /// Build the value of a reference to a stack offset. `atom` is the expression that the accesses are attached
    /// to.
    fn stack_reference(&mut self, refbase: Ty, offset: i64, atom: &AilExpression) -> PyResult<R> {
        let ref_tv = self.tvs.new_tv();
        let access = self.access_tv(ref_tv, false, None, 0)?;
        self.sub(refbase, access);

        let richr = R::typed(self.stack_address(offset)?, Some(ref_tv));
        self.ensure_variable_existence(&richr, Some(Atom::Expr(atom)))?;
        if self.reference_spoffset {
            self.reference(&richr, Some(Atom::Expr(atom)))?;
        }
        Ok(richr)
    }

    /// The type of a value after a conversion to `to_bits` bits.
    fn convert_to(&mut self, tv: Ty, to_bits: u32) -> Option<Ty> {
        let label = Label::ConvertTo(to_bits);
        if tv.is_derived() && matches!(self.tvs.one_label(&tv), Some(Label::ConvertTo(_))) {
            let base = self.tvs.base_of(&tv);
            if matches!(base, TyKey::Const(_)) {
                return None;
            }
            return Some(
                self.tvs
                    .new_dtv_merged(super::types::TypeVars::ty_of_key(base), label),
            );
        }
        if tv.is_const() {
            return None;
        }
        Some(self.tvs.new_dtv_merged(tv, label))
    }

    fn convert(&mut self, e: &AilExpression) -> PyResult<R> {
        let ExprInner::Convert {
            operand,
            from_bits,
            to_bits,
            is_signed,
            from_type,
            to_type,
            vector_count,
            ..
        } = &e.inner
        else {
            unreachable!()
        };
        let (from_bits, to_bits, is_signed) = (*from_bits, *to_bits, *is_signed);
        let from_fp = *from_type == ConvertType::TypeFp;
        let to_fp = *to_type == ConvertType::TypeFp;
        let r = self.expr(operand)?;
        if vector_count.is_some() {
            return self.top_r(to_bits);
        }
        let mut typevar = None;

        if from_fp
            && let Some(tv) = r.tv
            && let Some(ft) = self.fp_type(from_bits)
        {
            self.sub(ft, tv);
        }
        // A signed conversion from an integer to a float tells that the integer is signed
        if !from_fp
            && to_fp
            && is_signed
            && let Some(tv) = r.tv
            && tv.is_typevar()
        {
            self.sub(tv, Self::signed_ty(from_bits));
        }
        if let Some(tv) = r.tv {
            typevar = self.convert_to(tv, to_bits);
        }
        if !from_fp
            && !to_fp
            && from_bits != to_bits
            && let Some(tv) = r.tv
            && tv.is_typevar()
            && !(!is_signed && from_bits == 32 && to_bits == self.cfg.bits)
        {
            let tc = if is_signed {
                Self::signed_ty(from_bits)
            } else {
                Self::unsigned_ty(from_bits)
            };
            self.sub(tv, tc);
        }
        if to_fp {
            if from_fp && from_bits < to_bits {
                match self.fp_type(from_bits) {
                    Some(ft) => {
                        let tv = self.tvs.new_tv();
                        self.sub(ft, tv);
                        typevar = Some(tv);
                    }
                    None => typevar = self.fp_type(to_bits),
                }
            } else {
                typevar = self.fp_type(to_bits);
            }
        }
        if from_fp && !to_fp {
            typevar = Some(if is_signed {
                Self::signed_ty(to_bits)
            } else {
                Self::unsigned_ty(to_bits)
            });
        }
        Ok(R::typed(self.top(to_bits)?, typevar))
    }

    /// Whether an expression produces a floating-point value.
    fn is_fp_value(&self, e: &AilExpression, r: &R) -> bool {
        match &e.inner {
            ExprInner::Convert {
                to_type: ConvertType::TypeFp,
                ..
            } => return true,
            ExprInner::Reinterpret { to_type, .. } if to_type == "F" => return true,
            ExprInner::BinaryOp { op, .. } if is_float_binop(*op) => return true,
            ExprInner::UnaryOp { op, .. } if is_float_unop(*op) => return true,
            ExprInner::Load { .. }
                if tag_truthy(&e.header.tags, "long_double_load")
                    || is_fp_data_type(&e.header.tags) =>
            {
                return true;
            }
            _ => {}
        }
        if r.tv.is_some_and(|t| self.is_float(&t)) {
            return true;
        }
        let Some(tv) = r.tv else { return false };
        r.tcs.as_ref().is_some_and(|tcs| {
            tcs.iter()
                .any(|tc| matches!(tc, Constraint::Sub(sub, sup) if sup.key == tv.key && self.is_float(sub)))
        })
    }

    // Unary operations

    fn unop(&mut self, e: &AilExpression, op: AilUnaryOp, operand: &AilExpression) -> PyResult<R> {
        let bits = e.header.bits;
        let arg_bits = operand.header.bits;
        match op {
            AilUnaryOp::Abs | AilUnaryOp::AbsF => {
                let r = self.expr(operand)?;
                Ok(R::typed(self.top(bits)?, r.tv))
            }
            AilUnaryOp::Not | AilUnaryOp::BitwiseNeg => {
                let r = self.expr(operand)?;
                if r.concrete() {
                    let v = ce(ce(GLOBAL_CONTEXT.not(&r.data))?.simplify_ext(true, true))?;
                    let ty = if op == AilUnaryOp::Not {
                        Self::int_ty(arg_bits)
                    } else {
                        Self::unsigned_ty(arg_bits)
                    };
                    return Ok(R::typed(v, Some(ty)));
                }
                Ok(R::typed(self.top(arg_bits)?, r.tv))
            }
            AilUnaryOp::Neg => {
                let r = self.expr(operand)?;
                if r.concrete() {
                    let v = ce(ce(GLOBAL_CONTEXT.neg(&r.data))?.simplify_ext(true, true))?;
                    return Ok(R::typed(v, Some(Self::signed_ty(arg_bits))));
                }
                Ok(R::typed(self.top(arg_bits)?, r.tv))
            }
            AilUnaryOp::NegF => {
                let r = self.expr(operand)?;
                let mut typevar = r.tv;
                let mut tcs = None;
                if arg_bits != 64
                    && let Some(ft) = self.fp_type(arg_bits)
                {
                    let tv = self.tvs.new_tv();
                    let c = Constraint::Sub(ft, tv);
                    self.add_constraint(c.clone());
                    typevar = Some(tv);
                    tcs = Some(vec![c]);
                }
                Ok(R {
                    data: self.top(arg_bits)?,
                    var: None,
                    tv: typevar,
                    tcs,
                })
            }
            AilUnaryOp::Reference => self.unop_reference(e, operand),
            _ => {
                let r = self.expr(operand)?;
                if matches!(
                    op,
                    AilUnaryOp::Sqrt
                        | AilUnaryOp::Sin
                        | AilUnaryOp::Cos
                        | AilUnaryOp::Tan
                        | AilUnaryOp::Exp2
                        | AilUnaryOp::Log2
                ) {
                    return self.fp_math_result(bits, &[r]);
                }
                self.top_r(bits)
            }
        }
    }

    fn unop_reference(&mut self, e: &AilExpression, operand: &AilExpression) -> PyResult<R> {
        let Some(vv) = VVar::of(operand) else {
            return self.top_r(e.header.bits);
        };
        // A stack-passed parameter is a stack variable of the frame of the caller
        let is_stack_param = vv.was_parameter() && vv.is_stack_parameter();
        if !(vv.was_stack() || is_stack_param) {
            return self.top_r(e.header.bits);
        }
        let vvar_id = self.mapped_vvarid(vv.varid);
        if tag_truthy(&e.header.tags, "extra_def") {
            let top = self.top_r(vv.bits)?;
            self.assign_to_vvar(&vv, &top, Some(Atom::Expr(operand)), true, vvar_id)?;
        }
        let off = vv.stack_offset()?;

        let mut refbase = None;
        if let Some(value) = self.vvar_region.get(&vvar_id.unwrap_or(vv.varid)) {
            for (_, var) in self.extract(value) {
                if self.has_tv(var) {
                    refbase = Some(self.tv_of(var));
                    break;
                }
            }
        }
        let refbase = match refbase {
            Some(tv) => tv,
            None => match self.stack_offset_tvs.get(&off) {
                Some(tv) => *tv,
                None => {
                    let tv = self.tvs.new_tv();
                    self.stack_offset_tvs.insert(off, tv);
                    tv
                }
            },
        };
        self.stack_reference(refbase, off, operand)
    }

    // Binary operations

    /// Add a float type as a lower bound of the type variable of a value.
    fn constrain_as_float(&mut self, r: &R, ft: Ty) {
        let Some(tv) = r.tv else { return };
        self.sub(ft, tv);
        if tv.is_derived()
            && let Some(var) = r.var
            && self.has_tv(var)
        {
            let var_tv = self.tv_of(var);
            if var_tv.is_derived() {
                let fresh = self.tvs.new_tv();
                self.add_tv(var, fresh, true);
                self.sub(var_tv, fresh);
                self.sub(ft, fresh);
            } else {
                self.sub(ft, var_tv);
            }
        }
    }

    /// The float lower bounds of the operands of a floating-point operation, as lower bounds of its result.
    fn float_bounds(&self, operands: &[&R], typevar: Ty) -> Vec<Constraint> {
        let mut out = Vec::new();
        for r in operands {
            for tc in r.tcs.iter().flatten() {
                if let Constraint::Sub(sub, _) = tc
                    && self.is_float(sub)
                {
                    out.push(Constraint::Sub(*sub, typevar));
                }
            }
        }
        out
    }

    /// The result of a floating-point operation whose operands and result are floats of the same width.
    fn fp_math_result(&mut self, bits: u32, operands: &[R]) -> PyResult<R> {
        let Some(ft) = self.fp_type(bits) else {
            return self.top_r(bits);
        };
        for r in operands {
            self.constrain_as_float(r, ft);
        }
        let tv = self.tvs.new_tv();
        self.sub(ft, tv);
        Ok(R::typed(self.top(bits)?, Some(tv)))
    }

    /// The result of a floating-point subtraction or multiplication.
    fn fp_arith_result(&mut self, bits: u32, r0: &R, r1: &R) -> PyResult<R> {
        let tv = self.tvs.new_tv();
        let mut tcs = Vec::new();
        if let Some(ft) = self.fp_type(bits) {
            tcs.push(Constraint::Sub(ft, tv));
            if let Some(t) = r0.tv {
                tcs.push(Constraint::Sub(ft, t));
            }
            if let Some(t) = r1.tv {
                tcs.push(Constraint::Sub(ft, t));
            }
        }
        tcs.extend(self.float_bounds(&[r0, r1], tv));
        for c in &tcs {
            self.add_constraint(c.clone());
        }
        Ok(R {
            data: self.top(bits)?,
            var: None,
            tv: Some(tv),
            tcs: Some(tcs),
        })
    }

    /// The result of a floating-point division.
    fn fp_div_result(&mut self, bits: u32, r0: &R, r1: &R) -> PyResult<R> {
        let tv = self.tvs.new_tv();
        if let Some(ft) = self.fp_type(bits) {
            self.sub(ft, tv);
            if let Some(t) = r0.tv {
                self.sub(ft, t);
            }
            if let Some(t) = r1.tv {
                self.sub(ft, t);
            }
        }
        Ok(R::typed(self.top(r1.bits())?, Some(tv)))
    }

    fn signedness(&mut self, r: &R, signed: bool, bits: u32) {
        if let Some(tv) = r.tv
            && tv.is_typevar()
        {
            let ty = if signed {
                Self::signed_ty(bits)
            } else {
                Self::unsigned_ty(bits)
            };
            self.sub(tv, ty);
        }
    }

    fn cmp_equivalence(&mut self, r0: &R, r1: &R) {
        if let (Some(t0), Some(t1)) = (r0.tv, r1.tv)
            && (t0.is_typevar() || t1.is_typevar())
        {
            self.add_constraint(Constraint::Equiv(t0, t1));
        }
    }

    fn shift_amount(&self, r1: &R, like: &Val) -> PyResult<Val> {
        let amount = self.concrete_value(&r1.data)?.unwrap_or_default();
        self.like(amount, like)
    }

    fn binop(
        &mut self,
        e: &AilExpression,
        op: AilBinaryOp,
        arg0: &AilExpression,
        arg1: &AilExpression,
        signed: bool,
    ) -> PyResult<R> {
        let bits = e.header.bits;
        let (bits0, bits1) = (arg0.header.bits, arg1.header.bits);
        match op {
            AilBinaryOp::Add => {
                let r0 = self.expr(arg0)?;
                let r1 = self.expr(arg1)?;
                let compute = if r0.bits() == r1.bits() {
                    self.op2(|a, b| GLOBAL_CONTEXT.add(a, b), &r0.data, &r1.data)?
                } else {
                    self.top(bits)?
                };
                let r0_tv = match r0.tv {
                    Some(tv) => tv,
                    None => self.tvs.new_tv(),
                };
                let mut typevar = None;
                let mut tcs = Vec::new();
                if r1.concrete() {
                    if r0_tv.is_typevar() {
                        let n = self.signed_value(&r1)?;
                        let label = if n >= 0 {
                            Label::AddN(n)
                        } else {
                            Label::SubN(-n)
                        };
                        typevar = Some(if self.beyond_object(n)? {
                            self.tvs.new_tv()
                        } else {
                            self.tvs.new_dtv_merged(r0_tv, label)
                        });
                    }
                } else if let Some(t1) = r1.tv {
                    let tv = self.tvs.new_tv();
                    tcs.push(Constraint::Add(r0_tv, t1, tv));
                    typevar = Some(tv);
                }
                Ok(R {
                    data: compute,
                    var: None,
                    tv: typevar,
                    tcs: Some(tcs),
                })
            }
            AilBinaryOp::AddF | AilBinaryOp::MinF | AilBinaryOp::MaxF => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                let tv = self.tvs.new_tv();
                let mut tcs = Vec::new();
                if let Some(ft) = self.fp_type(bits) {
                    tcs.push(Constraint::Sub(ft, tv));
                    self.constrain_as_float(&r0, ft);
                    self.constrain_as_float(&r1, ft);
                }
                tcs.extend(self.float_bounds(&[&r0, &r1], tv));
                for c in &tcs {
                    self.add_constraint(c.clone());
                }
                Ok(R {
                    data: self.top(bits)?,
                    var: None,
                    tv: Some(tv),
                    tcs: Some(tcs),
                })
            }
            AilBinaryOp::Sub => {
                let r0 = self.expr(arg0)?;
                let r1 = self.expr(arg1)?;
                let compute = if r0.bits() == r1.bits() {
                    self.op2(|a, b| GLOBAL_CONTEXT.sub(a, b), &r0.data, &r1.data)?
                } else {
                    self.top(bits)?
                };
                let mut tcs = Vec::new();
                let typevar = match r0.tv {
                    Some(t0) if r1.concrete() && t0.is_typevar() => {
                        let n = self.signed_value(&r1)?;
                        let label = if n >= 0 {
                            Label::SubN(n)
                        } else {
                            Label::AddN(-n)
                        };
                        if self.beyond_object(-n)? {
                            self.tvs.new_tv()
                        } else {
                            self.tvs.new_dtv_merged(t0, label)
                        }
                    }
                    _ => {
                        let tv = self.tvs.new_tv();
                        if let (Some(t0), Some(t1)) = (r0.tv, r1.tv) {
                            tcs.push(Constraint::SubN(t0, t1, tv));
                        }
                        tv
                    }
                };
                Ok(R {
                    data: compute,
                    var: None,
                    tv: Some(typevar),
                    tcs: Some(tcs),
                })
            }
            AilBinaryOp::SubF | AilBinaryOp::MulF => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                self.fp_arith_result(bits, &r0, &r1)
            }
            AilBinaryOp::Mul => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                if (r0.concrete() || r1.concrete()) && r0.bits() == r1.bits() {
                    let compute = self.op2(|a, b| GLOBAL_CONTEXT.mul(a, b), &r0.data, &r1.data)?;
                    return Ok(R::typed(compute, Some(Self::int_ty(bits0))));
                }
                Ok(R::typed(self.top(bits)?, r0.tv))
            }
            AilBinaryOp::Mull => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                self.signedness(&r0, signed, bits0);
                self.signedness(&r1, signed, bits0);
                if r0.concrete() && r1.concrete() {
                    let extend = |v: &Val| -> PyResult<Val> {
                        if v.size() < bits {
                            let n = bits - v.size();
                            let ext = if signed {
                                GLOBAL_CONTEXT.sign_ext(v, n)
                            } else {
                                GLOBAL_CONTEXT.zero_ext(v, n)
                            };
                            ce(ce(ext)?.simplify_ext(true, true))
                        } else {
                            Ok(v.clone())
                        }
                    };
                    let a = extend(&r0.data)?;
                    let b = extend(&r1.data)?;
                    let compute = self.op2(|a, b| GLOBAL_CONTEXT.mul(a, b), &a, &b)?;
                    let ty = if signed {
                        Self::signed_ty(bits)
                    } else {
                        Self::unsigned_ty(bits)
                    };
                    return Ok(R::typed(compute, Some(ty)));
                }
                // the double-width product is a value of its own, so we do not give it the type of an operand
                let ty = if signed {
                    Self::signed_ty(bits)
                } else {
                    Self::unsigned_ty(bits)
                };
                Ok(R::typed(self.top(bits)?, Some(ty)))
            }
            AilBinaryOp::Div => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                let from_size = bits;
                let to_size = r1.bits();
                self.signedness(&r0, signed, bits0);
                self.signedness(&r1, signed, bits1);
                if to_size > from_size {
                    return self.fp_div_result(bits, &r0, &r1);
                }
                let quotient = if self.is_zero(&r1.data)? {
                    self.top(to_size)?
                } else if signed {
                    let ext = ce(ce(GLOBAL_CONTEXT.sign_ext(&r1.data, from_size - to_size))?
                        .simplify_ext(true, true))?;
                    self.op2(|a, b| GLOBAL_CONTEXT.sdiv(a, b), &r0.data, &ext)?
                } else {
                    let ext = ce(ce(GLOBAL_CONTEXT.zero_ext(&r1.data, from_size - to_size))?
                        .simplify_ext(true, true))?;
                    self.op2(|a, b| GLOBAL_CONTEXT.udiv(a, b), &r0.data, &ext)?
                };
                Ok(R::new(quotient))
            }
            AilBinaryOp::DivF => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                self.fp_div_result(bits, &r0, &r1)
            }
            AilBinaryOp::Mod => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                self.signedness(&r0, signed, bits0);
                self.signedness(&r1, signed, bits1);
                let mut remainder = if self.is_zero(&r1.data)? {
                    self.top(bits)?
                } else if signed {
                    self.op2(|a, b| GLOBAL_CONTEXT.srem(a, b), &r0.data, &r1.data)?
                } else {
                    self.op2(|a, b| GLOBAL_CONTEXT.urem(a, b), &r0.data, &r1.data)?
                };
                if remainder.size() > bits {
                    remainder = ce(ce(GLOBAL_CONTEXT.extract(&remainder, bits - 1, 0))?
                        .simplify_ext(true, true))?;
                }
                Ok(R::new(remainder))
            }
            AilBinaryOp::Xor => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                if r0.concrete() && r1.concrete() {
                    let compute = self.op2(|a, b| GLOBAL_CONTEXT.xor2(a, b), &r0.data, &r1.data)?;
                    return Ok(R::typed(compute, Some(Self::unsigned_ty(bits0))));
                }
                // xor forces both operands to be unsigned integers
                let (b0, b1) = (r0.bits(), r1.bits());
                self.signedness(&r0, false, b0);
                self.signedness(&r1, false, b1);
                self.top_r(bits)
            }
            AilBinaryOp::Shl => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                if !r1.concrete() {
                    return self.top_r(bits0);
                }
                let amount = self.shift_amount(&r1, &r0.data)?;
                let compute = self.op2(|a, b| GLOBAL_CONTEXT.shl(a, b), &r0.data, &amount)?;
                Ok(R::typed(compute, Some(Self::int_ty(bits0))))
            }
            AilBinaryOp::Shr => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                // A logical right shift implies an unsigned operand, unless the shift extracts the sign bit
                let sign_bit = r1.concrete()
                    && self.concrete_value(&r1.data)?
                        == Some(BigUint::from(bits0.saturating_sub(1)))
                    && bits0 > 0;
                if !sign_bit {
                    self.signedness(&r0, false, bits0);
                }
                if !r1.concrete() {
                    return self.top_r(bits0);
                }
                let amount = self.shift_amount(&r1, &r0.data)?;
                let compute = self.op2(|a, b| GLOBAL_CONTEXT.lshr(a, b), &r0.data, &amount)?;
                Ok(R::typed(compute, Some(Self::unsigned_ty(bits0))))
            }
            AilBinaryOp::Sar => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                self.signedness(&r0, true, bits0);
                if !r1.concrete() {
                    return self.top_r(bits0);
                }
                let amount = self.shift_amount(&r1, &r0.data)?;
                let compute = self.op2(|a, b| GLOBAL_CONTEXT.ashr(a, b), &r0.data, &amount)?;
                Ok(R::typed(compute, Some(Self::signed_ty(bits0))))
            }
            AilBinaryOp::And | AilBinaryOp::Or => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                if r0.concrete() && r1.concrete() {
                    let compute = if op == AilBinaryOp::And {
                        self.op2(|a, b| GLOBAL_CONTEXT.and2(a, b), &r0.data, &r1.data)?
                    } else {
                        self.op2(|a, b| GLOBAL_CONTEXT.or2(a, b), &r0.data, &r1.data)?
                    };
                    return Ok(R::typed(compute, Some(Self::unsigned_ty(bits0))));
                }
                Ok(R::typed(self.top(bits)?, Some(Self::unsigned_ty(bits0))))
            }
            AilBinaryOp::LogicalAnd | AilBinaryOp::LogicalOr => {
                let r0 = self.expr(arg0)?;
                self.expr(arg1)?;
                Ok(R::typed(self.top(bits)?, r0.tv))
            }
            AilBinaryOp::Rol | AilBinaryOp::Ror => {
                self.operand(arg0, true)?;
                self.operand(arg1, true)?;
                self.top_r(bits0)
            }
            AilBinaryOp::Concat => {
                self.expr(arg0)?;
                self.expr(arg1)?;
                self.top_r(bits)
            }
            AilBinaryOp::CmpEQ | AilBinaryOp::CmpNE => {
                let r0 = self.expr(arg0)?;
                let r1 = self.expr(arg1)?;
                self.cmp_equivalence(&r0, &r1);
                self.top_r(bits)
            }
            AilBinaryOp::CmpLT | AilBinaryOp::CmpLE | AilBinaryOp::CmpGT | AilBinaryOp::CmpGE => {
                let r0 = self.expr(arg0)?;
                let r1 = self.expr(arg1)?;
                self.cmp_equivalence(&r0, &r1);
                if signed {
                    self.signedness(&r0, true, bits0);
                    self.signedness(&r1, true, bits1);
                }
                self.top_r(bits)
            }
            AilBinaryOp::CmpEQF
            | AilBinaryOp::CmpNEF
            | AilBinaryOp::CmpLTF
            | AilBinaryOp::CmpLEF
            | AilBinaryOp::CmpGTF
            | AilBinaryOp::CmpGEF => {
                let r0 = self.operand(arg0, true)?;
                let r1 = self.operand(arg1, true)?;
                self.cmp_equivalence(&r0, &r1);
                if let Some(ft) = self.fp_type(bits0) {
                    self.constrain_as_float(&r0, ft);
                    self.constrain_as_float(&r1, ft);
                }
                self.top_r(bits)
            }
            _ => {
                let float_op = is_float_binop(op);
                let r0 = self.operand(arg0, float_op)?;
                let r1 = self.operand(arg1, float_op)?;
                match op {
                    AilBinaryOp::Atan2 | AilBinaryOp::PRem | AilBinaryOp::PRem1 => {
                        self.fp_math_result(bits, &[r0, r1])
                    }
                    AilBinaryOp::Scale => self.fp_math_result(bits, &[r0]),
                    AilBinaryOp::Round => self.fp_math_result(bits, &[r1]),
                    _ => self.top_r(bits),
                }
            }
        }
    }

    /// Check if a constant that is added to a pointer is too far to be the offset of a member of the object that the
    /// pointer points to. `access_tv` applies the same bounds to loads and stores.
    fn beyond_object(&mut self, n: i128) -> PyResult<bool> {
        if n < 0 {
            if self.likely_pointer(n + (1i128 << self.cfg.bits))? {
                return Ok(true);
            }
        } else if n >= 4096 && self.likely_pointer(n)? {
            return Ok(true);
        }
        Ok(!(-MAX_FIELD_OFFSET..=MAX_FIELD_OFFSET).contains(&n))
    }

    /// The value of a concrete operand as a signed integer of its own width.
    fn signed_value(&self, r: &R) -> PyResult<i128> {
        let value = self.concrete_value(&r.data)?.unwrap_or_default();
        let bits = r.bits();
        let half = BigUint::from(1u8) << (bits - 1);
        if value < half {
            Ok(value.to_i128().unwrap_or(i128::MAX))
        } else {
            let modulus = BigUint::from(1u8) << bits;
            Ok(-((modulus - value).to_i128().unwrap_or(i128::MAX)))
        }
    }
}
