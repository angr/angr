//! The stores, the loads and the assignments of the native engine.

use num_bigint::{BigInt, BigUint};
use num_traits::{ToPrimitive, Zero};
use pyo3::exceptions::{PyKeyError, PyNotImplementedError};
use pyo3::intern;
use pyo3::types::PyTuple;

use super::engine::{Access, Atom, Engine, R, VVar, Val, VarId, VarKind, VarList, atom_key, ce};
use super::types::{Constraint, Label, Ty, TyKey, TypeVars};
use crate::ailment::const_value::ConstValue;
use crate::claripy::prelude::*;

/// Where the variables of an address live.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mgr {
    Func,
    Global,
}

/// A variable that the global variable manager knows at an address, with the offset object that Python records
/// and the constant byte offset of the access.
type GEntry<'py> = (VarId, Bound<'py, PyAny>, Option<i128>);

impl<'py> Engine<'py> {
    fn mem_addr(&self, var: VarId) -> i128 {
        match self.var_kind(var) {
            VarKind::Mem(a) => a,
            VarKind::Stack(a) => a as i128,
            _ => 0,
        }
    }

    fn record(
        &mut self,
        mgr: Mgr,
        access: Access,
        var: VarId,
        offset: Option<i64>,
        atom: Option<Atom<'_>>,
    ) -> PyResult<()> {
        match mgr {
            Mgr::Func => self.fm_access(access, var, offset, atom_key(atom)),
            Mgr::Global => {
                let off = self.int_or_none(offset)?;
                self.g_access(access, var, &off, atom_key(atom))
            }
        }
    }

    /// Make sure that the variable at an address exists. The result has each variable at the address and the offset
    /// into the variable.
    pub fn ensure_variable_existence(
        &mut self,
        richr: &R,
        src: Option<Atom<'_>>,
    ) -> PyResult<Vec<(VarId, i64)>> {
        let data = &richr.data;
        let mut existing: Vec<(VarId, i64)> = Vec::new();
        let mgr;

        if self.is_stack_address(data) {
            mgr = Mgr::Func;
            let stack_offset = self.stack_offset(data);
            let mut variable = None;
            for (cand, _) in self.find_by_stmt(true)? {
                if let VarKind::Stack(o) = self.var_kind(cand)
                    && Some(o) == stack_offset
                {
                    // the recorded offset may belong to another address in this statement
                    existing.push((cand, 0));
                }
            }
            if let Some((v, _)) = existing.first() {
                variable = Some(*v);
            }
            if let Some(stack_offset) = stack_offset {
                let keep_existing = variable.is_none();
                let variable = match variable {
                    Some(v) => v,
                    None => {
                        for (mut var_stack_offset, var) in
                            self.stack_variables_at(stack_offset, 1).unwrap_or_default()
                        {
                            if let VarKind::Stack(o) = self.var_kind(var)
                                && 0 <= stack_offset - o
                                && stack_offset - o < self.var_size(var)
                            {
                                // the annotation is the offset of the stored value, so we recompute it
                                var_stack_offset = stack_offset - o;
                            }
                            existing.push((var, var_stack_offset));
                        }
                        if existing.is_empty() {
                            existing = self
                                .fm_stack_vars_at(stack_offset)?
                                .into_iter()
                                .map(|v| (v, 0))
                                .collect();
                        }
                        if existing.is_empty() {
                            let v = self.new_stack_var(stack_offset, 1, true)?;
                            self.fm_add_variable(0, stack_offset, v)?;
                            existing.push((v, 0));
                            v
                        } else {
                            existing[0].0
                        }
                    }
                };
                self.stack_pin(stack_offset, variable, keep_existing)?;
            }
        } else if let Some(addr) = self.global_address(data)? {
            mgr = Mgr::Global;
            for var in self.g_vars_at(addr)? {
                existing.push((var, (addr as i128 - self.mem_addr(var)) as i64));
            }
            if existing.is_empty() {
                let size: i64 = self
                    .sup
                    .call_method1(intern!(self.py, "g_symbol_size"), (addr,))?
                    .extract()?;
                let v = self.new_global_var(addr, size, true)?;
                existing.push((v, 0));
            }
        } else {
            return Ok(existing);
        }

        for (var, offset) in existing.clone() {
            let offset = if offset == 0 { None } else { Some(offset) };
            self.record(mgr, Access::Record, var, offset, src)?;
        }
        Ok(existing)
    }

    /// Record a reference to the variable at an address.
    pub fn reference(&mut self, richr: &R, src: Option<Atom<'_>>) -> PyResult<()> {
        let data = &richr.data;
        let mut existing: Vec<(VarId, i64)> = Vec::new();
        let mgr;
        if self.is_stack_address(data) {
            mgr = Mgr::Func;
            let stack_offset = self.stack_offset(data);
            for (cand, _) in self.find_by_stmt(true)? {
                if let VarKind::Stack(o) = self.var_kind(cand)
                    && Some(o) == stack_offset
                {
                    // the recorded offset may belong to another address in this statement
                    existing.push((cand, 0));
                }
            }
        } else if let Some(addr) = self.global_address(data)? {
            mgr = Mgr::Global;
            for var in self.g_vars_at(addr)? {
                existing.push((var, (addr as i128 - self.mem_addr(var)) as i64));
            }
        } else {
            return Ok(());
        }
        let Some((variable, _)) = existing.first().copied() else {
            return Ok(());
        };

        if !self.has_tv(variable) {
            let tv = match self.var_kind(variable) {
                VarKind::Stack(o) if self.stack_offset_tvs.contains_key(&o) => {
                    self.stack_offset_tvs[&o]
                }
                _ => self.tvs.new_tv(),
            };
            self.add_tv(variable, tv, true);
        }
        for (var, offset) in existing {
            let offset = if offset == 0 { None } else { Some(offset) };
            self.record(mgr, Access::Reference, var, offset, src)?;
        }
        Ok(())
    }

    fn is_special_register(&self, offset: i64, with_lr: bool) -> bool {
        Some(offset) == self.cfg.ip_offset
            || Some(offset) == self.cfg.sp_offset
            || (with_lr && Some(offset) == self.cfg.lr_offset)
    }

    /// Assign a value to a register.
    pub fn assign_to_register(
        &mut self,
        offset: i64,
        richr: &R,
        size: i64,
        dst: Option<Atom<'_>>,
        create_variable: bool,
    ) -> PyResult<()> {
        if self.is_special_register(offset, true) || !create_variable {
            self.register_store(offset, richr.data.clone());
            return Ok(());
        }
        self.ensure_variable_existence(richr, None)?;
        self.reference(richr, None)?;

        let mut existing = match dst {
            Some(dst) => self.find_by_atom(dst)?,
            None => Vec::new(),
        };
        if existing.is_empty() {
            let mut addr_and_vars = Vec::new();
            if let Some(value) = self.register_load(offset, size)? {
                addr_and_vars = self.extract(&value);
            }
            let input_vars = self.fm_input_variables()?;
            let keep: Vec<bool> = addr_and_vars
                .iter()
                .map(|(_, var)| !input_vars.contains(var) && self.var_size(*var) > size)
                .collect();
            existing.extend(self.first_of_pairs(&addr_and_vars, &keep)?);
        }
        let variable = match existing.first() {
            Some((v, _)) => *v,
            None => {
                let v = self.new_register_var(offset, size)?;
                self.fm_add_variable(1, offset, v)?;
                v
            }
        };
        let annotated = self.annotate(&richr.data, vec![(0, variable)])?;
        self.register_store(offset, annotated);
        self.fm_access(Access::Write, variable, None, atom_key(dst))?;

        if let Some(rtv) = richr.tv {
            let tv = self.ensure_tv(variable);
            self.sub(rtv, tv);
            let int_ty = Self::int_ty(self.var_size(variable) as u32 * 8);
            self.sub(tv, int_ty);
        }
        Ok(())
    }

    /// The float type that a type constraint gives to a value.
    fn float_of_constraint(&self, tc: &Constraint, value_tv: &Option<Ty>) -> Option<Ty> {
        let Constraint::Sub(sub, sup) = tc else {
            return None;
        };
        if self.is_float(sub) {
            return Some(*sub);
        }
        if self.is_float(sup)
            && let Some(v) = value_tv
            && sub.is(v)
        {
            return Some(*sup);
        }
        None
    }

    /// The wider stack variable that a stack virtual variable is a part of, with the byte offset of the virtual
    /// variable.
    fn covering_stack_variable(&self, vvar: &VVar<'_>) -> Option<(VarId, i64)> {
        let (variable, offset) = *self.stack_region_vars.get(&vvar.varid)?;
        if offset < 0 || offset + vvar.size() > self.var_size(variable) {
            return None;
        }
        Some((variable, offset))
    }

    fn assign_to_vvar_base(
        &mut self,
        vvar: &VVar<'_>,
        richr: &R,
        dst: Option<Atom<'_>>,
        create_variable: bool,
        vvar_id: Option<i64>,
    ) -> PyResult<Option<VarId>> {
        let vvar_id = vvar_id.unwrap_or(vvar.varid);

        if (vvar.was_reg() && self.is_special_register(vvar.reg_offset()?, true))
            || !create_variable
        {
            self.vvar_region.insert(vvar_id, richr.data.clone());
            return Ok(None);
        }
        self.ensure_variable_existence(richr, None)?;
        self.reference(richr, None)?;

        let mut existing: Vec<(VarId, Option<i64>)> = match dst {
            Some(dst) => self.find_by_atom(dst)?,
            None => Vec::new(),
        };
        if existing.is_empty()
            && let Some(value) = self.vvar_region.get(&vvar_id)
        {
            let addr_and_vars = self.extract(value);
            let keep = vec![true; addr_and_vars.len()];
            existing = self
                .first_of_pairs(&addr_and_vars, &keep)?
                .into_iter()
                .collect();
        }

        let mut var_offset: Option<i64> = Some(0);
        let variable = match existing.first() {
            Some((v, o)) => {
                var_offset = *o;
                *v
            }
            None => {
                // we use the widest size of the vvars that share this variable
                let size = vvar
                    .size()
                    .max(self.vvar_sizes.get(&vvar_id).copied().unwrap_or(0));
                if vvar.was_reg() {
                    let reg = vvar.reg_offset()?;
                    let v = self.new_register_var(reg, size)?;
                    self.fm_add_variable(1, reg, v)?;
                    v
                } else if vvar.was_stack() {
                    match self.covering_stack_variable(vvar) {
                        Some((v, o)) => {
                            var_offset = Some(o);
                            v
                        }
                        None => {
                            let off = vvar.stack_offset()?;
                            let v = self.new_stack_var(off, vvar.size(), true)?;
                            self.fm_add_variable(0, off, v)?;
                            v
                        }
                    }
                } else if vvar.was_parameter() {
                    if vvar.is_combo_parameter() {
                        self.new_combo_var(vvar.reg_offsets()?, vvar.size())?
                    } else {
                        let reg = vvar.reg_offset()?;
                        let v = self.new_register_var(reg, vvar.size())?;
                        self.fm_add_variable(1, reg, v)?;
                        v
                    }
                } else if vvar.was_tmp() {
                    let tmp_idx = match vvar.oident {
                        crate::ailment::ail_expr::OIdent::Int(v) => *v,
                        _ => {
                            return Err(
                                self.error("A tmp virtual variable has no tmp index.".to_string())
                            );
                        }
                    };
                    self.new_register_var(4096 + tmp_idx, size)?
                } else if vvar.was_combo_reg() {
                    self.new_combo_var(vvar.reg_offsets()?, vvar.size())?
                } else {
                    return Err(PyNotImplementedError::new_err(
                        "Unsupported virtual variable category",
                    ));
                }
            }
        };
        let off = var_offset.unwrap_or(0);

        let annotated = self.annotate(&richr.data, vec![(off, variable)])?;
        self.vvar_region.insert(vvar_id, annotated.clone());
        self.fm_access(
            Access::Write,
            variable,
            if off == 0 { None } else { Some(off) },
            atom_key(dst),
        )?;

        if vvar.was_stack() {
            self.stack_store(vvar.stack_offset()?, &annotated)?;
        }

        if let Some(rtv) = richr.tv
            && self.var_size(variable) == vvar.size()
        {
            let typevar = if !self.has_tv(variable) {
                let tv = if rtv.is_derived() {
                    rtv
                } else {
                    self.tvs.new_tv()
                };
                self.add_tv(variable, tv, true);
                tv
            } else {
                self.tv_of(variable)
            };

            if !rtv.is(&typevar) {
                if richr.concrete() && !self.is_float(&rtv) {
                    self.add_constraint(Constraint::Equiv(rtv, typevar));
                } else {
                    self.sub(rtv, typevar);
                }
            }
            let empty = Vec::new();
            let tcs = richr.tcs.as_ref().unwrap_or(&empty);
            if let Some((hint, struct_like)) = self.hints.get(&vvar.varid).copied() {
                if struct_like {
                    self.add_constraint(Constraint::Equiv(typevar, hint));
                } else {
                    self.sub(typevar, hint);
                }
            } else if self.is_float(&rtv)
                || tcs
                    .iter()
                    .any(|tc| self.float_of_constraint(tc, &richr.tv).is_some())
            {
                let floats: Vec<Ty> = tcs
                    .iter()
                    .filter_map(|tc| self.float_of_constraint(tc, &richr.tv))
                    .collect();
                for float_ty in floats {
                    self.sub(float_ty, typevar);
                }
            } else {
                let int_ty = Self::int_ty(self.var_size(variable) as u32 * 8);
                self.sub(typevar, int_ty);
            }
            for tc in tcs.clone() {
                self.add_constraint(tc);
            }
        }
        Ok(Some(variable))
    }

    /// Whether an expression that derives a type variable from `base` builds an equal derived type variable every
    /// time the expression is evaluated.
    fn is_persistent_base(&self, base: TyKey) -> bool {
        // VariableRecoveryFast created a new type variable for a constant on each visit
        if let Some(var) = self.tv2var.get(&base)
            && self.var_kind(*var) == VarKind::Const
        {
            return false;
        }
        if self.carried_bases.contains(&base) {
            return true;
        }
        !matches!(base, TyKey::Const(_)) && self.tv2var.contains_key(&base)
    }

    /// Assign a value to a virtual variable.
    pub fn assign_to_vvar(
        &mut self,
        vvar: &VVar<'_>,
        richr: &R,
        dst: Option<Atom<'_>>,
        create_variable: bool,
        vvar_id: Option<i64>,
    ) -> PyResult<Option<VarId>> {
        let typevar = richr.tv;
        let derived = typevar.filter(|t| t.is_derived());
        // VariableRecoveryFast visited each block in or after a loop twice. When an expression built the same derived
        // type variable on both visits, the second visit related the derived type variable to itself. We add the
        // same constraint to recover the same types.
        let rebuilt = match derived {
            Some(tv) => {
                !self.variable_typevars.contains(&tv.inst)
                    && self.revisited[self.block]
                    && !richr.concrete()
                    && self.is_persistent_base(self.tvs.base_of(&tv))
            }
            None => false,
        };
        let variable = self.assign_to_vvar_base(vvar, richr, dst, create_variable, vvar_id)?;
        if let (Some(variable), Some(tv)) = (variable, derived)
            && self.has_tv(variable)
            && self.tv_of(variable).is(&tv)
        {
            self.variable_typevars.insert(tv.inst);
            self.carried_bases.insert(self.tvs.base_of(&tv));
            if rebuilt {
                self.sub(tv, tv);
            }
        }
        Ok(variable)
    }

    // Stores

    fn addr_has_concrete_base(addr: &Val) -> bool {
        if let AstOp::Add(args) = addr.op()
            && args.len() == 2
        {
            return !args[0].symbolic() || !args[1].symbolic();
        }
        false
    }

    /// Split an address into its base address, offset and element size.
    fn parse_offsetted_addr(&self, addr: &Val) -> PyResult<Option<(Val, Val, BigUint)>> {
        let AstOp::Add(args) = addr.op() else {
            return Ok(None);
        };
        if args.len() != 2 {
            return Ok(None);
        }
        let (base, byte_offset) = if !args[0].symbolic() {
            (args[0].clone(), args[1].clone())
        } else if !args[1].symbolic() {
            (args[1].clone(), args[0].clone())
        } else {
            return Ok(None);
        };
        if !byte_offset.symbolic() {
            return Ok(Some((base, byte_offset, BigUint::from(1u8))));
        }
        match byte_offset.op() {
            AstOp::ShL(a, b) if !b.symbolic() => {
                let Some(shift) = self.concrete_value(b)?.and_then(|s| s.to_u32()) else {
                    return Ok(None);
                };
                Ok(Some((base, a.clone(), BigUint::from(1u8) << shift)))
            }
            AstOp::Mul(margs) if margs.len() >= 2 && !margs[1].symbolic() => {
                let Some(elem) = self.concrete_value(&margs[1])? else {
                    return Ok(None);
                };
                Ok(Some((base, margs[0].clone(), elem)))
            }
            _ => Ok(None),
        }
    }

    fn concrete_addr(&self, v: &Val) -> PyResult<u64> {
        Ok(self.concrete_u64(v)?.unwrap_or(u64::MAX))
    }

    /// Store a value to an address.
    pub fn store(
        &mut self,
        addr_r: &R,
        data: &R,
        size: i64,
        atom: Option<Atom<'_>>,
    ) -> PyResult<()> {
        let addr = &addr_r.data;
        let mut stored = false;

        if !addr.symbolic() {
            let a = self.concrete_addr(addr)?;
            self.store_to_global(a, data, size, atom, None, None)?;
            stored = true;
        } else if Self::addr_has_concrete_base(addr)
            && let Some((base, offset, elem_size)) = self.parse_offsetted_addr(addr)?
        {
            let a = self.concrete_addr(&base)?;
            self.store_to_global(a, data, size, atom, Some(offset), Some(elem_size))?;
            stored = true;
        } else if self.is_stack_address(addr)
            && let Some(stack_offset) = self.stack_offset(addr)
        {
            self.store_to_stack(stack_offset, data, size, atom)?;
            stored = true;
        }

        if !stored {
            for (existing_var, _) in self.find_by_stmt(true)? {
                self.fm_remove_by_atom(existing_var, atom_key(atom))?;
            }
            self.store_to_variable(addr_r, data, size)?;
        }
        Ok(())
    }

    /// Store a value to a stack offset.
    fn store_to_stack(
        &mut self,
        stack_offset: i64,
        data: &R,
        size: i64,
        atom: Option<Atom<'_>>,
    ) -> PyResult<()> {
        let existing = match atom {
            None => self.find_by_stmt(true)?,
            Some(atom) => self.find_by_atom(atom)?,
        };
        let (variable, variable_offset) = match existing.first() {
            Some((v, o)) => (*v, o.unwrap_or(0)),
            None => {
                let v = self.new_stack_var(stack_offset, size, true)?;
                self.fm_set_variable(0, stack_offset, v)?;
                (v, 0)
            }
        };

        let mut expr = data.data.clone();
        if expr.size() > 1024 {
            // We do not write more than 128 bytes to the stack at a time
            let hi = expr.size() - 1;
            expr = ce(ce(GLOBAL_CONTEXT.extract(&expr, hi, hi - 1024))?.simplify_ext(true, true))?;
        }
        let expr = self.annotate(&expr, vec![(variable_offset, variable)])?;
        self.stack_store(stack_offset, &expr)?;

        for (var_offset, var) in self
            .stack_variables_at(stack_offset, size)
            .unwrap_or_default()
        {
            let off = if var_offset == 0 {
                None
            } else {
                Some(var_offset)
            };
            self.fm_access(Access::Write, var, off, atom_key(atom))?;
        }

        if let Some(dtv) = data.tv {
            let tv = self.ensure_tv(variable);
            self.sub(dtv, tv);
        }
        Ok(())
    }

    fn offset_pair(
        &self,
        offset: &Option<Val>,
        elem_size: &Option<BigUint>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let off_obj = match offset {
            Some(o) => BV::new(self.py, o)?.into_any(),
            None => self.py.None().into_bound(self.py),
        };
        let elem_obj = elem_size.clone().into_bound_py_any(self.py)?;
        Ok(PyTuple::new(self.py, [off_obj, elem_obj])?.into_any())
    }

    fn pair_digest(
        &self,
        offset: &Option<Val>,
        elem_size: &Option<BigUint>,
    ) -> PyResult<Option<i128>> {
        if let (Some(o), Some(e)) = (offset, elem_size)
            && !o.symbolic()
            && let Some(v) = self.concrete_value(o)?
        {
            return Ok((v * e).to_i128());
        }
        Ok(None)
    }

    /// The existing global variables that cover an address.
    fn manager_global_variables_at(
        &mut self,
        addr: u64,
        offset: Option<Val>,
        elem_size: Option<BigUint>,
    ) -> PyResult<(Vec<GEntry<'py>>, Option<Val>, Option<BigUint>)> {
        let found = self.g_vars_at(addr)?;
        let (mut offset, mut elem_size) = (offset, elem_size);
        if let Some(var) = found.first()
            && offset.is_none()
            && elem_size.is_none()
        {
            let delta = addr as i128 - self.mem_addr(*var);
            if delta != 0 {
                offset = Some(self.bvv_signed(&BigInt::from(delta), self.cfg.bits)?);
                elem_size = Some(BigUint::from(1u8));
            }
        }
        let pair = self.offset_pair(&offset, &elem_size)?;
        let digest = self.pair_digest(&offset, &elem_size)?;
        let entries = found
            .into_iter()
            .map(|v| (v, pair.clone(), digest))
            .collect();
        Ok((entries, offset, elem_size))
    }

    fn g_find_entries(&mut self, atom: Option<Atom<'_>>) -> PyResult<Vec<GEntry<'py>>> {
        Ok(self
            .g_find(atom)?
            .into_iter()
            .map(|(v, off, digest)| (v, off.into_bound(self.py), digest))
            .collect())
    }

    fn is_member_access(offset: &Option<Val>, elem_size: &Option<BigUint>) -> bool {
        matches!((offset, elem_size), (Some(o), Some(e)) if *e == BigUint::from(1u8) && !o.symbolic())
    }

    fn concrete_i128(&self, v: &Val) -> PyResult<i128> {
        Ok(self
            .concrete_value(v)?
            .and_then(|b| b.to_i128())
            .unwrap_or(0))
    }

    /// Store a value to a global address.
    fn store_to_global(
        &mut self,
        addr: u64,
        data: &R,
        size: i64,
        stmt: Option<Atom<'_>>,
        offset: Option<Val>,
        elem_size: Option<BigUint>,
    ) -> PyResult<()> {
        let mut existing = self.g_find_entries(stmt)?;
        let (mut offset, mut elem_size) = (offset, elem_size);

        let abs_addr: Option<i128> = match (&offset, &elem_size) {
            (Some(o), Some(e)) => {
                if !o.symbolic() {
                    let ov = self.concrete_value(o)?.unwrap_or_default();
                    (BigUint::from(addr) + ov * e).to_i128()
                } else {
                    None
                }
            }
            _ => Some(addr as i128),
        };

        if existing.is_empty() {
            (existing, offset, elem_size) =
                self.manager_global_variables_at(addr, offset, elem_size)?;
        }
        let variable = match existing.first() {
            Some((v, _, _)) => *v,
            None => {
                let v = self.new_global_var(addr, size, true)?;
                let pair = self.offset_pair(&offset, &elem_size)?;
                existing.push((v, pair, None));
                v
            }
        };

        let variable_addr = self.mem_addr(variable);
        let data_expr = self.annotate(
            &data.data,
            vec![((addr as i128 - variable_addr) as i64, variable)],
        )?;
        if abs_addr.is_some() {
            self.global_store(addr as i128, &data_expr)?;
        }

        let stored_vars: Option<VarList> = match abs_addr {
            Some(a) => self.global_variables_at(a, size),
            None => None,
        };
        match stored_vars {
            Some(stored) => {
                for (var_offset, var) in stored {
                    let off = var_offset.into_bound_py_any(self.py)?;
                    self.g_access(Access::Write, var, &off, atom_key(stmt))?;
                }
            }
            None => {
                for (var, off, _) in &existing {
                    self.g_access(Access::Write, *var, off, atom_key(stmt))?;
                }
            }
        }

        let typevar = self.ensure_tv(variable);
        let member = Self::is_member_access(&offset, &elem_size);
        if let (Some(o), Some(e)) = (&offset, &elem_size)
            && !member
        {
            let concrete_offset = if !o.symbolic() {
                (self.concrete_value(o)?.unwrap_or_default() * e)
                    .to_i128()
                    .unwrap_or(0)
            } else {
                0
            };
            let store_tv = self.access_tv(typevar, true, Some(size), concrete_offset)?;
            self.sub(store_tv, Self::top_ty());
            self.mark_global_array(typevar);
            if let Some(dtv) = data.tv {
                self.sub(dtv, store_tv);
            }
        } else {
            let mut field_offset = addr as i128 - variable_addr;
            if member && let Some(o) = &offset {
                field_offset = self.concrete_i128(o)?;
            }
            let store_tv = self.access_tv(typevar, true, Some(size), field_offset)?;
            self.sub(store_tv, Self::top_ty());
            if let Some(dtv) = data.tv {
                self.sub(dtv, store_tv);
            }
        }
        Ok(())
    }

    /// The base type variable and the offset of a pointer type.
    fn pointer_base(&self, tv: &Ty) -> (Ty, i128) {
        if tv.is_derived()
            && let Some(Label::AddN(n)) = self.tvs.one_label(tv)
        {
            return (TypeVars::ty_of_key(self.tvs.base_of(tv)), *n);
        }
        (*tv, 0)
    }

    /// Store a value to the object that a pointer variable points to.
    fn store_to_variable(&mut self, addr_r: &R, data: &R, size: i64) -> PyResult<()> {
        for tc in addr_r.tcs.clone().unwrap_or_default() {
            self.add_constraint(tc);
        }
        let typevar = match addr_r.tv {
            Some(tv) => tv,
            None => self.tvs.new_tv(),
        };
        if typevar.is_typevar() {
            let (base, field_offset) = self.pointer_base(&typevar);
            if base.is_typevar() {
                let store_tv = self.access_tv(base, true, Some(size), field_offset)?;
                let data_tv = data.tv.unwrap_or_else(Self::top_ty);
                if data.concrete() {
                    self.add_constraint(Constraint::Equiv(store_tv, data_tv));
                } else {
                    self.sub(store_tv, data_tv);
                }
            }
        }
        Ok(())
    }

    // Loads

    /// Load a value from an address.
    pub fn load(&mut self, addr_r: &R, size: i64, expr: Option<Atom<'_>>) -> PyResult<R> {
        let addr = &addr_r.data;
        let bits = size as u32 * self.cfg.byte_width;
        let mut typevar: Option<Ty> = None;
        let mut loaded = false;

        if self.is_stack_address(addr) {
            if let Some(stack_offset) = self.stack_offset(addr) {
                let mut all_vars: VarList = Vec::new();
                for (_, var) in self
                    .stack_variables_at(stack_offset, size)
                    .unwrap_or_default()
                {
                    if let VarKind::Stack(o) = self.var_kind(var) {
                        let entry = (stack_offset - o, var);
                        if !all_vars.contains(&entry) {
                            all_vars.push(entry);
                        }
                    }
                }
                if all_vars.is_empty() {
                    let mut variables = self.fm_stack_vars_at(stack_offset)?;
                    if variables.is_empty() {
                        let v = self.new_stack_var(stack_offset, size, true)?;
                        self.fm_add_variable(0, stack_offset, v)?;
                        variables.push(v);
                    }
                    for variable in &variables {
                        let top = self.top(bits)?;
                        let v = self.annotate(&top, vec![(0, *variable)])?;
                        self.stack_store(stack_offset, &v)?;
                    }
                    all_vars = variables.into_iter().map(|v| (0, v)).collect();
                }
                if all_vars.len() > 1 {
                    let items: Vec<(i64, &Bound<'py, PyAny>)> = all_vars
                        .iter()
                        .map(|(o, v)| (*o, self.var_py(*v)))
                        .collect();
                    let order: Vec<usize> = self
                        .sup
                        .call_method1(intern!(self.py, "sort_variables"), (items,))?
                        .extract()?;
                    all_vars = order.into_iter().map(|i| all_vars[i]).collect();
                }
                let (var_offset, var) = all_vars[0];
                self.fm_access(Access::Read, var, Some(var_offset), atom_key(expr))?;

                let tv = if self.var_size(var) == size {
                    self.ensure_tv(var)
                } else {
                    let tv = self.tvs.new_tv();
                    self.sub(Self::int_ty(size as u32 * 8), tv);
                    tv
                };
                let top = self.top(bits)?;
                let r = self.annotate(&top, all_vars)?;
                return Ok(R {
                    data: r,
                    var: Some(var),
                    tv: Some(tv),
                    tcs: None,
                });
            }
        } else if !addr.symbolic() {
            let a = self.concrete_addr(addr)?;
            let v = self.load_from_global(a, size, expr, None, None, false)?;
            if v.tv.is_some_and(|t| t.is_derived()) {
                return Ok(v);
            }
            typevar = v.tv;
            loaded = true;
        } else if Self::addr_has_concrete_base(addr)
            && let Some((base, offset, elem_size)) = self.parse_offsetted_addr(addr)?
        {
            let a = self.concrete_addr(&base)?;
            let v = self.load_from_global(a, size, expr, Some(offset), Some(elem_size), false)?;
            if v.tv.is_some_and(|t| t.is_derived()) {
                return Ok(v);
            }
            typevar = v.tv;
            loaded = true;
        }

        if !loaded && let Some(expr) = expr {
            for (existing_var, _) in self.find_by_atom(expr)? {
                self.fm_remove_by_atom(existing_var, atom_key(Some(expr)))?;
            }
        }

        for tc in addr_r.tcs.clone().unwrap_or_default() {
            self.add_constraint(tc);
        }
        if let Some(atv) = addr_r.tv {
            let (base, offset) = self.pointer_base(&atv);
            if base.is_typevar() {
                let tv = self.access_tv(base, false, Some(size), offset)?;
                self.sub(tv, Self::top_ty());
                typevar = Some(tv);
            }
        }
        Ok(R::typed(self.top(bits)?, typevar))
    }

    /// Load a value from a global address.
    pub fn load_from_global(
        &mut self,
        addr: u64,
        size: i64,
        expr: Option<Atom<'_>>,
        offset: Option<Val>,
        elem_size: Option<BigUint>,
        reference: bool,
    ) -> PyResult<R> {
        let bits = size as u32 * self.cfg.byte_width;
        let mut existing = self.g_find_entries(expr)?;
        let (mut offset, mut elem_size) = (offset, elem_size);
        if existing.is_empty() {
            (existing, offset, elem_size) =
                self.manager_global_variables_at(addr, offset, elem_size)?;
        }
        if existing.is_empty() {
            if !self.object_containing(addr)? {
                return self.top_r(bits);
            }
            let v = self.new_global_var(addr, size, false)?;
            let pair = self.offset_pair(&offset, &elem_size)?;
            let digest = self.pair_digest(&offset, &elem_size)?;
            existing.push((v, pair, digest));
        }

        for (variable, _, digest) in &existing {
            let concrete = digest.filter(|d| *d != 0);
            let off = concrete.into_bound_py_any(self.py)?;
            self.g_access(Access::Read, *variable, &off, atom_key(expr))?;
        }

        let variable = existing[0].0;
        let member = Self::is_member_access(&offset, &elem_size);
        let variable_addr = self.mem_addr(variable);
        let field_offset = match &offset {
            Some(o) if member => self.concrete_i128(o)?,
            Some(_) => 0,
            None => addr as i128 - variable_addr,
        };
        let typevar = self.ensure_tv(variable);
        if reference {
            return Ok(R::typed(self.top(bits)?, Some(typevar)));
        }

        let load_tv = if let (Some(o), Some(e)) = (&offset, &elem_size)
            && !member
        {
            let concrete_offset = if !o.symbolic() {
                (self.concrete_value(o)?.unwrap_or_default() * e)
                    .to_i128()
                    .unwrap_or(0)
            } else {
                0
            };
            let tv = self.access_tv(typevar, false, Some(size), concrete_offset)?;
            self.mark_global_array(typevar);
            tv
        } else {
            self.access_tv(typevar, false, Some(size), field_offset)?
        };
        self.sub(load_tv, Self::top_ty());
        Ok(R::typed(self.top(bits)?, Some(load_tv)))
    }

    // Registers and virtual variables

    /// Read the value of a register.
    pub fn read_from_register(
        &mut self,
        offset: i64,
        size: i64,
        expr: Option<Atom<'_>>,
        vvar_id: Option<i64>,
    ) -> PyResult<R> {
        let bits = size as u32 * self.cfg.byte_width;
        let mut values = self.register_load(offset, size)?;

        // An undefined virtual variable has one value, so we give every read of the virtual variable the variable of
        // its first read. We also store the variable to the register for the blocks that this block reaches.
        if let Some(first) = vvar_id.and_then(|id| self.undefined_vvars.get(&id))
            && first.size() == bits
        {
            let first = first.clone();
            if values.is_none() {
                self.register_store(offset, first.clone());
            }
            values = Some(first);
        }

        if self.is_special_register(offset, false) {
            let v = match values {
                Some(v) => v,
                None => self.top(bits)?,
            };
            return Ok(R::new(v));
        }

        let value = match values {
            Some(v) => v,
            None => {
                let existing = match expr {
                    Some(expr) => self.find_by_atom(expr)?,
                    None => Vec::new(),
                };
                let variable = match existing.first() {
                    Some((v, _)) => *v,
                    None => {
                        let v = self.new_register_var(offset, size)?;
                        self.fm_add_variable(1, offset, v)?;
                        v
                    }
                };
                let top = self.top(bits)?;
                let value = self.annotate(&top, vec![(0, variable)])?;
                self.register_store(offset, value.clone());
                value
            }
        };
        if let Some(id) = vvar_id {
            self.undefined_vvars
                .entry(id)
                .or_insert_with(|| value.clone());
        }

        let mut read_vars = Vec::new();
        for (_, var) in self.extract(&value) {
            self.fm_access(Access::Read, var, None, atom_key(expr))?;
            read_vars.push(var);
        }
        let first_var = self.first_of_set(read_vars)?;
        let Some(var) = first_var else {
            return Ok(R::new(value));
        };
        let typevar = self.ensure_tv(var);
        if self.var_size(var) != size {
            return Ok(R {
                data: value,
                var: Some(var),
                tv: None,
                tcs: None,
            });
        }
        Ok(R {
            data: value,
            var: Some(var),
            tv: Some(typevar),
            tcs: None,
        })
    }

    fn read_from_vvar_base(
        &mut self,
        vvar: &VVar<'_>,
        expr: Option<Atom<'_>>,
        create_variable: bool,
        vvar_id: Option<i64>,
    ) -> PyResult<R> {
        let vvar_id = vvar_id.unwrap_or(vvar.varid);
        let stored = self.vvar_region.get(&vvar_id).cloned();

        if stored.is_none() && vvar.was_reg() {
            return self.read_from_register(
                vvar.reg_offset()?,
                vvar.size(),
                Some(Atom::Expr(vvar.expr)),
                Some(vvar_id),
            );
        }
        if vvar.was_reg() && self.is_special_register(vvar.reg_offset()?, false) {
            let v = match stored {
                Some(v) => v,
                None => self.top(vvar.size() as u32)?,
            };
            return Ok(R::new(v));
        }

        let value = match stored {
            Some(v) => v,
            None => {
                let mut value = self.top(vvar.bits)?;
                let mut variable = None;
                if vvar.was_stack() {
                    let stack_offset = vvar.stack_offset()?;
                    for (cand, _) in self.find_by_stmt(true)? {
                        if self.var_kind(cand) == VarKind::Stack(stack_offset) {
                            variable = Some(cand);
                            value = self.annotate(&value, vec![(0, cand)])?;
                            break;
                        }
                    }
                }
                if variable.is_none() && create_variable {
                    if vvar.was_stack() {
                        match self.covering_stack_variable(vvar) {
                            Some((v, o)) => {
                                value = self.annotate(&value, vec![(o, v)])?;
                            }
                            None => {
                                let off = vvar.stack_offset()?;
                                let v = self.new_stack_var(off, vvar.size(), true)?;
                                value = self.annotate(&value, vec![(0, v)])?;
                                self.fm_add_variable(0, off, v)?;
                            }
                        }
                    } else if vvar.was_parameter() {
                        return Err(PyKeyError::new_err(format!(
                            "Missing virtual variable for parameter vvar_{}",
                            vvar.varid
                        )));
                    } else if vvar.was_tmp() {
                        // We do not track variables for tmps
                    } else if vvar.was_combo_reg() {
                        let v = self.new_combo_var(vvar.reg_offsets()?, vvar.size())?;
                        value = self.annotate(&value, vec![(0, v)])?;
                    } else {
                        return Err(PyNotImplementedError::new_err(
                            "Unsupported virtual variable category",
                        ));
                    }
                }
                self.vvar_region.insert(vvar_id, value.clone());
                value
            }
        };

        let mut read_vars = Vec::new();
        for (var_offset, var) in self.extract(&value) {
            let off = if var_offset == 0 {
                None
            } else {
                Some(var_offset)
            };
            self.fm_access(Access::Read, var, off, atom_key(expr))?;
            read_vars.push(var);
        }
        let first_var = self.first_of_set(read_vars)?;

        let mut typevar = None;
        if let Some(var) = first_var {
            typevar = Some(self.ensure_tv(var));
            if self.var_size(var) != vvar.size() {
                return Ok(R {
                    data: value,
                    var: Some(var),
                    tv: None,
                    tcs: None,
                });
            }
        }
        if let Some((hint, _)) = self.hints.get(&vvar.varid).copied() {
            let Some(tv) = typevar else {
                return Err(self.error(format!(
                    "vvar_{} has a type hint but no type variable.",
                    vvar.varid
                )));
            };
            self.sub(tv, hint);
        }
        Ok(R {
            data: value,
            var: first_var,
            tv: typevar,
            tcs: None,
        })
    }

    pub fn mapped_vvarid(&self, varid: i64) -> Option<i64> {
        self.vvar_to_vvar.get(&varid).copied()
    }

    /// Read the value of a virtual variable.
    pub fn read_from_vvar(
        &mut self,
        vvar: &VVar<'_>,
        expr: Option<Atom<'_>>,
        vvar_id: Option<i64>,
    ) -> PyResult<R> {
        let mapped_id = vvar_id.unwrap_or(vvar.varid);
        if !vvar.was_reg() || self.vvar_region.contains_key(&mapped_id) {
            return self.read_from_vvar_base(vvar, expr, true, vvar_id);
        }
        if self.defer_early_reads {
            self.early_reads
                .entry(self.block)
                .or_default()
                .entry(self.stmt_idx)
                .or_default()
                .insert(mapped_id);
        }
        // An undefined register shares its variable with the earlier reads of the register that reach this block
        self.reg_read_block = Some(self.block);
        let r = self.read_from_vvar_base(vvar, expr, true, vvar_id);
        self.reg_read_block = None;
        r
    }

    /// The value of a constant.
    pub fn get_const(
        &mut self,
        value: &ConstValue,
        bits: u32,
        expr: Atom<'_>,
        non_pointer: bool,
    ) -> PyResult<R> {
        let (v, ty) = match value {
            ConstValue::Float(f) => {
                let sort = if bits == 64 {
                    FSort::f64()
                } else {
                    FSort::f32()
                };
                let float = Float::from(*f)
                    .to_fsort(sort, FPRM::default())
                    .map_err(|e| PyErr::from(ClaripyError::from(e)))?;
                let fp = ce(ce(GLOBAL_CONTEXT.fpv(float))?.simplify())?;
                let v = ce(ce(GLOBAL_CONTEXT.fp_to_ieeebv(&fp))?.simplify_ext(true, true))?;
                let ty = matches!(bits, 32 | 64 | 80 | 128)
                    .then(|| Ty::constant(super::types::ConstKey::Float(bits)));
                (v, ty)
            }
            ConstValue::Int(_) | ConstValue::BigInt(_) => {
                let big = match value {
                    ConstValue::Int(i) => BigInt::from(*i),
                    ConstValue::BigInt(b) => b.clone(),
                    ConstValue::Float(_) => BigInt::zero(),
                };
                let ty = match big.to_u64() {
                    Some(addr) if !non_pointer && self.segment_containing(addr)? => {
                        self.load_from_global(addr, 1, Some(expr), None, None, true)?
                            .tv
                    }
                    _ => {
                        let var = match self.find_by_atom(expr)?.first() {
                            Some((v, _)) => *v,
                            None => {
                                let v =
                                    self.new_const_var((bits / self.cfg.byte_width) as i64, &big)?;
                                self.fm_access(Access::Record, v, Some(0), atom_key(Some(expr)))?;
                                v
                            }
                        };
                        let ty = self.tvs.new_tv();
                        if !self.has_tv(var) {
                            self.add_tv(var, ty, true);
                        }
                        self.sub(ty, Self::int_ty(bits));
                        Some(ty)
                    }
                };
                (self.bvv_signed(&big, bits)?, ty)
            }
        };
        let r = R::typed(v, ty);
        if !non_pointer {
            self.ensure_variable_existence(&r, None)?;
            self.reference(&r, None)?;
        }
        Ok(r)
    }
}
