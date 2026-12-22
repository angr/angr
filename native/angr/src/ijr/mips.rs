//! MIPS ELF resolvers: `MipsElfFastResolver` (t9-based calls through gp) and the filter of `MipsElfGotResolver`.

use std::collections::BTreeSet;

use pyo3::prelude::*;
use rustc_hash::FxHashSet;

use super::blade::{BladeParams, DEFAULT_STATEMENT, blade};
use super::cx::IrSpec;
use super::{Decision, Effects, JumpSite, Outcome, ResolveCx, Resolver};
use crate::ailment::vex_ffi::JumpKind;
use crate::shared_borrow::SharedBorrow;
use crate::vexir::{Expr, Stmt, VexIrsb};
use crate::vexlift::{LiftOptions, VEX_IRSB_MAX_SIZE, VEX_MAX_INSTRUCTIONS, jumpkind};

/// `MipsElfGotResolver`: the filter in Rust (GOT stubs are rare); resolving reads capstone operands, so it declines.
pub struct MipsElfGotResolver;

impl Resolver for MipsElfGotResolver {
    fn kind(&self) -> &'static str {
        "MipsElfGotResolver"
    }

    fn timeless(&self) -> bool {
        true
    }

    fn filter(
        &mut self,
        _py: Python<'_>,
        _cx: &mut ResolveCx,
        _cfg: &Bound<'_, PyAny>,
        j: &JumpSite,
    ) -> PyResult<Decision<bool>> {
        Ok(Decision::Done(
            jumpkind(j.jumpkind) == JumpKind::Call && j.addr == j.func_addr,
        ))
    }

    fn resolve(
        &mut self,
        _py: Python<'_>,
        _cx: &mut ResolveCx,
        _cfg: &Bound<'_, PyAny>,
        _j: &JumpSite,
        _fx: &mut Effects,
    ) -> PyResult<Decision<Outcome>> {
        Ok(Decision::Python("got_stub"))
    }
}

pub struct MipsElfFastResolver {
    /// `isinstance(project.arch, (ArchMIPS32, ArchMIPS64))`
    pub is_mips: bool,
}

/// `Case2Result` with its value.
enum Case2 {
    Success(u64),
    Failure,
    Resume(Option<u64>),
}

/// `MipsElfFastResolver.jump_target_reg`
pub(super) fn jump_target_reg(ir: &VexIrsb) -> Option<i32> {
    // A tail call is a jump. For example, sub_50b038 in mips/busybox ends with `jr $t9` at 0x50b08c.
    if !matches!(jumpkind(ir.jumpkind), JumpKind::Call | JumpKind::Boring) {
        return None;
    }
    let next_tmp = ir.next_tmp()?;
    for s in ir.stmts.iter().rev() {
        match s {
            Stmt::Put { offset, data } if matches!(ir.expr(*data), Some(Expr::RdTmp(t)) if *t == next_tmp) =>
            {
                return Some(*offset);
            }
            Stmt::WrTmp { tmp, data } if *tmp == next_tmp => {
                if let Some(Expr::Get { offset, .. }) = ir.expr(*data) {
                    return Some(*offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// `_get_last_reg_setting_tmp`
fn last_reg_setting_tmp(ir: &VexIrsb, reg: i32, end: Option<usize>) -> Option<u32> {
    for s in ir.stmts[..end.unwrap_or(ir.stmts.len())].iter().rev() {
        if let Stmt::Put { offset, data } = s
            && *offset == reg
        {
            return match ir.expr(*data) {
                Some(Expr::RdTmp(t)) => Some(*t),
                _ => None,
            };
        }
    }
    None
}

/// `_t9_from_incoming_t9`
fn t9_from_incoming_t9(ir: &VexIrsb, t9_offset: i32) -> bool {
    let mut derived_tmps: FxHashSet<u32> = FxHashSet::default();
    let mut t9_derived = true;
    for s in &ir.stmts {
        match s {
            Stmt::WrTmp { tmp, data } => {
                let derived = match ir.expr(*data) {
                    Some(Expr::Get { offset, .. }) => *offset == t9_offset && t9_derived,
                    _ => ir.reads_tmp(*data, &|t| derived_tmps.contains(&t)),
                };
                if derived {
                    derived_tmps.insert(*tmp);
                }
            }
            Stmt::Put { offset, data } if *offset == t9_offset => {
                t9_derived =
                    matches!(ir.expr(*data), Some(Expr::RdTmp(t)) if derived_tmps.contains(t));
            }
            _ => {}
        }
    }
    t9_derived
}

impl MipsElfFastResolver {
    fn const_prop_opts(cx: &ResolveCx) -> LiftOptions {
        LiftOptions {
            opt_level: cx.default_opt_level,
            traceflags: 0,
            strict_block_end: cx.strict_block_end,
            collect_data_refs: false,
            load_from_ro_regions: true,
            const_prop: true,
            cross_insn_opt: false,
            max_inst: VEX_MAX_INSTRUCTIONS,
        }
    }

    fn initial_regs(
        cx: &ResolveCx,
        t9: Option<u64>,
        gp: Option<u64>,
    ) -> Option<Vec<(u32, u32, u64)>> {
        let mut regs = Vec::new();
        if let Some(t9) = t9 {
            let (t9_off, t9_size) = *cx.arch.registers.get("t9")?;
            regs.push((t9_off as u32, t9_size, t9));
        }
        if let Some(gp) = gp {
            let (gp_off, gp_size) = *cx.arch.registers.get("gp")?;
            regs.push((gp_off as u32, gp_size, gp));
        }
        Some(regs)
    }

    /// `_resolve_case_1`; Err when Python must decide.
    fn case_1(
        py: Python<'_>,
        cx: &mut ResolveCx,
        j: &JumpSite,
        block_size: u32,
        t9: Option<u64>,
        gp: Option<u64>,
    ) -> PyResult<Result<Option<u64>, &'static str>> {
        let Some(regs) = Self::initial_regs(cx, t9, gp) else {
            return Ok(Err("registers"));
        };
        let opts = Self::const_prop_opts(cx);
        let s = match cx.lift_nostmt_with(py, j.addr, block_size as i64, &regs, &opts)? {
            Ok(s) => s,
            Err(fb) => return Ok(Err(fb.name())),
        };
        let crate::vexlift::NextExpr::Tmp(target_tmp) = s.next else {
            return Ok(Ok(None));
        };
        if let Some(cv) = s
            .const_vals
            .iter()
            .find(|cv| cv.tmp as i64 == target_tmp as i64)
            && cx.is_target_valid(py, cv.value)?
        {
            return Ok(Ok(Some(cv.value)));
        }
        Ok(Ok(None))
    }

    /// `_resolve_case_2`
    fn case_2(
        py: Python<'_>,
        cx: &mut ResolveCx,
        first_block_addr: u64,
        second: &VexIrsb,
        t9_offset: i32,
        t9: Option<u64>,
        gp: Option<u64>,
    ) -> PyResult<Result<Case2, &'static str>> {
        let Some(reg) = jump_target_reg(second) else {
            return Ok(Ok(Case2::Failure));
        };
        let resume = last_reg_setting_tmp(second, reg, None).is_some();
        if resume && reg != t9_offset {
            return Ok(Ok(Case2::Resume(None)));
        }
        let failure = || {
            if resume {
                Case2::Resume(None)
            } else {
                Case2::Failure
            }
        };
        let Some(regs) = Self::initial_regs(cx, t9, gp) else {
            return Ok(Err("registers"));
        };
        let opts = Self::const_prop_opts(cx);
        let first =
            match cx.ir_with(py, first_block_addr, VEX_IRSB_MAX_SIZE as i64, &regs, &opts)? {
                Ok(ir) => ir,
                Err(fb) => return Ok(Err(fb.name())),
            };
        if jumpkind(first.jumpkind) == JumpKind::Call {
            // t9 does not survive the call at the end of the first block
            return Ok(Ok(failure()));
        }
        // A branch-likely instruction does not run its delay slot when the branch is not taken, so we only use the
        // statements before the exit to the second block
        let end = first.stmts.iter().position(
            |s| matches!(s, Stmt::Exit { dst, .. } if dst.int_value() == Some(second.addr)),
        );
        let Some(tmp) = last_reg_setting_tmp(&first, reg, end) else {
            return Ok(Ok(failure()));
        };
        if let Some(&(_, v)) = first
            .const_vals
            .iter()
            .find(|(t, _)| *t as i64 == tmp as i64)
        {
            if resume {
                return Ok(Ok(Case2::Resume(Some(v))));
            }
            if cx.is_target_valid(py, v)? {
                return Ok(Ok(Case2::Success(v)));
            }
        }
        Ok(Ok(failure()))
    }
}

impl Resolver for MipsElfFastResolver {
    fn kind(&self) -> &'static str {
        "MipsElfFastResolver"
    }

    fn timeless(&self) -> bool {
        true
    }

    fn filter(
        &mut self,
        _py: Python<'_>,
        _cx: &mut ResolveCx,
        _cfg: &Bound<'_, PyAny>,
        _j: &JumpSite,
    ) -> PyResult<Decision<bool>> {
        Ok(Decision::Done(self.is_mips))
    }

    fn resolve(
        &mut self,
        py: Python<'_>,
        cx: &mut ResolveCx,
        cfg: &Bound<'_, PyAny>,
        j: &JumpSite,
        _fx: &mut Effects,
    ) -> PyResult<Decision<Outcome>> {
        let Some(store) = cx.functions(py, cfg)? else {
            return Ok(Decision::Python("no_store"));
        };
        let gp: Option<u64> = {
            let st = store.bind(py).shared()?;
            if !st.contains(j.func_addr) {
                return Ok(Decision::Python("no_function"));
            }
            match st.info_get(py, j.func_addr, "gp")? {
                None => None,
                Some(v) => {
                    let v = v.bind(py);
                    if v.is_none() {
                        None
                    } else {
                        match v.extract::<u64>() {
                            Ok(x) => Some(x),
                            Err(_) => return Ok(Decision::Python("gp_type")),
                        }
                    }
                }
            }
        };
        let Some(&(gp_off, _)) = cx.arch.registers.get("gp") else {
            return Ok(Decision::Python("registers"));
        };
        let params = BladeParams {
            ignore_sp: true,
            ignore_bp: true,
            ignored_regs: vec![gp_off],
            max_level: 2,
            stop_at_calls: true,
            cross_insn_opt: false,
            max_predecessors: 10,
            include_imarks: false,
            control_dependence: true,
        };
        let slice = match blade(py, cx, j.addr, -1, &params)? {
            Ok(s) => s,
            Err(d) => return Ok(Decision::Python(d)),
        };

        // _is_gp_used_on_slice
        let mut gp_used = false;
        for &(block_addr, stmt_idx) in slice.nodes.keys() {
            let spec = IrSpec {
                addr: block_addr,
                max_size: VEX_IRSB_MAX_SIZE as i64,
                opt_level: cx.default_opt_level,
                cross_insn_opt: false,
                extra_stops: false,
            };
            let ir = match cx.ir(py, &spec)? {
                Ok(ir) => ir,
                Err(fb) => return Ok(Decision::Python(fb.name())),
            };
            if stmt_idx == DEFAULT_STATEMENT {
                if matches!(ir.expr(ir.next), Some(Expr::Get { offset, .. }) if *offset == gp_off) {
                    gp_used = true;
                    break;
                }
            } else {
                let Some(stmt) = ir.stmts.get(stmt_idx as usize) else {
                    return Ok(Decision::Python("stmt_index"));
                };
                if let Stmt::WrTmp { data, .. } = stmt
                    && matches!(ir.expr(*data), Some(Expr::Get { offset, .. }) if *offset == gp_off)
                {
                    gp_used = true;
                    break;
                }
            }
        }
        if gp_used && gp.is_none() {
            return Ok(Decision::Done(Outcome::Unresolved));
        }

        let block = match cx.ir(py, &j.block)? {
            Ok(ir) => ir,
            Err(fb) => return Ok(Decision::Python(fb.name())),
        };
        let Some(&(t9_off, _)) = cx.arch.registers.get("t9") else {
            return Ok(Decision::Python("registers"));
        };
        let t9_from_incoming = |cx: &mut ResolveCx, addr: u64, max_size: i64| {
            let spec = IrSpec {
                addr,
                max_size,
                opt_level: cx.default_opt_level,
                cross_insn_opt: false,
                extra_stops: false,
            };
            Ok::<_, PyErr>(cx.ir(py, &spec)?.map(|ir| t9_from_incoming_t9(&ir, t9_off)))
        };

        // The PIC calling convention puts the address of a function in t9 when the function starts.
        // A block that derives the call target from its incoming t9 gets the value from its predecessor, unless the
        // block is the first block of the function.
        let t9_from_predecessor = j.addr != j.func_addr
            && match t9_from_incoming(cx, j.addr, block.size as i64)? {
                Ok(v) => v,
                Err(fb) => return Ok(Decision::Python(fb.name())),
            };
        let t9_value = (!t9_from_predecessor).then_some(j.func_addr);
        let block_addrs: BTreeSet<u64> = slice.nodes.keys().map(|&(a, _)| a).collect();
        let first_block_addrs: Vec<u64> = if block_addrs.contains(&j.addr) {
            block_addrs.into_iter().filter(|&a| a != j.addr).collect()
        } else {
            Vec::new()
        };
        // Each predecessor block on the slice may leave its own value in t9
        let mut targets: Vec<u64> = Vec::new();
        let mut t9_values: Vec<Option<u64>> = if first_block_addrs.is_empty() {
            vec![t9_value]
        } else {
            Vec::new()
        };
        for first in first_block_addrs {
            let from_incoming = first != j.func_addr
                && match t9_from_incoming(cx, first, VEX_IRSB_MAX_SIZE as i64)? {
                    Ok(v) => v,
                    Err(fb) => return Ok(Decision::Python(fb.name())),
                };
            let first_t9 = (!from_incoming).then_some(j.func_addr);
            match Self::case_2(py, cx, first, &block, t9_off, first_t9, gp)? {
                Ok(Case2::Success(t)) => {
                    if !targets.contains(&t) {
                        targets.push(t);
                    }
                }
                Ok(Case2::Failure) => {}
                Ok(Case2::Resume(v)) => {
                    // The current block sets t9 from its incoming t9, so we use the value that the first block
                    // leaves in t9
                    let v = if t9_from_predecessor { v } else { t9_value };
                    if !t9_values.contains(&v) {
                        t9_values.push(v);
                    }
                }
                Err(d) => return Ok(Decision::Python(d)),
            }
        }
        for v in t9_values {
            match Self::case_1(py, cx, j, block.size, v, gp)? {
                Ok(Some(t)) => {
                    if !targets.contains(&t) {
                        targets.push(t);
                    }
                }
                Ok(None) => {}
                Err(d) => return Ok(Decision::Python(d)),
            }
        }
        Ok(Decision::Done(if targets.is_empty() {
            Outcome::Unresolved
        } else {
            Outcome::Resolved(targets)
        }))
    }
}
