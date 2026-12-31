//! `ResolverChain`: the ordered resolver lists and the dispatch loops of `_resolve_indirect_jump_timelessly` and
//! `_process_one_indirect_jump`.

use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PySet};
use rustc_hash::FxHashSet;

use super::cx::ArchConsts;
use super::mips::jump_target_reg;
use super::{
    Decision, Effects, IrSpec, JumpSite, Outcome, Phase, ResolveCx, Resolver, make_resolver,
};
use crate::ailment::vex_ffi::JumpKind;
use crate::cfg::jobs::{
    FuncEdge, JobRec, ScanState, SrcNode, cpython_set_order, jk_intern, py_hash_u64,
};
use crate::cfg::scan::LoaderSnapshot;
use crate::shared_borrow::SharedBorrow;
use crate::vexir::{Expr, Stmt, VexIrsb};
use crate::vexlift::{NextExpr, VEX_IRSB_MAX_SIZE, VexLifter, jumpkind, jumpkind_from_name};

enum Entry {
    Rust {
        imp: Box<dyn Resolver>,
        twin: Py<PyAny>,
    },
    Py(Py<PyAny>),
}

/// The Python `block` argument, built at most once per jump and only when a Python resolver needs it.
struct PyBlock<'py> {
    cfg: Bound<'py, PyAny>,
    addr: u64,
    given: Option<Bound<'py, PyAny>>,
    has_stmts: bool,
    value: Option<Bound<'py, PyAny>>,
}

impl<'py> PyBlock<'py> {
    fn get(&mut self) -> PyResult<Bound<'py, PyAny>> {
        if let Some(v) = &self.value {
            return Ok(v.clone());
        }
        let py = self.cfg.py();
        let v = match &self.given {
            Some(b) if self.has_stmts => b.clone(),
            // _resolve_indirect_jump_timelessly: "make sure there are statements"
            Some(b) => self
                .cfg
                .call_method1(intern!(py, "_ijr_stmt_block"), (b,))?,
            // _process_one_indirect_jump: self._lift(jump.addr)
            None => self.cfg.call_method1(intern!(py, "_lift"), (self.addr,))?,
        };
        self.value = Some(v.clone());
        Ok(v)
    }
}

/// What a Python resolver returned: `(resolved, targets)` plus the `deferred` attribute after a deferred-phase
/// failure.
struct PyAnswer<'py> {
    resolved: bool,
    targets: Bound<'py, PyAny>,
    deferred: bool,
}

#[pyclass(module = "angr.rustylib.ijr", unsendable)]
pub struct ResolverChain {
    cx: ResolveCx,
    timeless: Vec<Entry>,
    deferred: Vec<Entry>,
    rust_precheck: bool,
    /// `IndirectJumpType.Vtable` when resolved jumps are written back in Rust.
    write_back: Option<Py<PyAny>>,
}

fn targets_vec(t: &Bound<'_, PyAny>) -> Option<Vec<u64>> {
    t.try_iter()
        .ok()?
        .map(|x| x.ok()?.extract::<u64>().ok())
        .collect()
}

impl ResolverChain {
    fn build_entries(
        py: Python<'_>,
        items: Vec<(Option<String>, Py<PyAny>)>,
        ctx: &Bound<'_, PyDict>,
    ) -> PyResult<Vec<Entry>> {
        let mut out = Vec::with_capacity(items.len());
        for (kind, obj) in items {
            let imp = match &kind {
                Some(k) => make_resolver(k, obj.bind(py), ctx)?,
                None => None,
            };
            out.push(match imp {
                Some(imp) => Entry::Rust { imp, twin: obj },
                None => Entry::Py(obj),
            });
        }
        Ok(out)
    }

    fn py_filter<'py>(
        obj: &Bound<'py, PyAny>,
        cfg: &Bound<'py, PyAny>,
        j: &JumpSite,
        jumpkind: &Bound<'py, PyAny>,
        block: &mut PyBlock<'py>,
    ) -> PyResult<bool> {
        let py = cfg.py();
        if let Phase::Deferred { .. } = j.phase {
            obj.setattr(
                intern!(py, "base_state"),
                cfg.getattr(intern!(py, "_base_state"))?,
            )?;
        }
        let b = block.get()?;
        obj.call_method1(
            intern!(py, "filter"),
            (cfg, j.addr, j.func_addr, b, jumpkind),
        )?
        .is_truthy()
    }

    fn py_resolve<'py>(
        obj: &Bound<'py, PyAny>,
        cfg: &Bound<'py, PyAny>,
        j: &JumpSite,
        jumpkind: &Bound<'py, PyAny>,
        block: &mut PyBlock<'py>,
    ) -> PyResult<PyAnswer<'py>> {
        let py = cfg.py();
        let b = block.get()?;
        let r = match j.phase {
            Phase::Timeless => obj.call_method1(
                intern!(py, "resolve"),
                (cfg, j.addr, j.func_addr, b, jumpkind),
            )?,
            Phase::Deferred {
                func_graph_complete,
            } => {
                let kw = PyDict::new(py);
                kw.set_item(intern!(py, "func_graph_complete"), func_graph_complete)?;
                obj.call_method(
                    intern!(py, "resolve"),
                    (cfg, j.addr, j.func_addr, b, jumpkind),
                    Some(&kw),
                )?
            }
        };
        let (resolved, targets): (Bound<'py, PyAny>, Bound<'py, PyAny>) = r.extract()?;
        let resolved = resolved.is_truthy()?;
        let deferred = !resolved
            && matches!(j.phase, Phase::Deferred { .. })
            && match obj.getattr_opt(intern!(py, "deferred"))? {
                Some(d) => d.is_truthy()?,
                None => false,
            };
        Ok(PyAnswer {
            resolved,
            targets,
            deferred,
        })
    }

    /// One Rust entry: its own answer, or the twin's when it declines.
    fn run_rust<'py>(
        cx: &mut ResolveCx,
        imp: &mut dyn Resolver,
        twin: &Bound<'py, PyAny>,
        cfg: &Bound<'py, PyAny>,
        j: &JumpSite,
        jumpkind: &Bound<'py, PyAny>,
        block: &mut PyBlock<'py>,
    ) -> PyResult<Option<PyAnswer<'py>>> {
        let py = cfg.py();
        let kind = imp.kind();
        match imp.filter(py, cx, cfg, j)? {
            Decision::Done(false) => return Ok(None),
            Decision::Done(true) => {}
            Decision::Python(reason) => {
                cx.count(&format!("{kind}:decline:{reason}"));
                imp.before_twin(py, cfg, j)?;
                let a = if Self::py_filter(twin, cfg, j, jumpkind, block)? {
                    Some(Self::py_resolve(twin, cfg, j, jumpkind, block)?)
                } else {
                    None
                };
                imp.after_twin(py, cfg, j)?;
                return Ok(a);
            }
        }
        let mut fx = Effects::default();
        match imp.resolve(py, cx, cfg, j, &mut fx)? {
            Decision::Python(reason) => {
                cx.count(&format!("{kind}:decline:{reason}"));
                imp.before_twin(py, cfg, j)?;
                let a = Self::py_resolve(twin, cfg, j, jumpkind, block)?;
                imp.after_twin(py, cfg, j)?;
                Ok(Some(a))
            }
            Decision::Done(o) => {
                cx.count(&format!("{kind}:rust"));
                if let Outcome::Resolved(_) = o {
                    cx.count(&format!("{kind}:resolved"));
                }
                fx.apply(cfg)?;
                let empty = || PyList::empty(py).into_any();
                Ok(Some(match o {
                    Outcome::Resolved(t) => PyAnswer {
                        resolved: true,
                        targets: PyList::new(py, t)?.into_any(),
                        deferred: false,
                    },
                    Outcome::Unresolved => PyAnswer {
                        resolved: false,
                        targets: empty(),
                        deferred: false,
                    },
                    Outcome::Deferred => PyAnswer {
                        resolved: false,
                        targets: empty(),
                        deferred: true,
                    },
                }))
            }
        }
    }

    /// The pre-check in Rust: Some(target) resolves, None continues; Err when the Python pre-check must run.
    fn rust_precheck(
        &mut self,
        py: Python<'_>,
        block_addr: u64,
        block_size: i64,
    ) -> PyResult<Result<Option<u64>, &'static str>> {
        let s = match self.cx.lift_nostmt(py, block_addr, block_size, 1, true)? {
            Ok(s) => s,
            Err(fb) => return Ok(Err(fb.name())),
        };
        if !jumpkind(s.jumpkind).is_syscall()
            && let NextExpr::Const(v) = s.next
        {
            return Ok(Ok(Some(v)));
        }
        Ok(Ok(None))
    }

    /// `_resolve_indirect_jump_timelessly` for the Rust block scan, without a Python block: the jump at `addr` ends
    /// the CFG node (`addr`, `size`, `ins_addrs`) that `_create_jobs` would re-lift with statements. Escapes when the
    /// statement lift differs from the node, or when any step would need Python (a Python entry or a decline).
    #[expect(clippy::too_many_arguments)]
    pub fn scan_timeless(
        &mut self,
        py: Python<'_>,
        cfg: &Bound<'_, PyAny>,
        addr: u64,
        func_addr: u64,
        jumpkind: u32,
        size: u32,
        ins_addrs: Option<&[u64]>,
    ) -> PyResult<TimelessScan> {
        if !self.rust_precheck || self.timeless.iter().any(|e| matches!(e, Entry::Py(_))) {
            return Ok(TimelessScan::Escape("python_entry"));
        }
        let spec = IrSpec {
            addr,
            max_size: size as i64,
            opt_level: 1,
            cross_insn_opt: false,
            extra_stops: true,
        };
        let ir = match self.cx.ir(py, &spec)? {
            Ok(ir) => ir,
            Err(_) => return Ok(TimelessScan::Escape("lift")),
        };
        if ir.size != size
            || ir.jumpkind != jumpkind
            || ins_addrs.is_some_and(|a| ir.instruction_addresses != a)
        {
            return Ok(TimelessScan::Escape("ir_differs"));
        }
        let predecessor_dependent = self::jumpkind(jumpkind) == JumpKind::Call
            && call_target_depends_on_predecessors(&ir, &self.cx.arch);
        let through_t9 = self.cx.arch.is_mips
            && jump_target_reg(&ir)
                .is_some_and(|reg| self.cx.arch.registers.get("t9").map(|r| r.0) == Some(reg));
        match self.rust_precheck(py, ir.addr, ir.size as i64)? {
            Ok(Some(t)) => {
                self.cx.count("precheck:rust");
                return Ok(TimelessScan::Resolved {
                    targets: vec![t],
                    predecessor_dependent,
                    through_t9,
                });
            }
            Ok(None) => self.cx.count("precheck:rust"),
            Err(_) => return Ok(TimelessScan::Escape("precheck")),
        }
        let site = JumpSite {
            addr,
            func_addr,
            jumpkind,
            phase: Phase::Timeless,
            block: spec,
        };
        let ResolverChain { cx, timeless, .. } = self;
        for e in timeless.iter_mut() {
            let Entry::Rust { imp, .. } = e else {
                unreachable!()
            };
            match imp.filter(py, cx, cfg, &site)? {
                Decision::Done(false) => continue,
                Decision::Done(true) => {}
                Decision::Python(_) => return Ok(TimelessScan::Escape("decline")),
            }
            let mut fx = Effects::default();
            match imp.resolve(py, cx, cfg, &site, &mut fx)? {
                Decision::Python(_) => return Ok(TimelessScan::Escape("decline")),
                Decision::Done(o) => {
                    let kind = imp.kind();
                    cx.count(&format!("{kind}:rust"));
                    if let Outcome::Resolved(t) = o {
                        cx.count(&format!("{kind}:resolved"));
                        fx.apply(cfg)?;
                        return Ok(TimelessScan::Resolved {
                            targets: t,
                            predecessor_dependent,
                            through_t9,
                        });
                    }
                    fx.apply(cfg)?;
                }
            }
        }
        Ok(TimelessScan::Unresolved {
            predecessor_dependent,
        })
    }
}

/// `CFGFast._call_target_depends_on_predecessors`
fn call_target_depends_on_predecessors(ir: &VexIrsb, arch: &ArchConsts) -> bool {
    let Some(next_tmp) = ir.next_tmp() else {
        return false;
    };
    let gp_offset = arch
        .is_mips
        .then(|| arch.registers.get("gp").map(|r| r.0))
        .flatten();
    let ignored = |offset: i32| offset == arch.sp_offset || Some(offset) == gp_offset;
    let mut written_regs: FxHashSet<i32> = FxHashSet::default();
    let mut derived_regs: FxHashSet<i32> = FxHashSet::default();
    let mut derived_tmps: FxHashSet<u32> = FxHashSet::default();
    for s in &ir.stmts {
        match s {
            Stmt::Put { offset, data } => {
                written_regs.insert(*offset);
                if matches!(ir.expr(*data), Some(Expr::RdTmp(t)) if derived_tmps.contains(t))
                    && !ignored(*offset)
                {
                    derived_regs.insert(*offset);
                } else {
                    derived_regs.remove(offset);
                }
            }
            Stmt::WrTmp { tmp, data } => {
                let derived = match ir.expr(*data) {
                    Some(Expr::Get { offset, .. }) => {
                        derived_regs.contains(offset)
                            || (!written_regs.contains(offset) && !ignored(*offset))
                    }
                    _ => ir.reads_tmp(*data, &|t| derived_tmps.contains(&t)),
                };
                if derived {
                    derived_tmps.insert(*tmp);
                }
            }
            _ => {}
        }
    }
    derived_tmps.contains(&next_tmp)
}

/// The outcome of [`ResolverChain::scan_timeless`]. `predecessor_dependent` is what
/// `_call_target_depends_on_predecessors` returns for the block of an indirect call.
pub enum TimelessScan {
    /// Hand the jump to Python (`_create_jobs`).
    Escape(&'static str),
    Resolved {
        /// Targets in the resolver's return order.
        targets: Vec<u64>,
        predecessor_dependent: bool,
        /// Whether the target comes from the `$t9` register of MIPS.
        through_t9: bool,
    },
    Unresolved {
        predecessor_dependent: bool,
    },
}

#[pymethods]
impl ResolverChain {
    /// :param ctx:        The run's context (see ``angr.analyses.cfg.indirect_jump_resolvers.rust.build_chain``).
    /// :param timeless:   ``(kind or None, resolver)`` per entry of ``cfg.timeless_indirect_jump_resolvers``.
    /// :param deferred:   The same for ``cfg.indirect_jump_resolvers``.
    #[new]
    #[pyo3(signature = (lifter, snapshot, ctx, rust_precheck, timeless, deferred))]
    fn new(
        py: Python<'_>,
        lifter: Py<VexLifter>,
        snapshot: &LoaderSnapshot,
        ctx: &Bound<'_, PyDict>,
        rust_precheck: bool,
        timeless: Vec<(Option<String>, Py<PyAny>)>,
        deferred: Vec<(Option<String>, Py<PyAny>)>,
    ) -> PyResult<Self> {
        let cx = ResolveCx::new(snapshot.inner.clone(), lifter, ctx)?;
        let write_back = match ctx.get_item("write_back")? {
            Some(wb) if !wb.is_none() => Some(wb.get_item("vtable")?.unbind()),
            _ => None,
        };
        Ok(ResolverChain {
            write_back,
            cx,
            timeless: Self::build_entries(py, timeless, ctx)?,
            deferred: Self::build_entries(py, deferred, ctx)?,
            rust_precheck,
        })
    }

    /// The kinds that run in Rust, timeless then deferred.
    fn rust_kinds(&self) -> (Vec<&'static str>, Vec<&'static str>) {
        let f = |l: &Vec<Entry>| {
            l.iter()
                .filter_map(|e| match e {
                    Entry::Rust { imp, .. } => Some(imp.kind()),
                    Entry::Py(_) => None,
                })
                .collect()
        };
        (f(&self.timeless), f(&self.deferred))
    }

    /// `_resolve_indirect_jump_timelessly`. `block_nstmts` is ``len(block.statements)``, or -1 without statements.
    #[expect(clippy::too_many_arguments)]
    fn resolve_timeless<'py>(
        &mut self,
        cfg: &Bound<'py, PyAny>,
        addr: u64,
        func_addr: u64,
        block: Bound<'py, PyAny>,
        jumpkind: Bound<'py, PyAny>,
        block_addr: u64,
        block_size: i64,
        block_nstmts: i64,
    ) -> PyResult<(bool, Bound<'py, PyAny>)> {
        let py = cfg.py();
        // the pre-check: a cross-instruction-optimized re-lift with a constant next resolves the jump
        let python_precheck =
            |block: &Bound<'py, PyAny>| -> PyResult<Option<(bool, Bound<'py, PyAny>)>> {
                let r = cfg.call_method1(intern!(py, "_timeless_precheck"), (block,))?;
                if r.is_none() {
                    return Ok(None);
                }
                let (a, b): (Bound<'py, PyAny>, Bound<'py, PyAny>) = r.extract()?;
                Ok(Some((a.is_truthy()?, b)))
            };
        let decided = if self.rust_precheck {
            match self.rust_precheck(py, block_addr, block_size)? {
                Ok(Some(t)) => {
                    self.cx.count("precheck:rust");
                    Some((true, PyList::new(py, [t])?.into_any()))
                }
                Ok(None) => {
                    self.cx.count("precheck:rust");
                    None
                }
                Err(reason) => {
                    self.cx.count(&format!("precheck:decline:{reason}"));
                    python_precheck(&block)?
                }
            }
        } else {
            python_precheck(&block)?
        };
        if let Some(d) = decided {
            return Ok(d);
        }

        let jk_str: String = jumpkind.extract()?;
        let jk = jumpkind_from_name(&jk_str);
        let has_stmts = block_nstmts >= 0;
        let spec = if has_stmts {
            // the _create_jobs re-lift: self._lift(cfg_node.addr, size=cfg_node.size).vex
            IrSpec {
                addr: block_addr,
                max_size: block_size,
                opt_level: 1,
                cross_insn_opt: false,
                extra_stops: true,
            }
        } else {
            // project.factory.block(block.addr, size=block.size).vex
            IrSpec {
                addr: block_addr,
                max_size: block_size,
                opt_level: self.cx.default_opt_level,
                cross_insn_opt: true,
                extra_stops: false,
            }
        };
        let site = JumpSite {
            addr,
            func_addr,
            jumpkind: jk.unwrap_or(u32::MAX),
            phase: Phase::Timeless,
            block: spec,
        };
        let mut pyblock = PyBlock {
            cfg: cfg.clone(),
            addr,
            given: Some(block),
            has_stmts,
            value: None,
        };
        for idx in 0..self.timeless.len() {
            let (obj, is_rust) = match &self.timeless[idx] {
                Entry::Py(obj) => (obj.bind(py).clone(), false),
                Entry::Rust { twin, .. } => (twin.bind(py).clone(), true),
            };
            let answer = if !is_rust || jk.is_none() || !self.ir_matches(py, &site, block_nstmts)? {
                if !Self::py_filter(&obj, cfg, &site, &jumpkind, &mut pyblock)? {
                    continue;
                }
                Some(Self::py_resolve(&obj, cfg, &site, &jumpkind, &mut pyblock)?)
            } else {
                let ResolverChain { cx, timeless, .. } = self;
                let Entry::Rust { imp, .. } = &mut timeless[idx] else {
                    unreachable!()
                };
                Self::run_rust(cx, imp.as_mut(), &obj, cfg, &site, &jumpkind, &mut pyblock)?
            };
            if let Some(a) = answer
                && a.resolved
            {
                return Ok((true, a.targets));
            }
        }
        Ok((false, PyList::empty(py).into_any()))
    }

    /// `_process_one_indirect_jump`'s resolver loop: ``(resolved, resolved_by, targets, deferred)``.
    #[pyo3(signature = (cfg, jump, func_graph_complete=true))]
    fn resolve_deferred<'py>(
        &mut self,
        cfg: &Bound<'py, PyAny>,
        jump: &Bound<'py, PyAny>,
        func_graph_complete: bool,
    ) -> PyResult<(bool, Bound<'py, PyAny>, Bound<'py, PyAny>, bool)> {
        let py = cfg.py();
        let addr: u64 = jump.getattr(intern!(py, "addr"))?.extract()?;
        let func_addr: u64 = jump.getattr(intern!(py, "func_addr"))?.extract()?;
        let jumpkind = jump.getattr(intern!(py, "jumpkind"))?;
        let jk = jumpkind_from_name(&jumpkind.extract::<String>()?);
        let site = JumpSite {
            addr,
            func_addr,
            jumpkind: jk.unwrap_or(u32::MAX),
            phase: Phase::Deferred {
                func_graph_complete,
            },
            // self._lift(jump.addr)
            block: IrSpec {
                addr,
                max_size: VEX_IRSB_MAX_SIZE as i64,
                opt_level: 1,
                cross_insn_opt: false,
                extra_stops: true,
            },
        };
        let mut pyblock = PyBlock {
            cfg: cfg.clone(),
            addr,
            given: None,
            has_stmts: true,
            value: None,
        };
        let mut deferred = false;
        for idx in 0..self.deferred.len() {
            let (obj, is_rust) = match &self.deferred[idx] {
                Entry::Py(obj) => (obj.bind(py).clone(), false),
                Entry::Rust { twin, .. } => (twin.bind(py).clone(), true),
            };
            let answer = if !is_rust || jk.is_none() {
                if !Self::py_filter(&obj, cfg, &site, &jumpkind, &mut pyblock)? {
                    continue;
                }
                Some(Self::py_resolve(&obj, cfg, &site, &jumpkind, &mut pyblock)?)
            } else {
                let ResolverChain {
                    cx,
                    deferred: entries,
                    ..
                } = self;
                let Entry::Rust { imp, .. } = &mut entries[idx] else {
                    unreachable!()
                };
                Self::run_rust(cx, imp.as_mut(), &obj, cfg, &site, &jumpkind, &mut pyblock)?
            };
            let Some(a) = answer else { continue };
            if a.resolved {
                return Ok((true, obj, a.targets, deferred));
            }
            if a.deferred {
                deferred = true;
            }
        }
        Ok((
            false,
            py.None().into_bound(py),
            py.None().into_bound(py),
            deferred,
        ))
    }

    /// `_process_unresolved_indirect_jumps`: every pending jump in address order, each resolved and written back
    /// (`_indirect_jump_resolved`, the deferred set, or `_indirect_jump_unresolved`) before the next one, until
    /// `should_abort`. Returns the targets. `release_gil(idx, 50, 1e-6)` is called before each jump when given, as
    /// the Python loop does under `low_priority`.
    #[pyo3(signature = (cfg, release_gil=None))]
    fn resolve_pending<'py>(
        &mut self,
        cfg: &Bound<'py, PyAny>,
        release_gil: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PySet>> {
        let py = cfg.py();
        let pending = cfg.getattr(intern!(py, "_indirect_jumps_to_resolve"))?;
        let mut jumps: Vec<(u64, Bound<'py, PyAny>)> = Vec::new();
        for j in pending.try_iter()? {
            let j = j?;
            jumps.push((j.getattr(intern!(py, "addr"))?.extract()?, j));
        }
        // sorted(..., key=lambda j: j.addr) is stable
        jumps.sort_by_key(|(a, _)| *a);
        let all = PySet::empty(py)?;
        for (idx, (addr, jump)) in jumps.into_iter().enumerate() {
            if cfg.getattr(intern!(py, "should_abort"))?.is_truthy()? {
                break;
            }
            if let Some(f) = &release_gil {
                f.call1((idx, 50, 0.000001))?;
            }
            let (resolved, by, targets, deferred) = self.resolve_deferred(cfg, &jump, true)?;
            if resolved {
                if !self.write_back_resolved(cfg, &jump, &by, &targets)? {
                    cfg.call_method1(
                        intern!(py, "_indirect_jump_resolved"),
                        (&jump, addr, by, &targets),
                    )?;
                }
            } else if deferred {
                cfg.getattr(intern!(py, "_deferred_indirect_jumps"))?
                    .call_method1(intern!(py, "add"), (&jump,))?;
            } else {
                cfg.call_method1(intern!(py, "_indirect_jump_unresolved"), (&jump,))?;
            }
            if !targets.is_none() {
                for t in targets.try_iter()? {
                    all.add(t?)?;
                }
            }
        }
        pending.call_method0(intern!(py, "clear"))?;
        Ok(all)
    }

    /// `CFGFast._indirect_jump_resolved` with the per-target jobs built and queued in Rust. False when this run
    /// cannot (no write-back context, no Rust scan state, or targets that are not addresses); nothing happened then.
    fn write_back_resolved(
        &mut self,
        cfg: &Bound<'_, PyAny>,
        jump: &Bound<'_, PyAny>,
        by: &Bound<'_, PyAny>,
        targets: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        let py = cfg.py();
        let Some(vtable) = &self.write_back else {
            return Ok(false);
        };
        let scan = cfg.getattr(intern!(py, "_scan_state"))?;
        let Ok(scan) = scan.cast::<ScanState>() else {
            return Ok(false);
        };
        let Some(target_list) = targets_vec(targets) else {
            return Ok(false);
        };
        if jump.getattr(intern!(py, "jumptable"))?.is_truthy()? {
            cfg.call_method1(intern!(py, "_record_jump_tables"), (jump,))?;
        }
        jump.setattr(intern!(py, "resolved_targets"), targets)?;
        let source_addr: u64 = jump.getattr(intern!(py, "addr"))?.extract()?;
        let func_addr: u64 = jump.getattr(intern!(py, "func_addr"))?.extract()?;
        let jumpkind: String = jump.getattr(intern!(py, "jumpkind"))?.extract()?;
        let is_call = jumpkind == "Ijk_Call";
        let is_vtable = jump.getattr(intern!(py, "type"))?.eq(vtable.bind(py))?;
        let ins_addr: Option<u64> = jump.getattr(intern!(py, "ins_addr"))?.extract()?;
        let stmt_idx: Option<i64> = jump.getattr(intern!(py, "stmt_idx"))?.extract()?;
        let store = self.cx.functions(py, cfg)?;
        let functions = cfg
            .getattr(intern!(py, "kb"))?
            .getattr(intern!(py, "functions"))?;
        // for addr in set(targets)
        let mut uniq: Vec<u64> = Vec::with_capacity(target_list.len());
        for t in target_list {
            if !uniq.contains(&t) {
                uniq.push(t);
            }
        }
        let hashes: Vec<i64> = uniq.iter().map(|&t| py_hash_u64(t)).collect();
        let mut src: Option<(SrcNode, u64)> = None;
        for idx in cpython_set_order(&hashes) {
            let t = uniq[idx];
            let in_functions = match &store {
                Some(s) => s.bind(py).shared()?.contains(t),
                None => functions.contains(t)?,
            };
            let to_outside = is_call
                || is_vtable
                || in_functions
                || !self.cx.snap.addrs_belong_to_same_section(source_addr, t);
            let target_func_addr = if is_vtable {
                let kwargs = PyDict::new(py);
                kwargs.set_item(intern!(py, "create"), true)?;
                functions.call_method(intern!(py, "function"), (t,), Some(&kwargs))?;
                t
            } else if to_outside {
                t
            } else {
                func_addr
            };
            let (s, src_end) = match src {
                Some(v) => v,
                None => {
                    let node = cfg
                        .getattr(intern!(py, "model"))?
                        .call_method1(intern!(py, "nodes_by_addr"), (source_addr,))?
                        .try_iter()?
                        .next()
                        .ok_or_else(|| pyo3::exceptions::PyStopIteration::new_err(()))??;
                    let end = source_addr + node.getattr(intern!(py, "size"))?.extract::<u64>()?;
                    let v = (scan.borrow_mut().src_node(py, &node)?, end);
                    src = Some(v);
                    v
                }
            };
            let edge = if is_call {
                FuncEdge::Call {
                    src: Some(s),
                    dst_addr: t,
                    ret_addr: Some(src_end),
                    src_func_addr: func_addr,
                    syscall: false,
                    stmt_idx,
                    ins_addr,
                }
            } else {
                FuncEdge::Transition {
                    src: Some(s),
                    dst_addr: t,
                    src_func_addr: func_addr,
                    to_outside,
                    dst_func_addr: Some(target_func_addr),
                    stmt_idx: None,
                    ins_addr: None,
                    is_exception: false,
                }
            };
            let mut job = JobRec::new(t, target_func_addr, jk_intern(&jumpkind));
            job.last_addr = Some(source_addr);
            job.src = Some(s);
            job.src_ins_addr = ins_addr;
            job.src_stmt_idx = stmt_idx;
            job.func_edges = vec![edge];
            let mut st = scan.borrow_mut();
            st.register_job(target_func_addr, &job);
            st.push_job(job);
        }
        scan.borrow_mut().deregister_object(func_addr, jump)?;
        cfg.call_method1(
            intern!(py, "_indirect_jump_resolved_done"),
            (jump, by, targets),
        )?;
        self.cx.count("write_back:rust");
        Ok(true)
    }

    /// Publish Rust-owned resolver state (``kb.propagations`` FCP models). CFGFast does not call it because it
    /// discards these models. For tests.
    fn publish(&mut self, cfg: &Bound<'_, PyAny>) -> PyResult<()> {
        let py = cfg.py();
        for e in self.timeless.iter_mut().chain(self.deferred.iter_mut()) {
            if let Entry::Rust { imp, .. } = e {
                imp.publish(py, cfg)?;
            }
        }
        Ok(())
    }

    /// `CFGFast._function_completed` for the resolvers: they drop what they cached for these functions.
    pub fn functions_completed(&mut self, func_addrs: Vec<u64>) {
        for e in self.timeless.iter_mut().chain(self.deferred.iter_mut()) {
            if let Entry::Rust { imp, .. } = e {
                imp.functions_completed(&func_addrs);
            }
        }
    }

    /// The functions that a resolver holds a cached result for. For tests.
    fn cached_functions(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for e in self.timeless.iter().chain(self.deferred.iter()) {
            if let Entry::Rust { imp, .. } = e {
                out.extend(imp.cached_functions());
            }
        }
        out
    }

    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in &self.cx.stats {
            d.set_item(k, *v)?;
        }
        let (h, m) = self.cx.ir_cache_stats();
        d.set_item("ir_cache:hit", h)?;
        d.set_item("ir_cache:miss", m)?;
        Ok(d)
    }
}

impl ResolverChain {
    /// The timeless phase hands Python resolvers an existing IRSB; a Rust resolver only runs when its own lift has
    /// the same statement count (the default engine's block cache can return a different block than a fresh lift).
    fn ir_matches(&mut self, py: Python<'_>, site: &JumpSite, block_nstmts: i64) -> PyResult<bool> {
        if block_nstmts < 0 {
            return Ok(true);
        }
        Ok(match self.cx.ir(py, &site.block)? {
            Ok(ir) => {
                let same = ir.stmts.len() as i64 == block_nstmts;
                if !same {
                    self.cx.count("ir_mismatch");
                }
                same
            }
            Err(_) => true,
        })
    }
}
