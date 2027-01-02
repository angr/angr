//! The returning fixpoint of CFGFast's scan: `CFGBase._analyze_function_features` and
//! `_determine_function_returning` over the RecoveryFunctions store, statement for statement.

use std::sync::atomic::{AtomicU64, Ordering};

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyTuple};
use pyo3::{PyTraverseError, PyVisit, intern};
use rustc_hash::FxHashSet;

use crate::cfg::jobs::ScanState;
use crate::cfg::scan::LinearSweepState;
use crate::function_graph::{EdgeKind, FunctionGraph, NodeKind, SiteKind};
use crate::gil_yield::GilYield;
use crate::recovery_functions::RecoveryFunctions;

/// Which addresses `simos.syscall_from_addr` can return a procedure for.
enum SyscallCheck {
    Never,
    /// `SimUserland.is_syscall_addr`
    Userland {
        kernel_base: u64,
        align: u64,
        max_number: u64,
    },
    /// `SimWindows`: membership in the syscall handler dict.
    Dict(Py<PyDict>),
    /// `is_syscall_addr(addr)`
    Callback(Py<PyAny>),
    /// No prefilter: ask Python for every address.
    Always,
}

#[pyclass(module = "angr.rustylib.cfg.returning")]
pub struct ReturningAnalyzer {
    scan: Py<ScanState>,
    store: Py<RecoveryFunctions>,
    sweep: Py<LinearSweepState>,
    sim_procedures: Py<PyDict>,
    unresolvable_jump_target: u64,
    unresolvable_call_target: u64,
    syscall: SyscallCheck,
    /// `syscall_returning(addr) -> bool | None`: `not NO_RET` of `syscall_from_addr(addr, allow_unsupported=False)`.
    syscall_returning: Py<PyAny>,
    /// How often the analysis ran Python code.
    python_calls: AtomicU64,
}

impl ReturningAnalyzer {
    /// A counter that changes whenever the analysis ran Python code.
    pub(crate) fn python_calls(&self) -> u64 {
        self.python_calls.load(Ordering::Relaxed)
    }

    fn maybe_syscall(&self, py: Python<'_>, addr: u64) -> PyResult<bool> {
        Ok(match &self.syscall {
            SyscallCheck::Never => false,
            SyscallCheck::Userland {
                kernel_base,
                align,
                max_number,
            } => {
                addr >= *kernel_base && {
                    let off = addr - kernel_base;
                    off.is_multiple_of(*align) && off / align <= *max_number
                }
            }
            SyscallCheck::Dict(d) => d.bind(py).contains(addr)?,
            SyscallCheck::Callback(f) => {
                self.python_calls.fetch_add(1, Ordering::Relaxed);
                f.call1(py, (addr,))?.extract(py)?
            }
            SyscallCheck::Always => true,
        })
    }

    /// The call sites of a function that have an unresolvable callee and no return site
    /// (`CFGBase._ends_with_unresolvable_call`).
    fn unresolvable_calls_without_return_site(&self, g: &FunctionGraph) -> PyResult<Vec<u32>> {
        let mut sites = Vec::new();
        for (site, callee) in g.edges_of_kind(EdgeKind::Call) {
            if g.node_addr(callee)? == self.unresolvable_call_target
                && !g
                    .successors(site)?
                    .into_iter()
                    .any(|dst| g.edge_kind(site, dst) == Some(EdgeKind::FakeReturn))
            {
                sites.push(site);
            }
        }
        Ok(sites)
    }

    /// `CFGBase._determine_function_returning`
    fn determine(&self, py: Python<'_>, addr: u64, all_completed: bool) -> PyResult<Option<bool>> {
        if !self.sweep.borrow(py).inner.inside_regions(addr) {
            return Ok(Some(true));
        }
        let graph = self.store.borrow(py).rec(addr)?.graph.clone_ref(py);
        if !graph.borrow(py).sites(SiteKind::Ret).is_empty() {
            return Ok(Some(true));
        }

        let no_ret = match self.sim_procedures.bind(py).get_item(addr)? {
            Some(proc) => match proc.getattr_opt(intern!(py, "NO_RET"))? {
                Some(v) => Some(!v.is_truthy()?),
                None => None,
            },
            None if self.maybe_syscall(py, addr)? => {
                self.python_calls.fetch_add(1, Ordering::Relaxed);
                self.syscall_returning.call1(py, (addr,))?.extract(py)?
            }
            None => None,
        };
        if no_ret.is_some() {
            return Ok(no_ret);
        }

        if !all_completed && !self.scan.borrow(py).completed.contains(&addr) {
            return Ok(None);
        }

        let g = graph.borrow(py);
        if g.local_count() == 0 {
            return Ok(Some(true));
        }

        let store = self.store.borrow(py);
        let mut bail_out = false;
        let sites: Vec<(u32, bool)> = g
            .sites(SiteKind::Jumpout)
            .into_iter()
            .map(|s| (s, false))
            .chain(g.sites(SiteKind::Retout).into_iter().map(|s| (s, true)))
            .collect();
        let reach = || {
            g.reached_nodes(|callee| {
                if !store.contains(callee) || store.is_returning_unknown(callee) {
                    None
                } else {
                    Some(!store.is_nonreturning(callee))
                }
            })
        };
        let reached_nodes = if sites.is_empty() { None } else { reach() };
        for (site, retout) in sites {
            if let Some((reached, undecided)) = &reached_nodes
                && !reached.contains(&site)
            {
                // This site is behind a call that is not known to return, so it does not prove that this function
                // returns. We only ignore the site when all functions are completed and the call does not return.
                if !all_completed || undecided.contains(&site) {
                    bail_out = true;
                }
                continue;
            }
            let all_succs = g.successors(site)?;
            let mut succs = Vec::with_capacity(all_succs.len());
            for &s in &all_succs {
                if g.node_addr(s)? != self.unresolvable_jump_target {
                    succs.push(s);
                }
            }
            if succs.len() != all_succs.len() {
                // An unresolvable jump may lead to code that returns, so it never makes this function non-returning
                bail_out = true;
            }
            if succs.is_empty() {
                bail_out = true;
                continue;
            }

            let target = if retout {
                let mut callees = Vec::new();
                let mut first_other = None;
                for &s in &succs {
                    if g.node_kind(s)? == NodeKind::Func {
                        callees.push(g.node_addr(s)?);
                    } else if first_other.is_none() {
                        first_other = Some(s);
                    }
                }
                if !callees.is_empty()
                    && callees
                        .iter()
                        .all(|&a| store.is_nonreturning(a) || store.is_returning_unknown(a))
                {
                    continue;
                }
                first_other
            } else {
                succs.first().copied()
            };
            let Some(target) = target else { continue };
            let target_addr = g.node_addr(target)?;
            if target_addr == addr {
                // A jump to the start of this function does not tell whether this function returns
                continue;
            }
            if !store.contains(target_addr) {
                bail_out = true;
                continue;
            }
            match store.returning(target_addr)? {
                Some(true) => return Ok(Some(true)),
                None => bail_out = true,
                Some(false) => {}
            }
        }

        if bail_out {
            return Ok(None);
        }
        let unresolvable_calls = self.unresolvable_calls_without_return_site(&g)?;
        let ends_with_unresolvable_call = !unresolvable_calls.is_empty()
            && (!all_completed
                || match reach() {
                    Some((reached, undecided)) => unresolvable_calls
                        .iter()
                        .any(|site| reached.contains(site) || undecided.contains(site)),
                    None => true,
                });
        if ends_with_unresolvable_call {
            // The callee may return, so the call never makes this function non-returning
            return Ok(None);
        }
        Ok(Some(false))
    }
}

#[pymethods]
impl ReturningAnalyzer {
    /// :param syscall: ("never",), ("userland", kernel_base, align, max_number), ("dict", handlers),
    ///                 ("callback", is_syscall_addr) or ("always",).
    #[new]
    #[expect(clippy::too_many_arguments)]
    fn new(
        scan: Py<ScanState>,
        store: Py<RecoveryFunctions>,
        sweep: Py<LinearSweepState>,
        sim_procedures: Py<PyDict>,
        unresolvable_jump_target: u64,
        unresolvable_call_target: u64,
        syscall: &Bound<'_, PyTuple>,
        syscall_returning: Py<PyAny>,
    ) -> PyResult<Self> {
        let kind: String = syscall.get_item(0)?.extract()?;
        let syscall = match kind.as_str() {
            "never" => SyscallCheck::Never,
            "userland" => SyscallCheck::Userland {
                kernel_base: syscall.get_item(1)?.extract()?,
                align: syscall.get_item(2)?.extract()?,
                max_number: syscall.get_item(3)?.extract()?,
            },
            "dict" => SyscallCheck::Dict(syscall.get_item(1)?.cast_into::<PyDict>()?.unbind()),
            "callback" => SyscallCheck::Callback(syscall.get_item(1)?.unbind()),
            _ => SyscallCheck::Always,
        };
        Ok(ReturningAnalyzer {
            scan,
            store,
            sweep,
            sim_procedures,
            unresolvable_jump_target,
            unresolvable_call_target,
            syscall,
            syscall_returning,
            python_calls: AtomicU64::new(0),
        })
    }

    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit.call(&self.scan)?;
        visit.call(&self.store)?;
        visit.call(&self.sweep)?;
        visit.call(&self.sim_procedures)?;
        visit.call(&self.syscall_returning)?;
        match &self.syscall {
            SyscallCheck::Dict(d) => visit.call(d)?,
            SyscallCheck::Callback(f) => visit.call(f)?,
            _ => {}
        }
        Ok(())
    }

    /// One `_analyze_function_features` pass seeded with `seeds` (`_updated_nonreturning_functions`). Returning
    /// statuses are written to the store as they are determined. Returns the `functions_return` and
    /// `functions_do_not_return` lists.
    pub(crate) fn analyze(
        &self,
        py: Python<'_>,
        seeds: Vec<u64>,
        all_completed: bool,
    ) -> PyResult<(Vec<u64>, Vec<u64>)> {
        let mut work = seeds;
        work.sort_unstable();
        let mut analyzed: FxHashSet<u64> = FxHashSet::default();
        let mut ret = Vec::new();
        let mut noret = Vec::new();
        let mut gil = GilYield::new(py)?;
        while let Some(addr) = work.pop() {
            gil.poll(py);
            analyzed.insert(addr);
            if !self.store.borrow(py).is_returning_unknown(addr) {
                continue;
            }
            let Some(returning) = self.determine(py, addr, all_completed)? else {
                continue;
            };
            let mut store = self.store.borrow_mut(py);
            store.set_returning(addr, Some(returning))?;
            if returning {
                ret.push(addr);
            } else {
                noret.push(addr);
            }
            if store.cg_contains(addr) {
                for caller in store.cg_predecessors(addr)? {
                    if !analyzed.contains(&caller) && store.contains(caller) {
                        work.push(caller);
                    }
                }
            }
        }
        Ok((ret, noret))
    }
}

pub fn import(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ReturningAnalyzer>()?;
    Ok(())
}
