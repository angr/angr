//! `CFGBase.make_functions` in Rust.
//!
//! `FunctionsBuilder` (`angr.rustylib.cfg.funcs.FunctionsBuilder`) rebuilds the functions of a CFG from the
//! `CfgGraph` and the scan-time `RecoveryFunctions` store: the block-to-function map, `_addr_to_funcaddr`, the
//! traversal of `_graph_bfs_custom` / `_graph_traversal_handler` and the `FunctionManager._add_*` calls it makes.
//! The new functions are records of a private `RecoveryFunctions` store (graphs, flags, callgraph, all with the
//! mutation semantics of `Function` and `FunctionManager`). `take_functions` hands them to Python in creation order
//! and in chunks, so Python can create and store the `Function` objects of one chunk at a time.

use std::collections::VecDeque;
use std::sync::Arc;

use fixedbitset::FixedBitSet;
use indexmap::IndexMap;
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PySet, PyString};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::cfg::graph::{
    CfgGraph, EdgeRec, FLAG_SYSCALL, FLAG_THUMB, node_id, split_id, uses_x87_stack_of,
};
use crate::cfg::scan::LoaderSnapshot;
use crate::function_core::{FunctionCore, FunctionIndex};
use crate::function_graph::{FunctionGraph, NodeKind, SiteKind};
use crate::gil_yield::GilYield;
use crate::recovery_functions::{
    CG_CALL, CG_EXCEPTION, CG_FAKERET, CG_TRANSITION, CallGraph, InfoValue, NodeSpec,
    RecoveryFunctions, X87_INFO_KEY,
};
use crate::shared_borrow::SharedBorrow;

type Key = (u64, i64);

/// `(addr, size, SimProcedure name)` of a CFG node
type NodeIdentity = (u64, i64, Option<String>);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Jk {
    Call,
    Sys,
    Ret,
    /// Ijk_Boring, Ijk_InvalICache, Ijk_Privileged
    Boring,
    Exception,
    FakeRet,
    Other,
    /// absent or None: the Python handler raises on these
    Missing,
}

impl Jk {
    fn of(s: Option<&str>) -> Jk {
        match s {
            None => Jk::Missing,
            Some("Ijk_Call") => Jk::Call,
            Some("Ijk_Ret") => Jk::Ret,
            Some("Ijk_Boring" | "Ijk_InvalICache" | "Ijk_Privileged") => Jk::Boring,
            Some("Ijk_Exception") => Jk::Exception,
            Some("Ijk_FakeRet") => Jk::FakeRet,
            Some(s) if s.starts_with("Ijk_Sys") => Jk::Sys,
            Some(_) => Jk::Other,
        }
    }
}

#[derive(Clone, Copy)]
struct OutEdge {
    dst: u64,
    dst_addr: u64,
    jk: Jk,
    ins_addr: Option<u64>,
    stmt_idx: Option<i64>,
}

/// A node argument of the `FunctionManager._add_*` calls: a node spec, or a bare address that Python turns into a
/// snippet.
#[derive(Clone, Copy)]
enum Snip {
    Spec(NodeSpec),
    Addr(u64),
}

/// An `info` copy; the keys are shared between the copies.
type InfoCopy = Box<[(Arc<str>, InfoValue)]>;

/// `(addr, size, flags, instruction count, has a simprocedure name)`
type Brief = (u64, i64, u16, usize, bool);

/// A map of block addresses -> function addresses. An entry takes 8 bytes: the block addresses are split into
/// their upper and lower halves, and the functions are numbered.
#[derive(Default)]
struct BlockFuncs {
    /// upper half of the block address -> lower half -> index into `funcs`
    maps: FxHashMap<u32, FxHashMap<u32, u32>>,
    funcs: Vec<u64>,
    func_ids: FxHashMap<u64, u32>,
    len: usize,
}

impl BlockFuncs {
    fn get(&self, addr: u64) -> Option<u64> {
        let i = *self.maps.get(&((addr >> 32) as u32))?.get(&(addr as u32))?;
        Some(self.funcs[i as usize])
    }

    fn contains(&self, addr: u64) -> bool {
        self.maps
            .get(&((addr >> 32) as u32))
            .is_some_and(|m| m.contains_key(&(addr as u32)))
    }

    fn insert(&mut self, addr: u64, func: u64) {
        let i = match self.func_ids.get(&func) {
            Some(&i) => i,
            None => {
                let i = u32::try_from(self.funcs.len()).expect("too many functions");
                self.funcs.push(func);
                self.func_ids.insert(func, i);
                i
            }
        };
        let map = self.maps.entry((addr >> 32) as u32).or_default();
        if map.insert(addr as u32, i).is_none() {
            self.len += 1;
        }
    }

    /// Returns whether the address was mapped.
    fn remove(&mut self, addr: u64) -> bool {
        let removed = self
            .maps
            .get_mut(&((addr >> 32) as u32))
            .is_some_and(|m| m.remove(&(addr as u32)).is_some());
        if removed {
            self.len -= 1;
        }
        removed
    }
}

/// A set of CFG node ids with one bitset per segment of the graph.
#[derive(Default)]
struct NodeSet {
    segs: Vec<FixedBitSet>,
    len: usize,
}

impl NodeSet {
    fn contains(&self, id: u64) -> bool {
        let (slot, local) = split_id(id);
        self.segs
            .get(slot as usize)
            .is_some_and(|bits| bits.contains(local as usize))
    }

    /// Returns whether the id was added.
    fn insert(&mut self, id: u64) -> bool {
        let (slot, local) = split_id(id);
        let (slot, local) = (slot as usize, local as usize);
        if self.segs.len() <= slot {
            self.segs.resize_with(slot + 1, FixedBitSet::new);
        }
        let bits = &mut self.segs[slot];
        if bits.len() <= local {
            bits.grow((local + 1).next_power_of_two());
        }
        let added = !bits.put(local);
        if added {
            self.len += 1;
        }
        added
    }

    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.segs.iter().enumerate().flat_map(|(slot, bits)| {
            bits.ones()
                .map(move |local| node_id(slot as u32, local as u32))
        })
    }
}

#[pyclass(module = "angr.rustylib.cfg.funcs")]
pub struct FunctionsBuilder {
    graph: Py<CfgGraph>,
    /// the scan-time functions (`known_functions`); read only
    known: Py<RecoveryFunctions>,
    /// the new functions
    store: Py<RecoveryFunctions>,
    /// new function addresses in creation order
    order: Vec<u64>,
    /// how many of `order` `take_functions` has moved out
    taken: usize,
    /// `is_plt` copied from a known function
    is_plt: FxHashMap<u64, bool>,
    /// `info` copies, in the order they were made
    info_events: Vec<(u64, InfoCopy)>,
    /// one string per distinct `info` key
    info_keys: FxHashSet<Arc<str>>,
    /// function -> its last entry in `info_events`; built by the first `take_functions`
    info_last: FxHashMap<u64, u32>,
    /// names of functions created through `new_function` (hooks and syscalls); others have default names
    names: FxHashMap<u64, String>,
    b2f: BlockFuncs,
    traversed: NodeSet,
    updated_nonreturning: Vec<u64>,
    /// hooked address -> length of the hook node
    hooks: FxHashMap<u64, u32>,
    syscall_from: Option<u64>,
    syscall_cache: FxHashMap<u64, bool>,
    is_syscall_addr: Py<PyAny>,
    /// `new_function(addr) -> (is_syscall, is_simprocedure, returning, name)`, for hooks and syscalls
    new_function: Py<PyAny>,
    /// `snippet(addr, size, thumb, mode) -> spec | None` for the snippets Rust does not build; `mode` is one of the
    /// `SNIP_*` constants
    snippet: Py<PyAny>,
    snapshot: Option<Py<LoaderSnapshot>>,
    /// `CFGBase._addrs_belong_to_same_section` when there is no snapshot
    same_section: Py<PyAny>,
    is_arm: bool,
    skip_unmapped_addrs: bool,
    jk_cache: Vec<Option<Jk>>,
    tail_calls: Vec<u64>,
    /// the functions that `take_records` moved out and `register_records` has not registered, in creation order
    pending: Vec<PendingFunction>,
    /// what `begin_irrational_starts` collected
    irrational_starts: Option<IrrationalStarts>,
}

/// The number of nodes that we read under one lock of the graph.
const NODE_CHUNK: usize = 1024;

struct IrrationalStarts {
    /// the known functions that are not hooked and not syscalls, in ascending order
    addrs: Vec<u64>,
    predetermined: FxHashSet<u64>,
}

/// What the function index records of a function that `take_records` stored as a record.
struct RecordMeta {
    name: String,
    is_plt: bool,
    returning: Option<bool>,
    block_count: usize,
    size: u64,
    cyclomatic_complexity: i64,
}

struct PendingFunction {
    addr: u64,
    /// None for a function that Python creates as an object
    record: Option<RecordMeta>,
}

/// `(addr, graph, is_syscall, is_simprocedure, is_plt or None, returning, last info copy or None)`
type TakenFunction<'py> = (
    u64,
    Py<FunctionGraph>,
    bool,
    bool,
    Option<bool>,
    Option<bool>,
    Option<Bound<'py, PyDict>>,
);

/// `(addr, name, is_default_name, is_plt, returning, binary_name, normalized, info or None, FunctionGraph.to_bytes())`
type PlainFunction<'py> = (
    u64,
    String,
    bool,
    bool,
    Option<bool>,
    Option<String>,
    bool,
    Option<Bound<'py, PyDict>>,
    Bound<'py, PyBytes>,
);

/// `(the plain functions, the other functions)`
type TakenRecords<'py> = (Vec<PlainFunction<'py>>, Vec<TakenFunction<'py>>);

/// The FLAG_* bits of `FunctionIndex`.
const INDEX_FLAG_SYSCALL: u8 = 1;
const INDEX_FLAG_SIMPROCEDURE: u8 = 2;
const INDEX_FLAG_ALIGNMENT: u8 = 4;
const INDEX_FLAG_PLT: u8 = 8;

/// `CFGBase._to_snippet(addr=..., size=..., thumb=..., base_state=...)`
const SNIP_CFG: u8 = 0;
/// the same, None on SimEngineError
const SNIP_CFG_MAY_FAIL: u8 = 1;
/// `project.factory.snippet(addr)` (a bare address passed to `FunctionManager._add_*`)
const SNIP_FM: u8 = 2;
/// the same, None on SimEngineError
const SNIP_FM_MAY_FAIL: u8 = 3;

impl FunctionsBuilder {
    fn info_dict<'py>(py: Python<'py>, info: &InfoCopy) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in info {
            d.set_item(&**k, v)?;
        }
        Ok(d)
    }

    // --- CFG queries ----------------------------------------------------------------------------

    fn brief(&self, py: Python<'_>, id: u64) -> PyResult<Brief> {
        self.graph.bind(py).get().with_store(|s| s.node_brief(id))
    }

    fn find_node(&self, py: Python<'_>, key: Key) -> PyResult<Option<u64>> {
        self.graph
            .bind(py)
            .get()
            .with_store(|s| s.find_node(key.0, key.1))
    }

    /// `model.get_any_node(addr, is_syscall=..., force_fastpath=True)`
    fn any_node(
        &self,
        py: Python<'_>,
        addr: u64,
        is_syscall: Option<bool>,
    ) -> PyResult<Option<u64>> {
        self.graph.bind(py).get().with_store(|s| match is_syscall {
            None => s.first_node_at_addr(addr),
            Some(want) => {
                for id in s.nodes_at_addr(addr)? {
                    if (s.node_flags(id)? & FLAG_SYSCALL != 0) == want {
                        return Ok(Some(id));
                    }
                }
                Ok(None)
            }
        })
    }

    fn has_node_addr(&self, py: Python<'_>, addr: u64) -> PyResult<bool> {
        self.graph.bind(py).get().with_store(|s| s.has_addr(addr))
    }

    fn jk_of(&mut self, py: Python<'_>, rec: &EdgeRec) -> PyResult<Jk> {
        let Some(code) = rec.jumpkind_code() else {
            return Ok(Jk::Missing);
        };
        if let Some(Some(jk)) = self.jk_cache.get(code as usize) {
            return Ok(*jk);
        }
        let jk = self
            .graph
            .bind(py)
            .get()
            .with_store(|s| Ok(Jk::of(s.jumpkind_str(code))))?;
        if code != u16::MAX {
            let i = code as usize;
            if self.jk_cache.len() <= i {
                self.jk_cache.resize(i + 1, None);
            }
            self.jk_cache[i] = Some(jk);
        }
        Ok(jk)
    }

    fn out_edges(&mut self, py: Python<'_>, id: u64) -> PyResult<Vec<OutEdge>> {
        let recs = self.graph.bind(py).get().with_store(|s| {
            let mut out = Vec::new();
            for (dst, rec) in s.out_edges_rec(id)? {
                out.push((dst, s.node_key(dst)?.0, rec));
            }
            Ok(out)
        })?;
        let mut out = Vec::with_capacity(recs.len());
        for (dst, dst_addr, rec) in recs {
            out.push(OutEdge {
                dst,
                dst_addr,
                jk: self.jk_of(py, &rec)?,
                ins_addr: rec.ins_addr_opt(),
                stmt_idx: rec.stmt_idx_opt(),
            });
        }
        Ok(out)
    }

    fn is_syscall_addr(&mut self, py: Python<'_>, addr: u64) -> PyResult<bool> {
        match self.syscall_from {
            Some(from) if addr >= from => {}
            _ => return Ok(false),
        }
        if let Some(&v) = self.syscall_cache.get(&addr) {
            return Ok(v);
        }
        let v: bool = self.is_syscall_addr.call1(py, (addr,))?.extract(py)?;
        self.syscall_cache.insert(addr, v);
        Ok(v)
    }

    fn same_section(&self, py: Python<'_>, a: u64, b: u64) -> PyResult<bool> {
        match &self.snapshot {
            Some(snap) => Ok(snap.bind(py).get().inner.addrs_belong_to_same_section(a, b)),
            None => self.same_section.call1(py, (a, b))?.extract(py),
        }
    }

    fn size_u32(size: i64) -> PyResult<u32> {
        u32::try_from(size).map_err(|_| PyValueError::new_err(format!("invalid block size {size}")))
    }

    /// `CFGBase._to_snippet(cfg_node=n)`
    fn snippet_of_node(&mut self, py: Python<'_>, id: u64) -> PyResult<Snip> {
        let (addr, size, flags, _, has_sp) = self.brief(py, id)?;
        if let Some(&len) = self.hooks.get(&addr) {
            return Ok(Snip::Spec((NodeKind::Hook, addr, len, false)));
        }
        let thumb = flags & FLAG_THUMB != 0;
        if !has_sp && flags & FLAG_SYSCALL == 0 {
            return Ok(Snip::Spec((
                NodeKind::Block,
                addr,
                Self::size_u32(size)?,
                thumb,
            )));
        }
        self.snip(py, addr, Some(size), thumb, SNIP_CFG)
            .map(Snip::Spec)
    }

    /// `CFGBase._node_key_to_snippet(key)`
    fn snippet_of_key(&mut self, py: Python<'_>, key: Key) -> PyResult<Snip> {
        let (addr, size) = key;
        if let Some(&len) = self.hooks.get(&addr) {
            return Ok(Snip::Spec((NodeKind::Hook, addr, len, false)));
        }
        let thumb = self.is_arm && addr % 2 == 1;
        if self.is_syscall_addr(py, addr)? {
            return self
                .snip(py, addr, Some(size), thumb, SNIP_CFG)
                .map(Snip::Spec);
        }
        Ok(Snip::Spec((
            NodeKind::Block,
            addr,
            Self::size_u32(size)?,
            thumb,
        )))
    }

    /// `model.get_any_node(addr)` converted with `_to_snippet`, or the bare address
    fn snippet_at(&mut self, py: Python<'_>, addr: u64) -> PyResult<Snip> {
        match self.any_node(py, addr, None)? {
            Some(id) => self.snippet_of_node(py, id),
            None => Ok(Snip::Addr(addr)),
        }
    }

    fn call_snippet(
        &self,
        py: Python<'_>,
        addr: u64,
        size: Option<i64>,
        thumb: bool,
        mode: u8,
    ) -> PyResult<Option<NodeSpec>> {
        self.snippet
            .call1(py, (addr, size, thumb, mode))?
            .extract::<Option<NodeSpec>>(py)
    }

    /// `call_snippet` in a mode that raises instead of returning None.
    fn snip(
        &self,
        py: Python<'_>,
        addr: u64,
        size: Option<i64>,
        thumb: bool,
        mode: u8,
    ) -> PyResult<NodeSpec> {
        self.call_snippet(py, addr, size, thumb, mode)?
            .ok_or_else(|| PyRuntimeError::new_err("snippet() returned None"))
    }

    /// The spec of a node argument; a bare address becomes `project.factory.snippet(addr)`.
    fn resolve(&self, py: Python<'_>, s: Snip) -> PyResult<NodeSpec> {
        match s {
            Snip::Spec(spec) => Ok(spec),
            Snip::Addr(a) => self.snip(py, a, None, false, SNIP_FM),
        }
    }

    // --- the new function manager ---------------------------------------------------------------

    fn has_func(&self, py: Python<'_>, addr: u64) -> bool {
        self.store.borrow(py).funcs.contains_key(&addr)
    }

    /// Creates the function as `Function(function_manager, addr)` would.
    fn create_func(&mut self, py: Python<'_>, addr: u64) -> PyResult<()> {
        let special = self.hooks.contains_key(&addr) || self.is_syscall_addr(py, addr)?;
        let (is_syscall, is_simprocedure, returning, name) = if special {
            let (a, b, c, d): (bool, bool, Option<bool>, String) =
                self.new_function.call1(py, (addr,))?.extract(py)?;
            (a, b, c, Some(d))
        } else {
            (false, false, None, None)
        };
        let mut st = self.store.bind(py).shared_mut()?;
        st.create_record(py, addr)?;
        let rec = st.rec_mut(addr)?;
        rec.is_syscall = is_syscall;
        rec.is_simprocedure = is_simprocedure;
        rec.returning = returning;
        drop(st);
        if let Some(name) = name {
            self.names.insert(addr, name);
        }
        self.order.push(addr);
        Ok(())
    }

    /// `function_map[addr]`: get or create
    fn ensure_func(&mut self, py: Python<'_>, addr: u64) -> PyResult<()> {
        if !self.has_func(py, addr) {
            self.create_func(py, addr)?;
        }
        Ok(())
    }

    /// `FunctionManager.function(addr, create=True, syscall=syscall)`
    fn function_create(&mut self, py: Python<'_>, addr: u64, syscall: bool) -> PyResult<()> {
        if self.has_func(py, addr) {
            return Ok(());
        }
        self.create_func(py, addr)?;
        if syscall {
            self.store.bind(py).shared_mut()?.rec_mut(addr)?.is_syscall = true;
        }
        Ok(())
    }

    fn returning(&self, py: Python<'_>, addr: u64) -> PyResult<Option<bool>> {
        Ok(self.store.borrow(py).rec(addr)?.returning)
    }

    fn set_returning_true(&self, py: Python<'_>, addr: u64) -> PyResult<()> {
        self.store.bind(py).shared_mut()?.rec_mut(addr)?.returning = Some(true);
        Ok(())
    }

    fn is_local(&self, py: Python<'_>, func: u64, addr: u64) -> PyResult<bool> {
        let st = self.store.borrow(py);
        Ok(st.rec(func)?.graph.borrow(py).is_local(addr))
    }

    /// `FunctionManager.add_node`
    fn add_node(
        &mut self,
        py: Python<'_>,
        func: u64,
        node: Snip,
        syscall: Option<bool>,
    ) -> PyResult<()> {
        let spec = self.resolve(py, node)?;
        self.ensure_func(py, func)?;
        let mut st = self.store.bind(py).shared_mut()?;
        if let Some(s) = syscall {
            st.rec_mut(func)?.is_syscall = s;
        }
        st.ops(py, func)?.register(true, spec);
        Ok(())
    }

    /// `FunctionManager.add_return_from`
    fn add_return_from(&mut self, py: Python<'_>, func: u64, node: Snip) -> PyResult<()> {
        let spec = self.resolve(py, node)?;
        let mut st = self.store.bind(py).shared_mut()?;
        st.ops(py, func)?.add_return_site(spec);
        Ok(())
    }

    /// `FunctionManager.add_call_to`
    #[expect(clippy::too_many_arguments)]
    fn add_call_to(
        &mut self,
        py: Python<'_>,
        func: u64,
        from: NodeSpec,
        to_addr: u64,
        retn: Option<NodeSpec>,
        syscall: bool,
        stmt_idx: Option<i64>,
        ins_addr: Option<u64>,
        return_to_outside: bool,
    ) -> PyResult<()> {
        self.function_create(py, to_addr, syscall)?;
        self.ensure_func(py, func)?;
        let mut st = self.store.bind(py).shared_mut()?;
        {
            let mut ops = st.ops(py, func)?;
            ops.g
                .add_call_site(from.1, Some(to_addr), retn.map(|n| n.1));
            ops.call_to(
                from,
                (NodeKind::Func, to_addr, 0, false),
                retn,
                stmt_idx,
                ins_addr,
                return_to_outside,
                syscall,
            );
            if return_to_outside {
                ops.add_retout_site(from);
            }
        }
        st.callgraph.add_edge(func, to_addr, CG_CALL);
        Ok(())
    }

    /// `FunctionManager.add_fakeret_to`
    #[expect(clippy::too_many_arguments)]
    fn add_fakeret_to(
        &mut self,
        py: Python<'_>,
        func: u64,
        from: Snip,
        to: Snip,
        confirmed: Option<bool>,
        to_outside: bool,
        to_function_addr: Option<u64>,
    ) -> PyResult<()> {
        let from = self.resolve(py, from)?;
        let to = self.resolve(py, to)?;
        let mut st = self.store.bind(py).shared_mut()?;
        st.ops(py, func)?
            .fakeret_to(from, to, confirmed, to_outside);
        if to_outside && let Some(t) = to_function_addr {
            st.callgraph.add_edge(func, t, CG_FAKERET);
        }
        Ok(())
    }

    /// `FunctionManager.add_transition_to`
    #[expect(clippy::too_many_arguments)]
    fn add_transition_to(
        &mut self,
        py: Python<'_>,
        func: u64,
        from: Snip,
        to: Snip,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
        is_exception: bool,
    ) -> PyResult<()> {
        let from = self.resolve(py, from)?;
        let to = self.resolve(py, to)?;
        let mut st = self.store.bind(py).shared_mut()?;
        st.ops(py, func)?
            .transit_to(from, Some(to), false, ins_addr, stmt_idx, is_exception);
        Ok(())
    }

    /// `FunctionManager.add_outside_transition_to`
    #[expect(clippy::too_many_arguments)]
    fn add_outside_transition_to(
        &mut self,
        py: Python<'_>,
        func: u64,
        from: Snip,
        to: Snip,
        to_function_addr: Option<u64>,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
        is_exception: bool,
    ) -> PyResult<()> {
        let from = self.resolve(py, from)?;
        let to = match to {
            Snip::Spec(s) => Some(s),
            Snip::Addr(a) => self.call_snippet(py, a, None, false, SNIP_FM_MAY_FAIL)?,
        };
        let mut st = self.store.bind(py).shared_mut()?;
        {
            let mut ops = st.ops(py, func)?;
            let Some(to) = to else {
                ops.add_jumpout_site(from);
                return Ok(());
            };
            ops.transit_to(from, Some(to), true, ins_addr, stmt_idx, is_exception);
        }
        if let Some(t) = to_function_addr {
            st.callgraph.add_edge(
                func,
                t,
                if is_exception {
                    CG_EXCEPTION
                } else {
                    CG_TRANSITION
                },
            );
        }
        Ok(())
    }

    /// Copies `is_plt`, `info` and a True `returning` of a known function; returns whether it was returning.
    fn copy_known_meta(&mut self, py: Python<'_>, addr: u64) -> PyResult<bool> {
        let (is_plt, info, returning) = {
            let known = self.known.borrow(py);
            let Some(k) = known.funcs.get(&addr) else {
                return Ok(false);
            };
            // _clear_function_x87_info: the rebuilt function gets its flag from its nodes, and stored scan
            // results do not describe it any more
            let info_keys = &mut self.info_keys;
            let info: InfoCopy = k
                .info
                .iter()
                .filter(|(key, _)| *key != X87_INFO_KEY && *key != "x87_ret_ftops")
                .map(|(key, v)| {
                    let v = match v {
                        InfoValue::Other(o) => InfoValue::Other(o.clone_ref(py)),
                        other => other.clone(),
                    };
                    let key = match info_keys.get(key) {
                        Some(shared) => shared.clone(),
                        None => {
                            let shared: Arc<str> = Arc::from(key);
                            info_keys.insert(shared.clone());
                            shared
                        }
                    };
                    (key, v)
                })
                .collect();
            (k.is_plt, info, k.returning == Some(true))
        };
        self.store.bind(py).shared_mut()?.rec_mut(addr)?.is_plt = is_plt;
        self.is_plt.insert(addr, is_plt);
        self.info_events.push((addr, info));
        if returning {
            self.set_returning_true(py, addr)?;
        }
        Ok(returning)
    }

    fn known_contains(&self, py: Python<'_>, addr: u64) -> bool {
        self.known.borrow(py).funcs.contains_key(&addr)
    }

    /// `CFGBase._addr_to_funcaddr`
    fn addr_to_funcaddr_impl(&mut self, py: Python<'_>, addr: u64) -> PyResult<u64> {
        if let Some(f) = self.b2f.get(addr) {
            return Ok(f);
        }
        let is_syscall = self.is_syscall_addr(py, addr)?;
        let node = match self.any_node(py, addr, Some(is_syscall))? {
            Some(id) => self.snippet_of_node(py, id)?,
            None => Snip::Addr(addr),
        };
        self.add_node(py, addr, node, Some(is_syscall))?;
        let returning = self.copy_known_meta(py, addr)?;
        self.b2f.insert(addr, addr);
        if !returning {
            self.updated_nonreturning.push(addr);
        }
        Ok(addr)
    }

    fn name_of(&self, addr: u64) -> Option<&str> {
        self.names.get(&addr).map(String::as_str)
    }

    // --- the traversal ------------------------------------------------------------------------

    /// `CFGBase._graph_bfs_custom` from one start node.
    fn bfs(&mut self, py: Python<'_>, start: u64, has_return: &FxHashSet<u64>) -> PyResult<()> {
        let mut queue: VecDeque<u64> = VecDeque::from([start]);
        let mut queued: FxHashSet<u64> = FxHashSet::from_iter([start]);
        while let Some(id) = queue.pop_front() {
            queued.remove(&id);
            if !self.traversed.insert(id) {
                continue;
            }
            let (addr, size, ..) = self.brief(py, id)?;
            let key = (addr, size);
            if has_return.contains(&addr) {
                self.handle(py, key, None, Some(Jk::Ret), &[])?;
            }
            let edges = self.out_edges(py, id)?;
            if edges.is_empty() {
                self.handle(py, key, None, None, &[])?;
                continue;
            }
            for e in &edges {
                self.handle(py, key, Some(e), Some(e.jk), &edges)?;
                if !matches!(e.jk, Jk::Call | Jk::Ret | Jk::Sys)
                    && !queued.contains(&e.dst)
                    && !self.traversed.contains(e.dst)
                {
                    queue.push_back(e.dst);
                    queued.insert(e.dst);
                }
            }
        }
        Ok(())
    }

    /// `CFGBase._graph_traversal_handler`; `jk` is None for a lone node.
    fn handle(
        &mut self,
        py: Python<'_>,
        src_key: Key,
        edge: Option<&OutEdge>,
        jk: Option<Jk>,
        all_edges: &[OutEdge],
    ) -> PyResult<()> {
        let src_addr = src_key.0;
        let src_func = self.addr_to_funcaddr_impl(py, src_addr)?;

        if !self.is_local(py, src_func, src_addr)? {
            let node = self.snippet_at(py, src_addr)?;
            self.add_node(py, src_func, node, None)?;
        }

        let Some(jk) = jk else {
            return Ok(());
        };
        if jk == Jk::Missing {
            return Err(PyKeyError::new_err("jumpkind"));
        }
        if jk == Jk::Ret {
            let node = self.snippet_at(py, src_addr)?;
            self.add_return_from(py, src_func, node)?;
        }
        let Some(edge) = edge else {
            return Ok(());
        };
        let dst_addr = edge.dst_addr;
        let ins_addr = edge.ins_addr;
        let stmt_idx = edge.stmt_idx;

        match jk {
            Jk::Call | Jk::Sys => {
                let is_syscall = jk == Jk::Sys;
                let dst_func = self.addr_to_funcaddr_impl(py, dst_addr)?;
                let dst_returning = self.returning(py, dst_func)?;
                let src_snippet = if !self.has_node_addr(py, src_addr)? {
                    self.snip(py, src_addr, None, false, SNIP_CFG)?
                } else {
                    let s = self.snippet_of_key(py, src_key)?;
                    self.resolve(py, s)?
                };
                let fakeret_dst = if all_edges.is_empty()
                    || (dst_returning == Some(false)
                        && self.name_of(dst_func) != Some("UnresolvableCallTarget"))
                {
                    None
                } else {
                    all_edges
                        .iter()
                        .find(|e| e.jk == Jk::FakeRet)
                        .map(|e| e.dst)
                };
                let mut return_to_outside = false;
                let mut returning_snippet: Option<NodeSpec> = None;
                if dst_returning == Some(true) && fakeret_dst.is_some() {
                    let returning_target = (src_addr as i128 + src_key.1 as i128) as u64;
                    if !self.b2f.contains(returning_target) {
                        if !self.known_contains(py, returning_target) {
                            self.b2f.insert(returning_target, src_func);
                        } else {
                            self.addr_to_funcaddr_impl(py, returning_target)?;
                        }
                    }
                    return_to_outside = self.b2f.get(returning_target) != Some(src_func);
                    returning_snippet = match self.any_node(py, returning_target, None)? {
                        None => {
                            self.call_snippet(py, returning_target, None, false, SNIP_CFG_MAY_FAIL)?
                        }
                        Some(id) => {
                            let s = self.snippet_of_node(py, id)?;
                            Some(self.resolve(py, s)?)
                        }
                    };
                }
                self.add_call_to(
                    py,
                    src_func,
                    src_snippet,
                    dst_addr,
                    returning_snippet,
                    is_syscall,
                    stmt_idx,
                    ins_addr,
                    return_to_outside,
                )?;
                if let Some(r) = returning_snippet {
                    self.add_fakeret_to(
                        py,
                        src_func,
                        Snip::Spec(src_snippet),
                        Snip::Spec(r),
                        Some(true),
                        return_to_outside,
                        None,
                    )?;
                }
            }
            Jk::Boring | Jk::Exception => {
                let is_exception = jk == Jk::Exception;
                let src_node = if !self.has_node_addr(py, src_addr)? {
                    Snip::Addr(src_addr)
                } else {
                    self.snippet_of_key(py, src_key)?
                };
                let dst_key = self
                    .graph
                    .bind(py)
                    .get()
                    .with_store(|s| s.node_key(edge.dst))?;
                let dst_node = if !self.has_node_addr(py, dst_addr)? {
                    Snip::Addr(dst_addr)
                } else {
                    self.snippet_of_key(py, dst_key)?
                };
                if self.skip_unmapped_addrs && !self.same_section(py, src_addr, dst_addr)? {
                    self.addr_to_funcaddr_impl(py, dst_addr)?;
                }
                if self.b2f.get(dst_addr) == Some(dst_addr) {
                    // a tail call: detect_tail_calls is handled in Python
                    self.addr_to_funcaddr_impl(py, dst_addr)?;
                    self.add_outside_transition_to(
                        py,
                        src_func,
                        src_node,
                        dst_node,
                        Some(dst_addr),
                        None,
                        None,
                        false,
                    )?;
                    self.tail_calls.push(dst_addr);
                }
                let is_known = self.known_contains(py, dst_addr);
                let b2f_dst = self.b2f.get(dst_addr);
                if (is_known && dst_addr != src_func) || b2f_dst.is_some_and(|f| f != src_func) {
                    let dst_function_addr = b2f_dst.unwrap_or(dst_addr);
                    self.add_outside_transition_to(
                        py,
                        src_func,
                        src_node,
                        dst_node,
                        Some(dst_function_addr),
                        ins_addr,
                        stmt_idx,
                        is_exception,
                    )?;
                    self.addr_to_funcaddr_impl(py, dst_addr)?;
                } else {
                    if b2f_dst.is_none() {
                        self.b2f.insert(dst_addr, src_func);
                    }
                    self.add_transition_to(
                        py,
                        src_func,
                        src_node,
                        dst_node,
                        ins_addr,
                        stmt_idx,
                        is_exception,
                    )?;
                }
            }
            Jk::FakeRet => {
                let src_node = self.snippet_at(py, src_addr)?;
                let dst_node = self.snippet_at(py, dst_addr)?;
                let target_func = match self.b2f.get(dst_addr) {
                    Some(f) => f,
                    None => {
                        if !self.known_contains(py, dst_addr) {
                            self.b2f.insert(dst_addr, src_func);
                            src_func
                        } else {
                            self.addr_to_funcaddr_impl(py, dst_addr)?
                        }
                    }
                };
                let mut called: Option<u64> = None;
                for e in all_edges {
                    if e.jk == Jk::Call && self.b2f.contains(e.dst_addr) {
                        self.function_create(py, e.dst_addr, false)?;
                        called = Some(e.dst_addr);
                        break;
                    }
                }
                let called_returning = match called {
                    Some(c) => self.returning(py, c)?,
                    None => None,
                };
                if called.is_some() && called_returning == Some(false) {
                    return Ok(());
                }
                let to_outside = target_func != src_func;
                let confirmed = called.is_none() || called_returning == Some(true);
                self.add_fakeret_to(
                    py,
                    src_func,
                    src_node,
                    dst_node,
                    Some(confirmed),
                    to_outside,
                    called,
                )?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[pymethods]
impl FunctionsBuilder {
    #[new]
    #[pyo3(signature = (graph, known, hooks, syscall_from, is_syscall_addr, new_function, snippet, snapshot,
                        same_section, is_arm, skip_unmapped_addrs))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        graph: Py<CfgGraph>,
        known: Py<RecoveryFunctions>,
        hooks: FxHashMap<u64, u32>,
        syscall_from: Option<u64>,
        is_syscall_addr: Py<PyAny>,
        new_function: Py<PyAny>,
        snippet: Py<PyAny>,
        snapshot: Option<Py<LoaderSnapshot>>,
        same_section: Py<PyAny>,
        is_arm: bool,
        skip_unmapped_addrs: bool,
    ) -> PyResult<Self> {
        Ok(FunctionsBuilder {
            graph,
            known,
            store: Py::new(py, RecoveryFunctions::new())?,
            order: Vec::new(),
            taken: 0,
            is_plt: FxHashMap::default(),
            info_events: Vec::new(),
            info_keys: FxHashSet::default(),
            info_last: FxHashMap::default(),
            names: FxHashMap::default(),
            b2f: BlockFuncs::default(),
            traversed: NodeSet::default(),
            updated_nonreturning: Vec::new(),
            hooks,
            syscall_from,
            syscall_cache: FxHashMap::default(),
            is_syscall_addr,
            new_function,
            snippet,
            snapshot,
            same_section,
            is_arm,
            skip_unmapped_addrs,
            jk_cache: Vec::new(),
            tail_calls: Vec::new(),
            pending: Vec::new(),
            irrational_starts: None,
        })
    }

    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        visit.call(&self.graph)?;
        visit.call(&self.known)?;
        visit.call(&self.store)?;
        visit.call(&self.is_syscall_addr)?;
        visit.call(&self.new_function)?;
        visit.call(&self.snippet)?;
        visit.call(&self.same_section)?;
        if let Some(s) = &self.snapshot {
            visit.call(s)?;
        }
        for (_, info) in &self.info_events {
            for (_, v) in info {
                if let InfoValue::Other(o) = v {
                    visit.call(o)?;
                }
            }
        }
        Ok(())
    }

    // --- blockaddr_to_funcaddr as a mapping, for the Python helpers -------------------------------

    fn __contains__(&self, addr: u64) -> bool {
        self.b2f.contains(addr)
    }

    fn __getitem__(&self, addr: u64) -> PyResult<u64> {
        self.b2f.get(addr).ok_or_else(|| PyKeyError::new_err(addr))
    }

    fn __setitem__(&mut self, addr: u64, func: u64) {
        self.b2f.insert(addr, func);
    }

    fn __delitem__(&mut self, addr: u64) -> PyResult<()> {
        if self.b2f.remove(addr) {
            Ok(())
        } else {
            Err(PyKeyError::new_err(addr))
        }
    }

    fn __len__(&self) -> usize {
        self.b2f.len
    }

    #[pyo3(signature = (addr, default=None))]
    fn get(&self, addr: u64, default: Option<u64>) -> Option<u64> {
        self.b2f.get(addr).or(default)
    }

    // --- make_functions steps ----------------------------------------------------------------------

    /// `CFGBase._addr_to_funcaddr(addr, blockaddr_to_funcaddr, known_functions)`
    fn addr_to_funcaddr(&mut self, py: Python<'_>, addr: u64) -> PyResult<u64> {
        self.addr_to_funcaddr_impl(py, addr)
    }

    /// The loop over `predetermined_function_addrs` in `make_functions`, for one address.
    fn add_predetermined(&mut self, py: Python<'_>, addr: u64) -> PyResult<()> {
        self.function_create(py, addr, false)?;
        if self.known_contains(py, addr) {
            self.copy_known_meta(py, addr)?;
        }
        self.b2f.insert(addr, addr);
        if self.returning(py, addr)? != Some(true) {
            self.updated_nonreturning.push(addr);
        }
        Ok(())
    }

    /// The loop over `predetermined_function_addrs` in `make_functions`.
    fn add_predetermined_all(&mut self, py: Python<'_>, addrs: Vec<u64>) -> PyResult<()> {
        let mut gil = GilYield::new(py)?;
        for addr in addrs {
            gil.poll(py);
            self.add_predetermined(py, addr)?;
        }
        Ok(())
    }

    /// `(addr, size, SimProcedure name)` of the call destination nodes, in node order.
    fn call_destination_keys(&self, py: Python<'_>) -> PyResult<Vec<NodeIdentity>> {
        let graph = self.graph.bind(py).get();
        py.detach(|| {
            graph.with_store(|s| {
                let ids = s.call_destinations()?;
                let mut out = Vec::with_capacity(ids.len());
                for id in ids {
                    let (addr, size) = s.node_key(id)?;
                    out.push((addr, size, s.node_simprocedure_name(id)?));
                }
                Ok(out)
            })
        })
    }

    /// The thunk loop of `make_functions` over the function nodes with the given keys. A function node is a thunk
    /// as `CFGBase._is_likely_function_thunk` decides. The jump target of each thunk is mapped to its known
    /// function when it is not mapped yet. Returns `(addr, size, SimProcedure name)` of the targets that were mapped.
    fn map_thunk_targets(&mut self, py: Python<'_>, keys: Vec<Key>) -> PyResult<Vec<NodeIdentity>> {
        let mut out = Vec::new();
        // (dst, dst address, whether the edge is a FakeRet edge, or None without a jumpkind)
        let mut edges: Vec<(u64, u64, Option<bool>)> = Vec::new();
        let mut gil = GilYield::new(py)?;
        for key in keys {
            gil.poll(py);
            let id = self
                .find_node(py, key)?
                .ok_or_else(|| PyKeyError::new_err(format!("no CFG node {key:?}")))?;
            let (addr, size, _, instruction_count, _) = self.brief(py, id)?;
            if instruction_count != 1 {
                continue;
            }
            edges.clear();
            self.graph.bind(py).get().with_store(|s| {
                for (dst, rec) in s.out_edges_rec(id)? {
                    let fakeret = rec
                        .jumpkind_code()
                        .map(|code| s.jumpkind_str(code) == Some("Ijk_FakeRet"));
                    edges.push((dst, s.node_key(dst)?.0, fakeret));
                }
                Ok(())
            })?;
            if edges.iter().any(|e| e.2.is_none()) {
                return Err(PyKeyError::new_err("jumpkind"));
            }
            let mut targets = edges.iter().filter(|e| e.2 == Some(false));
            let (Some(&(dst, dst_addr, _)), None) = (targets.next(), targets.next()) else {
                continue;
            };
            if size < 0 {
                return Err(PyTypeError::new_err("the size of the node is unknown"));
            }
            // a jump to the next instruction is not a thunk
            if addr as i128 + size as i128 == dst_addr as i128 {
                continue;
            }
            if !self.b2f.contains(dst_addr) && self.known_contains(py, dst_addr) {
                self.addr_to_funcaddr_impl(py, dst_addr)?;
                out.push(self.graph.bind(py).get().with_store(|s| {
                    let (addr, size) = s.node_key(dst)?;
                    Ok((addr, size, s.node_simprocedure_name(dst)?))
                })?);
            }
        }
        Ok(out)
    }

    /// Collects the function addresses that `CFGBase._process_irrational_function_starts` walks in pairs.
    fn begin_irrational_starts(
        &mut self,
        py: Python<'_>,
        predetermined: &Bound<'_, PySet>,
    ) -> PyResult<()> {
        let known: Vec<u64> = self.known.borrow(py).funcs.keys().copied().collect();
        let mut addrs = Vec::with_capacity(known.len());
        for addr in known {
            if !self.hooks.contains_key(&addr) && !self.is_syscall_addr(py, addr)? {
                addrs.push(addr);
            }
        }
        let mut addr_set = FxHashSet::default();
        for addr in predetermined.iter() {
            if let Ok(addr) = addr.extract::<u64>() {
                addr_set.insert(addr);
            }
        }
        self.irrational_starts = Some(IrrationalStarts {
            addrs,
            predetermined: addr_set,
        });
        Ok(())
    }

    /// The next pair of adjacent function addresses, at or after index `pos`, that passes the checks of
    /// `CFGBase._process_irrational_function_starts` before the first function is looked at as a `Function`:
    /// `(index, first address, second address)`. The second function is not predetermined, its node has
    /// predecessors over edges that are not FakeRet edges, all these edges are Ijk_Boring, and the first function
    /// has blocks and exactly one jumpout site. The checks read the current CFG. None, which also frees the
    /// addresses, when no pair is left.
    fn next_irrational_start(
        &mut self,
        py: Python<'_>,
        pos: usize,
    ) -> PyResult<Option<(usize, u64, u64)>> {
        let Some(starts) = &self.irrational_starts else {
            return Err(PyRuntimeError::new_err(
                "begin_irrational_starts() was not called",
            ));
        };
        let known = self.known.borrow(py);
        let found = self.graph.bind(py).get().with_store(|s| {
            for i in pos..starts.addrs.len().saturating_sub(1) {
                let (addr_0, addr_1) = (starts.addrs[i], starts.addrs[i + 1]);
                if starts.predetermined.contains(&addr_1) {
                    continue;
                }
                let Some(node_1) = s.first_node_at_addr(addr_1)? else {
                    continue;
                };
                let mut has_predecessor = false;
                let mut all_boring = true;
                for (_, rec) in s.in_edges_rec(node_1)? {
                    match rec.jumpkind_code().and_then(|code| s.jumpkind_str(code)) {
                        Some("Ijk_FakeRet") => {}
                        Some("Ijk_Boring") => has_predecessor = true,
                        _ => {
                            all_boring = false;
                            break;
                        }
                    }
                }
                if !has_predecessor || !all_boring {
                    continue;
                }
                let Some(func_0) = known.funcs.get(&addr_0) else {
                    continue;
                };
                let graph_0 = func_0.graph.borrow(py);
                if graph_0.local_count() == 0 || graph_0.sites(SiteKind::Jumpout).len() != 1 {
                    continue;
                }
                return Ok(Some((i, addr_0, addr_1)));
            }
            Ok(None)
        })?;
        drop(known);
        if found.is_none() {
            self.irrational_starts = None;
        }
        Ok(found)
    }

    /// `_graph_bfs_custom` from each start key in the order of their addresses. `has_return` is
    /// `model._block_addrs_with_return`; `progress(i)` is called before each start when given.
    #[pyo3(signature = (starts, has_return, progress=None))]
    fn traverse(
        &mut self,
        py: Python<'_>,
        mut starts: Vec<Key>,
        has_return: &Bound<'_, PySet>,
        progress: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        py.detach(|| starts.sort_by_key(|k| k.0));
        let mut ret: FxHashSet<u64> = FxHashSet::default();
        for a in has_return.iter() {
            if let Ok(a) = a.extract::<u64>() {
                ret.insert(a);
            }
        }
        let mut gil = GilYield::new(py)?;
        for (i, key) in starts.into_iter().enumerate() {
            gil.poll(py);
            if let Some(p) = &progress {
                p.call1(py, (i,))?;
            }
            let id = self
                .find_node(py, key)?
                .ok_or_else(|| PyKeyError::new_err(format!("no CFG node {key:?}")))?;
            self.bfs(py, id, &ret)?;
            if let Some(func) = self.b2f.get(key.0)
                && let Some(rec) = self.store.bind(py).shared()?.funcs.get(&func)
            {
                rec.graph.bind(py).shared_mut()?.shrink();
            }
        }
        Ok(())
    }

    /// The secondary start nodes of `make_functions`, sorted by address: the first node of every known function
    /// whose address is not mapped yet, and every untraversed node that has a function address. Returns
    /// `(keys, ambiguous)`; `ambiguous` is True when two of them share an address, so that their order depends on
    /// Python's set order and the caller must compute it.
    fn secondary_starts(&self, py: Python<'_>) -> PyResult<(Vec<Key>, bool)> {
        let known_addrs: Vec<u64> = self.known.borrow(py).funcs.keys().copied().collect();
        let traversed = &self.traversed;
        let b2f = &self.b2f;
        let graph = self.graph.bind(py).get();
        let mut seen: FxHashSet<u64> = FxHashSet::default();
        let mut ids: Vec<(u64, i64, u64)> = Vec::new();
        let mut gil = GilYield::new(py)?;
        for chunk in known_addrs.chunks(NODE_CHUNK) {
            graph.with_store(|s| {
                for &a in chunk {
                    if let Some(id) = s.first_node_at_addr(a)? {
                        let (addr, size) = s.node_key(id)?;
                        if !b2f.contains(addr) && seen.insert(id) {
                            ids.push((addr, size, id));
                        }
                    }
                }
                Ok(())
            })?;
            gil.poll(py);
        }
        for chunk in graph.with_store(|s| Ok(s.nodes()))?.chunks(NODE_CHUNK) {
            graph.with_store(|s| {
                for &id in chunk {
                    if traversed.contains(id) || s.node_func(id)?.is_none() {
                        continue;
                    }
                    if seen.insert(id) {
                        let (addr, size) = s.node_key(id)?;
                        ids.push((addr, size, id));
                    }
                }
                Ok(())
            })?;
            gil.poll(py);
        }
        ids.sort_by_key(|&(a, s, _)| (a, s));
        let ambiguous = ids.windows(2).any(|w| w[0].0 == w[1].0);
        Ok((ids.into_iter().map(|(a, s, _)| (a, s)).collect(), ambiguous))
    }

    /// `(addr, size, SimProcedure name)` of the CFG nodes, in node order, whose address is a known function or in
    /// `removed`.
    fn function_node_keys(
        &self,
        py: Python<'_>,
        removed: FxHashSet<u64>,
    ) -> PyResult<Vec<(u64, i64, Option<String>)>> {
        let graph = self.graph.bind(py).get();
        let keys = py.detach(|| graph.with_store(|s| s.node_keys()))?;
        let mut out = Vec::new();
        let mut gil = GilYield::new(py)?;
        for chunk in keys.chunks(NODE_CHUNK) {
            let known = self.known.borrow(py);
            graph.with_store(|s| {
                for &(addr, size) in chunk {
                    if known.funcs.contains_key(&addr) || removed.contains(&addr) {
                        let name = match s.find_node(addr, size)? {
                            Some(id) => s.node_simprocedure_name(id)?,
                            None => None,
                        };
                        out.push((addr, size, name));
                    }
                }
                Ok(())
            })?;
            drop(known);
            gil.poll(py);
        }
        Ok(out)
    }

    /// Addresses of the new functions that have no startpoint, in creation order.
    fn empty_functions(&self, py: Python<'_>) -> PyResult<Vec<u64>> {
        let mut out = Vec::new();
        let mut gil = GilYield::new(py)?;
        for &addr in &self.order {
            gil.poll(py);
            let st = self.store.borrow(py);
            if st.rec(addr)?.graph.borrow(py).get_startpoint().is_none() {
                out.push(addr);
            }
        }
        Ok(out)
    }

    /// Keys of the traversed nodes.
    fn traversed_keys(&self, py: Python<'_>) -> PyResult<Vec<Key>> {
        let ids: Vec<u64> = self.traversed.iter().collect();
        self.graph
            .bind(py)
            .get()
            .with_store(|s| ids.iter().map(|&id| s.node_key(id)).collect())
    }

    fn updated_nonreturning(&self) -> Vec<u64> {
        self.updated_nonreturning.clone()
    }

    fn tail_calls(&self) -> Vec<u64> {
        self.tail_calls.clone()
    }

    /// Up to `count` of the `info` copies, in the order they were made and beginning with copy `start`:
    /// `[(addr, info dict)]`.
    fn function_infos<'py>(
        &self,
        py: Python<'py>,
        start: usize,
        count: usize,
    ) -> PyResult<Vec<(u64, Bound<'py, PyDict>)>> {
        let end = self.info_events.len().min(start.saturating_add(count));
        let events = self.info_events.get(start..end).unwrap_or(&[]);
        let mut infos = Vec::with_capacity(events.len());
        for (addr, info) in events {
            infos.push((*addr, Self::info_dict(py, info)?));
        }
        Ok(infos)
    }

    /// Moves the next `count` new functions out of the builder, in creation order:
    /// `[(addr, graph, is_syscall, is_simprocedure, is_plt or None, returning, last info copy or None)]`. The list
    /// is empty when all are taken. The first call frees the block-to-function map and the traversed nodes, so the
    /// builder cannot traverse or map blocks after it.
    fn take_functions<'py>(
        &mut self,
        py: Python<'py>,
        count: usize,
    ) -> PyResult<Vec<TakenFunction<'py>>> {
        if self.taken == 0 {
            self.b2f = BlockFuncs::default();
            self.traversed = NodeSet::default();
            self.jk_cache = Vec::new();
            for (i, (addr, _)) in self.info_events.iter().enumerate() {
                self.info_last.insert(*addr, i as u32);
            }
        }
        let mut st = self.store.bind(py).shared_mut()?;
        let end = self.order.len().min(self.taken + count);
        let mut funcs = Vec::with_capacity(end - self.taken);
        for &addr in &self.order[self.taken..end] {
            let r = st.funcs.remove(&addr).ok_or_else(|| {
                PyValueError::new_err(format!("function {addr:#x} is not in the builder"))
            })?;
            funcs.push((
                addr,
                r.graph,
                r.is_syscall,
                r.is_simprocedure,
                self.is_plt.get(&addr).copied(),
                r.returning,
                match self.info_last.get(&addr) {
                    Some(&i) => Some(Self::info_dict(py, &self.info_events[i as usize].1)?),
                    None => None,
                },
            ));
        }
        self.taken = end;
        Ok(funcs)
    }

    /// Like `take_functions`, but the plain functions are returned as the fields of their records, which Python
    /// serializes: the functions that are not hooked, not syscalls, and whose `info` only has bool, int and str values.
    /// None when all are taken.
    ///
    /// The first call indexes the key functions of all `info` copies in `index`. `labels` is `dict(kb.labels)`,
    /// `x87_funcs` the dict of `update_node_functions`, `prenormalize` whether a function without blocks sharing an
    /// end address is stored as normalized, and `binary_name_of` and `is_plt_of` are
    /// `FunctionManager.get_binary_name_cached` and `FunctionManager.is_plt_stub_addr`.
    ///
    /// `register_records` must be called before the next call.
    #[expect(clippy::too_many_arguments)]
    fn take_records<'py>(
        &mut self,
        py: Python<'py>,
        count: usize,
        index: &Bound<'py, FunctionIndex>,
        labels: &Bound<'py, PyDict>,
        x87_funcs: &Bound<'py, PyDict>,
        prenormalize: bool,
        binary_name_of: &Bound<'py, PyAny>,
        is_plt_of: &Bound<'py, PyAny>,
    ) -> PyResult<Option<TakenRecords<'py>>> {
        if !self.pending.is_empty() {
            return Err(PyRuntimeError::new_err("register_records() was not called"));
        }
        if self.taken == 0 {
            // frees the traversal tables and finds the last info copy of each function
            self.take_functions(py, 0)?;
            // a later copy replaces the info, and the key functions of every copy are indexed
            let mut index = index.shared_mut()?;
            for (addr, info) in &self.info_events {
                for (key, value) in info {
                    if let Some(func_type) = key.strip_prefix("is_")
                        && matches!(value, InfoValue::Bool(true))
                    {
                        index.add_key_func(func_type, *addr);
                    }
                }
            }
        }
        if self.taken == self.order.len() {
            return Ok(None);
        }
        let end = self.order.len().min(self.taken + count);
        let mut plain_funcs = Vec::with_capacity(end - self.taken);
        let mut others = Vec::new();
        let mut gil = GilYield::new(py)?;
        for i in self.taken..end {
            gil.poll(py);
            let addr = self.order[i];
            let r = self
                .store
                .bind(py)
                .shared_mut()?
                .funcs
                .remove(&addr)
                .ok_or_else(|| {
                    PyValueError::new_err(format!("function {addr:#x} is not in the builder"))
                })?;
            let is_syscall_addr = self.is_syscall_addr(py, addr)?;
            let info = self
                .info_last
                .get(&addr)
                .map(|&i| &self.info_events[i as usize].1);
            let x87 = match x87_funcs.get_item(addr)? {
                Some(v) => Some(v.extract::<bool>()?),
                None => None,
            };
            // None for a label that is not a str: Python decides the name of the function
            let label = match labels.get_item(addr)? {
                None => Some(None),
                Some(v) if v.is_none() => Some(None),
                Some(v) => match v.cast_exact::<PyString>() {
                    Ok(s) => s.to_str().ok().map(|s| Some(s.to_owned())),
                    Err(_) => None,
                },
            };
            let plain = !r.is_syscall
                && !r.is_simprocedure
                && label.is_some()
                && !self.hooks.contains_key(&addr)
                && !is_syscall_addr
                && !info.is_some_and(|info| {
                    info.iter()
                        .any(|(k, v)| **k == *X87_INFO_KEY || matches!(v, InfoValue::Other(_)))
                });
            let Some(label) = label.filter(|_| plain) else {
                others.push((
                    addr,
                    r.graph,
                    r.is_syscall,
                    r.is_simprocedure,
                    self.is_plt.get(&addr).copied(),
                    r.returning,
                    match info {
                        Some(info) => Some(Self::info_dict(py, info)?),
                        None => None,
                    },
                ));
                self.pending.push(PendingFunction { addr, record: None });
                continue;
            };
            let is_plt = match self.is_plt.get(&addr) {
                Some(&v) => v,
                None => {
                    let cached = index.shared()?.plt_cached(addr);
                    match cached {
                        Some(v) => v,
                        None => is_plt_of.call1((addr,))?.extract()?,
                    }
                }
            };
            let binary_name = {
                let cached = match index.shared()?.binary_name_cached(addr) {
                    (true, name) => Some(name.map(str::to_owned)),
                    (false, _) => None,
                };
                match cached {
                    Some(name) => name,
                    None => binary_name_of.call1((addr,))?.extract::<Option<String>>()?,
                }
            };
            let is_default_name = label.is_none();
            let name = label.unwrap_or_else(|| format!("sub_{addr:x}"));
            let graph = r.graph.bind(py).shared()?;
            let normalized =
                prenormalize && graph.get_startpoint().is_some() && !graph.has_same_end_blocks();
            let mut info_dict = match info {
                Some(info) => Some(Self::info_dict(py, info)?),
                None => None,
            };
            if let Some(x87) = x87 {
                info_dict
                    .get_or_insert_with(|| PyDict::new(py))
                    .set_item(X87_INFO_KEY, x87)?;
            }
            plain_funcs.push((
                addr,
                name.clone(),
                is_default_name,
                is_plt,
                r.returning,
                binary_name,
                normalized,
                info_dict,
                graph.to_bytes(py)?,
            ));
            self.pending.push(PendingFunction {
                addr,
                record: Some(RecordMeta {
                    name,
                    is_plt,
                    returning: r.returning,
                    block_count: graph.local_count(),
                    size: graph.local_size(),
                    cyclomatic_complexity: graph.cyclomatic_complexity(),
                }),
            });
        }
        self.taken = end;
        Ok(Some((plain_funcs, others)))
    }

    /// Registers the functions of the last `take_records` call in `index`, in creation order, as
    /// `FunctionManager._function_added` does. The addresses of the records are also added to the index.
    /// `others` are the `Function` objects of the functions that were not returned as records, in the order
    /// `take_records` returned them.
    fn register_records(
        &mut self,
        py: Python<'_>,
        index: &Bound<'_, FunctionIndex>,
        others: Vec<PyRef<'_, FunctionCore>>,
    ) -> PyResult<()> {
        let index_ref = index;
        let mut index = index_ref.shared_mut()?;
        let mut others = others.into_iter();
        let mut gil = GilYield::new(py)?;
        for p in self.pending.drain(..) {
            if gil.due() {
                drop(index);
                gil.release(py);
                index = index_ref.shared_mut()?;
            }
            let Some(meta) = p.record else {
                let func = others.next().filter(|f| f.addr == p.addr).ok_or_else(|| {
                    PyValueError::new_err(format!("function {:#x} is expected", p.addr))
                })?;
                let block_count = match func.checked_graph(py)? {
                    Some(g) => g.bind(py).shared()?.local_count(),
                    None => 0,
                };
                let flags = if func.is_syscall {
                    INDEX_FLAG_SYSCALL
                } else {
                    0
                } | if func.is_simprocedure {
                    INDEX_FLAG_SIMPROCEDURE
                } else {
                    0
                } | if func.is_alignment {
                    INDEX_FLAG_ALIGNMENT
                } else {
                    0
                } | if func.is_plt { INDEX_FLAG_PLT } else { 0 };
                index.function_added(
                    p.addr,
                    func.returning,
                    block_count,
                    func.from_signature.clone(),
                    &func.name,
                    flags,
                );
                continue;
            };
            index.function_added(
                p.addr,
                meta.returning,
                meta.block_count,
                None,
                &meta.name,
                if meta.is_plt { INDEX_FLAG_PLT } else { 0 },
            );
            index.set_size_info(p.addr, meta.size, meta.cyclomatic_complexity);
            index.add(p.addr);
        }
        Ok(())
    }

    /// Gives up the callgraph of the new functions.
    fn take_callgraph(&self, py: Python<'_>) -> CallGraph {
        let mut callgraph = std::mem::take(&mut self.store.borrow_mut(py).callgraph);
        callgraph.shrink();
        callgraph
    }

    /// The end of `make_functions`: `node.function_address = blockaddr_to_funcaddr[node.addr]` for every CFG node.
    /// With `tracks_x87`, also returns `(function address, uses_x87_stack)` of every function that has a node. A
    /// function uses the x87 register stack when a node of it does or does not know.
    #[pyo3(signature = (tracks_x87=false))]
    fn update_node_functions(
        &self,
        py: Python<'_>,
        tracks_x87: bool,
    ) -> PyResult<Vec<(u64, bool)>> {
        let b2f = &self.b2f;
        let mut x87: IndexMap<u64, bool> = IndexMap::new();
        let graph = self.graph.bind(py).get();
        let ids = graph.with_store(|s| Ok(s.nodes()))?;
        let mut gil = GilYield::new(py)?;
        for chunk in ids.chunks(NODE_CHUNK) {
            graph.with_store(|s| {
                for &id in chunk {
                    let (addr, _) = s.node_key(id)?;
                    let Some(f) = b2f.get(addr) else {
                        continue;
                    };
                    if s.node_func(id)? != Some(f) {
                        s.set_node_func(id, Some(f))?;
                        s.set_node_name(id, None)?;
                    }
                    if tracks_x87 {
                        *x87.entry(f).or_default() |=
                            uses_x87_stack_of(s.node_flags(id)?) != Some(false);
                    }
                }
                Ok(())
            })?;
            gil.poll(py);
        }
        Ok(x87.into_iter().collect())
    }

    fn __repr__(&self) -> String {
        format!(
            "<FunctionsBuilder: {} functions, {} mapped blocks, {} traversed nodes>",
            self.order.len(),
            self.b2f.len,
            self.traversed.len
        )
    }
}

pub fn import(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<FunctionsBuilder>()?;
    Ok(())
}
