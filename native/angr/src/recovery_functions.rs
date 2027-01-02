//! Scan-time function store for CFGFast.
//!
//! Exposed as `angr.rustylib.recovery_functions.RecoveryFunctions`. It holds the per-function records of the
//! functions that CFGFast's scan creates (flags, returning status, info keys, the shared `FunctionGraph`), the
//! non-returning sets, and the callgraph. Everything `make_functions` later reads from the scan-time
//! `kb.functions` is here; the Python `RecoveryFunction` objects are views over these records.
//!
//! Every mutating call replicates one of the `Function` mutators (`register`, `transit_to`, `call_to`, ...) on
//! the graph and records a log entry so the Python view can update its networkx mirrors incrementally.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use pyo3::exceptions::{PyKeyError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyInt, PyString};
use rustc_hash::FxHashMap;

use crate::background_drop::{BACKGROUND_DROP_MIN_LEN, drop_in_background};
use crate::function_core::{ChangeCursor, ChangeLog, FunctionIndex, NetChanges};
use crate::function_graph::{
    EdgeKind, EndpointKind, FunctionGraph, NodeKind, PRESENT_CONFIRMED, PRESENT_INS_ADDR,
    PRESENT_OUTSIDE, PRESENT_STMT_IDX, PRESENT_TYPE, SiteKind,
};
use crate::gil_yield::GilYield;
use crate::ordered_map::OrderedMap;
use crate::shared_borrow::SharedBorrow;

/// Log entry ops; the view replays them onto its networkx mirrors.
pub const LOG_REGISTER: u8 = 0;
pub const LOG_GRAPH_NODE: u8 = 1;
pub const LOG_ADD_EDGE: u8 = 2;
pub const LOG_SET_CONFIRMED: u8 = 3;
pub const LOG_REMOVE_EDGE: u8 = 4;

/// Bits of the second operand of a LOG_REGISTER entry.
pub const REG_NEW_LOCAL: u32 = 1;
pub const REG_IN_GRAPH: u32 = 2;

/// Callgraph edge types, in the order `FunctionManager` names them.
pub const CG_CALL: u8 = 0;
pub const CG_FAKERET: u8 = 1;
pub const CG_TRANSITION: u8 = 2;
pub const CG_EXCEPTION: u8 = 3;
/// An edge without a type.
pub const CG_NONE: u8 = 4;

/// `(kind, addr, size, thumb)`: the identity of a CodeNode without the object.
pub type NodeSpec = (NodeKind, u64, u32, bool);

/// The `Function.info` key that tells whether a function uses the x87 register stack.
pub const X87_INFO_KEY: &str = "uses_x87_stack";

/// A JSON-able `Function.info` value; the typed variants are what the scan reads from Rust.
#[derive(Clone)]
pub enum InfoValue {
    Bool(bool),
    Int(i64),
    Str(String),
    Other(Py<PyAny>),
}

impl<'py> FromPyObject<'_, 'py> for InfoValue {
    type Error = Infallible;

    fn extract(obj: Borrowed<'_, 'py, PyAny>) -> Result<Self, Self::Error> {
        if let Ok(b) = obj.cast::<PyBool>() {
            return Ok(InfoValue::Bool(b.is_true()));
        }
        if let Ok(i) = obj.cast::<PyInt>()
            && let Ok(v) = i.extract::<i64>()
        {
            return Ok(InfoValue::Int(v));
        }
        if let Ok(s) = obj.cast::<PyString>()
            && let Ok(v) = s.to_str()
        {
            return Ok(InfoValue::Str(v.to_owned()));
        }
        Ok(InfoValue::Other(obj.to_owned().unbind()))
    }
}

impl<'py> IntoPyObject<'py> for &InfoValue {
    type Target = PyAny;
    type Output = Bound<'py, PyAny>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        Ok(match self {
            InfoValue::Bool(b) => PyBool::new(py, *b).to_owned().into_any(),
            InfoValue::Int(i) => i.into_pyobject(py)?.into_any(),
            InfoValue::Str(s) => PyString::new(py, s).into_any(),
            InfoValue::Other(o) => o.bind(py).clone(),
        })
    }
}

/// `Function.info` of a scan-time function: a few keys in insertion order. Most functions only have the x87 key,
/// so the keys are scanned and that key is not allocated.
#[derive(Default)]
pub struct InfoMap(Vec<(Cow<'static, str>, InfoValue)>);

impl InfoMap {
    fn with_capacity(n: usize) -> Self {
        InfoMap(Vec::with_capacity(n))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&InfoValue> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Sets a key. An existing key keeps its position.
    pub fn insert(&mut self, key: &str, value: InfoValue) {
        if let Some(entry) = self.0.iter_mut().find(|(k, _)| k == key) {
            entry.1 = value;
            return;
        }
        let key = if key == X87_INFO_KEY {
            Cow::Borrowed(X87_INFO_KEY)
        } else {
            Cow::Owned(key.to_owned())
        };
        self.0.push((key, value));
    }

    pub fn shift_remove(&mut self, key: &str) -> Option<InfoValue> {
        let pos = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.remove(pos).1)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &InfoValue)> {
        self.0.iter().map(|(k, v)| (k.as_ref(), v))
    }
}

pub struct FuncRecord {
    pub name: String,
    pub is_default_name: bool,
    pub previous_names: Vec<String>,
    /// Shared by the functions of a binary.
    pub binary_name: Option<Arc<str>>,
    pub is_syscall: bool,
    pub is_simprocedure: bool,
    pub is_plt: bool,
    pub is_alignment: bool,
    pub returning: Option<bool>,
    pub info: InfoMap,
    pub graph: Py<FunctionGraph>,
    /// Bumped on every graph mutation made through the store.
    pub generation: u64,
    /// Mutations since the view last drained them; only kept while `log_enabled`.
    pub log: Vec<(u8, u32, u32)>,
    pub log_enabled: bool,
}

impl FuncRecord {
    fn new(graph: Py<FunctionGraph>) -> Self {
        FuncRecord {
            name: String::new(),
            is_default_name: false,
            previous_names: Vec::new(),
            binary_name: None,
            is_syscall: false,
            is_simprocedure: false,
            is_plt: false,
            is_alignment: false,
            returning: None,
            info: InfoMap::default(),
            graph,
            generation: 0,
            log: Vec::new(),
            log_enabled: false,
        }
    }

    fn add_x87_node(&mut self, uses_x87_stack: Option<bool>) {
        let info = &mut self.info;
        if uses_x87_stack != Some(false) {
            if !matches!(info.get(X87_INFO_KEY), Some(InfoValue::Bool(true))) {
                info.insert(X87_INFO_KEY, InfoValue::Bool(true));
            }
        } else if !info.contains_key(X87_INFO_KEY) {
            info.insert(X87_INFO_KEY, InfoValue::Bool(false));
        }
    }

    fn log(&mut self, op: u8, a: u32, b: u32) {
        self.generation += 1;
        if self.log_enabled {
            self.log.push((op, a, b));
        }
    }
}

/// The function records by address. The addresses are also kept in order.
#[derive(Default)]
pub struct FuncMap {
    recs: FxHashMap<u64, Box<FuncRecord>>,
    order: BTreeSet<u64>,
}

impl FuncMap {
    pub fn get(&self, addr: &u64) -> Option<&FuncRecord> {
        self.recs.get(addr).map(|r| &**r)
    }

    pub fn get_mut(&mut self, addr: &u64) -> Option<&mut FuncRecord> {
        self.recs.get_mut(addr).map(|r| &mut **r)
    }

    pub fn contains_key(&self, addr: &u64) -> bool {
        self.recs.contains_key(addr)
    }

    pub fn insert(&mut self, addr: u64, rec: FuncRecord) {
        self.recs.insert(addr, Box::new(rec));
        self.order.insert(addr);
    }

    pub fn remove(&mut self, addr: &u64) -> Option<FuncRecord> {
        let rec = self.recs.remove(addr)?;
        self.order.remove(addr);
        Some(*rec)
    }

    pub fn len(&self) -> usize {
        self.recs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.recs.is_empty()
    }

    /// The addresses in ascending order.
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &u64> {
        self.order.iter()
    }

    /// The addresses of a range in ascending order.
    pub fn range_keys(
        &self,
        range: impl std::ops::RangeBounds<u64>,
    ) -> impl DoubleEndedIterator<Item = u64> {
        self.order.range(range).copied()
    }

    /// The records in ascending order of their addresses.
    pub fn iter(&self) -> impl Iterator<Item = (&u64, &FuncRecord)> {
        self.order.iter().map(|a| (a, &*self.recs[a]))
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut FuncRecord> {
        self.recs.values_mut().map(|r| &mut **r)
    }
}

impl std::ops::Index<&u64> for FuncMap {
    type Output = FuncRecord;

    fn index(&self, addr: &u64) -> &FuncRecord {
        &self.recs[addr]
    }
}

/// The name of a callgraph edge type; None for `CG_NONE`.
fn cg_type_name(ty: u8) -> Option<&'static str> {
    match ty {
        CG_CALL => Some("call"),
        CG_FAKERET => Some("fakeret"),
        CG_TRANSITION => Some("transition"),
        CG_EXCEPTION => Some("exception"),
        _ => None,
    }
}

fn cg_type_id(name: &str) -> Option<u8> {
    match name {
        "call" => Some(CG_CALL),
        "fakeret" => Some(CG_FAKERET),
        "transition" => Some(CG_TRANSITION),
        "exception" => Some(CG_EXCEPTION),
        _ => None,
    }
}

/// A node of a networkx graph as a callgraph node: an int (not a bool) that fits 64 bits.
fn cg_node(n: &Bound<'_, PyAny>) -> Option<u64> {
    if n.is_exact_instance_of::<PyInt>() {
        n.extract().ok()
    } else {
        None
    }
}

/// The number of neighbors from which a callgraph node keeps its neighbors in a hash-indexed map. A node with
/// fewer neighbors scans a vector. This is a tuning value.
const CG_HUB_MIN_LEN: usize = 32;

/// The types of the edges of one node pair, in insertion order.
#[derive(Clone)]
enum EdgeTypes {
    Inline {
        len: u8,
        types: [u8; 14],
    },
    #[expect(clippy::box_collection, reason = "the box keeps EdgeTypes at 16 bytes")]
    Heap(Box<Vec<u8>>),
}

impl Default for EdgeTypes {
    fn default() -> Self {
        EdgeTypes::Inline {
            len: 0,
            types: [0; 14],
        }
    }
}

impl EdgeTypes {
    fn as_slice(&self) -> &[u8] {
        match self {
            EdgeTypes::Inline { len, types } => &types[..*len as usize],
            EdgeTypes::Heap(types) => types,
        }
    }

    fn push(&mut self, ty: u8) {
        match self {
            EdgeTypes::Inline { len, types } => {
                if (*len as usize) < types.len() {
                    types[*len as usize] = ty;
                    *len += 1;
                } else {
                    let mut heap = types.to_vec();
                    heap.push(ty);
                    *self = EdgeTypes::Heap(Box::new(heap));
                }
            }
            EdgeTypes::Heap(types) => types.push(ty),
        }
    }

    fn pop(&mut self) {
        match self {
            EdgeTypes::Inline { len, .. } => *len = len.saturating_sub(1),
            EdgeTypes::Heap(types) => {
                types.pop();
            }
        }
    }
}

/// The neighbors of a callgraph node on one side, in insertion order, each with a value.
#[derive(Clone)]
enum Adjacency<V> {
    Small(Vec<(u64, V)>),
    Hub(Box<OrderedMap<u64, V>>),
}

impl<V> Default for Adjacency<V> {
    fn default() -> Self {
        Adjacency::Small(Vec::new())
    }
}

impl<V: Default> Adjacency<V> {
    fn len(&self) -> usize {
        match self {
            Adjacency::Small(items) => items.len(),
            Adjacency::Hub(map) => map.len(),
        }
    }

    fn get(&self, n: u64) -> Option<&V> {
        match self {
            Adjacency::Small(items) => items.iter().find(|(k, _)| *k == n).map(|(_, v)| v),
            Adjacency::Hub(map) => map.get(&n),
        }
    }

    fn get_mut(&mut self, n: u64) -> Option<&mut V> {
        match self {
            Adjacency::Small(items) => items.iter_mut().find(|(k, _)| *k == n).map(|(_, v)| v),
            Adjacency::Hub(map) => map.get_mut(&n),
        }
    }

    fn contains(&self, n: u64) -> bool {
        self.get(n).is_some()
    }

    /// The value of `n`. A missing neighbor is added at the end with the default value first.
    fn get_or_insert_default(&mut self, n: u64) -> &mut V {
        if let Adjacency::Small(items) = self
            && items.len() >= CG_HUB_MIN_LEN
        {
            let mut map = OrderedMap::new();
            for (k, v) in std::mem::take(items) {
                map.insert(k, v);
            }
            *self = Adjacency::Hub(Box::new(map));
        }
        match self {
            Adjacency::Small(items) => {
                let i = match items.iter().position(|(k, _)| *k == n) {
                    Some(i) => i,
                    None => {
                        if items.len() == items.capacity() && items.len() < 4 {
                            items.reserve_exact(1);
                        }
                        items.push((n, V::default()));
                        items.len() - 1
                    }
                };
                &mut items[i].1
            }
            Adjacency::Hub(map) => map.get_or_insert_default(n),
        }
    }

    /// Removes `n` and keeps the order of the remaining neighbors.
    fn shift_remove(&mut self, n: u64) -> Option<V> {
        match self {
            Adjacency::Small(items) => {
                let i = items.iter().position(|(k, _)| *k == n)?;
                Some(items.remove(i).1)
            }
            Adjacency::Hub(map) => map.shift_remove(&n),
        }
    }

    fn for_each(&self, mut f: impl FnMut(u64, &V)) {
        match self {
            Adjacency::Small(items) => {
                for (k, v) in items {
                    f(*k, v);
                }
            }
            Adjacency::Hub(map) => {
                for (k, v) in map.iter() {
                    f(*k, v);
                }
            }
        }
    }

    fn keys(&self) -> Vec<u64> {
        let mut keys = Vec::with_capacity(self.len());
        self.for_each(|k, _| keys.push(k));
        keys
    }

    fn shrink(&mut self) {
        match self {
            Adjacency::Small(items) => items.shrink_to_fit(),
            Adjacency::Hub(map) => map.shrink_to_fit(),
        }
    }
}

#[derive(Clone, Default)]
struct CallGraphNode {
    succ: Adjacency<EdgeTypes>,
    pred: Adjacency<()>,
}

/// A networkx MultiDiGraph of function addresses whose edges have at most a `type`; insertion orders are kept.
/// The key of an edge is its position among the edges of the same node pair.
#[pyclass(module = "angr.rustylib.recovery_functions")]
#[derive(Clone, Default)]
pub struct CallGraph {
    nodes: OrderedMap<u64, CallGraphNode>,
}

impl CallGraph {
    fn edges_of(&self, u: u64, out: &mut Vec<(u64, u64, u8)>) {
        if let Some(node) = self.nodes.get(&u) {
            node.succ.for_each(|v, types| {
                for &t in types.as_slice() {
                    out.push((u, v, t));
                }
            });
        }
    }

    fn edges_to(&self, v: u64, out: &mut Vec<(u64, u64, u8)>) {
        if let Some(node) = self.nodes.get(&v) {
            node.pred.for_each(|u, _| {
                for &t in self.types_of(u, v) {
                    out.push((u, v, t));
                }
            });
        }
    }

    fn types_of(&self, u: u64, v: u64) -> &[u8] {
        self.nodes
            .get(&u)
            .and_then(|node| node.succ.get(v))
            .map_or(&[], EdgeTypes::as_slice)
    }

    /// Give back the unused capacity of the tables.
    pub fn shrink(&mut self) {
        self.nodes.shrink_to_fit();
        for node in self.nodes.values_mut() {
            node.succ.shrink();
            node.pred.shrink();
        }
    }

    /// The graph that a MultiDiGraph holds, or None if this class cannot hold it.
    fn read_networkx(g: &Bound<'_, PyAny>) -> PyResult<Option<CallGraph>> {
        let (Ok(node_d), Ok(succ_d), Ok(pred_d)) = (
            g.getattr("_node")?.cast_into::<PyDict>(),
            g.getattr("_succ")?.cast_into::<PyDict>(),
            g.getattr("_pred")?.cast_into::<PyDict>(),
        ) else {
            return Ok(None);
        };
        let mut cg = CallGraph::default();
        for (n, attrs) in node_d.iter() {
            let Some(n) = cg_node(&n) else {
                return Ok(None);
            };
            if attrs.len()? != 0 {
                return Ok(None);
            }
            cg.add_node(n);
        }
        for (u, nbrs) in succ_d.iter() {
            let (Some(u), Ok(nbrs)) = (cg_node(&u), nbrs.cast::<PyDict>()) else {
                return Ok(None);
            };
            if !cg.contains(u) {
                return Ok(None);
            }
            for (v, keyed) in nbrs.iter() {
                let (Some(v), Ok(keyed)) = (cg_node(&v), keyed.cast::<PyDict>()) else {
                    return Ok(None);
                };
                if !cg.contains(v) || keyed.is_empty() {
                    return Ok(None);
                }
                let mut types = EdgeTypes::default();
                for (i, (key, data)) in keyed.iter().enumerate() {
                    if cg_node(&key) != Some(i as u64) {
                        return Ok(None);
                    }
                    let Ok(data) = data.cast::<PyDict>() else {
                        return Ok(None);
                    };
                    let ty = match data.len() {
                        0 => Some(CG_NONE),
                        1 => match data.get_item("type")? {
                            Some(name) => match name.cast::<PyString>() {
                                Ok(name) => cg_type_id(name.to_str()?),
                                Err(_) => None,
                            },
                            None => None,
                        },
                        _ => None,
                    };
                    let Some(ty) = ty else {
                        return Ok(None);
                    };
                    types.push(ty);
                }
                *cg.nodes.get_mut(&u).unwrap().succ.get_or_insert_default(v) = types;
            }
        }
        for (v, nbrs) in pred_d.iter() {
            let (Some(v), Ok(nbrs)) = (cg_node(&v), nbrs.cast::<PyDict>()) else {
                return Ok(None);
            };
            if !cg.contains(v) {
                return Ok(None);
            }
            for u in nbrs.keys() {
                let Some(u) = cg_node(&u) else {
                    return Ok(None);
                };
                if !cg.has_edge(u, v) {
                    return Ok(None);
                }
                cg.nodes.get_mut(&v).unwrap().pred.get_or_insert_default(u);
            }
        }
        Ok(Some(cg))
    }
}

#[pymethods]
impl CallGraph {
    #[new]
    fn py_new() -> Self {
        CallGraph::default()
    }

    /// The graph that a networkx MultiDiGraph holds, with its node, adjacency and key orders. None if the graph
    /// has something that this class cannot hold: a node that is not an address, node attributes, edge
    /// attributes other than a known `type`, or keys other than 0, 1, ...
    #[staticmethod]
    fn from_networkx(g: &Bound<'_, PyAny>) -> PyResult<Option<CallGraph>> {
        Self::read_networkx(g)
    }

    pub fn copy(&self) -> CallGraph {
        self.clone()
    }

    pub fn clear(&mut self) {
        *self = CallGraph::default();
    }

    pub fn add_node(&mut self, n: u64) {
        self.nodes.get_or_insert_default(n);
    }

    pub fn contains(&self, n: u64) -> bool {
        self.nodes.contains_key(&n)
    }

    /// Adds the edge unless an edge of the same type exists (what `FunctionManager._add_*` check first).
    #[pyo3(name = "add_edge_once")]
    pub fn add_edge(&mut self, u: u64, v: u64, ty: u8) -> bool {
        self.add_node(u);
        self.add_node(v);
        let types = self
            .nodes
            .get_mut(&u)
            .unwrap()
            .succ
            .get_or_insert_default(v);
        if types.as_slice().contains(&ty) {
            return false;
        }
        types.push(ty);
        self.nodes
            .get_mut(&v)
            .unwrap()
            .pred
            .get_or_insert_default(u);
        true
    }

    /// networkx `add_edge`: adds another edge between the two nodes. Returns its key.
    #[pyo3(name = "add_edge")]
    pub fn push_edge(&mut self, u: u64, v: u64, ty: u8) -> PyResult<usize> {
        if ty > CG_NONE {
            return Err(PyValueError::new_err(format!(
                "unknown callgraph edge type {ty}"
            )));
        }
        self.add_node(u);
        self.add_node(v);
        let types = self
            .nodes
            .get_mut(&u)
            .unwrap()
            .succ
            .get_or_insert_default(v);
        types.push(ty);
        let key = types.as_slice().len() - 1;
        self.nodes
            .get_mut(&v)
            .unwrap()
            .pred
            .get_or_insert_default(u);
        Ok(key)
    }

    /// networkx `remove_edge(u, v)`: removes the edge that was added last between the two nodes.
    pub fn remove_edge(&mut self, u: u64, v: u64) -> bool {
        let Some(succ) = self.nodes.get_mut(&u).map(|node| &mut node.succ) else {
            return false;
        };
        let Some(types) = succ.get_mut(v) else {
            return false;
        };
        types.pop();
        if types.as_slice().is_empty() {
            succ.shift_remove(v);
            self.nodes.get_mut(&v).unwrap().pred.shift_remove(u);
        }
        true
    }

    pub fn remove_node(&mut self, n: u64) -> bool {
        let Some(node) = self.nodes.shift_remove(&n) else {
            return false;
        };
        node.succ.for_each(|v, _| {
            if let Some(other) = self.nodes.get_mut(&v) {
                other.pred.shift_remove(n);
            }
        });
        node.pred.for_each(|u, _| {
            if let Some(other) = self.nodes.get_mut(&u) {
                other.succ.shift_remove(n);
            }
        });
        true
    }

    pub fn nodes(&self) -> Vec<u64> {
        self.nodes.keys().copied().collect()
    }

    pub fn number_of_nodes(&self) -> usize {
        self.nodes.len()
    }

    pub fn number_of_edges(&self) -> usize {
        let mut count = 0;
        for node in self.nodes.values() {
            node.succ
                .for_each(|_, types| count += types.as_slice().len());
        }
        count
    }

    pub fn predecessors(&self, n: u64) -> PyResult<Vec<u64>> {
        Ok(self.nodes.get(&n).ok_or_else(|| missing(n))?.pred.keys())
    }

    pub fn successors(&self, n: u64) -> PyResult<Vec<u64>> {
        Ok(self.nodes.get(&n).ok_or_else(|| missing(n))?.succ.keys())
    }

    /// The successors of every node, in node order.
    pub fn successor_lists(&self) -> Vec<(u64, Vec<u64>)> {
        self.nodes
            .iter()
            .map(|(u, node)| (*u, node.succ.keys()))
            .collect()
    }

    pub fn in_degree(&self, n: u64) -> PyResult<usize> {
        let node = self.nodes.get(&n).ok_or_else(|| missing(n))?;
        let mut degree = 0;
        node.pred
            .for_each(|u, _| degree += self.types_of(u, n).len());
        Ok(degree)
    }

    pub fn out_degree(&self, n: u64) -> PyResult<usize> {
        let node = self.nodes.get(&n).ok_or_else(|| missing(n))?;
        let mut degree = 0;
        node.succ
            .for_each(|_, types| degree += types.as_slice().len());
        Ok(degree)
    }

    pub fn has_edge(&self, u: u64, v: u64) -> bool {
        self.nodes.get(&u).is_some_and(|node| node.succ.contains(v))
    }

    /// `(u, v, type)` of every out-edge of `n`, or of every edge when `n` is None.
    #[pyo3(signature = (n=None))]
    pub fn out_edges(&self, n: Option<u64>) -> PyResult<Vec<(u64, u64, u8)>> {
        let mut out = Vec::new();
        match n {
            Some(u) => {
                if !self.contains(u) {
                    return Err(missing(u));
                }
                self.edges_of(u, &mut out);
            }
            None => {
                for &u in self.nodes.keys() {
                    self.edges_of(u, &mut out);
                }
            }
        }
        Ok(out)
    }

    /// `(u, v, type)` of every in-edge of `n`, or of every edge when `n` is None.
    #[pyo3(signature = (n=None))]
    pub fn in_edges(&self, n: Option<u64>) -> PyResult<Vec<(u64, u64, u8)>> {
        let mut out = Vec::new();
        match n {
            Some(v) => {
                if !self.contains(v) {
                    return Err(missing(v));
                }
                self.edges_to(v, &mut out);
            }
            None => {
                for &v in self.nodes.keys() {
                    self.edges_to(v, &mut out);
                }
            }
        }
        Ok(out)
    }

    /// The edge types of (u, v) in insertion order.
    pub fn edge_types(&self, u: u64, v: u64) -> Vec<u8> {
        self.types_of(u, v).to_vec()
    }

    /// Fills an empty networkx MultiDiGraph with this graph, with the same node, adjacency and key orders.
    pub fn fill_networkx(&self, py: Python<'_>, graph: &Bound<'_, PyAny>) -> PyResult<()> {
        let node_d = graph.getattr("_node")?.cast_into::<PyDict>()?;
        let succ_d = graph.getattr("_succ")?.cast_into::<PyDict>()?;
        let pred_d = graph.getattr("_pred")?.cast_into::<PyDict>()?;
        if !node_d.is_empty() {
            return Err(PyValueError::new_err("the graph is not empty"));
        }
        let mut succ_of: FxHashMap<u64, Bound<'_, PyDict>> = FxHashMap::default();
        let mut pred_of: FxHashMap<u64, Bound<'_, PyDict>> = FxHashMap::default();
        for n in self.nodes.keys() {
            node_d.set_item(n, PyDict::new(py))?;
            let s = PyDict::new(py);
            let p = PyDict::new(py);
            succ_d.set_item(n, &s)?;
            pred_d.set_item(n, &p)?;
            succ_of.insert(*n, s);
            pred_of.insert(*n, p);
        }
        let mut keydicts: FxHashMap<(u64, u64), Bound<'_, PyDict>> = FxHashMap::default();
        for (u, node) in self.nodes.iter() {
            for v in node.succ.keys() {
                let keydict = PyDict::new(py);
                for (i, &t) in self.types_of(*u, v).iter().enumerate() {
                    let data = PyDict::new(py);
                    if let Some(name) = cg_type_name(t) {
                        data.set_item("type", name)?;
                    }
                    keydict.set_item(i, data)?;
                }
                succ_of[u].set_item(v, &keydict)?;
                keydicts.insert((*u, v), keydict);
            }
        }
        for (v, node) in self.nodes.iter() {
            for u in node.pred.keys() {
                pred_of[v].set_item(u, &keydicts[&(u, *v)])?;
            }
        }
        Ok(())
    }
}

#[pyclass(module = "angr.rustylib.recovery_functions")]
pub struct RecoveryFunctions {
    pub funcs: FuncMap,
    pub nonreturning: BTreeSet<u64>,
    pub unknown_returning: BTreeSet<u64>,
    pub callgraph: CallGraph,
    /// `factory(addr, syscall)` creates a missing function (and its record) on the Python side.
    pub factory: Option<Py<PyAny>>,
    /// The data for creating missing plain functions without the factory.
    pub plain: Option<PlainFactory>,
    /// Opt-in log of function additions and removals.
    pub changes: ChangeLog,
    /// The binary name that was set last.
    last_binary_name: Option<Arc<str>>,
    /// How often creating a missing function ran Python code.
    python_calls: AtomicU64,
}

impl Drop for RecoveryFunctions {
    fn drop(&mut self) {
        if self.funcs.len() >= BACKGROUND_DROP_MIN_LEN {
            drop_in_background((
                std::mem::take(&mut self.funcs),
                std::mem::take(&mut self.callgraph),
                std::mem::take(&mut self.nonreturning),
                std::mem::take(&mut self.unknown_returning),
            ));
        }
    }
}

/// The data for creating plain functions.
///
/// A plain function is neither hooked nor a syscall, and the index has cached the binary name and the PLT stubs of its
/// object. We use the label of a plain function as its name.
pub struct PlainFactory {
    labels: Py<PyAny>,
    hooks: Py<PyAny>,
    is_syscall_addr: Py<PyAny>,
    index: Py<FunctionIndex>,
}

fn missing(addr: u64) -> PyErr {
    PyKeyError::new_err(addr)
}

fn delta_of(spec: NodeSpec) -> i32 {
    if spec.0 == NodeKind::Block && spec.3 {
        -1
    } else {
        0
    }
}

/// Graph mutators replicating the `Function` methods; each logs onto the record.
pub(crate) struct FuncOps<'a> {
    pub(crate) rec: &'a mut FuncRecord,
    pub(crate) g: PyRefMut<'a, FunctionGraph>,
}

impl FuncOps<'_> {
    /// `Function.register`
    pub(crate) fn register(&mut self, is_local: bool, spec: NodeSpec) -> u32 {
        let (kind, addr, size, thumb) = spec;
        let (idx, _created, new_local, changed) =
            self.g
                .register_node(is_local, kind, addr, size, thumb, delta_of(spec));
        if !changed {
            return idx;
        }
        let mut bits = 0;
        if new_local {
            bits |= REG_NEW_LOCAL;
        }
        if self.g.contains_node(idx) {
            bits |= REG_IN_GRAPH;
        }
        self.rec.log(LOG_REGISTER, idx, bits);
        idx
    }

    /// `Function._graph_node`
    pub(crate) fn graph_node(&mut self, spec: NodeSpec) -> u32 {
        let (kind, addr, size, thumb) = spec;
        let (idx, created) = self.g.add_node(kind, addr, size, thumb, delta_of(spec));
        self.rec.log(LOG_GRAPH_NODE, idx, created as u32);
        idx
    }

    /// `Function._add_edge`
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn add_edge(
        &mut self,
        src: u32,
        dst: u32,
        kind: EdgeKind,
        present: u8,
        outside: bool,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
        confirmed: bool,
    ) {
        self.g
            .add_edge(
                src, dst, kind, present, outside, ins_addr, stmt_idx, confirmed,
            )
            .expect("node ids come from this graph");
        self.rec.log(LOG_ADD_EDGE, src, dst);
    }

    pub(crate) fn set_edge_confirmed(&mut self, src: u32, dst: u32, confirmed: bool) {
        self.g
            .set_edge_confirmed(src, dst, confirmed)
            .expect("edge exists");
        self.rec.log(LOG_SET_CONFIRMED, src, dst);
    }

    /// `Function.transit_to`
    pub(crate) fn transit_to(
        &mut self,
        from: NodeSpec,
        to: Option<NodeSpec>,
        outside: bool,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
        is_exception: bool,
    ) {
        let src = self.register(true, from);
        let dst = to.map(|t| self.register(!outside, t));
        if outside {
            let _ = self.g.add_site(src, SiteKind::Jumpout);
        }
        let kind = if is_exception {
            EdgeKind::Exception
        } else {
            EdgeKind::Transition
        };
        if let Some(dst) = dst {
            self.add_edge(
                src,
                dst,
                kind,
                PRESENT_TYPE | PRESENT_OUTSIDE | PRESENT_INS_ADDR | PRESENT_STMT_IDX,
                outside,
                ins_addr,
                stmt_idx,
                false,
            );
        }
        if outside {
            let ep = if is_exception {
                EndpointKind::Exception
            } else {
                EndpointKind::Transition
            };
            let _ = self.g.add_endpoint(src, ep);
        }
    }

    /// `Function.call_to`
    #[expect(clippy::too_many_arguments)]
    pub(crate) fn call_to(
        &mut self,
        from: NodeSpec,
        to_func: NodeSpec,
        ret: Option<NodeSpec>,
        stmt_idx: Option<i64>,
        ins_addr: Option<u64>,
        return_to_outside: bool,
        syscall: bool,
    ) {
        let src = self.register(true, from);
        let dst = self.graph_node(to_func);
        let kind = if syscall {
            EdgeKind::Syscall
        } else {
            EdgeKind::Call
        };
        self.add_edge(
            src,
            dst,
            kind,
            PRESENT_TYPE | PRESENT_STMT_IDX | PRESENT_INS_ADDR,
            false,
            ins_addr,
            stmt_idx,
            false,
        );
        if let Some(ret) = ret
            && !syscall
        {
            self.register(!return_to_outside, ret);
            self.fakeret_to(from, ret, None, return_to_outside);
        }
    }

    /// `Function.fakeret_to`
    pub(crate) fn fakeret_to(
        &mut self,
        from: NodeSpec,
        to: NodeSpec,
        confirmed: Option<bool>,
        to_outside: bool,
    ) {
        let src = self.register(true, from);
        let dst = if confirmed == Some(true) {
            self.register(!to_outside, to)
        } else {
            self.graph_node(to)
        };
        match confirmed {
            None => self.add_edge(
                src,
                dst,
                EdgeKind::FakeReturn,
                PRESENT_TYPE | PRESENT_OUTSIDE,
                to_outside,
                None,
                None,
                false,
            ),
            Some(c) => self.add_edge(
                src,
                dst,
                EdgeKind::FakeReturn,
                PRESENT_TYPE | PRESENT_OUTSIDE | PRESENT_CONFIRMED,
                to_outside,
                None,
                None,
                c,
            ),
        }
    }

    /// `Function.remove_edge`; returns False when the edge does not exist.
    pub(crate) fn remove_edge(&mut self, from: NodeSpec, to: NodeSpec) -> bool {
        let (Some(s), Some(d)) = (
            self.g.find_node(from.0, from.1, from.2, from.3),
            self.g.find_node(to.0, to.1, to.2, to.3),
        ) else {
            return false;
        };
        if !self.g.remove_edge(s, d) {
            return false;
        }
        self.rec.log(LOG_REMOVE_EDGE, s, d);
        true
    }

    /// `Function.return_from_call` with confirm_fakeret=True
    pub(crate) fn return_from_call(&mut self, from_func: NodeSpec, to: NodeSpec, to_outside: bool) {
        let src = self.graph_node(from_func);
        let dst = self.graph_node(to);
        self.add_edge(
            src,
            dst,
            EdgeKind::Return,
            PRESENT_TYPE | PRESENT_OUTSIDE,
            to_outside,
            None,
            None,
            false,
        );
        let preds = self.g.predecessors(dst).expect("node exists");
        for pred in preds {
            if self.g.edge_kind(pred, dst) == Some(EdgeKind::FakeReturn) {
                self.set_edge_confirmed(pred, dst, true);
            }
        }
    }

    /// `Function.add_return_site`
    pub(crate) fn add_return_site(&mut self, node: NodeSpec) {
        let idx = self.register(true, node);
        let _ = self.g.add_site(idx, SiteKind::Ret);
        let _ = self.g.add_endpoint(idx, EndpointKind::Return);
    }

    /// `Function.add_jumpout_site`
    pub(crate) fn add_jumpout_site(&mut self, node: NodeSpec) {
        let idx = self.register(true, node);
        let _ = self.g.add_site(idx, SiteKind::Jumpout);
        let _ = self.g.add_endpoint(idx, EndpointKind::Transition);
    }

    /// `Function.add_retout_site`
    pub(crate) fn add_retout_site(&mut self, node: NodeSpec) {
        let idx = self.register(true, node);
        let _ = self.g.add_site(idx, SiteKind::Retout);
        let _ = self.g.add_endpoint(idx, EndpointKind::Return);
    }
}

impl RecoveryFunctions {
    /// A counter that changes whenever creating a missing function ran Python code.
    pub(crate) fn python_calls(&self) -> u64 {
        self.python_calls.load(Ordering::Relaxed)
    }

    pub(crate) fn rec(&self, addr: u64) -> PyResult<&FuncRecord> {
        self.funcs.get(&addr).ok_or_else(|| missing(addr))
    }

    pub(crate) fn rec_mut(&mut self, addr: u64) -> PyResult<&mut FuncRecord> {
        self.funcs.get_mut(&addr).ok_or_else(|| missing(addr))
    }

    /// A binary name as a string that consecutive functions of the same binary share.
    fn shared_binary_name(&mut self, name: Option<String>) -> Option<Arc<str>> {
        let name = name?;
        match &self.last_binary_name {
            Some(last) if **last == *name => Some(last.clone()),
            _ => {
                let shared: Arc<str> = name.into();
                self.last_binary_name = Some(shared.clone());
                Some(shared)
            }
        }
    }

    /// `add_node` of a block that the scan created or reached, then `add_x87_node` if the scan tracks the x87
    /// stack. Returns `returning` of the function.
    pub(crate) fn add_scanned_node(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        node: NodeSpec,
        uses_x87_stack: Option<Option<bool>>,
    ) -> PyResult<Option<bool>> {
        let py = slf.py();
        let mut this = slf.shared_mut()?;
        if !this.funcs.contains_key(&function_addr) {
            drop(this);
            Self::ensure_function(slf, function_addr, false)?;
            this = slf.shared_mut()?;
        }
        let rec = this.rec_mut(function_addr)?;
        let g = rec.graph.bind(py).try_borrow_mut()?;
        FuncOps { rec: &mut *rec, g }.register(true, node);
        if let Some(uses_x87_stack) = uses_x87_stack {
            rec.add_x87_node(uses_x87_stack);
        }
        Ok(rec.returning)
    }

    pub(crate) fn ops<'a>(&'a mut self, py: Python<'a>, addr: u64) -> PyResult<FuncOps<'a>> {
        let rec = self.funcs.get_mut(&addr).ok_or_else(|| missing(addr))?;
        let g = rec.graph.bind(py).try_borrow_mut()?;
        Ok(FuncOps { rec, g })
    }

    fn update_returning_sets(&mut self, addr: u64, v: Option<bool>) {
        match v {
            Some(false) => {
                self.nonreturning.insert(addr);
                self.unknown_returning.remove(&addr);
            }
            Some(true) => {
                self.nonreturning.remove(&addr);
                self.unknown_returning.remove(&addr);
            }
            None => {
                self.unknown_returning.insert(addr);
                self.nonreturning.remove(&addr);
            }
        }
    }

    /// Creates the record of a new function (returning unknown, callgraph node added).
    pub fn create_record(&mut self, py: Python<'_>, addr: u64) -> PyResult<Py<FunctionGraph>> {
        if self.funcs.contains_key(&addr) {
            return Err(PyValueError::new_err(format!(
                "function {addr:#x} already exists"
            )));
        }
        let graph = FunctionGraph::untracked(py, FunctionGraph::new(addr))?;
        self.funcs.insert(addr, FuncRecord::new(graph.clone()));
        self.changes.record(addr, true);
        self.unknown_returning.insert(addr);
        self.callgraph.add_node(addr);
        Ok(graph)
    }

    /// Creates a missing function through the factory; no borrow is held while it runs.
    pub fn ensure_function(slf: &Bound<'_, Self>, addr: u64, syscall: bool) -> PyResult<()> {
        let factory = {
            let this = slf.shared()?;
            if this.funcs.contains_key(&addr) {
                return Ok(());
            }
            this.python_calls.fetch_add(1, Ordering::Relaxed);
            match &this.factory {
                Some(f) => f.clone_ref(slf.py()),
                None => return Err(missing(addr)),
            }
        };
        if !syscall && Self::create_plain(slf, addr)? {
            return Ok(());
        }
        factory.call1(slf.py(), (addr, syscall))?;
        if slf.shared()?.funcs.contains_key(&addr) {
            Ok(())
        } else {
            Err(PyValueError::new_err(format!(
                "the factory did not create function {addr:#x}"
            )))
        }
    }

    /// Creates the record of a missing plain function the way `RecoveryFunction.__init__` and
    /// `RecoveryFunctionManager._function_added` do. Returns false if the function is not plain.
    fn create_plain(slf: &Bound<'_, Self>, addr: u64) -> PyResult<bool> {
        let py = slf.py();
        // no borrow is held while Python runs
        let (labels, hooks, is_syscall_addr, index) = {
            let this = slf.shared()?;
            let Some(plain) = &this.plain else {
                return Ok(false);
            };
            (
                plain.labels.clone_ref(py),
                plain.hooks.clone_ref(py),
                plain.is_syscall_addr.clone_ref(py),
                plain.index.clone_ref(py),
            )
        };
        if hooks.bind(py).contains(addr)? || is_syscall_addr.bind(py).call1((addr,))?.is_truthy()? {
            return Ok(false);
        }
        let label = labels.bind(py).call_method1(intern!(py, "get"), (addr,))?;
        let label = if label.is_none() {
            None
        } else {
            let Ok(label) = label.cast_into::<PyString>() else {
                return Ok(false);
            };
            Some(label.to_str()?.to_owned())
        };
        let mut index = index.bind(py).shared_mut()?;
        let Some(is_plt) = index.plt_cached(addr) else {
            return Ok(false);
        };
        let (found, binary_name) = index.binary_name_cached(addr);
        if !found {
            return Ok(false);
        }
        let binary_name = binary_name.map(str::to_owned);
        let is_default_name = label.is_none();
        let name = label.unwrap_or_else(|| format!("sub_{addr:x}"));
        let binary_name = slf.shared_mut()?.shared_binary_name(binary_name);
        {
            let mut this = slf.shared_mut()?;
            this.create_record(py, addr)?;
            let rec = this.rec_mut(addr)?;
            rec.is_plt = is_plt;
            rec.name = name.clone();
            rec.is_default_name = is_default_name;
            rec.binary_name = binary_name;
            this.update_returning_sets(addr, None);
        }
        index.set_from_signature(addr, None);
        index.name_changed(addr, None, &name);
        Ok(true)
    }
}

#[pymethods]
impl RecoveryFunctions {
    #[new]
    pub fn new() -> Self {
        RecoveryFunctions {
            funcs: FuncMap::default(),
            nonreturning: BTreeSet::new(),
            unknown_returning: BTreeSet::new(),
            callgraph: CallGraph::default(),
            factory: None,
            plain: None,
            changes: ChangeLog::default(),
            last_binary_name: None,
            python_calls: AtomicU64::new(0),
        }
    }

    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        if let Some(f) = &self.factory {
            visit.call(f)?;
        }
        if let Some(p) = &self.plain {
            visit.call(&p.labels)?;
            visit.call(&p.hooks)?;
            visit.call(&p.is_syscall_addr)?;
            visit.call(&p.index)?;
        }
        Ok(())
    }

    fn __clear__(&mut self) {
        self.factory = None;
        self.plain = None;
    }

    /// Sets the callable that the recovery API uses to create missing functions: `factory(addr, syscall)`.
    pub fn set_factory(&mut self, factory: Py<PyAny>) {
        self.factory = Some(factory);
    }

    /// Lets the store create missing plain functions without the factory. `labels` is the labels plugin, `hooks` is
    /// the container of hooked addresses, `is_syscall_addr(addr)` returns whether an address is a syscall, and `index`
    /// is the index of the function manager.
    pub fn set_plain_factory(
        &mut self,
        labels: Py<PyAny>,
        hooks: Py<PyAny>,
        is_syscall_addr: Py<PyAny>,
        index: Py<FunctionIndex>,
    ) {
        self.plain = Some(PlainFactory {
            labels,
            hooks,
            is_syscall_addr,
            index,
        });
    }

    // --- records -------------------------------------------------------------------------------

    /// Creates a record with default flags and a fresh graph; returns the graph.
    pub fn create(&mut self, py: Python<'_>, addr: u64) -> PyResult<Py<FunctionGraph>> {
        self.create_record(py, addr)
    }

    /// Imports an existing function (its graph is shared, not copied).
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (addr, graph, name, is_default_name, previous_names, binary_name, is_syscall, is_simprocedure, is_plt, is_alignment, returning, info))]
    pub fn import_record(
        &mut self,
        addr: u64,
        graph: Py<FunctionGraph>,
        name: String,
        is_default_name: bool,
        previous_names: Vec<String>,
        binary_name: Option<String>,
        is_syscall: bool,
        is_simprocedure: bool,
        is_plt: bool,
        is_alignment: bool,
        returning: Option<bool>,
        info: &Bound<'_, PyDict>,
    ) -> PyResult<()> {
        if self.funcs.contains_key(&addr) {
            return Err(PyValueError::new_err(format!(
                "function {addr:#x} already exists"
            )));
        }
        let mut rec = FuncRecord::new(graph);
        rec.name = name;
        rec.is_default_name = is_default_name;
        rec.previous_names = previous_names;
        rec.binary_name = self.shared_binary_name(binary_name);
        rec.is_syscall = is_syscall;
        rec.is_simprocedure = is_simprocedure;
        rec.is_plt = is_plt;
        rec.is_alignment = is_alignment;
        rec.returning = returning;
        for (k, v) in info.iter() {
            rec.info
                .insert(k.cast::<PyString>()?.to_str()?, v.extract()?);
        }
        self.funcs.insert(addr, rec);
        self.changes.record(addr, true);
        self.update_returning_sets(addr, returning);
        self.callgraph.add_node(addr);
        Ok(())
    }

    pub fn remove(&mut self, addr: u64) -> bool {
        if self.funcs.remove(&addr).is_none() {
            return false;
        }
        self.changes.record(addr, false);
        self.nonreturning.remove(&addr);
        self.unknown_returning.remove(&addr);
        self.callgraph.remove_node(addr);
        true
    }

    pub fn contains(&self, addr: u64) -> bool {
        self.funcs.contains_key(&addr)
    }

    /// `FunctionIndex.changes_cursor` for the function set of the store.
    pub fn changes_cursor(&mut self) -> ChangeCursor {
        self.changes.cursor()
    }

    /// `FunctionIndex.changes_since` for the function set of the store.
    pub fn changes_since(&self, cursor: ChangeCursor) -> Option<NetChanges> {
        self.changes.since(cursor)
    }

    pub fn __len__(&self) -> usize {
        self.funcs.len()
    }

    /// All function addresses in ascending order.
    pub fn addrs(&self) -> Vec<u64> {
        self.funcs.keys().copied().collect()
    }

    /// `SortedDict.irange`
    #[pyo3(signature = (minimum=None, maximum=None, inclusive=(true, true), reverse=false))]
    pub fn addrs_in_range(
        &self,
        minimum: Option<u64>,
        maximum: Option<u64>,
        inclusive: (bool, bool),
        reverse: bool,
    ) -> Vec<u64> {
        use std::ops::Bound;
        let lo = match (minimum, inclusive.0) {
            (None, _) => Bound::Unbounded,
            (Some(m), true) => Bound::Included(m),
            (Some(m), false) => Bound::Excluded(m),
        };
        let hi = match (maximum, inclusive.1) {
            (None, _) => Bound::Unbounded,
            (Some(m), true) => Bound::Included(m),
            (Some(m), false) => Bound::Excluded(m),
        };
        if matches!((lo, hi), (Bound::Included(a) | Bound::Excluded(a), Bound::Included(b) | Bound::Excluded(b)) if a > b)
        {
            return Vec::new();
        }
        let it = self.funcs.range_keys((lo, hi));
        if reverse {
            it.rev().collect()
        } else {
            it.collect()
        }
    }

    pub fn ceiling_addr(&self, addr: u64) -> Option<u64> {
        self.funcs.range_keys(addr..).next()
    }

    pub fn floor_addr(&self, addr: u64) -> Option<u64> {
        self.funcs.range_keys(..=addr).next_back()
    }

    pub fn graph(&self, addr: u64) -> PyResult<Py<FunctionGraph>> {
        Ok(self.rec(addr)?.graph.clone())
    }

    /// Replaces the graph of a function (`Function.clear_transition_graph`).
    pub fn reset_graph(&mut self, py: Python<'_>, addr: u64) -> PyResult<Py<FunctionGraph>> {
        let graph = FunctionGraph::untracked(py, FunctionGraph::new(addr))?;
        let rec = self.rec_mut(addr)?;
        rec.graph = graph.clone();
        rec.generation += 1;
        rec.log.clear();
        rec.log_enabled = false;
        Ok(graph)
    }

    /// Drops the graph of every function and the callgraph; all functions then share one empty graph. For a store
    /// that is only read for its addresses and flags from here on.
    pub fn drop_graphs(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let empty = FunctionGraph::untracked(py, FunctionGraph::new(0))?;
        let mut graphs = Vec::new();
        let callgraph = {
            let mut this = slf.shared_mut()?;
            graphs.reserve_exact(this.funcs.len());
            for rec in this.funcs.values_mut() {
                graphs.push(std::mem::replace(&mut rec.graph, empty.clone_ref(py)));
                rec.generation += 1;
                rec.log = Vec::new();
                rec.log_enabled = false;
            }
            std::mem::take(&mut this.callgraph)
        };
        // We free the graphs after the borrow ends so that other threads can use the store in the meantime
        py.detach(|| drop(callgraph));
        let mut gil = GilYield::new(py)?;
        for graph in graphs {
            drop(graph);
            gil.poll(py);
        }
        Ok(())
    }

    pub fn generation(&self, addr: u64) -> PyResult<u64> {
        Ok(self.rec(addr)?.generation)
    }

    /// Start recording mutations for the view's mirrors.
    pub fn enable_log(&mut self, addr: u64) -> PyResult<()> {
        self.rec_mut(addr)?.log_enabled = true;
        Ok(())
    }

    pub fn disable_log(&mut self, addr: u64) -> PyResult<()> {
        let rec = self.rec_mut(addr)?;
        rec.log_enabled = false;
        rec.log.clear();
        Ok(())
    }

    /// Returns and clears the recorded mutations: `(op, a, b)` tuples.
    pub fn take_log(&mut self, addr: u64) -> PyResult<Vec<(u8, u32, u32)>> {
        Ok(std::mem::take(&mut self.rec_mut(addr)?.log))
    }

    // --- fields --------------------------------------------------------------------------------

    pub fn name(&self, addr: u64) -> PyResult<&str> {
        Ok(&self.rec(addr)?.name)
    }

    pub fn set_name(&mut self, addr: u64, name: String) -> PyResult<()> {
        self.rec_mut(addr)?.name = name;
        Ok(())
    }

    pub fn is_default_name(&self, addr: u64) -> PyResult<bool> {
        Ok(self.rec(addr)?.is_default_name)
    }

    pub fn set_is_default_name(&mut self, addr: u64, v: bool) -> PyResult<()> {
        self.rec_mut(addr)?.is_default_name = v;
        Ok(())
    }

    pub fn previous_names(&self, addr: u64) -> PyResult<Vec<String>> {
        Ok(self.rec(addr)?.previous_names.clone())
    }

    pub fn set_previous_names(&mut self, addr: u64, names: Vec<String>) -> PyResult<()> {
        self.rec_mut(addr)?.previous_names = names;
        Ok(())
    }

    pub fn add_previous_name(&mut self, addr: u64, name: String) -> PyResult<()> {
        let rec = self.rec_mut(addr)?;
        if !rec.previous_names.contains(&name) {
            rec.previous_names.push(name);
        }
        Ok(())
    }

    pub fn binary_name(&self, addr: u64) -> PyResult<Option<&str>> {
        Ok(self.rec(addr)?.binary_name.as_deref())
    }

    pub fn set_binary_name(&mut self, addr: u64, v: Option<String>) -> PyResult<()> {
        let v = self.shared_binary_name(v);
        self.rec_mut(addr)?.binary_name = v;
        Ok(())
    }

    pub fn is_syscall(&self, addr: u64) -> PyResult<bool> {
        Ok(self.rec(addr)?.is_syscall)
    }

    pub fn set_is_syscall(&mut self, addr: u64, v: bool) -> PyResult<()> {
        self.rec_mut(addr)?.is_syscall = v;
        Ok(())
    }

    pub fn is_simprocedure(&self, addr: u64) -> PyResult<bool> {
        Ok(self.rec(addr)?.is_simprocedure)
    }

    pub fn set_is_simprocedure(&mut self, addr: u64, v: bool) -> PyResult<()> {
        self.rec_mut(addr)?.is_simprocedure = v;
        Ok(())
    }

    pub fn is_plt(&self, addr: u64) -> PyResult<bool> {
        Ok(self.rec(addr)?.is_plt)
    }

    pub fn set_is_plt(&mut self, addr: u64, v: bool) -> PyResult<()> {
        self.rec_mut(addr)?.is_plt = v;
        Ok(())
    }

    pub fn is_alignment(&self, addr: u64) -> PyResult<bool> {
        Ok(self.rec(addr)?.is_alignment)
    }

    pub fn set_is_alignment(&mut self, addr: u64, v: bool) -> PyResult<()> {
        self.rec_mut(addr)?.is_alignment = v;
        Ok(())
    }

    pub fn returning(&self, addr: u64) -> PyResult<Option<bool>> {
        Ok(self.rec(addr)?.returning)
    }

    pub fn set_returning(&mut self, addr: u64, v: Option<bool>) -> PyResult<()> {
        self.rec_mut(addr)?.returning = v;
        self.update_returning_sets(addr, v);
        Ok(())
    }

    // --- info ----------------------------------------------------------------------------------

    pub fn info_get(&self, py: Python<'_>, addr: u64, key: &str) -> PyResult<Option<Py<PyAny>>> {
        self.rec(addr)?
            .info
            .get(key)
            .map(|v| v.into_pyobject(py).map(Bound::unbind))
            .transpose()
    }

    pub fn info_set(&mut self, addr: u64, key: &str, value: InfoValue) -> PyResult<()> {
        self.rec_mut(addr)?.info.insert(key, value);
        Ok(())
    }

    pub fn info_del(&mut self, addr: u64, key: &str) -> PyResult<bool> {
        Ok(self.rec_mut(addr)?.info.shift_remove(key).is_some())
    }

    pub fn info_contains(&self, addr: u64, key: &str) -> PyResult<bool> {
        Ok(self.rec(addr)?.info.contains_key(key))
    }

    pub fn info_len(&self, addr: u64) -> PyResult<usize> {
        Ok(self.rec(addr)?.info.len())
    }

    pub fn info_keys(&self, addr: u64) -> PyResult<Vec<String>> {
        Ok(self
            .rec(addr)?
            .info
            .iter()
            .map(|(k, _)| k.to_owned())
            .collect())
    }

    /// The info of a function as a new dict, in insertion order.
    pub fn info_dict<'py>(&self, py: Python<'py>, addr: u64) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (k, v) in self.rec(addr)?.info.iter() {
            d.set_item(k, v)?;
        }
        Ok(d)
    }

    pub fn info_replace(&mut self, addr: u64, info: &Bound<'_, PyDict>) -> PyResult<()> {
        let mut map = InfoMap::with_capacity(info.len());
        for (k, v) in info.iter() {
            map.insert(k.cast::<PyString>()?.to_str()?, v.extract()?);
        }
        self.rec_mut(addr)?.info = map;
        Ok(())
    }

    /// `CFGBase._function_add_x87_node`: update `info["uses_x87_stack"]` with the flag of a node of the function.
    pub fn add_x87_node(&mut self, addr: u64, uses_x87_stack: Option<bool>) -> PyResult<()> {
        self.rec_mut(addr)?.add_x87_node(uses_x87_stack);
        Ok(())
    }

    /// `info["gp"]`-style integer lookups from Rust.
    pub fn info_int(&self, addr: u64, key: &str) -> PyResult<Option<i64>> {
        Ok(match self.rec(addr)?.info.get(key) {
            Some(InfoValue::Int(v)) => Some(*v),
            Some(InfoValue::Bool(b)) => Some(*b as i64),
            _ => None,
        })
    }

    pub fn info_bool(&self, addr: u64, key: &str) -> PyResult<Option<bool>> {
        Ok(match self.rec(addr)?.info.get(key) {
            Some(InfoValue::Bool(b)) => Some(*b),
            Some(InfoValue::Int(v)) => Some(*v != 0),
            _ => None,
        })
    }

    // --- returning sets and block counts ----------------------------------------------------------

    pub fn nonreturning_addrs(&self) -> Vec<u64> {
        self.nonreturning.iter().copied().collect()
    }

    pub fn unknown_returning_addrs(&self) -> Vec<u64> {
        self.unknown_returning.iter().copied().collect()
    }

    pub fn is_nonreturning(&self, addr: u64) -> bool {
        self.nonreturning.contains(&addr)
    }

    pub fn is_returning_unknown(&self, addr: u64) -> bool {
        self.unknown_returning.contains(&addr)
    }

    /// The number of local blocks of a function, or None if it does not exist.
    pub fn block_count(&self, py: Python<'_>, addr: u64) -> PyResult<Option<usize>> {
        match self.funcs.get(&addr) {
            Some(r) => Ok(Some(r.graph.bind(py).shared()?.local_count())),
            None => Ok(None),
        }
    }

    pub fn addrs_with_block_count(&self, py: Python<'_>, count: usize) -> PyResult<Vec<u64>> {
        let mut addrs = Vec::new();
        for (&a, r) in self.funcs.iter() {
            if r.graph.bind(py).shared()?.local_count() == count {
                addrs.push(a);
            }
        }
        Ok(addrs)
    }

    // --- callgraph -----------------------------------------------------------------------------

    pub fn cg_add_node(&mut self, n: u64) {
        self.callgraph.add_node(n);
    }

    pub fn cg_add_edge(&mut self, u: u64, v: u64, ty: u8) -> PyResult<bool> {
        if ty > CG_EXCEPTION {
            return Err(PyValueError::new_err(format!(
                "unknown callgraph edge type {ty}"
            )));
        }
        Ok(self.callgraph.add_edge(u, v, ty))
    }

    pub fn cg_remove_node(&mut self, n: u64) -> bool {
        self.callgraph.remove_node(n)
    }

    pub fn cg_contains(&self, n: u64) -> bool {
        self.callgraph.contains(n)
    }

    pub fn cg_nodes(&self) -> Vec<u64> {
        self.callgraph.nodes()
    }

    pub fn cg_number_of_nodes(&self) -> usize {
        self.callgraph.number_of_nodes()
    }

    pub fn cg_number_of_edges(&self) -> usize {
        self.callgraph.number_of_edges()
    }

    pub fn cg_predecessors(&self, n: u64) -> PyResult<Vec<u64>> {
        self.callgraph.predecessors(n)
    }

    pub fn cg_successors(&self, n: u64) -> PyResult<Vec<u64>> {
        self.callgraph.successors(n)
    }

    pub fn cg_in_degree(&self, n: u64) -> PyResult<usize> {
        self.callgraph.in_degree(n)
    }

    pub fn cg_out_degree(&self, n: u64) -> PyResult<usize> {
        self.callgraph.out_degree(n)
    }

    pub fn cg_has_edge(&self, u: u64, v: u64) -> bool {
        self.callgraph.has_edge(u, v)
    }

    /// `(u, v, type)` of every out-edge of `n`, or of every edge when `n` is None.
    #[pyo3(signature = (n=None))]
    pub fn cg_out_edges(&self, n: Option<u64>) -> PyResult<Vec<(u64, u64, u8)>> {
        self.callgraph.out_edges(n)
    }

    pub fn cg_in_edges(&self, n: u64) -> PyResult<Vec<(u64, u64, u8)>> {
        self.callgraph.in_edges(Some(n))
    }

    /// The edge types of (u, v) in insertion order.
    pub fn cg_edge_types(&self, u: u64, v: u64) -> Vec<u8> {
        self.callgraph.edge_types(u, v)
    }

    pub fn cg_clear(&mut self) {
        self.callgraph = CallGraph::default();
        for &addr in self.funcs.keys() {
            self.callgraph.add_node(addr);
        }
    }

    // --- recovery API: the int-only `FunctionManager._add_*` ------------------------------------

    /// `FunctionManager.add_node`. Like every `add_*` method, it creates missing functions through the factory.
    #[pyo3(signature = (function_addr, node, syscall=None))]
    pub fn add_node(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        node: NodeSpec,
        syscall: Option<bool>,
    ) -> PyResult<()> {
        let py = slf.py();
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        if let Some(s) = syscall {
            this.rec_mut(function_addr)?.is_syscall = s;
        }
        this.ops(py, function_addr)?.register(true, node);
        Ok(())
    }

    /// `FunctionManager.add_call_to`; the callee is created before the caller.
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (function_addr, from_node, to_addr, retn_node=None, syscall=false, stmt_idx=None, ins_addr=None, return_to_outside=false))]
    pub fn add_call_to(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        from_node: NodeSpec,
        to_addr: Option<u64>,
        retn_node: Option<NodeSpec>,
        syscall: bool,
        stmt_idx: Option<i64>,
        ins_addr: Option<u64>,
        return_to_outside: bool,
    ) -> PyResult<()> {
        let py = slf.py();
        if let Some(to_addr) = to_addr {
            Self::ensure_function(slf, to_addr, syscall)?;
        }
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        {
            let mut ops = this.ops(py, function_addr)?;
            ops.g
                .add_call_site(from_node.1, to_addr, retn_node.map(|n| n.1));
            if let Some(to_addr) = to_addr {
                ops.call_to(
                    from_node,
                    (NodeKind::Func, to_addr, 0, false),
                    retn_node,
                    stmt_idx,
                    ins_addr,
                    return_to_outside,
                    syscall,
                );
            }
            if return_to_outside {
                ops.add_retout_site(from_node);
            }
        }
        if let Some(to_addr) = to_addr {
            this.callgraph.add_edge(function_addr, to_addr, CG_CALL);
        }
        Ok(())
    }

    /// `FunctionManager.add_fakeret_to`
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (function_addr, from_node, to_node, confirmed=None, syscall=None, to_outside=false, to_function_addr=None))]
    pub fn add_fakeret_to(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        from_node: NodeSpec,
        to_node: NodeSpec,
        confirmed: Option<bool>,
        syscall: Option<bool>,
        to_outside: bool,
        to_function_addr: Option<u64>,
    ) -> PyResult<()> {
        let py = slf.py();
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        if let Some(s) = syscall {
            this.rec_mut(function_addr)?.is_syscall = s;
        }
        this.ops(py, function_addr)?
            .fakeret_to(from_node, to_node, confirmed, to_outside);
        if to_outside && let Some(to_function_addr) = to_function_addr {
            this.callgraph
                .add_edge(function_addr, to_function_addr, CG_FAKERET);
        }
        Ok(())
    }

    /// `FunctionManager._remove_fakeret`; returns False when the edge does not exist.
    pub fn remove_fakeret(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        from_node: NodeSpec,
        to_node: NodeSpec,
    ) -> PyResult<bool> {
        let py = slf.py();
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        Ok(this.ops(py, function_addr)?.remove_edge(from_node, to_node))
    }

    /// `FunctionManager.add_return_from`
    pub fn add_return_from(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        from_node: NodeSpec,
    ) -> PyResult<()> {
        let py = slf.py();
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        this.ops(py, function_addr)?.add_return_site(from_node);
        Ok(())
    }

    /// `FunctionManager.add_transition_to`
    #[pyo3(signature = (function_addr, from_node, to_node, ins_addr=None, stmt_idx=None, is_exception=false))]
    pub fn add_transition_to(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        from_node: NodeSpec,
        to_node: NodeSpec,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
        is_exception: bool,
    ) -> PyResult<()> {
        let py = slf.py();
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        this.ops(py, function_addr)?.transit_to(
            from_node,
            Some(to_node),
            false,
            ins_addr,
            stmt_idx,
            is_exception,
        );
        Ok(())
    }

    /// `FunctionManager.add_outside_transition_to`. `to_node=None` is the "snippet could not be lifted"
    /// fallback that only records a jump-out site.
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (function_addr, from_node, to_node, to_function_addr=None, ins_addr=None, stmt_idx=None, is_exception=false))]
    pub fn add_outside_transition_to(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        from_node: NodeSpec,
        to_node: Option<NodeSpec>,
        to_function_addr: Option<u64>,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
        is_exception: bool,
    ) -> PyResult<()> {
        let py = slf.py();
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        {
            let mut ops = this.ops(py, function_addr)?;
            let Some(to_node) = to_node else {
                ops.add_jumpout_site(from_node);
                return Ok(());
            };
            ops.transit_to(
                from_node,
                Some(to_node),
                true,
                ins_addr,
                stmt_idx,
                is_exception,
            );
        }
        if let Some(to_function_addr) = to_function_addr {
            let ty = if is_exception {
                CG_EXCEPTION
            } else {
                CG_TRANSITION
            };
            this.callgraph.add_edge(function_addr, to_function_addr, ty);
        }
        Ok(())
    }

    /// `FunctionManager.add_return_from_call`
    #[pyo3(signature = (function_addr, src_function_addr, to_node, to_outside=false))]
    pub fn add_return_from_call(
        slf: &Bound<'_, Self>,
        function_addr: u64,
        src_function_addr: u64,
        to_node: NodeSpec,
        to_outside: bool,
    ) -> PyResult<()> {
        let py = slf.py();
        Self::ensure_function(slf, function_addr, false)?;
        let mut this = slf.shared_mut()?;
        this.ops(py, function_addr)?.return_from_call(
            (NodeKind::Func, src_function_addr, 0, false),
            to_node,
            to_outside,
        );
        Ok(())
    }

    fn __repr__(&self) -> String {
        format!(
            "<RecoveryFunctions: {} functions, {} non-returning, {} callgraph edges>",
            self.funcs.len(),
            self.nonreturning.len(),
            self.callgraph.number_of_edges()
        )
    }
}

impl Default for RecoveryFunctions {
    fn default() -> Self {
        Self::new()
    }
}

pub fn recovery_functions(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<RecoveryFunctions>()?;
    m.add_class::<CallGraph>()?;
    m.add("LOG_REGISTER", LOG_REGISTER)?;
    m.add("LOG_GRAPH_NODE", LOG_GRAPH_NODE)?;
    m.add("LOG_ADD_EDGE", LOG_ADD_EDGE)?;
    m.add("LOG_SET_CONFIRMED", LOG_SET_CONFIRMED)?;
    m.add("LOG_REMOVE_EDGE", LOG_REMOVE_EDGE)?;
    m.add("REG_NEW_LOCAL", REG_NEW_LOCAL)?;
    m.add("REG_IN_GRAPH", REG_IN_GRAPH)?;
    m.add("CG_CALL", CG_CALL)?;
    m.add("CG_FAKERET", CG_FAKERET)?;
    m.add("CG_TRANSITION", CG_TRANSITION)?;
    m.add("CG_EXCEPTION", CG_EXCEPTION)?;
    m.add("CG_NONE", CG_NONE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callgraph_keeps_insertion_order_and_dedupes_types() {
        let mut cg = CallGraph::default();
        assert!(cg.add_edge(1, 2, CG_CALL));
        assert!(!cg.add_edge(1, 2, CG_CALL));
        assert!(cg.add_edge(1, 2, CG_FAKERET));
        assert!(cg.add_edge(3, 2, CG_CALL));
        assert_eq!(cg.predecessors(2).unwrap(), vec![1, 3]);
        assert_eq!(cg.number_of_edges(), 3);
        assert!(cg.remove_node(1));
        assert_eq!(cg.predecessors(2).unwrap(), vec![3]);
        assert!(!cg.contains(1));
    }

    /// The callgraph layout before the compact one: two insertion-ordered maps of insertion-ordered maps.
    #[derive(Default)]
    struct ReferenceCallGraph {
        succ: OrderedMap<u64, OrderedMap<u64, Vec<u8>>>,
        pred: OrderedMap<u64, OrderedMap<u64, ()>>,
    }

    impl ReferenceCallGraph {
        fn add_node(&mut self, n: u64) {
            self.succ.get_or_insert_default(n);
            self.pred.get_or_insert_default(n);
        }

        fn add_edge(&mut self, u: u64, v: u64, ty: u8) -> bool {
            self.add_node(u);
            self.add_node(v);
            let types = self.succ.get_mut(&u).unwrap().get_or_insert_default(v);
            if types.contains(&ty) {
                return false;
            }
            types.push(ty);
            self.pred.get_mut(&v).unwrap().get_or_insert_default(u);
            true
        }

        fn push_edge(&mut self, u: u64, v: u64, ty: u8) -> usize {
            self.add_node(u);
            self.add_node(v);
            let types = self.succ.get_mut(&u).unwrap().get_or_insert_default(v);
            types.push(ty);
            let key = types.len() - 1;
            self.pred.get_mut(&v).unwrap().get_or_insert_default(u);
            key
        }

        fn remove_edge(&mut self, u: u64, v: u64) -> bool {
            let Some(types) = self.succ.get_mut(&u).and_then(|m| m.get_mut(&v)) else {
                return false;
            };
            types.pop();
            if types.is_empty() {
                self.succ.get_mut(&u).unwrap().shift_remove(&v);
                self.pred.get_mut(&v).unwrap().shift_remove(&u);
            }
            true
        }

        fn remove_node(&mut self, n: u64) -> bool {
            let Some(succs) = self.succ.shift_remove(&n) else {
                return false;
            };
            for v in succs.keys() {
                if let Some(p) = self.pred.get_mut(v) {
                    p.shift_remove(&n);
                }
            }
            if let Some(preds) = self.pred.shift_remove(&n) {
                for u in preds.keys() {
                    if let Some(s) = self.succ.get_mut(u) {
                        s.shift_remove(&n);
                    }
                }
            }
            true
        }

        fn out_edges(&self, u: u64) -> Vec<(u64, u64, u8)> {
            let mut out = Vec::new();
            for (v, types) in self.succ[&u].iter() {
                out.extend(types.iter().map(|&t| (u, *v, t)));
            }
            out
        }

        fn in_edges(&self, v: u64) -> Vec<(u64, u64, u8)> {
            let mut out = Vec::new();
            for u in self.pred[&v].keys() {
                out.extend(self.succ[u][&v].iter().map(|&t| (*u, v, t)));
            }
            out
        }
    }

    fn assert_same_callgraph(cg: &CallGraph, reference: &ReferenceCallGraph, node_count: u64) {
        let nodes: Vec<u64> = reference.succ.keys().copied().collect();
        assert_eq!(cg.nodes(), nodes);
        assert_eq!(nodes, reference.pred.keys().copied().collect::<Vec<_>>());
        assert_eq!(cg.number_of_nodes(), nodes.len());
        let mut all_out = Vec::new();
        let mut all_in = Vec::new();
        let mut succ_lists = Vec::new();
        for &n in &nodes {
            let succs: Vec<u64> = reference.succ[&n].keys().copied().collect();
            let preds: Vec<u64> = reference.pred[&n].keys().copied().collect();
            assert_eq!(cg.successors(n).unwrap(), succs);
            assert_eq!(cg.predecessors(n).unwrap(), preds);
            let out_edges = reference.out_edges(n);
            let in_edges = reference.in_edges(n);
            assert_eq!(cg.out_edges(Some(n)).unwrap(), out_edges);
            assert_eq!(cg.in_edges(Some(n)).unwrap(), in_edges);
            assert_eq!(cg.out_degree(n).unwrap(), out_edges.len());
            assert_eq!(cg.in_degree(n).unwrap(), in_edges.len());
            for v in 0..node_count {
                let types = reference.succ[&n].get(&v).cloned().unwrap_or_default();
                assert_eq!(cg.has_edge(n, v), reference.succ[&n].contains_key(&v));
                assert_eq!(cg.edge_types(n, v), types);
            }
            all_out.extend(out_edges);
            all_in.extend(in_edges);
            succ_lists.push((n, succs));
        }
        assert_eq!(cg.out_edges(None).unwrap(), all_out);
        assert_eq!(cg.in_edges(None).unwrap(), all_in);
        assert_eq!(cg.number_of_edges(), all_out.len());
        assert_eq!(cg.successor_lists(), succ_lists);
        for n in node_count..node_count + 3 {
            assert!(!cg.contains(n));
            assert!(!cg.has_edge(n, 0));
            assert!(cg.edge_types(n, 0).is_empty());
        }
    }

    /// Replays random mutations on the compact callgraph and on the layout before it. The hub ratio makes some
    /// nodes cross `CG_HUB_MIN_LEN` neighbors on both sides, and removals bring them below it again.
    #[test]
    fn callgraph_answers_like_the_ordered_map_layout() {
        for (seed, node_count, hubs, op_count) in [
            (1u64, 12u64, 0u64, 400usize),
            (2, 90, 3, 6000),
            (3, 150, 2, 9000),
            (4, 60, 6, 5000),
        ] {
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut next = |bound: u64| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 11) % bound
            };
            let mut cg = CallGraph::default();
            let mut reference = ReferenceCallGraph::default();
            let mut hub_succ = false;
            let mut hub_pred = false;
            for step in 0..op_count {
                let mut u = next(node_count);
                let mut v = next(node_count);
                // a few nodes take part in most edges
                if hubs > 0 && next(2) == 0 {
                    u = next(hubs);
                }
                if hubs > 0 && next(2) == 0 {
                    v = next(hubs);
                }
                let ty = next(5) as u8;
                match next(100) {
                    0..5 => {
                        cg.add_node(u);
                        reference.add_node(u);
                    }
                    5..55 => assert_eq!(cg.add_edge(u, v, ty), reference.add_edge(u, v, ty)),
                    55..70 => {
                        assert_eq!(
                            cg.push_edge(u, v, ty).unwrap(),
                            reference.push_edge(u, v, ty)
                        )
                    }
                    70..92 => assert_eq!(cg.remove_edge(u, v), reference.remove_edge(u, v)),
                    92..97 => {
                        // twenty parallel edges do not fit the inline edge types
                        for _ in 0..20 {
                            assert_eq!(
                                cg.push_edge(u, v, ty).unwrap(),
                                reference.push_edge(u, v, ty)
                            );
                        }
                    }
                    _ => {
                        let n = next(node_count);
                        assert_eq!(cg.remove_node(n), reference.remove_node(n));
                    }
                }
                if step % 500 == 499 {
                    for node in cg.nodes.values() {
                        hub_succ |= matches!(node.succ, Adjacency::Hub(_));
                        hub_pred |= matches!(node.pred, Adjacency::Hub(_));
                    }
                    let copy = cg.copy();
                    cg.shrink();
                    assert_same_callgraph(&cg, &reference, node_count);
                    assert_same_callgraph(&copy, &reference, node_count);
                }
            }
            assert_same_callgraph(&cg, &reference, node_count);
            assert_eq!(hub_succ && hub_pred, hubs > 0);
        }
    }

    #[test]
    fn callgraph_edge_types_are_small() {
        assert_eq!(std::mem::size_of::<EdgeTypes>(), 16);
        let mut types = EdgeTypes::default();
        for i in 0..40u8 {
            types.push(i % 5);
            assert_eq!(types.as_slice().len(), i as usize + 1);
        }
        for i in (0..40usize).rev() {
            assert_eq!(types.as_slice()[i], (i % 5) as u8);
            types.pop();
        }
        assert!(types.as_slice().is_empty());
    }
}
