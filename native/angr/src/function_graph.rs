//! Packed storage for the transition graph of a `Function`.
//!
//! Exposed as `angr.rustylib.function_graph.FunctionGraph`.
//! Node ids are indices into the node table. Node IDs are stable for the lifetime of the graph.
//! `remove_node` only clears graph membership (and edges), so the ID maps (`local_at`, `addr_to_block`, ...)
//! keep pointing at the same records.

use indexmap::IndexMap;
use pyo3::exceptions::{PyKeyError, PyTypeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyType};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::cfg::scan::signed_distance;
use crate::shared_borrow::SharedBorrow;

const FORMAT_VERSION: u8 = 2;
/// Version 2 followed by the non-zero node discriminators. We only write this version when a graph has a
/// non-zero discriminator. The high bit keeps this version apart from future upstream format versions.
const FORMAT_VERSION_DISC: u8 = 0x80 | FORMAT_VERSION;

/// Function graph edge attributes.
pub const PRESENT_TYPE: u8 = 1;
pub const PRESENT_OUTSIDE: u8 = 2;
pub const PRESENT_INS_ADDR: u8 = 4;
pub const PRESENT_STMT_IDX: u8 = 8;
pub const PRESENT_CONFIRMED: u8 = 16;

const SITE_RET: u8 = 1;
const SITE_JUMPOUT: u8 = 2;
const SITE_CALLOUT: u8 = 4;
const SITE_RETOUT: u8 = 8;
const EP_CALL: u8 = 16;
const EP_RETURN: u8 = 32;
const EP_TRANSITION: u8 = 64;
const EP_EXCEPTION: u8 = 128;

#[pyclass(eq, eq_int, module = "angr.rustylib.function_graph", name = "NodeKind")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeKind {
    #[pyo3(name = "BLOCK")]
    Block = 0,
    #[pyo3(name = "FUNC")]
    Func = 1,
    #[pyo3(name = "HOOK")]
    Hook = 2,
    #[pyo3(name = "SYSCALL")]
    Syscall = 3,
}

#[pyclass(eq, eq_int, module = "angr.rustylib.function_graph", name = "EdgeKind")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EdgeKind {
    #[pyo3(name = "TRANSITION")]
    Transition = 0,
    #[pyo3(name = "CALL")]
    Call = 1,
    #[pyo3(name = "FAKE_RETURN")]
    FakeReturn = 2,
    #[pyo3(name = "RETURN")]
    Return = 3,
    #[pyo3(name = "EXCEPTION")]
    Exception = 4,
    #[pyo3(name = "SYSCALL")]
    Syscall = 5,
}

impl EdgeKind {
    fn as_str(self) -> &'static str {
        match self {
            EdgeKind::Transition => "transition",
            EdgeKind::Call => "call",
            EdgeKind::FakeReturn => "fake_return",
            EdgeKind::Return => "return",
            EdgeKind::Exception => "exception",
            EdgeKind::Syscall => "syscall",
        }
    }
}

#[pyclass(eq, eq_int, module = "angr.rustylib.function_graph", name = "SiteKind")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SiteKind {
    #[pyo3(name = "RET")]
    Ret = 0,
    #[pyo3(name = "JUMPOUT")]
    Jumpout = 1,
    #[pyo3(name = "CALLOUT")]
    Callout = 2,
    #[pyo3(name = "RETOUT")]
    Retout = 3,
}

#[pyclass(
    eq,
    eq_int,
    module = "angr.rustylib.function_graph",
    name = "EndpointKind"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EndpointKind {
    #[pyo3(name = "CALL")]
    Call = 0,
    #[pyo3(name = "RETURN")]
    Return = 1,
    #[pyo3(name = "TRANSITION")]
    Transition = 2,
    #[pyo3(name = "EXCEPTION")]
    Exception = 3,
}

macro_rules! enum_hash {
    ($ty:ident) => {
        #[pymethods]
        impl $ty {
            fn __hash__(&self) -> u64 {
                *self as u64
            }

            fn __int__(&self) -> u64 {
                *self as u64
            }
        }
    };
}

enum_hash!(NodeKind);
enum_hash!(EdgeKind);
enum_hash!(SiteKind);
enum_hash!(EndpointKind);

macro_rules! enum_from_py {
    ($ty:ident, $($v:literal => $variant:ident),+) => {
        impl<'py> FromPyObject<'_, 'py> for $ty {
            type Error = PyErr;

            fn extract(obj: pyo3::Borrowed<'_, 'py, PyAny>) -> Result<Self, Self::Error> {
                if let Ok(cell) = obj.cast::<$ty>() {
                    return Ok(*cell.borrow());
                }
                if let Ok(v) = obj.extract::<i64>() {
                    return match v {
                        $($v => Ok($ty::$variant),)+
                        _ => Err(PyValueError::new_err(format!(
                            "Unknown {} value: {}",
                            stringify!($ty),
                            v
                        ))),
                    };
                }
                Err(PyTypeError::new_err(format!(
                    "expected a {} or int",
                    stringify!($ty)
                )))
            }
        }
    };
}

enum_from_py!(NodeKind, 0 => Block, 1 => Func, 2 => Hook, 3 => Syscall);
enum_from_py!(EdgeKind, 0 => Transition, 1 => Call, 2 => FakeReturn, 3 => Return, 4 => Exception, 5 => Syscall);
enum_from_py!(SiteKind, 0 => Ret, 1 => Jumpout, 2 => Callout, 3 => Retout);
enum_from_py!(EndpointKind, 0 => Call, 1 => Return, 2 => Transition, 3 => Exception);

impl SiteKind {
    fn bit(self) -> u8 {
        match self {
            SiteKind::Ret => SITE_RET,
            SiteKind::Jumpout => SITE_JUMPOUT,
            SiteKind::Callout => SITE_CALLOUT,
            SiteKind::Retout => SITE_RETOUT,
        }
    }
}

impl EndpointKind {
    fn bit(self) -> u8 {
        match self {
            EndpointKind::Call => EP_CALL,
            EndpointKind::Return => EP_RETURN,
            EndpointKind::Transition => EP_TRANSITION,
            EndpointKind::Exception => EP_EXCEPTION,
        }
    }
}

/// `(kind, addr, size, thumb, disc)`. `disc` distinguishes nodes that share everything else, and is 0
/// for every ordinary node. VM deobfuscation keeps one node per VM program-counter context.
type NodeKey = (NodeKind, u64, u32, bool, u32);

const NIL: u32 = u32::MAX;

/// A node with more out-edges than this also has its out-edges in `Side::hub_edges`, so that looking up one of
/// its edges does not walk the whole list. Smaller nodes are walked. A tuning value.
const HUB_MIN_DEGREE: usize = 8;
/// A graph with at least this many addresses (or call sites) also indexes them in a hash map. Smaller tables are
/// scanned. A tuning value.
const INDEX_MIN_LEN: usize = 16;

const N_THUMB: u8 = 1;
const N_IN_GRAPH: u8 = 2;
const N_HUB: u8 = 4;

/// A node and the heads and tails of its edge lists. An edge list keeps the order in which the edges were added.
#[derive(Clone, Copy, Debug)]
struct Node {
    addr: u64,
    size: u32,
    /// `addr + delta` is where the block's bytes live (-1 for Thumb blocks, 0 for other blocks).
    delta: i32,
    first_out: u32,
    last_out: u32,
    first_in: u32,
    last_in: u32,
    /// The next node with the same address.
    next_at_addr: u32,
    /// We serialize `disc` separately under FORMAT_VERSION_DISC so that version-2 blobs stay unchanged.
    disc: u32,
    kind: NodeKind,
    /// `N_*`
    bits: u8,
    /// Site and endpoint bits.
    flags: u8,
}

impl Node {
    fn key(&self) -> NodeKey {
        (self.kind, self.addr, self.size, self.thumb(), self.disc)
    }

    fn thumb(&self) -> bool {
        self.bits & N_THUMB != 0
    }

    fn in_graph(&self) -> bool {
        self.bits & N_IN_GRAPH != 0
    }

    fn set_in_graph(&mut self, v: bool) {
        if v {
            self.bits |= N_IN_GRAPH;
        } else {
            self.bits &= !N_IN_GRAPH;
        }
    }

    fn is_hub(&self) -> bool {
        self.bits & N_HUB != 0
    }
}

/// The serialized form of a node.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct NodeRec {
    addr: u64,
    size: u32,
    kind: NodeKind,
    thumb: bool,
    in_graph: bool,
    flags: u8,
    delta: i32,
}

/// The attributes of an edge: what the edge-data dict of the networkx graph holds.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Edge {
    kind: EdgeKind,
    present: u8,
    outside: bool,
    ins_addr: Option<u64>,
    stmt_idx: Option<i64>,
    confirmed: bool,
}

impl Edge {
    /// Prefer the keys that the other edge containers.
    fn merge(&mut self, other: &Edge) {
        if other.present & PRESENT_TYPE != 0 {
            self.kind = other.kind;
        }
        if other.present & PRESENT_OUTSIDE != 0 {
            self.outside = other.outside;
        }
        if other.present & PRESENT_INS_ADDR != 0 {
            self.ins_addr = other.ins_addr;
        }
        if other.present & PRESENT_STMT_IDX != 0 {
            self.stmt_idx = other.stmt_idx;
        }
        if other.present & PRESENT_CONFIRMED != 0 {
            self.confirmed = other.confirmed;
        }
        self.present |= other.present;
    }

    fn to_dict<'py>(self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        if self.present & PRESENT_TYPE != 0 {
            d.set_item(intern!(py, "type"), self.kind.as_str())?;
        }
        if self.present & PRESENT_OUTSIDE != 0 {
            d.set_item(intern!(py, "outside"), self.outside)?;
        }
        if self.present & PRESENT_INS_ADDR != 0 {
            d.set_item(intern!(py, "ins_addr"), self.ins_addr)?;
        }
        if self.present & PRESENT_STMT_IDX != 0 {
            d.set_item(intern!(py, "stmt_idx"), self.stmt_idx)?;
        }
        if self.present & PRESENT_CONFIRMED != 0 {
            d.set_item(intern!(py, "confirmed"), self.confirmed)?;
        }
        Ok(d)
    }
}

const E_OUTSIDE: u8 = 1;
const E_CONFIRMED: u8 = 2;
const E_HAS_INS_ADDR: u8 = 4;
const E_HAS_STMT_IDX: u8 = 8;

/// An edge in the edge table. It is a member of the out-list of `src` and of the in-list of `dst`. A free slot is
/// linked through `next_out`.
#[derive(Clone, Copy, Debug)]
struct EdgeSlot {
    src: u32,
    dst: u32,
    next_out: u32,
    next_in: u32,
    ins_addr: u64,
    stmt_idx: i64,
    kind: EdgeKind,
    present: u8,
    /// `E_*`
    bits: u8,
}

impl EdgeSlot {
    fn new(src: u32, dst: u32, e: &Edge) -> Self {
        let mut slot = EdgeSlot {
            src,
            dst,
            next_out: NIL,
            next_in: NIL,
            ins_addr: 0,
            stmt_idx: 0,
            kind: e.kind,
            present: 0,
            bits: 0,
        };
        slot.set(e);
        slot
    }

    fn set(&mut self, e: &Edge) {
        self.kind = e.kind;
        self.present = e.present;
        self.ins_addr = e.ins_addr.unwrap_or(0);
        self.stmt_idx = e.stmt_idx.unwrap_or(0);
        self.bits = (if e.outside { E_OUTSIDE } else { 0 })
            | (if e.confirmed { E_CONFIRMED } else { 0 })
            | (if e.ins_addr.is_some() {
                E_HAS_INS_ADDR
            } else {
                0
            })
            | (if e.stmt_idx.is_some() {
                E_HAS_STMT_IDX
            } else {
                0
            });
    }

    fn edge(&self) -> Edge {
        Edge {
            kind: self.kind,
            present: self.present,
            outside: self.outside(),
            ins_addr: (self.bits & E_HAS_INS_ADDR != 0).then_some(self.ins_addr),
            stmt_idx: (self.bits & E_HAS_STMT_IDX != 0).then_some(self.stmt_idx),
            confirmed: self.bits & E_CONFIRMED != 0,
        }
    }

    fn outside(&self) -> bool {
        self.bits & E_OUTSIDE != 0
    }

    fn has_kind(&self, kind: EdgeKind) -> bool {
        self.present & PRESENT_TYPE != 0 && self.kind == kind
    }

    /// Whether the edge is in the local (intra-function) view.
    fn is_local(&self) -> bool {
        self.present & PRESENT_TYPE != 0
            && matches!(
                self.kind,
                EdgeKind::Transition | EdgeKind::Exception | EdgeKind::FakeReturn
            )
            && !(self.present & PRESENT_OUTSIDE != 0 && self.outside())
    }
}

/// What the graph knows about one address: its nodes, and its entries in the `local_at`, `addr_to_block` and
/// `block_sizes` maps of `Function`.
#[derive(Clone, Copy, Debug)]
struct AddrRec {
    addr: u64,
    /// The first node at this address; the others follow through `Node::next_at_addr`.
    head: u32,
    /// `addr_to_block[addr]`
    block: u32,
    /// `local_at[addr]`
    local: u32,
    /// `block_sizes[addr]` when `has_size`
    size: u32,
    has_size: bool,
}

/// What few graphs have: the hash indexes of large tables, and user-supplied bytes.
#[derive(Clone, Default)]
struct Side {
    /// address -> index into `addrs`; filled once `addrs` has `INDEX_MIN_LEN` entries
    addr_index: FxHashMap<u64, u32>,
    /// call site address -> index into `call_sites`; filled once `call_sites` has `INDEX_MIN_LEN` entries
    call_index: FxHashMap<u64, u32>,
    /// `(src, dst)` -> edge slot, for the out-edges of hub nodes
    hub_edges: FxHashMap<(u32, u32), u32>,
    /// User-supplied bytes for blocks, by node id.
    node_bytes: FxHashMap<u32, Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    func_addr: u64,
    nodes: Vec<NodeRec>,
    edges: Vec<(u32, u32, Edge)>,
    startpoint: Option<u32>,
    local_at: Vec<(u64, u32)>,
    addr_to_block: Vec<(u64, u32)>,
    block_sizes: Vec<(u64, u32)>,
    call_sites: Vec<(u64, Option<u64>, Option<u64>)>,
    /// User-supplied bytes for blocks; indexed by node ID.
    node_bytes: Vec<(u32, Vec<u8>)>,
}

#[pyclass(module = "angr.rustylib.function_graph")]
#[derive(Clone)]
pub struct FunctionGraph {
    func_addr: u64,
    nodes: Vec<Node>,
    edges: Vec<EdgeSlot>,
    /// One record per address that a node or a map entry has.
    addrs: Vec<AddrRec>,
    /// Indices into `addrs` of the local blocks, in the insertion order of `local_at`.
    locals: Vec<u32>,
    /// `(call site, target, return address)` in insertion order.
    call_sites: Vec<(u64, Option<u64>, Option<u64>)>,
    startpoint: Option<u32>,
    /// The first free slot of `edges`.
    free_edge: u32,
    n_edges: u32,
    side: Option<Box<Side>>,
}

/// Walks an edge list.
struct EdgeIter<'a> {
    edges: &'a [EdgeSlot],
    cur: u32,
    out: bool,
}

impl<'a> Iterator for EdgeIter<'a> {
    type Item = &'a EdgeSlot;

    fn next(&mut self) -> Option<&'a EdgeSlot> {
        if self.cur == NIL {
            return None;
        }
        let e = &self.edges[self.cur as usize];
        self.cur = if self.out { e.next_out } else { e.next_in };
        Some(e)
    }
}

impl FunctionGraph {
    /// Give back the unused capacity of the tables.
    pub fn shrink(&mut self) {
        self.nodes.shrink_to_fit();
        self.edges.shrink_to_fit();
        self.addrs.shrink_to_fit();
        self.locals.shrink_to_fit();
        self.call_sites.shrink_to_fit();
    }

    pub fn new(func_addr: u64) -> Self {
        FunctionGraph {
            func_addr,
            nodes: Vec::new(),
            edges: Vec::new(),
            addrs: Vec::new(),
            locals: Vec::new(),
            call_sites: Vec::new(),
            startpoint: None,
            free_edge: NIL,
            n_edges: 0,
            side: None,
        }
    }

    /// Wrap a graph in a Python object that the cycle collector does not track. A FunctionGraph holds no Python
    /// references, so it can never be part of a cycle; untracking it keeps it out of every collection.
    pub fn untracked(py: Python<'_>, graph: FunctionGraph) -> PyResult<Py<FunctionGraph>> {
        let obj = Py::new(py, graph)?;
        // SAFETY: obj is a live, GC-tracked object that we own a reference to
        unsafe { pyo3::ffi::PyObject_GC_UnTrack(obj.as_ptr().cast()) };
        Ok(obj)
    }

    /// Whether a node has user-supplied bytes.
    pub fn has_node_bytes(&self, idx: u32) -> bool {
        self.side
            .as_ref()
            .is_some_and(|s| s.node_bytes.contains_key(&idx))
    }

    fn bytes_of(&self, idx: u32) -> Option<&Vec<u8>> {
        self.side.as_ref()?.node_bytes.get(&idx)
    }

    fn side_mut(&mut self) -> &mut Side {
        self.side.get_or_insert_default()
    }

    fn node_ref(&self, idx: u32) -> PyResult<&Node> {
        self.nodes
            .get(idx as usize)
            .ok_or_else(|| PyKeyError::new_err(format!("no node with id {idx}")))
    }

    // --- addresses -----------------------------------------------------------------------------

    /// The index of the record of an address.
    fn addr_rec(&self, addr: u64) -> Option<usize> {
        if self.addrs.len() >= INDEX_MIN_LEN {
            return self
                .side
                .as_ref()?
                .addr_index
                .get(&addr)
                .map(|&i| i as usize);
        }
        self.addrs.iter().position(|r| r.addr == addr)
    }

    fn rec(&self, addr: u64) -> Option<&AddrRec> {
        self.addr_rec(addr).map(|i| &self.addrs[i])
    }

    /// The index of the record of an address, which is created if missing.
    fn addr_rec_or_new(&mut self, addr: u64) -> usize {
        if let Some(i) = self.addr_rec(addr) {
            return i;
        }
        let i = self.addrs.len();
        self.addrs.push(AddrRec {
            addr,
            head: NIL,
            block: NIL,
            local: NIL,
            size: 0,
            has_size: false,
        });
        if self.addrs.len() == INDEX_MIN_LEN {
            let index: FxHashMap<u64, u32> = self
                .addrs
                .iter()
                .enumerate()
                .map(|(i, r)| (r.addr, i as u32))
                .collect();
            self.side_mut().addr_index = index;
        } else if self.addrs.len() > INDEX_MIN_LEN {
            self.side_mut().addr_index.insert(addr, i as u32);
        }
        i
    }

    fn local_get(&self, addr: u64) -> Option<u32> {
        self.rec(addr).map(|r| r.local).filter(|&i| i != NIL)
    }

    /// `local_at[addr] = idx`: a new key goes to the end, an existing key keeps its position.
    fn local_insert(&mut self, addr: u64, idx: u32) {
        let r = self.addr_rec_or_new(addr);
        if self.addrs[r].local == NIL {
            self.locals.push(r as u32);
        }
        self.addrs[r].local = idx;
    }

    fn local_remove(&mut self, addr: u64) {
        if let Some(r) = self.addr_rec(addr)
            && self.addrs[r].local != NIL
        {
            self.addrs[r].local = NIL;
            self.locals.retain(|&x| x as usize != r);
        }
    }

    fn local_iter(&self) -> impl Iterator<Item = (u64, u32)> + '_ {
        self.locals.iter().map(|&r| {
            let rec = &self.addrs[r as usize];
            (rec.addr, rec.local)
        })
    }

    fn block_get(&self, addr: u64) -> Option<u32> {
        self.rec(addr).map(|r| r.block).filter(|&i| i != NIL)
    }

    fn block_insert(&mut self, addr: u64, idx: u32) {
        let r = self.addr_rec_or_new(addr);
        self.addrs[r].block = idx;
    }

    fn size_get(&self, addr: u64) -> Option<u32> {
        self.rec(addr).filter(|r| r.has_size).map(|r| r.size)
    }

    fn size_insert(&mut self, addr: u64, size: u32) {
        let r = self.addr_rec_or_new(addr);
        self.addrs[r].size = size;
        self.addrs[r].has_size = true;
    }

    // --- nodes ---------------------------------------------------------------------------------

    fn find_key(&self, key: NodeKey) -> Option<u32> {
        let mut cur = self.rec(key.1)?.head;
        while cur != NIL {
            let n = &self.nodes[cur as usize];
            if n.key() == key {
                return Some(cur);
            }
            cur = n.next_at_addr;
        }
        None
    }

    fn new_entry(
        &mut self,
        kind: NodeKind,
        addr: u64,
        size: u32,
        thumb: bool,
        delta: i32,
        disc: u32,
    ) -> u32 {
        let idx = self.nodes.len() as u32;
        let r = self.addr_rec_or_new(addr);
        self.nodes.push(Node {
            addr,
            size,
            delta,
            first_out: NIL,
            last_out: NIL,
            first_in: NIL,
            last_in: NIL,
            next_at_addr: self.addrs[r].head,
            disc,
            kind,
            bits: if thumb { N_THUMB } else { 0 },
            flags: 0,
        });
        self.addrs[r].head = idx;
        idx
    }

    /// The identity of a node is `(kind, addr, size, thumb, disc)`. We only record `delta`.
    fn find_or_create(
        &mut self,
        kind: NodeKind,
        addr: u64,
        size: u32,
        thumb: bool,
        delta: i32,
        disc: u32,
    ) -> (u32, bool) {
        match self.find_key((kind, addr, size, thumb, disc)) {
            Some(idx) => (idx, false),
            None => (self.new_entry(kind, addr, size, thumb, delta, disc), true),
        }
    }

    // --- edges ---------------------------------------------------------------------------------

    fn outs(&self, idx: u32) -> EdgeIter<'_> {
        EdgeIter {
            edges: &self.edges,
            cur: self.nodes[idx as usize].first_out,
            out: true,
        }
    }

    /// `CFGBase._nodes_reached_by_startpoint`. `callee_returning` gives the returning status of a callee address.
    pub(crate) fn reached_nodes(
        &self,
        callee_returning: impl Fn(u64) -> Option<bool>,
    ) -> Option<(FxHashSet<u32>, FxHashSet<u32>)> {
        let mut reached = FxHashSet::default();
        let mut undecided = FxHashSet::default();
        let mut undecided_return_sites = Vec::new();
        let mut queue = vec![self.startpoint?];
        for in_undecided in [false, true] {
            while let Some(node) = queue.pop() {
                if reached.contains(&node) || undecided.contains(&node) {
                    continue;
                }
                if in_undecided {
                    undecided.insert(node);
                } else {
                    reached.insert(node);
                }
                if self.nodes[node as usize].kind == NodeKind::Func {
                    continue;
                }

                let mut has_callee = false;
                let mut any_returning = false;
                let mut any_unknown = false;
                for e in self.outs(node).filter(|e| e.has_kind(EdgeKind::Call)) {
                    has_callee = true;
                    match callee_returning(self.nodes[e.dst as usize].addr) {
                        Some(true) => any_returning = true,
                        Some(false) => {}
                        None => any_unknown = true,
                    }
                }
                let returns = any_returning || !has_callee;
                for e in self.outs(node).filter(|e| !e.has_kind(EdgeKind::Call)) {
                    if !e.has_kind(EdgeKind::FakeReturn) || returns || (any_unknown && in_undecided)
                    {
                        queue.push(e.dst);
                    } else if any_unknown {
                        undecided_return_sites.push(e.dst);
                    }
                }
            }
            queue.append(&mut undecided_return_sites);
        }
        Some((reached, undecided))
    }

    fn ins(&self, idx: u32) -> EdgeIter<'_> {
        EdgeIter {
            edges: &self.edges,
            cur: self.nodes[idx as usize].first_in,
            out: false,
        }
    }

    /// The slot of an edge.
    fn find_edge(&self, src: u32, dst: u32) -> Option<u32> {
        let n = self.nodes.get(src as usize)?;
        if n.is_hub() {
            return self.side.as_ref()?.hub_edges.get(&(src, dst)).copied();
        }
        let mut cur = n.first_out;
        while cur != NIL {
            let e = &self.edges[cur as usize];
            if e.dst == dst {
                return Some(cur);
            }
            cur = e.next_out;
        }
        None
    }

    fn slot(&self, src: u32, dst: u32) -> Option<&EdgeSlot> {
        self.find_edge(src, dst).map(|s| &self.edges[s as usize])
    }

    /// Appends a new edge to the edge lists of its ends. The edge must not exist.
    fn link_edge(&mut self, src: u32, dst: u32, edge: &Edge) {
        let slot = EdgeSlot::new(src, dst, edge);
        let s = if self.free_edge != NIL {
            let s = self.free_edge;
            self.free_edge = self.edges[s as usize].next_out;
            self.edges[s as usize] = slot;
            s
        } else {
            self.edges.push(slot);
            (self.edges.len() - 1) as u32
        };
        let last_out = self.nodes[src as usize].last_out;
        if last_out == NIL {
            self.nodes[src as usize].first_out = s;
        } else {
            self.edges[last_out as usize].next_out = s;
        }
        self.nodes[src as usize].last_out = s;
        let last_in = self.nodes[dst as usize].last_in;
        if last_in == NIL {
            self.nodes[dst as usize].first_in = s;
        } else {
            self.edges[last_in as usize].next_in = s;
        }
        self.nodes[dst as usize].last_in = s;
        self.n_edges += 1;

        if self.nodes[src as usize].is_hub() {
            self.side_mut().hub_edges.insert((src, dst), s);
        } else if self.outs(src).nth(HUB_MIN_DEGREE).is_some() {
            self.nodes[src as usize].bits |= N_HUB;
            let all: Vec<(u32, u32)> = {
                let mut out = Vec::new();
                let mut cur = self.nodes[src as usize].first_out;
                while cur != NIL {
                    out.push((self.edges[cur as usize].dst, cur));
                    cur = self.edges[cur as usize].next_out;
                }
                out
            };
            let hub = &mut self.side_mut().hub_edges;
            for (d, slot) in all {
                hub.insert((src, d), slot);
            }
        }
    }

    fn insert_edge(&mut self, src: u32, dst: u32, edge: Edge) -> bool {
        if let Some(s) = self.find_edge(src, dst) {
            let mut merged = self.edges[s as usize].edge();
            merged.merge(&edge);
            self.edges[s as usize].set(&merged);
            return false;
        }
        self.nodes[src as usize].set_in_graph(true);
        self.nodes[dst as usize].set_in_graph(true);
        self.link_edge(src, dst, &edge);
        true
    }

    /// Takes a slot out of the out-list of its source.
    fn unlink_out(&mut self, s: u32) {
        let (src, next) = {
            let e = &self.edges[s as usize];
            (e.src as usize, e.next_out)
        };
        let mut prev = NIL;
        let mut cur = self.nodes[src].first_out;
        while cur != s {
            prev = cur;
            cur = self.edges[cur as usize].next_out;
        }
        if prev == NIL {
            self.nodes[src].first_out = next;
        } else {
            self.edges[prev as usize].next_out = next;
        }
        if self.nodes[src].last_out == s {
            self.nodes[src].last_out = prev;
        }
    }

    /// Takes a slot out of the in-list of its destination.
    fn unlink_in(&mut self, s: u32) {
        let (dst, next) = {
            let e = &self.edges[s as usize];
            (e.dst as usize, e.next_in)
        };
        let mut prev = NIL;
        let mut cur = self.nodes[dst].first_in;
        while cur != s {
            prev = cur;
            cur = self.edges[cur as usize].next_in;
        }
        if prev == NIL {
            self.nodes[dst].first_in = next;
        } else {
            self.edges[prev as usize].next_in = next;
        }
        if self.nodes[dst].last_in == s {
            self.nodes[dst].last_in = prev;
        }
    }

    /// Frees a slot that is in no list anymore.
    fn free_slot(&mut self, s: u32) {
        let (src, dst) = (self.edges[s as usize].src, self.edges[s as usize].dst);
        if self.nodes[src as usize].is_hub()
            && let Some(side) = self.side.as_mut()
        {
            side.hub_edges.remove(&(src, dst));
        }
        self.edges[s as usize].next_out = self.free_edge;
        self.free_edge = s;
        self.n_edges -= 1;
    }

    fn delete_edge(&mut self, src: u32, dst: u32) -> bool {
        let Some(s) = self.find_edge(src, dst) else {
            return false;
        };
        self.unlink_out(s);
        self.unlink_in(s);
        self.free_slot(s);
        true
    }

    fn detach_node(&mut self, idx: u32) -> bool {
        if !self.nodes[idx as usize].in_graph() {
            return false;
        }
        self.nodes[idx as usize].set_in_graph(false);
        let mut cur = self.nodes[idx as usize].first_out;
        while cur != NIL {
            let next = self.edges[cur as usize].next_out;
            self.unlink_in(cur);
            self.free_slot(cur);
            cur = next;
        }
        self.nodes[idx as usize].first_out = NIL;
        self.nodes[idx as usize].last_out = NIL;
        let mut cur = self.nodes[idx as usize].first_in;
        while cur != NIL {
            let next = self.edges[cur as usize].next_in;
            self.unlink_out(cur);
            self.free_slot(cur);
            cur = next;
        }
        self.nodes[idx as usize].first_in = NIL;
        self.nodes[idx as usize].last_in = NIL;
        true
    }

    fn local_succs(&self, idx: u32) -> impl Iterator<Item = u32> + '_ {
        self.outs(idx).filter(|e| e.is_local()).map(|e| e.dst)
    }

    fn graph_nodes(&self) -> impl Iterator<Item = u32> + '_ {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.in_graph())
            .map(|(i, _)| i as u32)
    }

    /// Every edge, in networkx iteration order.
    fn edge_dicts<'py>(
        py: Python<'py>,
        edges: Vec<(u32, u32, Edge)>,
    ) -> PyResult<Vec<(u32, u32, Bound<'py, PyDict>)>> {
        edges
            .into_iter()
            .map(|(u, v, e)| Ok((u, v, e.to_dict(py)?)))
            .collect()
    }

    fn all_edges(&self) -> impl Iterator<Item = &EdgeSlot> + '_ {
        self.graph_nodes().flat_map(move |u| self.outs(u))
    }

    fn nodes_with_flag(&self, bit: u8) -> Vec<u32> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.flags & bit != 0)
            .map(|(i, _)| i as u32)
            .collect()
    }

    fn call_site_pos(&self, addr: u64) -> Option<usize> {
        if self.call_sites.len() >= INDEX_MIN_LEN {
            return self
                .side
                .as_ref()?
                .call_index
                .get(&addr)
                .map(|&i| i as usize);
        }
        self.call_sites.iter().position(|c| c.0 == addr)
    }

    #[cfg(test)]
    fn to_payload(&self) -> Payload {
        self.to_payload_with_discs().0
    }

    /// Return the payload and `(remapped node id, disc)` for every kept node with a non-zero disc.
    fn to_payload_with_discs(&self) -> (Payload, Vec<(u32, u32)>) {
        let mut keep = vec![false; self.nodes.len()];
        for (i, n) in self.nodes.iter().enumerate() {
            keep[i] = n.in_graph() || n.flags != 0;
        }
        for r in &self.addrs {
            if r.local != NIL {
                keep[r.local as usize] = true;
            }
            if r.block != NIL {
                keep[r.block as usize] = true;
            }
        }
        if let Some(sp) = self.startpoint {
            keep[sp as usize] = true;
        }
        let mut remap = vec![u32::MAX; self.nodes.len()];
        let mut nodes = Vec::new();
        let mut node_bytes = Vec::new();
        let mut discs = Vec::new();
        for (i, n) in self.nodes.iter().enumerate() {
            if keep[i] {
                remap[i] = nodes.len() as u32;
                if n.disc != 0 {
                    discs.push((remap[i], n.disc));
                }
                nodes.push(NodeRec {
                    addr: n.addr,
                    size: n.size,
                    kind: n.kind,
                    thumb: n.thumb(),
                    in_graph: n.in_graph(),
                    flags: n.flags,
                    delta: n.delta,
                });
                if let Some(b) = self.bytes_of(i as u32) {
                    node_bytes.push((remap[i], b.clone()));
                }
            }
        }
        let edges = self
            .all_edges()
            .map(|e| (remap[e.src as usize], remap[e.dst as usize], e.edge()))
            .collect();
        let mut block_sizes: Vec<(u64, u32)> = self
            .addrs
            .iter()
            .filter(|r| r.has_size)
            .map(|r| (r.addr, r.size))
            .collect();
        block_sizes.sort_unstable();
        let mut addr_to_block: Vec<(u64, u32)> = self
            .addrs
            .iter()
            .filter(|r| r.block != NIL)
            .map(|r| (r.addr, remap[r.block as usize]))
            .collect();
        addr_to_block.sort_unstable();
        let payload = Payload {
            func_addr: self.func_addr,
            nodes,
            edges,
            startpoint: self.startpoint.map(|i| remap[i as usize]),
            local_at: self
                .local_iter()
                .map(|(a, i)| (a, remap[i as usize]))
                .collect(),
            addr_to_block,
            block_sizes,
            call_sites: self.call_sites.clone(),
            node_bytes,
        };
        (payload, discs)
    }

    fn from_payload(p: Payload) -> PyResult<Self> {
        Self::from_payload_with_discs(p, Vec::new())
    }

    fn from_payload_with_discs(p: Payload, discs: Vec<(u32, u32)>) -> PyResult<Self> {
        let n = p.nodes.len();
        let mut disc_of = vec![0u32; n];
        for (i, disc) in discs {
            *disc_of.get_mut(i as usize).ok_or_else(|| {
                PyValueError::new_err("corrupt FunctionGraph payload: node id out of range")
            })? = disc;
        }
        let check = |idx: u32| -> PyResult<u32> {
            if (idx as usize) < n {
                Ok(idx)
            } else {
                Err(PyValueError::new_err(
                    "corrupt FunctionGraph payload: node id out of range",
                ))
            }
        };
        let mut g = FunctionGraph::new(p.func_addr);
        g.nodes.reserve_exact(n);
        g.edges.reserve_exact(p.edges.len());
        for (i, node) in p.nodes.iter().enumerate() {
            let idx = g.new_entry(
                node.kind, node.addr, node.size, node.thumb, node.delta, disc_of[i],
            );
            let entry = &mut g.nodes[idx as usize];
            entry.set_in_graph(node.in_graph);
            entry.flags = node.flags;
        }
        g.startpoint = p.startpoint.map(check).transpose()?;
        for (a, s) in p.block_sizes {
            g.size_insert(a, s);
        }
        for (a, t, r) in p.call_sites {
            g.put_call_site(a, t, r);
        }
        for (i, b) in p.node_bytes {
            let i = check(i)?;
            g.side_mut().node_bytes.insert(i, b);
        }
        for (src, dst, edge) in p.edges {
            check(src)?;
            check(dst)?;
            match g.find_edge(src, dst) {
                Some(s) => g.edges[s as usize].set(&edge),
                None => g.link_edge(src, dst, &edge),
            }
        }
        for (a, i) in p.local_at {
            g.local_insert(a, check(i)?);
        }
        for (a, i) in p.addr_to_block {
            g.block_insert(a, check(i)?);
        }
        g.addrs.shrink_to_fit();
        g.locals.shrink_to_fit();
        g.call_sites.shrink_to_fit();
        Ok(g)
    }

    /// `call_sites[addr] = (target, ret)`: a new key goes to the end, an existing key keeps its position.
    fn put_call_site(&mut self, addr: u64, target: Option<u64>, ret: Option<u64>) {
        if let Some(i) = self.call_site_pos(addr) {
            self.call_sites[i] = (addr, target, ret);
            return;
        }
        let i = self.call_sites.len();
        self.call_sites.push((addr, target, ret));
        if self.call_sites.len() == INDEX_MIN_LEN {
            let index: FxHashMap<u64, u32> = self
                .call_sites
                .iter()
                .enumerate()
                .map(|(i, c)| (c.0, i as u32))
                .collect();
            self.side_mut().call_index = index;
        } else if self.call_sites.len() > INDEX_MIN_LEN {
            self.side_mut().call_index.insert(addr, i as u32);
        }
    }

    /// The bytes of `to_bytes`.
    pub(crate) fn encode(&self) -> PyResult<Vec<u8>> {
        let err = |e: postcard::Error| PyValueError::new_err(format!("FunctionGraph.to_bytes: {e}"));
        let (payload, discs) = self.to_payload_with_discs();
        let version = if discs.is_empty() {
            FORMAT_VERSION
        } else {
            FORMAT_VERSION_DISC
        };
        let mut out = vec![version];
        postcard::to_io(&payload, &mut out).map_err(err)?;
        if !discs.is_empty() {
            postcard::to_io(&discs, &mut out).map_err(err)?;
        }
        Ok(out)
    }

    pub(crate) fn decode(data: &[u8]) -> PyResult<Self> {
        match data.split_first() {
            Some((&FORMAT_VERSION, rest)) => {
                let payload: Payload = postcard::from_bytes(rest)
                    .map_err(|e| PyValueError::new_err(format!("FunctionGraph.from_bytes: {e}")))?;
                Self::from_payload(payload)
            }
            Some((&FORMAT_VERSION_DISC, rest)) => {
                let err = |e: postcard::Error| {
                    PyValueError::new_err(format!("FunctionGraph.from_bytes: {e}"))
                };
                let (payload, rest): (Payload, &[u8]) =
                    postcard::take_from_bytes(rest).map_err(err)?;
                let discs: Vec<(u32, u32)> = postcard::from_bytes(rest).map_err(err)?;
                Self::from_payload_with_discs(payload, discs)
            }
            Some((v, _)) => Err(PyValueError::new_err(format!(
                "unsupported FunctionGraph blob format version {v}; only versions {FORMAT_VERSION} and {FORMAT_VERSION_DISC} are readable"
            ))),
            None => Err(PyValueError::new_err("empty FunctionGraph payload")),
        }
    }
}

#[pymethods]
impl FunctionGraph {
    #[new]
    fn py_new(py: Python<'_>, func_addr: u64) -> PyResult<Py<Self>> {
        Self::untracked(py, Self::new(func_addr))
    }

    #[getter]
    pub fn func_addr(&self) -> u64 {
        self.func_addr
    }

    pub fn copy(&self, py: Python<'_>) -> PyResult<Py<Self>> {
        Self::untracked(py, self.clone())
    }

    fn __repr__(&self) -> String {
        format!(
            "<FunctionGraph {:#x}: {} nodes, {} edges>",
            self.func_addr,
            self.number_of_nodes(),
            self.n_edges
        )
    }

    // --- nodes ---------------------------------------------------------------------------------

    pub fn number_of_nodes(&self) -> usize {
        self.graph_nodes().count()
    }

    pub fn number_of_edges(&self) -> usize {
        self.n_edges as usize
    }

    /// E - N + 2.
    pub fn cyclomatic_complexity(&self) -> i64 {
        self.number_of_edges() as i64 - self.number_of_nodes() as i64 + 2
    }

    /// Insert a node into the graph (networkx `add_node`). Returns `(id, created)`.
    #[pyo3(signature = (kind, addr, size, thumb, delta=0, disc=0))]
    pub fn add_node(
        &mut self,
        kind: NodeKind,
        addr: u64,
        size: u32,
        thumb: bool,
        delta: i32,
        disc: u32,
    ) -> (u32, bool) {
        let (idx, created) = self.find_or_create(kind, addr, size, thumb, delta, disc);
        self.nodes[idx as usize].set_in_graph(true);
        (idx, created)
    }

    /// `delta` of a node id: its bytes live at `addr + delta`.
    pub fn node_delta(&self, idx: u32) -> PyResult<i32> {
        Ok(self.node_ref(idx)?.delta)
    }

    /// The user-supplied bytes of a node, or None if its bytes come from the loader.
    pub fn node_bytes<'py>(
        &self,
        py: Python<'py>,
        idx: u32,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        self.node_ref(idx)?;
        Ok(self.bytes_of(idx).map(|b| PyBytes::new(py, b)))
    }

    /// Store user-supplied bytes for a node.
    pub fn set_node_bytes(&mut self, idx: u32, data: &[u8]) -> PyResult<()> {
        self.node_ref(idx)?;
        self.side_mut().node_bytes.insert(idx, data.to_vec());
        Ok(())
    }

    /// Port of `Function._register_node`. Returns `(id, created, new_local, changed)`: `created` tells the
    /// caller that the id is fresh and it should keep the incoming CodeNode object as the canonical object for
    /// it; `changed` is False only on the early-return path (an equal local node was already registered).
    #[pyo3(signature = (is_local, kind, addr, size, thumb, delta=0, disc=0))]
    #[expect(clippy::too_many_arguments)]
    pub fn register_node(
        &mut self,
        is_local: bool,
        kind: NodeKind,
        addr: u64,
        size: u32,
        thumb: bool,
        delta: i32,
        disc: u32,
    ) -> (u32, bool, bool, bool) {
        let key = (kind, addr, size, thumb, disc);
        if is_local
            && let Some(idx) = self.local_get(addr)
            && self.nodes[idx as usize].key() == key
        {
            return (idx, false, false, false);
        }
        let (idx, created) = self.find_or_create(kind, addr, size, thumb, delta, disc);
        // the node has this address, so its record exists
        let r = self.addr_rec_or_new(addr);
        if !self.addrs[r].has_size {
            self.nodes[idx as usize].set_in_graph(true);
        }
        if !self.addrs[r].has_size || self.addrs[r].size == 0 {
            self.addrs[r].size = size;
            self.addrs[r].has_size = true;
        }
        if addr == self.func_addr {
            let startpoint_is_hook = self
                .startpoint
                .map(|s| self.nodes[s as usize].kind == NodeKind::Hook)
                .unwrap_or(false);
            if !startpoint_is_hook {
                self.startpoint = Some(idx);
            }
        }
        let mut new_local = false;
        if is_local && self.addrs[r].local == NIL {
            self.addrs[r].local = idx;
            self.locals.push(r as u32);
            new_local = true;
        }
        if kind == NodeKind::Block && self.addrs[r].block == NIL {
            self.addrs[r].block = idx;
        }
        (idx, created, new_local, true)
    }

    #[pyo3(signature = (kind, addr, size, thumb, disc=0))]
    pub fn find_node(
        &self,
        kind: NodeKind,
        addr: u64,
        size: u32,
        thumb: bool,
        disc: u32,
    ) -> Option<u32> {
        self.find_key((kind, addr, size, thumb, disc))
    }

    pub fn contains_node(&self, idx: u32) -> bool {
        self.nodes
            .get(idx as usize)
            .map(|n| n.in_graph())
            .unwrap_or(false)
    }

    /// `(kind, addr, size, thumb)` of a node id.
    pub fn node(&self, idx: u32) -> PyResult<(NodeKind, u64, u32, bool)> {
        let n = self.node_ref(idx)?;
        Ok((n.kind, n.addr, n.size, n.thumb()))
    }

    pub fn node_addr(&self, idx: u32) -> PyResult<u64> {
        Ok(self.node_ref(idx)?.addr)
    }

    pub fn node_size(&self, idx: u32) -> PyResult<u32> {
        Ok(self.node_ref(idx)?.size)
    }

    pub fn node_kind(&self, idx: u32) -> PyResult<NodeKind> {
        Ok(self.node_ref(idx)?.kind)
    }

    pub fn node_disc(&self, idx: u32) -> PyResult<u32> {
        Ok(self.node_ref(idx)?.disc)
    }

    /// True if any node has a non-zero disc.
    pub fn has_discs(&self) -> bool {
        self.nodes.iter().any(|n| n.disc != 0)
    }

    /// IDs of all graph members, in insertion order.
    pub fn nodes(&self) -> Vec<u32> {
        self.graph_nodes().collect()
    }

    /// Remove a node and its edges from the graph. Maps and flags that refer to it are left untouched.
    pub fn remove_node(&mut self, idx: u32) -> PyResult<bool> {
        self.node_ref(idx)?;
        Ok(self.detach_node(idx))
    }

    // --- edges ---------------------------------------------------------------------------------

    /// Missing nodes are added to the graph. Returns True if the edge is new.
    #[pyo3(signature = (src, dst, kind, present, outside=false, ins_addr=None, stmt_idx=None, confirmed=false))]
    #[expect(clippy::too_many_arguments)]
    pub fn add_edge(
        &mut self,
        src: u32,
        dst: u32,
        kind: EdgeKind,
        present: u8,
        outside: bool,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
        confirmed: bool,
    ) -> PyResult<bool> {
        self.node_ref(src)?;
        self.node_ref(dst)?;
        Ok(self.insert_edge(
            src,
            dst,
            Edge {
                kind,
                present,
                outside,
                ins_addr,
                stmt_idx,
                confirmed,
            },
        ))
    }

    pub fn remove_edge(&mut self, src: u32, dst: u32) -> bool {
        self.delete_edge(src, dst)
    }

    pub fn has_edge(&self, src: u32, dst: u32) -> bool {
        self.find_edge(src, dst).is_some()
    }

    /// The edge-data dict of an edge, or None.
    pub fn edge_data<'py>(
        slf: &Bound<'py, Self>,
        src: u32,
        dst: u32,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        // Building a dict may run Python code, so we release the borrow before we build the dicts
        let edge = slf.shared()?.slot(src, dst).map(|e| e.edge());
        edge.map(|e| e.to_dict(slf.py())).transpose()
    }

    pub fn set_edge_confirmed(&mut self, src: u32, dst: u32, confirmed: bool) -> PyResult<()> {
        let s = self
            .find_edge(src, dst)
            .ok_or_else(|| PyKeyError::new_err(format!("no edge ({src}, {dst})")))?;
        let edge = &mut self.edges[s as usize];
        if confirmed {
            edge.bits |= E_CONFIRMED;
        } else {
            edge.bits &= !E_CONFIRMED;
        }
        edge.present |= PRESENT_CONFIRMED;
        Ok(())
    }

    pub fn edge_kind(&self, src: u32, dst: u32) -> Option<EdgeKind> {
        self.slot(src, dst)
            .filter(|e| e.present & PRESENT_TYPE != 0)
            .map(|e| e.kind)
    }

    pub fn edge_is_outside(&self, src: u32, dst: u32) -> Option<bool> {
        self.slot(src, dst)
            .map(|e| e.present & PRESENT_OUTSIDE != 0 && e.outside())
    }

    pub fn edge_confirmed(&self, src: u32, dst: u32) -> Option<Option<bool>> {
        self.slot(src, dst)
            .map(|e| (e.present & PRESENT_CONFIRMED != 0).then_some(e.bits & E_CONFIRMED != 0))
    }

    /// `(src, dst)` pairs in networkx iteration order.
    pub fn edges(&self) -> Vec<(u32, u32)> {
        self.all_edges().map(|e| (e.src, e.dst)).collect()
    }

    /// `(src, dst, data)` triples in networkx iteration order.
    pub fn edges_with_data<'py>(
        slf: &Bound<'py, Self>,
    ) -> PyResult<Vec<(u32, u32, Bound<'py, PyDict>)>> {
        let edges: Vec<(u32, u32, Edge)> = slf
            .shared()?
            .all_edges()
            .map(|e| (e.src, e.dst, e.edge()))
            .collect();
        Self::edge_dicts(slf.py(), edges)
    }

    /// Edges of the local (intra-function) view, with data.
    pub fn local_edges_with_data<'py>(
        slf: &Bound<'py, Self>,
    ) -> PyResult<Vec<(u32, u32, Bound<'py, PyDict>)>> {
        let edges: Vec<(u32, u32, Edge)> = slf
            .shared()?
            .all_edges()
            .filter(|e| e.is_local())
            .map(|e| (e.src, e.dst, e.edge()))
            .collect();
        Self::edge_dicts(slf.py(), edges)
    }

    /// `(src, dst)` pairs of the edges of the local (intra-function) view.
    pub fn local_edges(&self) -> Vec<(u32, u32)> {
        self.all_edges()
            .filter(|e| e.is_local())
            .map(|e| (e.src, e.dst))
            .collect()
    }

    /// First function, hook or syscall successor in transition graph order. A jump table may
    /// have thousands of block successors, none of which need a Python object for this query.
    pub fn first_non_block_successor(&self, idx: u32) -> PyResult<Option<u32>> {
        self.node_ref(idx)?;
        Ok(self
            .outs(idx)
            .map(|e| e.dst)
            .find(|&dst| self.nodes[dst as usize].kind != NodeKind::Block))
    }

    /// Successors of a node in the local view, in edge insertion order.
    pub fn local_successors(&self, idx: u32) -> PyResult<Vec<(u32, EdgeKind)>> {
        self.node_ref(idx)?;
        Ok(self
            .outs(idx)
            .filter(|e| e.is_local())
            .map(|e| (e.dst, e.kind))
            .collect())
    }

    /// The local view is populated in source node order, including for edges inserted later.
    pub fn local_predecessors(&self, idx: u32) -> PyResult<Vec<u32>> {
        self.node_ref(idx)?;
        let mut preds: Vec<_> = self
            .ins(idx)
            .filter(|e| e.is_local())
            .map(|e| e.src)
            .collect();
        preds.sort_unstable();
        Ok(preds)
    }

    /// Reverse DFS postorder from the entry point, restricted to the nodes contributing to
    /// `targets` in a single forward pass. Predecessors visited later cannot supply state yet.
    pub fn local_rpo_dependencies(&self, targets: Vec<u64>) -> PyResult<Vec<(u32, Vec<u32>)>> {
        let Some(start) = self.startpoint else {
            return Ok(Vec::new());
        };
        // Compute the order on the entire reachable local graph first. Pruning a branch before
        // the DFS could change which incoming edges of a loop are available during the pass.
        let mut visited = vec![false; self.nodes.len()];
        let mut postorder = Vec::new();
        let mut stack = vec![(start, self.outs(start))];
        visited[start as usize] = true;
        while let Some((src, children)) = stack.last_mut() {
            if let Some(e) = children.next() {
                let dst = e.dst;
                if !visited[dst as usize] && e.is_local() {
                    visited[dst as usize] = true;
                    stack.push((dst, self.outs(dst)));
                }
            } else {
                postorder.push(*src);
                stack.pop();
            }
        }

        // Walk backwards through the pass. The still-visited nodes are precisely the reachable
        // ones earlier in reverse postorder. Retain every contributing join, even at skipped blocks.
        let targets: FxHashSet<_> = targets.into_iter().collect();
        let mut needed = vec![false; self.nodes.len()];
        let mut result = Vec::new();
        for idx in postorder {
            let i = idx as usize;
            visited[i] = false;
            if !needed[i] && !targets.contains(&self.nodes[i].addr) {
                continue;
            }
            let mut preds = self.local_predecessors(idx)?;
            preds.retain(|&p| visited[p as usize]);
            for &p in &preds {
                needed[p as usize] = true;
            }
            result.push((idx, preds));
        }
        result.reverse();
        Ok(result)
    }

    pub fn edges_of_kind(&self, kind: EdgeKind) -> Vec<(u32, u32)> {
        self.all_edges()
            .filter(|e| e.has_kind(kind))
            .map(|e| (e.src, e.dst))
            .collect()
    }

    pub fn out_edges(&self, idx: u32) -> PyResult<Vec<(u32, u32)>> {
        self.node_ref(idx)?;
        Ok(self.outs(idx).map(|e| (idx, e.dst)).collect())
    }

    pub fn in_edges(&self, idx: u32) -> PyResult<Vec<(u32, u32)>> {
        self.node_ref(idx)?;
        Ok(self.ins(idx).map(|e| (e.src, idx)).collect())
    }

    pub fn successors(&self, idx: u32) -> PyResult<Vec<u32>> {
        self.node_ref(idx)?;
        Ok(self.outs(idx).map(|e| e.dst).collect())
    }

    pub fn predecessors(&self, idx: u32) -> PyResult<Vec<u32>> {
        self.node_ref(idx)?;
        Ok(self.ins(idx).map(|e| e.src).collect())
    }

    pub fn out_degree(&self, idx: u32) -> PyResult<usize> {
        self.node_ref(idx)?;
        Ok(self.outs(idx).count())
    }

    pub fn in_degree(&self, idx: u32) -> PyResult<usize> {
        self.node_ref(idx)?;
        Ok(self.ins(idx).count())
    }

    // --- local view: reads in the order of the `Function.graph` networkx view, without building it ----------

    /// Whether a node is in the local view (startpoint, a local block, or an end of a local edge).
    pub fn in_local_view(&self, idx: u32) -> bool {
        let Some(n) = self.nodes.get(idx as usize) else {
            return false;
        };
        if self.startpoint == Some(idx) || self.local_get(n.addr) == Some(idx) {
            return true;
        }
        n.in_graph()
            && (self.outs(idx).any(|e| e.is_local()) || self.ins(idx).any(|e| e.is_local()))
    }

    /// Local successors in `Function.graph.successors()` order.
    pub fn local_view_successors(&self, idx: u32) -> PyResult<Vec<u32>> {
        self.node_ref(idx)?;
        Ok(self.local_succs(idx).collect())
    }

    /// Local predecessors in `Function.graph.predecessors()` order (the view adds edges by source id).
    pub fn local_view_predecessors(&self, idx: u32) -> PyResult<Vec<u32>> {
        self.node_ref(idx)?;
        let mut preds: Vec<u32> = self
            .ins(idx)
            .filter(|e| e.is_local())
            .map(|e| e.src)
            .collect();
        preds.sort_unstable();
        Ok(preds)
    }

    /// `(dst, data)` of the local out-edges, in `Function.graph.out_edges(node, data=True)` order.
    pub fn local_out_edges_with_data<'py>(
        slf: &Bound<'py, Self>,
        idx: u32,
    ) -> PyResult<Vec<(u32, Bound<'py, PyDict>)>> {
        let edges: Vec<(u32, Edge)> = {
            let g = slf.shared()?;
            g.node_ref(idx)?;
            g.outs(idx)
                .filter(|e| e.is_local())
                .map(|e| (e.dst, e.edge()))
                .collect()
        };
        edges
            .into_iter()
            .map(|(dst, e)| Ok((dst, e.to_dict(slf.py())?)))
            .collect()
    }

    /// `networkx.dfs_postorder_nodes(Function.graph, source)`.
    pub fn local_dfs_postorder(&self, source: u32) -> PyResult<Vec<u32>> {
        self.node_ref(source)?;
        let mut visited = vec![false; self.nodes.len()];
        let mut out = Vec::new();
        visited[source as usize] = true;
        let mut stack: Vec<(u32, EdgeIter<'_>)> = vec![(source, self.outs(source))];
        while let Some(&mut (parent, ref mut children)) = stack.last_mut() {
            let next = children.find(|e| e.is_local()).map(|e| e.dst);
            match next {
                Some(child) => {
                    if !visited[child as usize] {
                        visited[child as usize] = true;
                        stack.push((child, self.outs(child)));
                    }
                }
                None => {
                    out.push(parent);
                    stack.pop();
                }
            }
        }
        Ok(out)
    }

    /// The first FuncNode/HookNode/SyscallNode successor in `transition_graph.successors()` order, or None
    /// when the node is not in the graph or has none.
    pub fn first_callee_successor(&self, idx: u32) -> Option<u32> {
        let n = self.nodes.get(idx as usize)?;
        if !n.in_graph() {
            return None;
        }
        self.outs(idx).map(|e| e.dst).find(|&v| {
            matches!(
                self.nodes[v as usize].kind,
                NodeKind::Func | NodeKind::Hook | NodeKind::Syscall
            )
        })
    }

    pub fn outgoing_function_targets(&self) -> Vec<(u64, bool)> {
        let mut out = Vec::new();
        for idx in self.graph_nodes() {
            let n = &self.nodes[idx as usize];
            if matches!(n.kind, NodeKind::Hook | NodeKind::Syscall) && n.addr == self.func_addr {
                continue;
            }
            if matches!(n.kind, NodeKind::Func | NodeKind::Hook | NodeKind::Syscall) {
                out.push((n.addr, true));
            } else if self.ins(idx).any(|e| {
                e.has_kind(EdgeKind::Transition) && e.present & PRESENT_OUTSIDE != 0 && e.outside()
            }) {
                out.push((n.addr, false));
            }
        }
        out
    }

    // --- startpoint, local blocks, block sizes ----------------------------------------------------

    #[getter]
    pub fn get_startpoint(&self) -> Option<u32> {
        self.startpoint
    }

    #[setter]
    pub fn set_startpoint(&mut self, idx: Option<u32>) -> PyResult<()> {
        if let Some(i) = idx {
            self.node_ref(i)?;
        }
        self.startpoint = idx;
        Ok(())
    }

    pub fn local_at(&self, addr: u64) -> Option<u32> {
        self.local_get(addr)
    }

    pub fn set_local_at(&mut self, addr: u64, idx: u32) -> PyResult<()> {
        self.node_ref(idx)?;
        self.local_insert(addr, idx);
        Ok(())
    }

    pub fn is_local(&self, addr: u64) -> bool {
        self.local_get(addr).is_some()
    }

    pub fn local_addrs(&self) -> Vec<u64> {
        self.local_iter().map(|(a, _)| a).collect()
    }

    pub fn local_items(&self) -> Vec<(u64, u32)> {
        self.local_iter().collect()
    }

    pub fn local_count(&self) -> usize {
        self.locals.len()
    }

    /// Sum of the recorded block sizes of all local blocks (`Function.size`).
    pub fn local_size(&self) -> u64 {
        self.locals
            .iter()
            .map(|&r| &self.addrs[r as usize])
            .filter(|r| r.has_size)
            .map(|r| r.size as u64)
            .sum()
    }

    pub fn block_node_at(&self, addr: u64) -> Option<u32> {
        self.block_get(addr)
    }

    pub fn set_block_node_at(&mut self, addr: u64, idx: u32) -> PyResult<()> {
        self.node_ref(idx)?;
        self.block_insert(addr, idx);
        Ok(())
    }

    pub fn block_size(&self, addr: u64) -> Option<u32> {
        self.size_get(addr)
    }

    pub fn set_block_size(&mut self, addr: u64, size: u32) {
        self.size_insert(addr, size);
    }

    pub fn has_block_size(&self, addr: u64) -> bool {
        self.size_get(addr).is_some()
    }

    // --- sites and endpoints -------------------------------------------------------------------

    pub fn add_site(&mut self, idx: u32, kind: SiteKind) -> PyResult<()> {
        self.node_ref(idx)?;
        self.nodes[idx as usize].flags |= kind.bit();
        Ok(())
    }

    pub fn has_site(&self, idx: u32, kind: SiteKind) -> PyResult<bool> {
        Ok(self.node_ref(idx)?.flags & kind.bit() != 0)
    }

    pub fn sites(&self, kind: SiteKind) -> Vec<u32> {
        self.nodes_with_flag(kind.bit())
    }

    /// `CFGBase._nodes_reached_by_startpoint` for callees that are given as two sets of addresses.
    pub fn nodes_reached_by_startpoint(
        &self,
        nonreturning: FxHashSet<u64>,
        unknown: FxHashSet<u64>,
    ) -> Option<(FxHashSet<u32>, FxHashSet<u32>)> {
        self.reached_nodes(|callee| {
            if unknown.contains(&callee) {
                None
            } else {
                Some(!nonreturning.contains(&callee))
            }
        })
    }

    pub fn add_endpoint(&mut self, idx: u32, kind: EndpointKind) -> PyResult<()> {
        self.node_ref(idx)?;
        self.nodes[idx as usize].flags |= kind.bit();
        Ok(())
    }

    pub fn endpoints(&self, kind: EndpointKind) -> Vec<u32> {
        self.nodes_with_flag(kind.bit())
    }

    pub fn has_endpoint(&self, idx: u32, kind: EndpointKind) -> PyResult<bool> {
        Ok(self.node_ref(idx)?.flags & kind.bit() != 0)
    }

    pub fn has_any_endpoint(&self) -> bool {
        self.nodes
            .iter()
            .any(|n| n.flags & (EP_CALL | EP_RETURN | EP_TRANSITION | EP_EXCEPTION) != 0)
    }

    // --- call sites ----------------------------------------------------------------------------

    pub fn add_call_site(&mut self, addr: u64, target: Option<u64>, ret: Option<u64>) {
        self.put_call_site(addr, target, ret);
    }

    pub fn call_site(&self, addr: u64) -> Option<(Option<u64>, Option<u64>)> {
        self.call_site_pos(addr).map(|i| {
            let (_, target, ret) = self.call_sites[i];
            (target, ret)
        })
    }

    pub fn call_sites(&self) -> Vec<(u64, Option<u64>, Option<u64>)> {
        self.call_sites.clone()
    }

    pub fn call_site_addrs(&self) -> Vec<u64> {
        self.call_sites.iter().map(|c| c.0).collect()
    }

    // --- normalization -------------------------------------------------------------------------

    /// Whether `normalize` would split a block: two blocks of the graph end at the same address.
    pub fn has_same_end_blocks(&self) -> bool {
        let mut ends = FxHashSet::default();
        for idx in self.graph_nodes() {
            let n = &self.nodes[idx as usize];
            if n.kind == NodeKind::Block
                && n.size != 0
                && !ends.insert(n.addr.wrapping_add(n.size as u64))
            {
                return true;
            }
        }
        false
    }

    /// Port of `Function.normalize`: split overlapping blocks that share an end address.
    /// `branch_ins_addr(addr, size)` lifts a block and returns the address of its branch instruction.
    /// `is_delay_slot(addr, size, ins_addr)` tests if the instruction at `ins_addr` is the delay slot of the branch
    /// that ends a block. It is None when the architecture does not have delay slots.
    #[pyo3(signature = (is_arm, branch_ins_addr, is_delay_slot=None))]
    pub fn normalize(
        slf: &Bound<'_, Self>,
        is_arm: bool,
        branch_ins_addr: &Bound<'_, PyAny>,
        is_delay_slot: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        let mut g = slf.try_borrow_mut()?;
        let real = |a: u64| if is_arm { a & !1 } else { a };
        let mut end_addresses: IndexMap<u64, Vec<u32>> = IndexMap::new();
        for idx in g.graph_nodes() {
            let n = &g.nodes[idx as usize];
            if n.kind == NodeKind::Block && n.size != 0 {
                end_addresses
                    .entry(n.addr.wrapping_add(n.size as u64))
                    .or_default()
                    .push(idx);
            }
        }

        while let Some((&end_addr, group)) = end_addresses.iter().find(|(_, v)| v.len() > 1) {
            let mut all_nodes = group.clone();
            all_nodes.sort_by_key(|&i| g.nodes[i as usize].size);
            let smallest = all_nodes[0];
            let mut others: Vec<u32> = all_nodes[1..].to_vec();
            // We do not split a block between a branch and its delay slot
            let mut kept = Vec::new();
            if let Some(is_delay_slot) = is_delay_slot {
                let split_addr = g.nodes[smallest as usize].addr;
                let blocks: Vec<(u32, u64, u32)> = others
                    .iter()
                    .map(|&n| (n, g.nodes[n as usize].addr, g.nodes[n as usize].size))
                    .collect();
                // We must release the borrow before the callback runs Python code
                drop(g);
                others.clear();
                for (n, addr, size) in blocks {
                    if is_delay_slot.call1((addr, size, split_addr))?.extract()? {
                        kept.push(n);
                    } else {
                        others.push(n);
                    }
                }
                g = slf.try_borrow_mut()?;
            }
            let is_outside_node = !g.nodes[smallest as usize].in_graph();

            for &n in &others {
                let n_addr = g.nodes[n as usize].addr;
                let n_thumb = g.nodes[n as usize].thumb();
                let n_delta = g.nodes[n as usize].delta;
                let n_disc = g.nodes[n as usize].disc;
                let new_size = signed_distance(real(g.nodes[smallest as usize].addr), real(n_addr));
                if new_size <= 0 {
                    continue;
                }
                let new_size = new_size as u32;
                let new_end = n_addr.wrapping_add(new_size as u64);

                let existing = end_addresses.get(&new_end).and_then(|v| {
                    v.iter().copied().find(|&i| {
                        g.nodes[i as usize].addr == n_addr && g.nodes[i as usize].disc == n_disc
                    })
                });
                let new_node = match existing {
                    Some(i) => i,
                    None => {
                        let (i, _) = g.find_or_create(
                            NodeKind::Block,
                            n_addr,
                            new_size,
                            n_thumb,
                            n_delta,
                            n_disc,
                        );
                        if let Some(b) = g.bytes_of(n) {
                            let cut = b[..b.len().min(new_size as usize)].to_vec();
                            g.side_mut().node_bytes.insert(i, cut);
                        }
                        g.size_insert(n_addr, new_size);
                        g.block_insert(n_addr, i);
                        end_addresses.entry(new_end).or_default().push(i);
                        i
                    }
                };

                let preds: Vec<(u32, Edge)> = g.ins(n).map(|e| (e.src, e.edge())).collect();
                let succs: Vec<(u32, Edge)> = g.outs(n).map(|e| (e.dst, e.edge())).collect();

                for &(d, data) in &succs {
                    if data.present & PRESENT_INS_ADDR != 0
                        && let Some(ins_addr) = data.ins_addr
                        && ins_addr < g.nodes[d as usize].addr
                    {
                        continue;
                    }
                    if g.find_edge(smallest, d).is_none() {
                        let target = if d == n { new_node } else { d };
                        g.insert_edge(smallest, target, data);
                    }
                }
                g.detach_node(n);

                if let Some(local) = g.local_get(n_addr)
                    && g.nodes[local as usize].size != new_size
                {
                    g.local_remove(n_addr);
                    g.local_insert(n_addr, new_node);
                }
                if let Some(size) = g.size_get(n_addr)
                    && size != new_size
                {
                    g.size_insert(n_addr, new_size);
                }
                for &(p, data) in &preds {
                    if !others.contains(&p) {
                        g.insert_edge(p, new_node, data);
                    }
                }

                let smallest_addr = g.nodes[smallest as usize].addr;
                if let Some(&new_successor) = all_nodes
                    .iter()
                    .find(|&&i| g.nodes[i as usize].addr == smallest_addr)
                {
                    // We must release the borrow before the callback runs Python code
                    drop(g);
                    let computed = branch_ins_addr.call1((n_addr, new_size));
                    g = slf.try_borrow_mut()?;
                    let computed: Option<u64> = computed?.extract()?;
                    let new_ins_addr =
                        computed.unwrap_or(n_addr.wrapping_add(new_size as u64).wrapping_sub(1));
                    g.insert_edge(
                        new_node,
                        new_successor,
                        Edge {
                            kind: EdgeKind::Transition,
                            present: PRESENT_TYPE | PRESENT_OUTSIDE | PRESENT_INS_ADDR,
                            outside: is_outside_node,
                            ins_addr: Some(new_ins_addr),
                            stmt_idx: None,
                            confirmed: false,
                        },
                    );
                }

                let flags = std::mem::take(&mut g.nodes[n as usize].flags);
                g.nodes[smallest as usize].flags |= flags;
            }
            // The blocks that we keep can overlap each other
            end_addresses.insert(
                end_addr,
                if kept.is_empty() {
                    vec![smallest]
                } else {
                    kept
                },
            );
        }

        if let Some(sp) = g.startpoint {
            let sp_node = g.nodes[sp as usize];
            if g.size_get(sp_node.addr) != Some(sp_node.size) {
                g.startpoint = g.block_get(sp_node.addr);
            }
        }
        Ok(())
    }

    // --- serialization -------------------------------------------------------------------------

    pub fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, &self.encode()?))
    }

    #[classmethod]
    pub fn from_bytes(cls: &Bound<'_, PyType>, data: &[u8]) -> PyResult<Py<Self>> {
        Self::untracked(cls.py(), Self::decode(data)?)
    }

    /// Local block addresses of a serialized graph, without keeping the graph.
    #[staticmethod]
    pub fn local_block_addrs_from_bytes(data: &[u8]) -> PyResult<Vec<u64>> {
        Ok(Self::decode(data)?.local_addrs())
    }

    /// (local size, cyclomatic complexity) of a serialized graph, without keeping the graph.
    #[staticmethod]
    pub fn size_info_from_bytes(data: &[u8]) -> PyResult<(u64, i64)> {
        let g = Self::decode(data)?;
        Ok((g.local_size(), g.cyclomatic_complexity()))
    }

    fn __reduce__<'py>(
        slf: Bound<'py, Self>,
    ) -> PyResult<(Bound<'py, PyAny>, (Bound<'py, PyBytes>,))> {
        let py = slf.py();
        let bytes = slf.shared()?.to_bytes(py)?;
        let from_bytes = slf.get_type().getattr("from_bytes")?;
        Ok((from_bytes, (bytes,)))
    }
}

pub fn function_graph(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<NodeKind>()?;
    m.add_class::<EdgeKind>()?;
    m.add_class::<SiteKind>()?;
    m.add_class::<EndpointKind>()?;
    m.add_class::<FunctionGraph>()?;
    // We create the keys of the edge dicts at import, so that no method creates the keys later
    Edge {
        kind: EdgeKind::Transition,
        present: PRESENT_TYPE
            | PRESENT_OUTSIDE
            | PRESENT_INS_ADDR
            | PRESENT_STMT_IDX
            | PRESENT_CONFIRMED,
        outside: false,
        ins_addr: None,
        stmt_idx: None,
        confirmed: false,
    }
    .to_dict(m.py())?;
    m.add("PRESENT_TYPE", PRESENT_TYPE)?;
    m.add("PRESENT_OUTSIDE", PRESENT_OUTSIDE)?;
    m.add("PRESENT_INS_ADDR", PRESENT_INS_ADDR)?;
    m.add("PRESENT_STMT_IDX", PRESENT_STMT_IDX)?;
    m.add("PRESENT_CONFIRMED", PRESENT_CONFIRMED)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_keeps_a_branch_and_its_delay_slot_together() {
        // The block at 0 ends with a branch at 4 to 0x20 and its delay slot at 8. The block at 8 is a jump target.
        let mut g = FunctionGraph::new(0);
        let mut nodes = Vec::new();
        for (addr, size) in [(0, 0xc), (4, 8), (8, 4), (0xc, 4), (0x20, 4)] {
            nodes.push(
                g.register_node(true, NodeKind::Block, addr, size, false, 0, 0)
                    .0,
            );
        }
        let [whole, branch, slot, next, target] = nodes[..] else {
            unreachable!()
        };
        for (src, dst, ins_addr) in [
            (whole, next, 4),
            (whole, target, 4),
            (branch, next, 4),
            (branch, target, 4),
            (slot, next, 8),
        ] {
            g.add_edge(
                src,
                dst,
                EdgeKind::Transition,
                PRESENT_TYPE | PRESENT_INS_ADDR,
                false,
                Some(ins_addr),
                None,
                false,
            )
            .unwrap();
        }
        Python::initialize();
        let g = Python::attach(|py| {
            let branch_ins_addr = py.eval(c"lambda addr, size: addr", None, None).unwrap();
            let is_delay_slot = py
                .eval(
                    c"lambda addr, size, ins_addr: addr <= 4 < addr + size and ins_addr == 8",
                    None,
                    None,
                )
                .unwrap();
            let obj = Bound::new(py, g).unwrap();
            FunctionGraph::normalize(&obj, false, &branch_ins_addr, Some(&is_delay_slot)).unwrap();
            obj.borrow().clone()
        });
        assert_eq!(g.block_size(0), Some(4));
        assert_eq!(g.block_size(4), Some(8));
        assert_eq!(g.block_size(8), Some(4));
        for (src, dst) in [(0, 4), (4, 0xc), (4, 0x20), (8, 0xc)] {
            let (src, dst) = (g.block_node_at(src).unwrap(), g.block_node_at(dst).unwrap());
            assert!(g.find_edge(src, dst).is_some());
        }
        assert!(g.find_edge(branch, slot).is_none());
    }

    #[test]
    fn round_trip_keeps_nodes_edges_and_maps() {
        let mut g = FunctionGraph::new(0x1000);
        let (a, _, _, _) = g.register_node(true, NodeKind::Block, 0x1000, 8, false, 0, 0);
        let (b, _, _, _) = g.register_node(true, NodeKind::Block, 0x1008, 4, false, 0, 0);
        let (f, _) = g.add_node(NodeKind::Func, 0x2000, 0, false, 0, 0);
        g.add_edge(
            a,
            b,
            EdgeKind::Transition,
            PRESENT_TYPE | PRESENT_OUTSIDE | PRESENT_INS_ADDR,
            false,
            Some(0x1004),
            None,
            false,
        )
        .unwrap();
        g.add_edge(
            b,
            f,
            EdgeKind::Call,
            PRESENT_TYPE | PRESENT_STMT_IDX,
            false,
            None,
            Some(-2),
            false,
        )
        .unwrap();
        g.add_site(b, SiteKind::Ret).unwrap();
        g.add_endpoint(b, EndpointKind::Return).unwrap();
        g.add_call_site(0x1008, Some(0x2000), None);

        let payload = g.to_payload();
        let bytes = postcard::to_stdvec(&payload).unwrap();
        let back = FunctionGraph::from_payload(postcard::from_bytes(&bytes).unwrap()).unwrap();

        assert_eq!(back.nodes(), vec![0, 1, 2]);
        assert_eq!(back.edges(), vec![(0, 1), (1, 2)]);
        assert_eq!(back.get_startpoint(), Some(0));
        assert_eq!(back.local_addrs(), vec![0x1000, 0x1008]);
        assert_eq!(back.block_size(0x1008), Some(4));
        assert_eq!(back.sites(SiteKind::Ret), vec![1]);
        assert_eq!(back.endpoints(EndpointKind::Return), vec![1]);
        assert_eq!(back.call_sites(), vec![(0x1008, Some(0x2000), None)]);
        let e = back.slot(1, 2).unwrap().edge();
        assert_eq!(e.stmt_idx, Some(-2));
        assert_eq!(e.present, PRESENT_TYPE | PRESENT_STMT_IDX);
    }

    #[test]
    fn normalize_splits_a_block_across_2_63() {
        const BASE: u64 = (1 << 63) - 8;
        let mut g = FunctionGraph::new(BASE);
        let (big, _, _, _) = g.register_node(true, NodeKind::Block, BASE, 0x10, false, 0, 0);
        let (small, _, _, _) = g.register_node(true, NodeKind::Block, BASE + 8, 8, false, 0, 0);
        let (tail, _, _, _) = g.register_node(true, NodeKind::Block, BASE + 0x10, 4, false, 0, 0);
        for src in [big, small] {
            g.add_edge(
                src,
                tail,
                EdgeKind::Transition,
                PRESENT_TYPE | PRESENT_INS_ADDR,
                false,
                Some(BASE + 0xe),
                None,
                false,
            )
            .unwrap();
        }
        Python::initialize();
        let g = Python::attach(|py| {
            let branch_ins_addr = py
                .eval(c"lambda addr, size: addr + size - 2", None, None)
                .unwrap();
            let obj = Bound::new(py, g).unwrap();
            FunctionGraph::normalize(&obj, false, &branch_ins_addr, None).unwrap();
            obj.borrow().clone()
        });
        assert_eq!(g.block_size(BASE), Some(8));
        assert_eq!(g.block_size(BASE + 8), Some(8));
        let head = g.block_node_at(BASE).unwrap();
        assert_ne!(head, big);
        assert!(g.find_edge(head, small).is_some());
    }

    #[test]
    fn reached_nodes_stop_at_return_sites_of_nonreturning_callees() {
        let mut g = FunctionGraph::new(0);
        for addr in 0..4 {
            g.register_node(true, NodeKind::Block, addr, 1, false, 0, 0);
        }
        g.register_node(false, NodeKind::Func, 10, 0, false, 0, 0);
        g.register_node(false, NodeKind::Func, 11, 0, false, 0, 0);
        // Block 0 calls function 10, block 1 calls function 11, and block 2 jumps out of the function
        for (u, v, kind, outside) in [
            (0, 4, EdgeKind::Call, false),
            (0, 1, EdgeKind::FakeReturn, false),
            (1, 5, EdgeKind::Call, false),
            (1, 2, EdgeKind::FakeReturn, false),
            (2, 3, EdgeKind::Transition, true),
        ] {
            g.add_edge(
                u,
                v,
                kind,
                PRESENT_TYPE | PRESENT_OUTSIDE,
                outside,
                None,
                None,
                false,
            )
            .unwrap();
        }
        let reached = |g: &FunctionGraph, second_callee: Option<bool>| {
            let (reached, undecided) = g
                .reached_nodes(|callee| {
                    if callee == 10 {
                        Some(true)
                    } else {
                        second_callee
                    }
                })
                .unwrap();
            let mut reached: Vec<u32> = reached.into_iter().collect();
            let mut undecided: Vec<u32> = undecided.into_iter().collect();
            reached.sort_unstable();
            undecided.sort_unstable();
            (reached, undecided)
        };
        assert!(
            FunctionGraph::new(0)
                .reached_nodes(|_| Some(true))
                .is_none()
        );
        assert_eq!(reached(&g, Some(true)), (vec![0, 1, 2, 3], vec![]));
        assert_eq!(reached(&g, None), (vec![0, 1], vec![2, 3]));
        assert_eq!(reached(&g, Some(false)), (vec![0, 1], vec![]));
    }

    #[test]
    fn local_dependencies_follow_one_reverse_postorder_pass() {
        let mut g = FunctionGraph::new(0);
        for addr in 0..7 {
            g.register_node(true, NodeKind::Block, addr, 1, false, 0, 0);
        }
        g.register_node(false, NodeKind::Func, 7, 0, false, 0, 0);
        // Diamond with a back edge, a side exit, an unreachable predecessor, and an outside edge.
        for (u, v, kind, outside) in [
            (0, 1, EdgeKind::Transition, false),
            (0, 2, EdgeKind::FakeReturn, false),
            (2, 3, EdgeKind::Exception, false),
            (1, 3, EdgeKind::Transition, false),
            (1, 4, EdgeKind::Transition, false),
            (3, 1, EdgeKind::Transition, false),
            (5, 3, EdgeKind::Transition, false),
            (3, 6, EdgeKind::Transition, true),
            (3, 7, EdgeKind::Call, false),
        ] {
            g.add_edge(
                u,
                v,
                kind,
                PRESENT_TYPE | PRESENT_OUTSIDE,
                outside,
                None,
                None,
                false,
            )
            .unwrap();
        }
        assert_eq!(g.first_non_block_successor(0).unwrap(), None);
        assert_eq!(g.first_non_block_successor(3).unwrap(), Some(7));
        assert_eq!(g.local_predecessors(3).unwrap(), vec![1, 2, 5]);
        assert_eq!(
            g.local_successors(3).unwrap(),
            vec![(1, EdgeKind::Transition)]
        );
        assert_eq!(
            g.local_rpo_dependencies(vec![3, 5, 6, 7]).unwrap(),
            vec![(0, vec![]), (2, vec![0]), (1, vec![0]), (3, vec![1, 2])]
        );
        assert_eq!(
            g.local_rpo_dependencies(vec![1]).unwrap(),
            vec![(0, vec![]), (1, vec![0])]
        );
        assert!(g.local_rpo_dependencies(vec![5]).unwrap().is_empty());
    }

    #[test]
    fn add_edge_merges_like_networkx() {
        let mut g = FunctionGraph::new(0);
        let (a, _) = g.add_node(NodeKind::Block, 0, 1, false, 0, 0);
        let (b, _) = g.add_node(NodeKind::Block, 1, 1, false, 0, 0);
        g.add_edge(
            a,
            b,
            EdgeKind::FakeReturn,
            PRESENT_TYPE | PRESENT_OUTSIDE,
            false,
            None,
            None,
            false,
        )
        .unwrap();
        g.add_edge(
            a,
            b,
            EdgeKind::Transition,
            PRESENT_TYPE | PRESENT_INS_ADDR,
            true,
            Some(7),
            None,
            false,
        )
        .unwrap();
        let e = g.slot(a, b).unwrap().edge();
        assert_eq!(e.kind, EdgeKind::Transition);
        assert!(!e.outside);
        assert_eq!(e.ins_addr, Some(7));
        assert_eq!(e.present, PRESENT_TYPE | PRESENT_OUTSIDE | PRESENT_INS_ADDR);
        assert_eq!(g.number_of_edges(), 1);
    }

    #[test]
    fn shrink_keeps_the_graph() {
        let mut g = FunctionGraph::new(0x10);
        let mut prev = None;
        for i in 0..20u64 {
            let (n, _, _, _) = g.register_node(true, NodeKind::Block, 0x10 + i, 1, false, 0, 0);
            if let Some(p) = prev {
                g.add_edge(
                    p,
                    n,
                    EdgeKind::Transition,
                    PRESENT_TYPE,
                    false,
                    None,
                    None,
                    false,
                )
                .unwrap();
            }
            g.add_call_site(0x10 + i, Some(0x1000), None);
            prev = Some(n);
        }
        let before = postcard::to_stdvec(&g.to_payload()).unwrap();
        g.shrink();
        assert_eq!(g.nodes.capacity(), g.nodes.len());
        assert_eq!(g.edges.capacity(), g.edges.len());
        assert_eq!(postcard::to_stdvec(&g.to_payload()).unwrap(), before);
        // the graph grows again after a shrink
        let (n, _, _, _) = g.register_node(true, NodeKind::Block, 0x100, 1, false, 0, 0);
        g.add_edge(
            prev.unwrap(),
            n,
            EdgeKind::Transition,
            PRESENT_TYPE,
            false,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(g.number_of_edges(), 20);
        assert_eq!(g.local_at(0x100), Some(n));
    }

    #[test]
    fn disc_separates_nodes_and_round_trips() {
        let mut g = FunctionGraph::new(0x10);
        let (a, _, _, _) = g.register_node(true, NodeKind::Block, 0x10, 4, false, 0, 1);
        let (b, created, new_local, _) =
            g.register_node(true, NodeKind::Block, 0x10, 4, false, 0, 2);
        assert_ne!(a, b);
        assert!(created);
        assert!(!new_local);
        g.add_edge(
            a,
            b,
            EdgeKind::Transition,
            PRESENT_TYPE,
            false,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(g.find_node(NodeKind::Block, 0x10, 4, false, 0), None);
        assert_eq!(g.find_node(NodeKind::Block, 0x10, 4, false, 2), Some(b));

        let bytes = g.encode().unwrap();
        assert_eq!(bytes[0], FORMAT_VERSION_DISC);
        let back = FunctionGraph::decode(&bytes).unwrap();
        assert_eq!(back.node_disc(a).unwrap(), 1);
        assert_eq!(back.node_disc(b).unwrap(), 2);
        assert_eq!(back.find_node(NodeKind::Block, 0x10, 4, false, 2), Some(b));
        assert_eq!(back.edges(), vec![(a, b)]);

        let mut plain = FunctionGraph::new(0x10);
        plain.register_node(true, NodeKind::Block, 0x10, 4, false, 0, 0);
        assert_eq!(plain.encode().unwrap()[0], FORMAT_VERSION);
    }

    #[test]
    fn remove_node_keeps_maps() {
        let mut g = FunctionGraph::new(0x10);
        let (a, _, _, _) = g.register_node(true, NodeKind::Block, 0x10, 2, false, 0, 0);
        let (b, _, _, _) = g.register_node(true, NodeKind::Block, 0x12, 2, false, 0, 0);
        g.add_edge(
            a,
            b,
            EdgeKind::Transition,
            PRESENT_TYPE,
            false,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(g.remove_node(b).unwrap());
        assert_eq!(g.number_of_edges(), 0);
        assert_eq!(g.nodes(), vec![a]);
        assert_eq!(g.local_at(0x12), Some(b));
        assert_eq!(g.out_degree(a).unwrap(), 0);
    }
}
