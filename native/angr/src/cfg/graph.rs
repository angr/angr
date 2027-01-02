//! Packed, segmented storage for the whole-program CFG graph (`CFGModel.graph`).
//!
//! Exposed as `angr.rustylib.cfg.graph.CfgGraph`. Nodes are `(addr, size)` keys; the owning Python `SpillingCFG`
//! maps its block keys onto node ids. The graph is partitioned into address-window segments (`addr >> shift`);
//! a node id packs `(segment slot, local index)` into one u64. Each segment is a self-contained
//! `SegGraph`: an edge whose endpoints lie in two segments is stored in both, the foreign endpoint being
//! represented by a proxy node keyed by its id, so that every query needs only the node's own segment.
//!
//! Segments can be paged: with a backend attached, resident segments are kept under a byte budget (LRU), dirty
//! segments are written back as postcard blobs on eviction and reloaded on demand. Without a backend every
//! segment stays resident and the layout costs nothing beyond the slot indirection.
//!
//! Node and edge iteration order is global insertion order (nodes) x insertion order (successors), exactly what
//! networkx produced. Ids are stable while a node lives; a removed node's local index may be reused.
//!
//! A live node also carries the `CFGNode` fields (function address, instruction sizes, flags) in its record;
//! strings and manually supplied block bytes live in per-segment side tables. The Python `CFGNode` is a view over
//! the record.

use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList, PyString, PyType};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::Instant;

mod seg_graph;

use seg_graph::{IN, OUT, SegGraph};

const FORMAT_VERSION: u8 = 3;
/// Version 2 blobs (graph structure only, node fields kept elsewhere) are upgraded on load.
const OLDEST_READABLE_VERSION: u8 = 2;

pub const BYTES_NONE: u8 = 0;
pub const BYTES_LOADER: u8 = 1;
pub const BYTES_MANUAL: u8 = 2;

const FLAG_CALL_DST: u16 = 1;
pub const FLAG_THUMB: u16 = 1 << 1;
pub const FLAG_SYSCALL: u16 = 1 << 2;
/// The node that `CFGModel.get_node(addr)` returns: the one that owns the block ID of its address.
const FLAG_BLOCK_ID: u16 = 1 << 9;
const NORET_SHIFT: u16 = 3;
const BYTES_SHIFT: u16 = 5;
const X87_SHIFT: u16 = 7;
const TWO_BITS: u16 = 3;
const NO_FUNC: u64 = u64::MAX;

pub const PRESENT_JUMPKIND: u8 = 1;
pub const PRESENT_INS_ADDR: u8 = 2;
pub const PRESENT_STMT_IDX: u8 = 4;

const NO_JK: u16 = u16::MAX;
const NO_INS_ADDR: u64 = u64::MAX;
const NO_STMT_IDX: i32 = i32::MIN;
const NIL: u32 = u32::MAX;
const NIL_ID: u64 = u64::MAX;
pub const DEFAULT_WINDOW_SHIFT: u32 = 20;

// --- records -----------------------------------------------------------------------------------

/// Presence bits as a fieldless enum so that `Option<EdgeRec>` gets a niche.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Present {
    P0 = 0,
    P1,
    P2,
    P3,
    P4,
    P5,
    P6,
    P7,
}

impl Present {
    const ALL: [Present; 8] = [
        Present::P0,
        Present::P1,
        Present::P2,
        Present::P3,
        Present::P4,
        Present::P5,
        Present::P6,
        Present::P7,
    ];

    fn from_bits(bits: u8) -> Present {
        Present::ALL[(bits & 7) as usize]
    }

    fn bits(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeRec {
    ins_addr: u64,
    stmt_idx: i32,
    jk: u16,
    present: Present,
}

impl EdgeRec {
    /// networkx `add_edge` semantics: passed attributes overwrite, others are kept.
    fn merge(&mut self, other: &EdgeRec) {
        let o = other.present.bits();
        if o & PRESENT_JUMPKIND != 0 {
            self.jk = other.jk;
        }
        if o & PRESENT_INS_ADDR != 0 {
            self.ins_addr = other.ins_addr;
        }
        if o & PRESENT_STMT_IDX != 0 {
            self.stmt_idx = other.stmt_idx;
        }
        self.present = Present::from_bits(self.present.bits() | o);
    }

    fn has(&self, bit: u8) -> bool {
        self.present.bits() & bit != 0
    }

    /// The jumpkind code (`Store::jumpkind_str`), or None when the attribute is absent.
    pub fn jumpkind_code(&self) -> Option<u16> {
        self.has(PRESENT_JUMPKIND).then_some(self.jk)
    }

    /// The presence bits (`PRESENT_*`).
    pub fn present_bits(&self) -> u8 {
        self.present.bits()
    }

    /// `data.get("ins_addr")`
    pub fn ins_addr_opt(&self) -> Option<u64> {
        (self.has(PRESENT_INS_ADDR) && self.ins_addr != NO_INS_ADDR).then_some(self.ins_addr)
    }

    /// `data.get("stmt_idx")`
    pub fn stmt_idx_opt(&self) -> Option<i64> {
        (self.has(PRESENT_STMT_IDX) && self.stmt_idx != NO_STMT_IDX).then_some(self.stmt_idx as i64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRec {
    Live {
        addr_lo: u32,
        size: i32,
        /// Next live node with the same address (intrusive list headed by `Segment::by_addr`).
        next_at_addr: u32,
        /// Index into `Store::order`.
        seq: u32,
        /// Instruction-size bytes: a slice of `Segment::ins_pool`.
        ins_off: u32,
        ins_len: u32,
        /// Function address (`NO_FUNC`: None).
        func: u64,
        /// Base address of the instruction address list.
        ins_base: u64,
        /// `FLAG_*` bits, the no_ret tri-state and the bytes mode.
        flags: u16,
    },
    /// Stand-in for a node of another segment that an edge of this segment touches.
    Proxy { slot: u32, local: u32 },
}

/// Blob format 2 record.
#[derive(Clone, Copy, Deserialize)]
enum NodeRecV2 {
    Live {
        addr_lo: u32,
        size: i32,
        next_at_addr: u32,
        seq: u32,
        call_dst: bool,
    },
    Proxy {
        slot: u32,
        local: u32,
    },
}

impl NodeRecV2 {
    fn upgrade(self) -> NodeRec {
        match self {
            NodeRecV2::Live {
                addr_lo,
                size,
                next_at_addr,
                seq,
                call_dst,
            } => NodeRec::Live {
                addr_lo,
                size,
                next_at_addr,
                seq,
                ins_off: 0,
                ins_len: 0,
                func: NO_FUNC,
                ins_base: 0,
                flags: call_dst as u16,
            },
            NodeRecV2::Proxy { slot, local } => NodeRec::Proxy { slot, local },
        }
    }
}

const _: () = assert!(std::mem::size_of::<Option<EdgeRec>>() == 16);
const _: () = assert!(std::mem::size_of::<Option<NodeRec>>() <= 56);

/// The `CFGNode` fields of a live node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeFields {
    pub func: Option<u64>,
    pub ins_base: u64,
    pub ins_sizes: Vec<u8>,
    pub thumb: bool,
    pub is_syscall: bool,
    pub no_ret: Option<bool>,
    /// `BYTES_NONE`, `BYTES_LOADER` (the loader's bytes, not stored) or `BYTES_MANUAL` (`manual_bytes`).
    pub bytes_mode: u8,
    pub manual_bytes: Option<Vec<u8>>,
    pub name: Option<String>,
    pub simprocedure_name: Option<String>,
    /// `CFGNode.uses_x87_stack`. None means unknown.
    pub uses_x87_stack: Option<bool>,
}

impl Default for NodeFields {
    /// What a bare `add_node` record reads as: `CFGNode`'s constructor defaults.
    fn default() -> Self {
        NodeFields {
            func: None,
            ins_base: 0,
            ins_sizes: Vec::new(),
            thumb: false,
            is_syscall: false,
            no_ret: Some(false),
            bytes_mode: BYTES_NONE,
            manual_bytes: None,
            name: None,
            simprocedure_name: None,
            uses_x87_stack: None,
        }
    }
}

/// The two bits of `uses_x87_stack`. Records written before the field existed have 0 there and read as unknown.
fn x87_bits(value: Option<bool>) -> u16 {
    match value {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    }
}

pub fn uses_x87_stack_of(flags: u16) -> Option<bool> {
    match (flags >> X87_SHIFT) & TWO_BITS {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

fn pack_flags(f: &NodeFields) -> u16 {
    let no_ret: u16 = match f.no_ret {
        Some(false) => 0,
        Some(true) => 1,
        None => 2,
    };
    ((f.thumb as u16) << 1)
        | ((f.is_syscall as u16) << 2)
        | (no_ret << NORET_SHIFT)
        | ((f.bytes_mode as u16 & TWO_BITS) << BYTES_SHIFT)
        | (x87_bits(f.uses_x87_stack) << X87_SHIFT)
}

pub fn no_ret_of(flags: u16) -> Option<bool> {
    match (flags >> NORET_SHIFT) & TWO_BITS {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

pub fn bytes_mode_of(flags: u16) -> u8 {
    ((flags >> BYTES_SHIFT) & TWO_BITS) as u8
}

fn with_ins_off(rec: NodeRec, off: u32) -> NodeRec {
    match rec {
        NodeRec::Live {
            addr_lo,
            size,
            next_at_addr,
            seq,
            ins_len,
            func,
            ins_base,
            flags,
            ..
        } => NodeRec::Live {
            addr_lo,
            size,
            next_at_addr,
            seq,
            ins_off: off,
            ins_len,
            func,
            ins_base,
            flags,
        },
        p => p,
    }
}

#[inline]
pub(crate) fn node_id(slot: u32, local: u32) -> u64 {
    ((slot as u64) << 32) | local as u64
}

#[inline]
pub(crate) fn split_id(id: u64) -> (u32, u32) {
    ((id >> 32) as u32, id as u32)
}

// --- errors ------------------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("no node with id {0}")]
    NotLive(u64),
    #[error("CFG segment backend: {0}")]
    Backend(String),
    #[error("corrupt CfgGraph payload: {0}")]
    Corrupt(String),
    #[error("{0}")]
    Range(String),
}

impl From<StoreError> for PyErr {
    fn from(e: StoreError) -> PyErr {
        match e {
            StoreError::NotLive(_) => PyKeyError::new_err(e.to_string()),
            _ => PyValueError::new_err(e.to_string()),
        }
    }
}

type SResult<T> = Result<T, StoreError>;

/// `(id, addr, size, simprocedure_name)`
type NodeView = (u64, u64, i64, Option<String>);

// --- backends ----------------------------------------------------------------------------------

/// Where evicted segment blobs go. Keys are window numbers (`addr >> shift`).
pub trait SegmentBackend: Send + Sync {
    fn get(&mut self, window: u64) -> SResult<Option<Vec<u8>>>;
    fn put(&mut self, window: u64, data: &[u8]) -> SResult<()>;
    /// Several puts as one unit: all of them or, on error, none.
    fn put_many(&mut self, items: &[(u64, Vec<u8>)]) -> SResult<()> {
        for (window, data) in items {
            self.put(*window, data)?;
        }
        Ok(())
    }
    fn delete(&mut self, window: u64) -> SResult<()>;
    fn delete_all(&mut self) -> SResult<()>;
}

#[derive(Default)]
pub struct MemoryBackend {
    blobs: FxHashMap<u64, Vec<u8>>,
}

impl MemoryBackend {
    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }
}

impl SegmentBackend for MemoryBackend {
    fn get(&mut self, window: u64) -> SResult<Option<Vec<u8>>> {
        Ok(self.blobs.get(&window).cloned())
    }

    fn put(&mut self, window: u64, data: &[u8]) -> SResult<()> {
        self.blobs.insert(window, data.to_vec());
        Ok(())
    }

    fn delete(&mut self, window: u64) -> SResult<()> {
        self.blobs.remove(&window);
        Ok(())
    }

    fn delete_all(&mut self) -> SResult<()> {
        self.blobs.clear();
        Ok(())
    }
}

/// A Python object with `get(window) -> bytes | None`, `put(window, bytes)`, `put_many([(window, bytes), ...])`,
/// `delete(window)`, `delete_all()`.
struct PyBackend {
    obj: Py<PyAny>,
}

fn py_backend_err(e: PyErr) -> StoreError {
    StoreError::Backend(e.to_string())
}

impl SegmentBackend for PyBackend {
    fn get(&mut self, window: u64) -> SResult<Option<Vec<u8>>> {
        Python::attach(|py| {
            let r = self
                .obj
                .bind(py)
                .call_method1(intern!(py, "get"), (window,))
                .map_err(py_backend_err)?;
            if r.is_none() {
                return Ok(None);
            }
            let b = r.cast::<PyBytes>().map_err(|e| py_backend_err(e.into()))?;
            Ok(Some(b.as_bytes().to_vec()))
        })
    }

    fn put(&mut self, window: u64, data: &[u8]) -> SResult<()> {
        Python::attach(|py| {
            self.obj
                .bind(py)
                .call_method1(intern!(py, "put"), (window, PyBytes::new(py, data)))
                .map_err(py_backend_err)?;
            Ok(())
        })
    }

    fn put_many(&mut self, items: &[(u64, Vec<u8>)]) -> SResult<()> {
        Python::attach(|py| {
            let list = PyList::empty(py);
            for (window, data) in items {
                list.append((*window, PyBytes::new(py, data)))
                    .map_err(py_backend_err)?;
            }
            self.obj
                .bind(py)
                .call_method1(intern!(py, "put_many"), (list,))
                .map_err(py_backend_err)?;
            Ok(())
        })
    }

    fn delete(&mut self, window: u64) -> SResult<()> {
        Python::attach(|py| {
            self.obj
                .bind(py)
                .call_method1(intern!(py, "delete"), (window,))
                .map_err(py_backend_err)?;
            Ok(())
        })
    }

    fn delete_all(&mut self) -> SResult<()> {
        Python::attach(|py| {
            self.obj
                .bind(py)
                .call_method0(intern!(py, "delete_all"))
                .map_err(py_backend_err)?;
            Ok(())
        })
    }
}

// --- segments ----------------------------------------------------------------------------------

#[derive(Clone, Default)]
struct Segment {
    g: SegGraph<NodeRec>,
    /// addr_lo -> first live node at that address (chained through `NodeRec::Live::next_at_addr`).
    by_addr: FxHashMap<u32, u32>,
    /// Foreign node id -> proxy local index.
    proxy_of: FxHashMap<u64, u32>,
    dirty: bool,
    last_used: u64,
    /// Cached `estimate_bytes()`; `Store::resident_bytes` is the sum over resident segments.
    bytes: usize,
    /// Instruction-size bytes of live nodes; stale slices are dropped when the segment is re-encoded.
    ins_pool: Vec<u8>,
    /// Side tables keyed by local index.
    names: FxHashMap<u32, String>,
    spnames: FxHashMap<u32, String>,
    manual: FxHashMap<u32, Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct SegPayload {
    /// Node records in local-index order; `None` keeps a vacant slot so that ids stay stable.
    nodes: Vec<Option<NodeRec>>,
    /// `(src local, dst local, record)` in per-source insertion order.
    edges: Vec<(u32, u32, EdgeRec)>,
    ins_pool: Vec<u8>,
    names: Vec<(u32, String)>,
    spnames: Vec<(u32, String)>,
    manual: Vec<(u32, Vec<u8>)>,
}

/// The leading field of `SegPayload`, for reading the node records of a blob without building its segment.
#[derive(Deserialize)]
struct SegNodesPrefix {
    nodes: Vec<Option<NodeRec>>,
}

/// How far the live nodes of a segment reach, measured from the base address of the segment's window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Reach {
    /// The largest `addr_lo + size` of a live node with a known size.
    end: u32,
    /// Whether a live node has an unknown size.
    unsized_node: bool,
}

impl Reach {
    fn add(&mut self, addr_lo: u32, size: i32) {
        match u32::try_from(size) {
            Ok(size) => self.end = self.end.max(addr_lo.saturating_add(size)),
            Err(_) => self.unsized_node = true,
        }
    }

    fn of_recs<'a>(recs: impl Iterator<Item = &'a NodeRec>) -> Reach {
        let mut reach = Reach::default();
        for rec in recs {
            if let NodeRec::Live { addr_lo, size, .. } = rec {
                reach.add(*addr_lo, *size);
            }
        }
        reach
    }

    fn of_blob(data: &[u8]) -> SResult<Reach> {
        let (p, _) = postcard::take_from_bytes::<SegNodesPrefix>(data)
            .map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(Reach::of_recs(p.nodes.iter().flatten()))
    }
}

fn rec_has_func(rec: &NodeRec) -> bool {
    !matches!(rec, NodeRec::Live { func: NO_FUNC, .. })
}

fn blob_has_all_funcs(data: &[u8]) -> SResult<bool> {
    let (p, _) = postcard::take_from_bytes::<SegNodesPrefix>(data)
        .map_err(|e| StoreError::Corrupt(e.to_string()))?;
    Ok(p.nodes.iter().flatten().all(rec_has_func))
}

#[derive(Deserialize)]
struct SegPayloadV2 {
    nodes: Vec<Option<NodeRecV2>>,
    edges: Vec<(u32, u32, EdgeRec)>,
}

impl Segment {
    fn estimate_bytes(&self) -> usize {
        let (nc, ec) = self.g.capacity();
        nc * 56
            + ec * 32
            + self.g.wide_capacity() * 16
            + self.by_addr.capacity() * 12
            + self.proxy_of.capacity() * 16
            + self.ins_pool.capacity()
            + (self.names.len() + self.spnames.len()) * 64
            + self
                .manual
                .values()
                .map(|v| v.capacity() + 48)
                .sum::<usize>()
    }

    fn reach(&self) -> Reach {
        Reach::of_recs(self.g.node_indices().filter_map(|n| self.g.node(n)))
    }

    fn flags(&self, local: u32) -> u16 {
        match self.g.node(local) {
            Some(NodeRec::Live { flags, .. }) => *flags,
            _ => unreachable!("not a live node"),
        }
    }

    fn update_flags(&mut self, local: u32, f: impl FnOnce(u16) -> u16) {
        if let Some(NodeRec::Live { flags, .. }) = self.g.node_mut(local) {
            *flags = f(*flags);
        }
    }

    fn func(&self, local: u32) -> Option<u64> {
        match self.g.node(local) {
            Some(NodeRec::Live { func, .. }) if *func != NO_FUNC => Some(*func),
            _ => None,
        }
    }

    fn set_func(&mut self, local: u32, value: Option<u64>) {
        if let Some(NodeRec::Live { func, .. }) = self.g.node_mut(local) {
            *func = value.unwrap_or(NO_FUNC);
        }
    }

    fn ins(&self, local: u32) -> (u64, &[u8]) {
        match self.g.node(local) {
            Some(NodeRec::Live {
                ins_off,
                ins_len,
                ins_base,
                ..
            }) => (
                *ins_base,
                &self.ins_pool[*ins_off as usize..(*ins_off + *ins_len) as usize],
            ),
            _ => unreachable!("not a live node"),
        }
    }

    fn set_ins(&mut self, local: u32, base: u64, sizes: &[u8]) {
        let (cur_base, cur) = self.ins(local);
        if cur_base == base && cur == sizes {
            return;
        }
        let off = if cur.len() >= sizes.len() {
            // reuse the slice in place
            let off = match self.g.node(local) {
                Some(NodeRec::Live { ins_off, .. }) => *ins_off,
                _ => unreachable!(),
            };
            self.ins_pool[off as usize..off as usize + sizes.len()].copy_from_slice(sizes);
            off
        } else {
            let off = self.ins_pool.len() as u32;
            self.ins_pool.extend_from_slice(sizes);
            off
        };
        if let Some(NodeRec::Live {
            ins_off,
            ins_len,
            ins_base,
            ..
        }) = self.g.node_mut(local)
        {
            *ins_off = off;
            *ins_len = sizes.len() as u32;
            *ins_base = base;
        }
    }

    fn set_side(table: &mut FxHashMap<u32, String>, local: u32, value: Option<&str>) {
        match value {
            Some(v) => {
                table.insert(local, v.to_owned());
            }
            None => {
                table.remove(&local);
            }
        }
    }

    fn set_bytes(&mut self, local: u32, mode: u8, manual: Option<&[u8]>) {
        self.update_flags(local, |f| {
            (f & !(TWO_BITS << BYTES_SHIFT)) | ((mode as u16 & TWO_BITS) << BYTES_SHIFT)
        });
        match manual {
            Some(b) if mode == BYTES_MANUAL => {
                self.manual.insert(local, b.to_vec());
            }
            _ => {
                self.manual.remove(&local);
            }
        }
    }

    fn apply_fields(&mut self, local: u32, f: &NodeFields) {
        let kept = self.flags(local) & (FLAG_CALL_DST | FLAG_BLOCK_ID);
        let flags = pack_flags(f) | kept;
        if let Some(NodeRec::Live {
            func, flags: fl, ..
        }) = self.g.node_mut(local)
        {
            *func = f.func.unwrap_or(NO_FUNC);
            *fl = flags;
        }
        self.set_ins(local, f.ins_base, &f.ins_sizes);
        Self::set_side(&mut self.names, local, f.name.as_deref());
        Self::set_side(&mut self.spnames, local, f.simprocedure_name.as_deref());
        match &f.manual_bytes {
            Some(b) if f.bytes_mode == BYTES_MANUAL => {
                self.manual.insert(local, b.clone());
            }
            _ => {
                self.manual.remove(&local);
            }
        }
    }

    fn fields(&self, local: u32) -> NodeFields {
        let flags = self.flags(local);
        let (ins_base, sizes) = self.ins(local);
        NodeFields {
            func: self.func(local),
            ins_base,
            ins_sizes: sizes.to_vec(),
            thumb: flags & FLAG_THUMB != 0,
            is_syscall: flags & FLAG_SYSCALL != 0,
            no_ret: no_ret_of(flags),
            bytes_mode: bytes_mode_of(flags),
            manual_bytes: self.manual.get(&local).cloned(),
            name: self.names.get(&local).cloned(),
            simprocedure_name: self.spnames.get(&local).cloned(),
            uses_x87_stack: uses_x87_stack_of(flags),
        }
    }

    fn drop_side(&mut self, local: u32) {
        self.names.remove(&local);
        self.spnames.remove(&local);
        self.manual.remove(&local);
    }

    fn live(&self, local: u32) -> Option<&NodeRec> {
        match self.g.node(local) {
            Some(n @ NodeRec::Live { .. }) => Some(n),
            _ => None,
        }
    }

    fn is_live(&self, local: u32) -> bool {
        self.live(local).is_some()
    }

    fn live_fields(&self, local: u32) -> (u32, i32, u32, bool) {
        match self.g.node(local) {
            Some(NodeRec::Live {
                addr_lo,
                size,
                seq,
                flags,
                ..
            }) => (*addr_lo, *size, *seq, *flags & FLAG_CALL_DST != 0),
            _ => unreachable!("not a live node"),
        }
    }

    fn set_call_dst(&mut self, local: u32, value: bool) {
        self.update_flags(local, |f| {
            if value {
                f | FLAG_CALL_DST
            } else {
                f & !FLAG_CALL_DST
            }
        });
    }

    fn next_at_addr(&self, local: u32) -> u32 {
        match self.g.node(local) {
            Some(NodeRec::Live { next_at_addr, .. }) => *next_at_addr,
            _ => NIL,
        }
    }

    fn set_next_at_addr(&mut self, local: u32, value: u32) {
        if let Some(NodeRec::Live { next_at_addr, .. }) = self.g.node_mut(local) {
            *next_at_addr = value;
        }
    }

    fn find_local(&self, addr_lo: u32, size: i32) -> Option<u32> {
        let mut cur = self.by_addr.get(&addr_lo).copied().unwrap_or(NIL);
        while cur != NIL {
            let (_, s, _, _) = self.live_fields(cur);
            if s == size {
                return Some(cur);
            }
            cur = self.next_at_addr(cur);
        }
        None
    }

    fn locals_at(&self, addr_lo: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut cur = self.by_addr.get(&addr_lo).copied().unwrap_or(NIL);
        while cur != NIL {
            out.push(cur);
            cur = self.next_at_addr(cur);
        }
        out
    }

    /// The node at an address that owns the block ID.
    fn block_id_local(&self, addr_lo: u32) -> Option<u32> {
        let mut cur = self.by_addr.get(&addr_lo).copied().unwrap_or(NIL);
        while cur != NIL {
            if self.flags(cur) & FLAG_BLOCK_ID != 0 {
                return Some(cur);
            }
            cur = self.next_at_addr(cur);
        }
        None
    }

    /// Makes `owner` the only node at an address that owns the block ID; None leaves no owner.
    fn set_block_id_local(&mut self, addr_lo: u32, owner: Option<u32>) {
        let mut cur = self.by_addr.get(&addr_lo).copied().unwrap_or(NIL);
        while cur != NIL {
            let own = owner == Some(cur);
            self.update_flags(cur, |f| {
                if own {
                    f | FLAG_BLOCK_ID
                } else {
                    f & !FLAG_BLOCK_ID
                }
            });
            cur = self.next_at_addr(cur);
        }
    }

    fn link_addr(&mut self, local: u32, addr_lo: u32) {
        match self.by_addr.get(&addr_lo).copied() {
            None => {
                self.by_addr.insert(addr_lo, local);
            }
            Some(head) => {
                let mut cur = head;
                while self.next_at_addr(cur) != NIL {
                    cur = self.next_at_addr(cur);
                }
                self.set_next_at_addr(cur, local);
            }
        }
    }

    fn unlink_addr(&mut self, local: u32, addr_lo: u32) {
        let next = self.next_at_addr(local);
        let Some(&head) = self.by_addr.get(&addr_lo) else {
            return;
        };
        if head == local {
            if next == NIL {
                self.by_addr.remove(&addr_lo);
            } else {
                self.by_addr.insert(addr_lo, next);
            }
        } else {
            let mut cur = head;
            while cur != NIL && self.next_at_addr(cur) != local {
                cur = self.next_at_addr(cur);
            }
            if cur != NIL {
                self.set_next_at_addr(cur, next);
            }
        }
        self.set_next_at_addr(local, NIL);
    }

    /// Local index standing for `foreign` (a node id of another segment), created on demand.
    fn proxy(&mut self, foreign: u64) -> u32 {
        if let Some(&p) = self.proxy_of.get(&foreign) {
            return p;
        }
        let (slot, local) = split_id(foreign);
        let p = self.g.add_node(NodeRec::Proxy { slot, local });
        self.proxy_of.insert(foreign, p);
        p
    }

    /// Drop a proxy that no edge uses any more.
    fn gc_proxy(&mut self, p: u32) {
        if let Some(NodeRec::Proxy { slot, local }) = self.g.node(p).copied()
            && !self.g.has_edges(p)
        {
            self.g.remove_node(p);
            self.proxy_of.remove(&node_id(slot, local));
        }
    }

    /// Resolve a neighbour local index to a node id, given this segment's slot.
    fn id_of_local(&self, slot: u32, local: u32) -> u64 {
        match self.g.node(local) {
            Some(NodeRec::Proxy { slot: s, local: l }) => node_id(*s, *l),
            _ => node_id(slot, local),
        }
    }

    /// Successor locals in insertion order (the lists are newest-first).
    fn out_locals(&self, local: u32) -> Vec<u32> {
        let mut v: Vec<u32> = self.g.edges(local, OUT).map(|e| e.dst).collect();
        v.reverse();
        v
    }

    fn in_locals(&self, local: u32) -> Vec<u32> {
        let mut v: Vec<u32> = self.g.edges(local, IN).map(|e| e.src).collect();
        v.reverse();
        v
    }

    fn edge_rec(&self, e: u32) -> EdgeRec {
        self.g.rec(e).expect("live edge")
    }

    fn out_with_rec(&self, local: u32) -> Vec<(u32, EdgeRec)> {
        let mut v: Vec<(u32, EdgeRec)> = self
            .g
            .edges(local, OUT)
            .map(|e| (e.dst, self.edge_rec(e.id)))
            .collect();
        v.reverse();
        v
    }

    fn in_with_rec(&self, local: u32) -> Vec<(u32, EdgeRec)> {
        let mut v: Vec<(u32, EdgeRec)> = self
            .g
            .edges(local, IN)
            .map(|e| (e.src, self.edge_rec(e.id)))
            .collect();
        v.reverse();
        v
    }

    /// The (src, dst) edge. Walks src's out-list and dst's in-list in lockstep; (src, dst) is unique, so
    /// this does not walk a hub's whole out-list.
    fn find(&self, src: u32, dst: u32) -> Option<u32> {
        let mut outs = self.g.edges(src, OUT);
        let mut ins = self.g.edges(dst, IN);
        loop {
            match (outs.next(), ins.next()) {
                (Some(o), _) if o.dst == dst => return Some(o.id),
                (_, Some(i)) if i.src == src => return Some(i.id),
                (Some(_), Some(_)) => {}
                _ => return None,
            }
        }
    }

    fn rec(&self, src: u32, dst: u32) -> Option<EdgeRec> {
        self.find(src, dst).map(|e| self.edge_rec(e))
    }

    /// Insert or merge. Returns true if the edge is new.
    fn put_edge(&mut self, src: u32, dst: u32, rec: EdgeRec) -> bool {
        match self.find(src, dst) {
            Some(e) => {
                let mut merged = self.edge_rec(e);
                merged.merge(&rec);
                self.g.set_rec(e, merged);
                false
            }
            None => {
                self.g.add_edge(src, dst, rec);
                true
            }
        }
    }

    fn del_edge(&mut self, src: u32, dst: u32) -> Option<EdgeRec> {
        let e = self.find(src, dst)?;
        self.g.remove_edge(e)
    }

    /// Edges in an order that reproduces every node's out-list AND in-list when replayed: a topological
    /// merge of the per-node insertion orders (the lists are newest-first).
    fn edges_in_replay_order(&self) -> Vec<(u32, u32, EdgeRec)> {
        let eb = self.g.edge_bound();
        let mut succ: Vec<[u32; 2]> = vec![[NIL; 2]; eb];
        let mut indeg: Vec<u8> = vec![0; eb];
        for n in self.g.node_indices() {
            for dir in [OUT, IN] {
                // newest-first: each edge must be replayed before the one listed previously
                let mut prev = NIL;
                for e in self.g.edges(n, dir) {
                    let cur = e.id;
                    if prev != NIL {
                        succ[cur as usize][dir] = prev;
                        indeg[prev as usize] += 1;
                    }
                    prev = cur;
                }
            }
        }
        let mut ready: Vec<u32> = (0..eb as u32)
            .filter(|&e| self.g.endpoints(e).is_some())
            .filter(|&e| indeg[e as usize] == 0)
            .collect();
        ready.reverse();
        let mut out = Vec::with_capacity(self.g.edge_count());
        while let Some(e) = ready.pop() {
            let (s, d) = self.g.endpoints(e).expect("live edge");
            out.push((s, d, self.edge_rec(e)));
            for &nxt in succ[e as usize].iter().rev() {
                if nxt != NIL {
                    indeg[nxt as usize] -= 1;
                    if indeg[nxt as usize] == 0 {
                        ready.push(nxt);
                    }
                }
            }
        }
        debug_assert_eq!(out.len(), self.g.edge_count());
        out
    }

    fn to_payload(&self) -> SegPayload {
        let n = self.g.node_bound();
        // the pool is rewritten compactly, in local order
        let mut pool = Vec::with_capacity(self.ins_pool.len());
        let nodes = (0..n)
            .map(|i| {
                let rec = self.g.node(i as u32).copied()?;
                Some(match rec {
                    NodeRec::Live {
                        ins_off, ins_len, ..
                    } => {
                        let off = pool.len() as u32;
                        pool.extend_from_slice(
                            &self.ins_pool[ins_off as usize..(ins_off + ins_len) as usize],
                        );
                        with_ins_off(rec, off)
                    }
                    p => p,
                })
            })
            .collect();
        fn sorted<V: Clone>(m: &FxHashMap<u32, V>) -> Vec<(u32, V)> {
            let mut v: Vec<(u32, V)> = m.iter().map(|(k, v)| (*k, v.clone())).collect();
            v.sort_by_key(|x| x.0);
            v
        }
        SegPayload {
            nodes,
            edges: self.edges_in_replay_order(),
            ins_pool: pool,
            names: sorted(&self.names),
            spnames: sorted(&self.spnames),
            manual: sorted(&self.manual),
        }
    }

    fn from_payload(p: SegPayload) -> SResult<Segment> {
        let mut seg = Segment {
            g: SegGraph::with_capacity(p.nodes.len(), p.edges.len()),
            ins_pool: p.ins_pool,
            names: p.names.into_iter().collect(),
            spnames: p.spnames.into_iter().collect(),
            manual: p.manual.into_iter().collect(),
            ..Segment::default()
        };
        let mut vacant = Vec::new();
        // per-address chains are kept verbatim (`next_at_addr`); a head is a live node nothing points to
        let mut pointed: Vec<bool> = vec![false; p.nodes.len()];
        for (i, rec) in p.nodes.into_iter().enumerate() {
            match rec {
                Some(rec) => {
                    let idx = seg.g.add_node(rec);
                    match rec {
                        NodeRec::Live {
                            next_at_addr,
                            ins_off,
                            ins_len,
                            ..
                        } => {
                            if (ins_off as usize + ins_len as usize) > seg.ins_pool.len() {
                                return Err(StoreError::Corrupt(
                                    "instruction sizes out of range".into(),
                                ));
                            }
                            if next_at_addr != NIL {
                                match pointed.get_mut(next_at_addr as usize) {
                                    Some(p) => *p = true,
                                    None => {
                                        return Err(StoreError::Corrupt(
                                            "address chain out of range".into(),
                                        ));
                                    }
                                }
                            }
                        }
                        NodeRec::Proxy { slot, local } => {
                            seg.proxy_of.insert(node_id(slot, local), idx);
                        }
                    }
                }
                None => vacant.push(seg.g.add_node(NodeRec::Proxy {
                    slot: NIL,
                    local: NIL,
                })),
            }
            debug_assert_eq!(seg.g.node_bound(), i + 1);
        }
        for (i, &is_pointed) in pointed.iter().enumerate() {
            if let Some(NodeRec::Live { addr_lo, .. }) = seg.g.node(i as u32)
                && !is_pointed
            {
                seg.by_addr.insert(*addr_lo, i as u32);
            }
        }
        for (src, dst, rec) in p.edges {
            if seg.g.node(src).is_none() || seg.g.node(dst).is_none() {
                return Err(StoreError::Corrupt("edge endpoint is not a node".into()));
            }
            debug_assert!(seg.find(src, dst).is_none(), "duplicate edge");
            seg.g.add_edge(src, dst, rec);
        }
        for v in vacant.into_iter().rev() {
            seg.g.remove_node(v);
        }
        seg.bytes = seg.estimate_bytes();
        Ok(seg)
    }

    fn encode(&self) -> SResult<Vec<u8>> {
        postcard::to_stdvec(&self.to_payload()).map_err(|e| StoreError::Corrupt(e.to_string()))
    }

    fn decode(data: &[u8]) -> SResult<Segment> {
        let p: SegPayload =
            postcard::from_bytes(data).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Segment::from_payload(p)
    }

    fn decode_v2(data: &[u8]) -> SResult<Segment> {
        let p: SegPayloadV2 =
            postcard::from_bytes(data).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Segment::from_payload(SegPayload {
            nodes: p
                .nodes
                .into_iter()
                .map(|n| n.map(NodeRecV2::upgrade))
                .collect(),
            edges: p.edges,
            ins_pool: Vec::new(),
            names: Vec::new(),
            spnames: Vec::new(),
            manual: Vec::new(),
        })
    }
}

enum Slot {
    Resident(Box<Segment>),
    /// Undecoded blob not (yet) handed to a backend.
    Cold(Vec<u8>),
    /// Held by the backend.
    Evicted,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub loads: u64,
    pub evictions: u64,
    pub writebacks: u64,
    /// Backend `put`/`put_many` calls.
    pub put_batches: u64,
    /// Nanoseconds in segment encode, decode, backend get and backend put.
    pub encode_ns: u64,
    pub decode_ns: u64,
    pub get_ns: u64,
    pub put_ns: u64,
}

/// Encoded blobs per backend `put_many` call, at most.
const PUT_BATCH_BYTES: usize = 64 << 20;

#[derive(Serialize, Deserialize)]
struct Header {
    shift: u32,
    slot_windows: Vec<u64>,
    order: Vec<u64>,
    n_live: usize,
    n_edges: usize,
    jumpkinds: Vec<String>,
}

// --- store -------------------------------------------------------------------------------------

pub struct Store {
    shift: u32,
    windows: FxHashMap<u64, u32>,
    slot_windows: Vec<u64>,
    slots: Vec<Slot>,
    /// The reach of each slot. It stays resident when the segment is evicted. A removed node does not lower it
    /// until the segment is loaded again. None for a cold segment that was not read yet.
    reach: Vec<Option<Reach>>,
    /// Node ids in insertion order; `NIL_ID` marks a removed node.
    order: Vec<u64>,
    n_live: usize,
    n_edges: usize,
    jumpkinds: Vec<String>,
    jk_index: FxHashMap<String, u16>,
    jk_is_call: Vec<bool>,
    backend: Option<Box<dyn SegmentBackend>>,
    budget: usize,
    resident_bytes: usize,
    tick: u64,
    stats: Stats,
}

impl Store {
    pub fn new(shift: u32) -> Store {
        Store {
            shift,
            windows: FxHashMap::default(),
            slot_windows: Vec::new(),
            slots: Vec::new(),
            reach: Vec::new(),
            order: Vec::new(),
            n_live: 0,
            n_edges: 0,
            jumpkinds: Vec::new(),
            jk_index: FxHashMap::default(),
            jk_is_call: Vec::new(),
            backend: None,
            budget: usize::MAX,
            resident_bytes: 0,
            tick: 0,
            stats: Stats::default(),
        }
    }

    pub fn shift(&self) -> u32 {
        self.shift
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn is_paged(&self) -> bool {
        self.backend.is_some()
    }

    pub fn budget(&self) -> usize {
        self.budget
    }

    pub fn resident_bytes(&self) -> usize {
        self.resident_bytes
    }

    pub fn resident_segments(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| matches!(s, Slot::Resident(_)))
            .count()
    }

    pub fn segment_count(&self) -> usize {
        self.slots.len()
    }

    // --- jumpkinds -------------------------------------------------------------------------------

    fn intern_jk(&mut self, jk: Option<&str>) -> u16 {
        let Some(jk) = jk else { return NO_JK };
        if let Some(&i) = self.jk_index.get(jk) {
            return i;
        }
        let i = self.jumpkinds.len() as u16;
        self.jumpkinds.push(jk.to_owned());
        self.jk_index.insert(jk.to_owned(), i);
        self.jk_is_call
            .push(jk == "Ijk_Call" || jk.starts_with("Ijk_Sys"));
        i
    }

    fn rec_is_call(&self, e: &EdgeRec) -> bool {
        e.jk != NO_JK && self.jk_is_call[e.jk as usize]
    }

    /// `add_edge(src, dst, **data)` with the attributes of an existing edge record.
    pub fn add_edge_like(&mut self, src: u64, dst: u64, rec: &EdgeRec) -> SResult<bool> {
        let jk = self.jumpkind_str(rec.jk).map(str::to_owned);
        self.add_edge(
            src,
            dst,
            rec.present.bits(),
            jk.as_deref(),
            (rec.ins_addr != NO_INS_ADDR).then_some(rec.ins_addr),
            (rec.stmt_idx != NO_STMT_IDX).then_some(rec.stmt_idx as i64),
        )
    }

    pub fn jumpkind_str(&self, jk: u16) -> Option<&str> {
        (jk != NO_JK).then(|| self.jumpkinds[jk as usize].as_str())
    }

    /// Whether an in-edge of node `id` has the jumpkind `jk`.
    pub fn has_in_edge_with_jumpkind(&mut self, id: u64, jk: &str) -> SResult<bool> {
        let Some(&j) = self.jk_index.get(jk) else {
            return Ok(false);
        };
        Ok(self.in_edges_rec(id)?.iter().any(|(_, r)| r.jk == j))
    }

    // --- residency -------------------------------------------------------------------------------

    fn slot_for(&mut self, window: u64) -> u32 {
        if let Some(&s) = self.windows.get(&window) {
            return s;
        }
        let s = self.slots.len() as u32;
        self.windows.insert(window, s);
        self.slot_windows.push(window);
        let seg = Segment {
            last_used: self.tick,
            ..Segment::default()
        };
        self.resident_bytes += seg.bytes;
        self.slots.push(Slot::Resident(Box::new(seg)));
        self.reach.push(Some(Reach::default()));
        s
    }

    fn base(&self, slot: u32) -> u64 {
        self.slot_windows[slot as usize] << self.shift
    }

    fn split_addr(&self, addr: u64) -> (u64, u32) {
        (
            addr >> self.shift,
            (addr & ((1u64 << self.shift) - 1)) as u32,
        )
    }

    fn seg(&self, slot: u32) -> &Segment {
        match &self.slots[slot as usize] {
            Slot::Resident(s) => s,
            _ => panic!("segment {slot} is not resident"),
        }
    }

    fn seg_mut(&mut self, slot: u32) -> &mut Segment {
        match &mut self.slots[slot as usize] {
            Slot::Resident(s) => {
                s.dirty = true;
                s
            }
            _ => panic!("segment {slot} is not resident"),
        }
    }

    fn load(&mut self, slot: u32) -> SResult<()> {
        // a cold blob was never handed to the backend, so its segment must be written back on eviction
        let mut from_cold = false;
        let data = match &mut self.slots[slot as usize] {
            Slot::Resident(_) => return Ok(()),
            Slot::Cold(data) => {
                from_cold = true;
                std::mem::take(data)
            }
            Slot::Evicted => {
                let window = self.slot_windows[slot as usize];
                let backend = self.backend.as_mut().ok_or_else(|| {
                    StoreError::Backend("segment evicted without a backend".into())
                })?;
                let t0 = Instant::now();
                let data = backend.get(window)?;
                self.stats.get_ns += t0.elapsed().as_nanos() as u64;
                data.ok_or_else(|| StoreError::Backend(format!("segment {window:#x} missing")))?
            }
        };
        let t0 = Instant::now();
        let mut seg = Segment::decode(&data)?;
        self.stats.decode_ns += t0.elapsed().as_nanos() as u64;
        seg.last_used = self.tick;
        seg.dirty = from_cold;
        self.reach[slot as usize] = Some(seg.reach());
        self.resident_bytes += seg.bytes;
        self.stats.loads += 1;
        self.slots[slot as usize] = Slot::Resident(Box::new(seg));
        Ok(())
    }

    /// Make `pins` resident (touching them) and bring the resident set under budget without evicting a pin.
    fn ensure(&mut self, pins: &[u32]) -> SResult<()> {
        self.tick += 1;
        for &p in pins {
            self.load(p)?;
            if let Slot::Resident(s) = &mut self.slots[p as usize] {
                s.last_used = self.tick;
            }
        }
        if self.resident_bytes > self.budget {
            self.evict_beyond_budget(pins)?;
        }
        Ok(())
    }

    /// Refresh the byte estimate of mutated segments, then enforce the budget.
    fn finish(&mut self, touched: &[u32]) -> SResult<()> {
        for &t in touched {
            if let Slot::Resident(s) = &mut self.slots[t as usize] {
                let new = s.estimate_bytes();
                self.resident_bytes = self.resident_bytes + new - s.bytes;
                s.bytes = new;
            }
        }
        if self.resident_bytes > self.budget {
            self.evict_beyond_budget(&[])?;
        }
        Ok(())
    }

    /// Evict least recently used segments (ties: lowest slot) other than `pins` until the resident set is under
    /// budget. Dirty victims are written back in batches, one backend call each; a slot is marked evicted only once
    /// its blob is written.
    fn evict_beyond_budget(&mut self, pins: &[u32]) -> SResult<()> {
        if self.backend.is_none() || self.resident_bytes <= self.budget {
            return Ok(());
        }
        let mut cands: Vec<(u64, u32)> = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| match s {
                Slot::Resident(seg) if !pins.contains(&(i as u32)) => {
                    Some((seg.last_used, i as u32))
                }
                _ => None,
            })
            .collect();
        cands.sort_unstable();
        let mut remaining = self.resident_bytes;
        let mut victims = Vec::new();
        for (_, slot) in cands {
            if remaining <= self.budget {
                break;
            }
            if let Slot::Resident(seg) = &self.slots[slot as usize] {
                remaining -= seg.bytes;
            }
            victims.push(slot);
        }
        self.evict_many(&victims)
    }

    /// Write the dirty segments of `slots` back in batches and mark every one of them evicted.
    fn evict_many(&mut self, slots: &[u32]) -> SResult<()> {
        let mut start = 0;
        while start < slots.len() {
            let end = start + self.write_back_batch(&slots[start..], PUT_BATCH_BYTES)?;
            for &slot in &slots[start..end] {
                if let Slot::Resident(seg) = &self.slots[slot as usize] {
                    self.resident_bytes -= seg.bytes;
                    self.stats.evictions += 1;
                    self.slots[slot as usize] = Slot::Evicted;
                }
            }
            start = end;
        }
        Ok(())
    }

    /// Write back the dirty ones of a prefix of `slots` (up to `batch_bytes` of blobs) in one backend call; the
    /// length of that prefix (at least one).
    fn write_back_batch(&mut self, slots: &[u32], batch_bytes: usize) -> SResult<usize> {
        let mut n = 0;
        let mut blobs: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut blob_bytes = 0;
        while n < slots.len() && blob_bytes < batch_bytes {
            let slot = slots[n] as usize;
            if let Slot::Resident(seg) = &self.slots[slot]
                && seg.dirty
            {
                let t0 = Instant::now();
                let data = seg.encode()?;
                self.stats.encode_ns += t0.elapsed().as_nanos() as u64;
                blob_bytes += data.len();
                blobs.push((self.slot_windows[slot], data));
            }
            n += 1;
        }
        self.put_blobs(&blobs)?;
        Ok(n)
    }

    fn put_blobs(&mut self, blobs: &[(u64, Vec<u8>)]) -> SResult<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        let backend = self.backend.as_mut().expect("put without backend");
        let t0 = Instant::now();
        if let [(window, data)] = blobs {
            backend.put(*window, data)?;
        } else {
            backend.put_many(blobs)?;
        }
        self.stats.put_ns += t0.elapsed().as_nanos() as u64;
        self.stats.put_batches += 1;
        self.stats.writebacks += blobs.len() as u64;
        Ok(())
    }

    /// Attach a backend and a byte budget; the resident set is brought under budget. Cold blobs stay in memory
    /// until first touched, so the backend is not used (nor opened) by attaching.
    pub fn attach_backend(
        &mut self,
        backend: Box<dyn SegmentBackend>,
        budget: usize,
    ) -> SResult<()> {
        self.detach_backend()?;
        self.backend = Some(backend);
        self.budget = budget;
        for slot in &mut self.slots {
            if let Slot::Resident(seg) = slot {
                // A clean segment in a graph copy has no backing blob in this new backend yet.
                seg.dirty = true;
            }
        }
        self.evict_beyond_budget(&[])
    }

    /// Make everything resident again and drop the backend (deleting its blobs).
    pub fn detach_backend(&mut self) -> SResult<()> {
        if self.backend.is_none() {
            self.budget = usize::MAX;
            return Ok(());
        }
        self.budget = usize::MAX;
        for i in 0..self.slots.len() {
            self.load(i as u32)?;
            if let Slot::Resident(s) = &mut self.slots[i] {
                s.dirty = true;
            }
        }
        let mut backend = self.backend.take().unwrap();
        backend.delete_all()?;
        Ok(())
    }

    /// Write every dirty resident segment back (they stay resident). Each segment gets its own backend call, so
    /// that only one encoded segment is alive at a time.
    pub fn flush(&mut self) -> SResult<()> {
        (0..self.slots.len()).try_for_each(|slot| self.flush_slot(slot))
    }

    /// Write a segment back if it is resident and dirty. It stays resident.
    fn flush_slot(&mut self, slot: usize) -> SResult<()> {
        if self.backend.is_none() || !matches!(&self.slots[slot], Slot::Resident(seg) if seg.dirty)
        {
            return Ok(());
        }
        self.write_back_batch(&[slot as u32], 1)?;
        if let Slot::Resident(seg) = &mut self.slots[slot] {
            seg.dirty = false;
        }
        Ok(())
    }

    /// Rebuild every resident segment at exact capacity (drops Vec growth slack); ids are unchanged.
    pub fn compact(&mut self) -> SResult<()> {
        (0..self.slots.len()).try_for_each(|slot| self.compact_slot(slot))
    }

    fn compact_slot(&mut self, slot: usize) -> SResult<()> {
        if let Slot::Resident(seg) = &mut self.slots[slot] {
            let mut rebuilt = Segment::from_payload(seg.to_payload())?;
            rebuilt.by_addr.shrink_to_fit();
            rebuilt.proxy_of.shrink_to_fit();
            rebuilt.bytes = rebuilt.estimate_bytes();
            rebuilt.dirty = seg.dirty;
            rebuilt.last_used = seg.last_used;
            self.resident_bytes = self.resident_bytes + rebuilt.bytes - seg.bytes;
            **seg = rebuilt;
        }
        Ok(())
    }

    /// Evict every resident segment (test/measurement helper).
    pub fn evict_all(&mut self) -> SResult<()> {
        if self.backend.is_none() {
            return Err(StoreError::Backend("no backend attached".into()));
        }
        let all: Vec<u32> = (0..self.slots.len() as u32).collect();
        self.evict_many(&all)
    }

    fn all_resident(&self) -> bool {
        self.slots.iter().all(|s| matches!(s, Slot::Resident(_)))
    }

    // --- nodes -----------------------------------------------------------------------------------

    pub fn number_of_nodes(&self) -> usize {
        self.n_live
    }

    pub fn number_of_edges(&self) -> usize {
        self.n_edges
    }

    fn check_live(&self, id: u64) -> SResult<(u32, u32)> {
        let (slot, local) = split_id(id);
        if (slot as usize) < self.slots.len() && self.seg(slot).is_live(local) {
            Ok((slot, local))
        } else {
            Err(StoreError::NotLive(id))
        }
    }

    pub fn add_node(&mut self, addr: u64, size: i64) -> SResult<(u64, bool)> {
        self.add_node_with(addr, size, None)
    }

    /// Insert a node with its fields; an existing `(addr, size)` node gets its fields overwritten.
    pub fn add_node_rec(
        &mut self,
        addr: u64,
        size: i64,
        fields: &NodeFields,
    ) -> SResult<(u64, bool)> {
        self.add_node_with(addr, size, Some(fields))
    }

    fn add_node_with(
        &mut self,
        addr: u64,
        size: i64,
        fields: Option<&NodeFields>,
    ) -> SResult<(u64, bool)> {
        let size = i32::try_from(size)
            .map_err(|_| StoreError::Range(format!("node size {size} does not fit in 32 bits")))?;
        let (window, addr_lo) = self.split_addr(addr);
        let slot = self.slot_for(window);
        self.ensure(&[slot])?;
        if let Some(local) = self.seg(slot).find_local(addr_lo, size) {
            if let Some(f) = fields {
                self.seg_mut(slot).apply_fields(local, f);
                self.finish(&[slot])?;
            }
            return Ok((node_id(slot, local), false));
        }
        let seq = self.order.len() as u32;
        let seg = self.seg_mut(slot);
        let local = seg.g.add_node(NodeRec::Live {
            addr_lo,
            size,
            next_at_addr: NIL,
            seq,
            ins_off: 0,
            ins_len: 0,
            func: NO_FUNC,
            ins_base: 0,
            flags: 0,
        });
        seg.link_addr(local, addr_lo);
        if let Some(f) = fields {
            seg.apply_fields(local, f);
        }
        self.reach[slot as usize]
            .get_or_insert_default()
            .add(addr_lo, size);
        let id = node_id(slot, local);
        self.order.push(id);
        self.n_live += 1;
        self.finish(&[slot])?;
        Ok((id, true))
    }

    // --- node fields -----------------------------------------------------------------------------

    pub fn node_fields(&mut self, id: u64) -> SResult<NodeFields> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).fields(local))
    }

    pub fn set_node_fields(&mut self, id: u64, fields: &NodeFields) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        self.seg_mut(slot).apply_fields(local, fields);
        self.finish(&[slot])
    }

    pub fn node_func(&mut self, id: u64) -> SResult<Option<u64>> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).func(local))
    }

    pub fn set_node_func(&mut self, id: u64, value: Option<u64>) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        self.seg_mut(slot).set_func(local, value);
        Ok(())
    }

    pub fn node_ins(&mut self, id: u64) -> SResult<(u64, Vec<u8>)> {
        let (slot, local) = self.check_live_loaded(id)?;
        let (base, sizes) = self.seg(slot).ins(local);
        Ok((base, sizes.to_vec()))
    }

    pub fn set_node_ins(&mut self, id: u64, base: u64, sizes: &[u8]) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        self.seg_mut(slot).set_ins(local, base, sizes);
        self.finish(&[slot])
    }

    /// `(addr, size, flags, instruction count, has a simprocedure name)` of a live node.
    pub fn node_brief(&mut self, id: u64) -> SResult<(u64, i64, u16, usize, bool)> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        let (addr_lo, size, _, _) = seg.live_fields(local);
        Ok((
            self.base(slot) | addr_lo as u64,
            size as i64,
            seg.flags(local),
            seg.ins(local).1.len(),
            seg.spnames.contains_key(&local),
        ))
    }

    /// `(addr, size, flags)` of a node and whether the node has a SimProcedure name.
    pub fn node_spec_fields(&mut self, id: u64) -> SResult<(u64, i64, u16, bool)> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        let (addr_lo, size, _, _) = seg.live_fields(local);
        Ok((
            self.base(slot) | addr_lo as u64,
            size as i64,
            seg.flags(local),
            seg.spnames.contains_key(&local),
        ))
    }

    /// The first node at an address with the function of the node.
    pub fn first_node_and_func_at_addr(
        &mut self,
        addr: u64,
    ) -> SResult<Option<(u64, Option<u64>)>> {
        let (window, addr_lo) = self.split_addr(addr);
        let Some(&slot) = self.windows.get(&window) else {
            return Ok(None);
        };
        self.ensure(&[slot])?;
        let seg = self.seg(slot);
        Ok(seg
            .by_addr
            .get(&addr_lo)
            .map(|&l| (node_id(slot, l), seg.func(l))))
    }

    pub fn node_flags(&mut self, id: u64) -> SResult<u16> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).flags(local))
    }

    pub fn set_node_no_ret(&mut self, id: u64, value: Option<bool>) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        let bits: u16 = match value {
            Some(false) => 0,
            Some(true) => 1,
            None => 2,
        };
        self.seg_mut(slot).update_flags(local, |f| {
            (f & !(TWO_BITS << NORET_SHIFT)) | (bits << NORET_SHIFT)
        });
        Ok(())
    }

    pub fn set_node_uses_x87_stack(&mut self, id: u64, value: Option<bool>) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        self.seg_mut(slot).update_flags(local, |f| {
            (f & !(TWO_BITS << X87_SHIFT)) | (x87_bits(value) << X87_SHIFT)
        });
        Ok(())
    }

    pub fn node_name(&mut self, id: u64) -> SResult<Option<String>> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).names.get(&local).cloned())
    }

    pub fn set_node_name(&mut self, id: u64, value: Option<&str>) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg_mut(slot);
        Segment::set_side(&mut seg.names, local, value);
        self.finish(&[slot])
    }

    pub fn node_simprocedure_name(&mut self, id: u64) -> SResult<Option<String>> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).spnames.get(&local).cloned())
    }

    /// `(bytes mode, manual bytes)`.
    pub fn node_bytes(&mut self, id: u64) -> SResult<(u8, Option<Vec<u8>>)> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        Ok((
            bytes_mode_of(seg.flags(local)),
            seg.manual.get(&local).cloned(),
        ))
    }

    pub fn set_node_bytes(&mut self, id: u64, mode: u8, manual: Option<&[u8]>) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        self.seg_mut(slot).set_bytes(local, mode, manual);
        self.finish(&[slot])
    }

    /// `(addr, size, simprocedure_name)`: what a Python view needs to be constructed.
    pub fn node_view(&mut self, id: u64) -> SResult<(u64, i64, Option<String>)> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        let (addr_lo, size, _, _) = seg.live_fields(local);
        Ok((
            self.base(slot) | addr_lo as u64,
            size as i64,
            seg.spnames.get(&local).cloned(),
        ))
    }

    /// `(id, addr, size, simprocedure_name)` of every live node in insertion order.
    pub fn node_views(&mut self) -> SResult<Vec<NodeView>> {
        let mut out = Vec::with_capacity(self.n_live);
        if self.all_resident() {
            for &id in &self.order {
                if id == NIL_ID {
                    continue;
                }
                let (slot, local) = split_id(id);
                let seg = self.seg(slot);
                let (addr_lo, size, _, _) = seg.live_fields(local);
                out.push((
                    id,
                    self.base(slot) | addr_lo as u64,
                    size as i64,
                    seg.spnames.get(&local).cloned(),
                ));
            }
            return Ok(out);
        }
        for (_, slot, local) in self.live_by_seq()? {
            self.ensure(&[slot])?;
            let seg = self.seg(slot);
            let (addr_lo, size, _, _) = seg.live_fields(local);
            out.push((
                node_id(slot, local),
                self.base(slot) | addr_lo as u64,
                size as i64,
                seg.spnames.get(&local).cloned(),
            ));
        }
        Ok(out)
    }

    /// `(id, addr, size, fields)` of every live node in insertion order.
    pub fn node_records(&mut self) -> SResult<Vec<(u64, u64, i64, NodeFields)>> {
        let mut out = Vec::with_capacity(self.n_live);
        for (_, slot, local) in self.live_by_seq()? {
            self.ensure(&[slot])?;
            let seg = self.seg(slot);
            let (addr_lo, size, _, _) = seg.live_fields(local);
            out.push((
                node_id(slot, local),
                self.base(slot) | addr_lo as u64,
                size as i64,
                seg.fields(local),
            ));
        }
        Ok(out)
    }

    /// `(seq, id, addr, size)` of every live node without a SimProcedure name, in insertion order. Segments are
    /// read one after the other.
    pub fn node_briefs(&mut self) -> SResult<Vec<(u32, u64, u64, i32)>> {
        let mut out = Vec::with_capacity(self.n_live);
        for slot in 0..self.slots.len() as u32 {
            self.ensure(&[slot])?;
            let base = self.base(slot);
            let seg = self.seg(slot);
            for n in seg.g.node_indices() {
                if let Some(NodeRec::Live {
                    addr_lo, size, seq, ..
                }) = seg.g.node(n)
                    && !seg.spnames.contains_key(&n)
                {
                    out.push((*seq, node_id(slot, n), base | *addr_lo as u64, *size));
                }
            }
        }
        out.sort_unstable_by_key(|r| r.0);
        Ok(out)
    }

    /// The insertion number of a live node; numbers are never reused.
    pub fn node_seq(&mut self, id: u64) -> SResult<u32> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).live_fields(local).2)
    }

    pub fn find_node(&mut self, addr: u64, size: i64) -> SResult<Option<u64>> {
        let Ok(size) = i32::try_from(size) else {
            return Ok(None);
        };
        let (window, addr_lo) = self.split_addr(addr);
        let Some(&slot) = self.windows.get(&window) else {
            return Ok(None);
        };
        self.ensure(&[slot])?;
        Ok(self
            .seg(slot)
            .find_local(addr_lo, size)
            .map(|l| node_id(slot, l)))
    }

    pub fn contains_node(&mut self, id: u64) -> SResult<bool> {
        let (slot, local) = split_id(id);
        if (slot as usize) >= self.slots.len() {
            return Ok(false);
        }
        self.ensure(&[slot])?;
        Ok(self.seg(slot).is_live(local))
    }

    pub fn node_key(&mut self, id: u64) -> SResult<(u64, i64)> {
        let (slot, local) = split_id(id);
        if (slot as usize) >= self.slots.len() {
            return Err(StoreError::NotLive(id));
        }
        self.ensure(&[slot])?;
        let seg = self.seg(slot);
        if !seg.is_live(local) {
            return Err(StoreError::NotLive(id));
        }
        let (addr_lo, size, _, _) = seg.live_fields(local);
        Ok((self.base(slot) | addr_lo as u64, size as i64))
    }

    /// Live node ids in insertion order (no segment access).
    pub fn nodes(&self) -> Vec<u64> {
        self.order
            .iter()
            .copied()
            .filter(|&id| id != NIL_ID)
            .collect()
    }

    /// `(seq, slot, local)` of every live node, segment by segment (paging-friendly), sorted into insertion order.
    fn live_by_seq(&mut self) -> SResult<Vec<(u32, u32, u32)>> {
        let mut out = Vec::with_capacity(self.n_live);
        for slot in 0..self.slots.len() as u32 {
            self.ensure(&[slot])?;
            let seg = self.seg(slot);
            for n in seg.g.node_indices() {
                if let Some(NodeRec::Live { seq, .. }) = seg.g.node(n) {
                    out.push((*seq, slot, n));
                }
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    pub fn node_keys(&mut self) -> SResult<Vec<(u64, i64)>> {
        if self.all_resident() {
            let mut out = Vec::with_capacity(self.n_live);
            for &id in &self.order {
                if id == NIL_ID {
                    continue;
                }
                let (slot, local) = split_id(id);
                let (addr_lo, size, _, _) = self.seg(slot).live_fields(local);
                out.push((self.base(slot) | addr_lo as u64, size as i64));
            }
            return Ok(out);
        }
        let mut out = Vec::with_capacity(self.n_live);
        for (_, slot, local) in self.live_by_seq()? {
            self.ensure(&[slot])?;
            let (addr_lo, size, _, _) = self.seg(slot).live_fields(local);
            out.push((self.base(slot) | addr_lo as u64, size as i64));
        }
        Ok(out)
    }

    pub fn nodes_at_addr(&mut self, addr: u64) -> SResult<Vec<u64>> {
        let (window, addr_lo) = self.split_addr(addr);
        let Some(&slot) = self.windows.get(&window) else {
            return Ok(Vec::new());
        };
        self.ensure(&[slot])?;
        Ok(self
            .seg(slot)
            .locals_at(addr_lo)
            .into_iter()
            .map(|l| node_id(slot, l))
            .collect())
    }

    pub fn first_node_at_addr(&mut self, addr: u64) -> SResult<Option<u64>> {
        let (window, addr_lo) = self.split_addr(addr);
        let Some(&slot) = self.windows.get(&window) else {
            return Ok(None);
        };
        self.ensure(&[slot])?;
        Ok(self
            .seg(slot)
            .by_addr
            .get(&addr_lo)
            .map(|&l| node_id(slot, l)))
    }

    /// The reach of a slot. A cold segment is read from its blob and stays cold.
    fn reach_of(&mut self, slot: u32) -> SResult<Reach> {
        if let Some(reach) = self.reach[slot as usize] {
            return Ok(reach);
        }
        let reach = match &self.slots[slot as usize] {
            Slot::Resident(s) => s.reach(),
            Slot::Cold(d) => Reach::of_blob(d)?,
            Slot::Evicted => Reach::of_blob(&self.blob_of(slot)?)?,
        };
        self.reach[slot as usize] = Some(reach);
        Ok(reach)
    }

    /// Ids of the live nodes that intersect `[addr, end)`. Only the segments that can hold such a node are loaded.
    /// None if one of these segments has a node of unknown size.
    pub fn nodes_intersecting(&mut self, addr: u64, end: u64) -> SResult<Option<Vec<u64>>> {
        let mut out = Vec::new();
        for slot in 0..self.slots.len() as u32 {
            let base = self.base(slot);
            if base >= end {
                continue;
            }
            let reach = self.reach_of(slot)?;
            if reach.unsized_node {
                return Ok(None);
            }
            if base.saturating_add(reach.end as u64) <= addr {
                continue;
            }
            self.ensure(&[slot])?;
            let seg = self.seg(slot);
            for n in seg.g.node_indices() {
                if let Some(NodeRec::Live { addr_lo, size, .. }) = seg.g.node(n) {
                    let start = base | *addr_lo as u64;
                    if start < end && addr < start.saturating_add(*size as u64) {
                        out.push(node_id(slot, n));
                    }
                }
            }
        }
        Ok(Some(out))
    }

    /// Function addresses of the nodes whose last instruction is at one of `ins_addrs`. We only check the nodes at
    /// the addresses in `[ins_addr - max_span, ins_addr]` where a node contains `ins_addr`. None if
    /// `nodes_intersecting` returns None for one of the addresses.
    pub fn funcs_with_last_ins_at(
        &mut self,
        ins_addrs: &[u64],
        max_span: u64,
    ) -> SResult<Option<Vec<u64>>> {
        let Some(&max_addr) = ins_addrs.iter().max() else {
            return Ok(Some(Vec::new()));
        };
        if max_addr == u64::MAX {
            return Ok(None);
        }
        for slot in 0..self.slots.len() as u32 {
            if self.base(slot) <= max_addr && self.reach_of(slot)?.unsized_node {
                return Ok(None);
            }
        }
        let window_mask = (1u64 << self.shift) - 1;
        let mut out = Vec::new();
        for &addr in ins_addrs {
            let min_start = addr.saturating_sub(max_span);
            for window in (min_start >> self.shift)..=(addr >> self.shift) {
                let Some(&slot) = self.windows.get(&window) else {
                    continue;
                };
                let base = window << self.shift;
                if base.saturating_add(self.reach_of(slot)?.end as u64) <= addr {
                    continue;
                }
                self.ensure(&[slot])?;
                let seg = self.seg(slot);
                let lo = (min_start.max(base) & window_mask) as u32;
                let hi = (addr.min(base | window_mask) & window_mask) as u32;
                for addr_lo in lo..=hi {
                    let locals = seg.locals_at(addr_lo);
                    let start = base | addr_lo as u64;
                    let contains = |&l: &u32| {
                        let size = seg.live_fields(l).1;
                        addr < start.saturating_add(size as u64)
                    };
                    if !locals.iter().any(contains) {
                        continue;
                    }
                    for l in locals {
                        let (ins_base, sizes) = seg.ins(l);
                        let Some((_, before_last)) = sizes.split_last() else {
                            continue;
                        };
                        let last = before_last
                            .iter()
                            .fold(ins_base, |a, &size| a.wrapping_add(size as u64));
                        if last == addr
                            && let Some(func) = seg.func(l)
                        {
                            out.push(func);
                        }
                    }
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        Ok(Some(out))
    }

    /// Keys of the first node at each address in `[min_start, addr]` whose block starts at or contains `addr`, in
    /// address order. A node that does not start at `addr` only counts with `anyaddr` and a known size. With `arm`,
    /// the Thumb bit is not part of the start of a block. Only the segments that can hold such a node are loaded.
    pub fn first_keys_containing(
        &mut self,
        addr: u64,
        min_start: u64,
        arm: bool,
        anyaddr: bool,
    ) -> SResult<Vec<(u64, i64)>> {
        let max_start = if arm { addr | 1 } else { addr };
        let window_mask = (1u64 << self.shift) - 1;
        let mut out = Vec::new();
        for window in (min_start >> self.shift)..=(max_start >> self.shift) {
            let Some(&slot) = self.windows.get(&window) else {
                continue;
            };
            let base = window << self.shift;
            let exact = window == addr >> self.shift || window == max_start >> self.shift;
            if !exact && base.saturating_add(self.reach_of(slot)?.end as u64) <= addr {
                continue;
            }
            self.ensure(&[slot])?;
            let seg = self.seg(slot);
            let lo = (min_start.max(base) & window_mask) as u32;
            let hi = (max_start.min(base | window_mask) & window_mask) as u32;
            let mut heads: Vec<(u32, u32)> = if ((hi - lo) as usize) < seg.by_addr.len() {
                (lo..=hi)
                    .filter_map(|a| seg.by_addr.get(&a).map(|&l| (a, l)))
                    .collect()
            } else {
                seg.by_addr
                    .iter()
                    .filter(|&(&a, _)| lo <= a && a <= hi)
                    .map(|(&a, &l)| (a, l))
                    .collect()
            };
            heads.sort_unstable();
            for (addr_lo, local) in heads {
                let start = base | addr_lo as u64;
                let actual = if arm { start & 0xFFFF_FFFE } else { start };
                if actual > addr {
                    continue;
                }
                let (_, size, _, _) = seg.live_fields(local);
                let contains = anyaddr && size >= 0 && addr < actual.saturating_add(size as u64);
                if actual == addr || contains {
                    out.push((start, size as i64));
                }
            }
        }
        Ok(out)
    }

    /// The node that owns the block ID `addr`.
    pub fn block_id_node(&mut self, addr: u64) -> SResult<Option<u64>> {
        let (window, addr_lo) = self.split_addr(addr);
        let Some(&slot) = self.windows.get(&window) else {
            return Ok(None);
        };
        self.ensure(&[slot])?;
        Ok(self
            .seg(slot)
            .block_id_local(addr_lo)
            .map(|l| node_id(slot, l)))
    }

    /// Makes a node the owner of the block ID of its address.
    pub fn set_block_id_node(&mut self, id: u64) -> SResult<()> {
        let (slot, local) = self.check_live_loaded(id)?;
        let addr_lo = self.seg(slot).live_fields(local).0;
        if self.seg(slot).block_id_local(addr_lo) != Some(local) {
            self.seg_mut(slot).set_block_id_local(addr_lo, Some(local));
        }
        Ok(())
    }

    /// Leaves the block ID `addr` without an owner.
    pub fn clear_block_id(&mut self, addr: u64) -> SResult<()> {
        let (window, addr_lo) = self.split_addr(addr);
        let Some(&slot) = self.windows.get(&window) else {
            return Ok(());
        };
        self.ensure(&[slot])?;
        if self.seg(slot).block_id_local(addr_lo).is_some() {
            self.seg_mut(slot).set_block_id_local(addr_lo, None);
        }
        Ok(())
    }

    /// The largest node address that is not above `addr` (`floor`), or the smallest one that is not below it.
    pub fn nearest_addr(&mut self, addr: u64, floor: bool) -> SResult<Option<u64>> {
        let (window, _) = self.split_addr(addr);
        let mut slots: Vec<(u64, u32)> = self
            .windows
            .iter()
            .filter(|(w, _)| if floor { **w <= window } else { **w >= window })
            .map(|(&w, &slot)| (w, slot))
            .collect();
        slots.sort_unstable();
        if floor {
            slots.reverse();
        }
        for (_, slot) in slots {
            self.ensure(&[slot])?;
            let base = self.base(slot);
            let addrs = self.seg(slot).by_addr.keys().map(|&lo| base | lo as u64);
            let found = if floor {
                addrs.filter(|&a| a <= addr).max()
            } else {
                addrs.filter(|&a| a >= addr).min()
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    pub fn has_addr(&mut self, addr: u64) -> SResult<bool> {
        let (window, addr_lo) = self.split_addr(addr);
        let Some(&slot) = self.windows.get(&window) else {
            return Ok(false);
        };
        self.ensure(&[slot])?;
        Ok(self.seg(slot).by_addr.contains_key(&addr_lo))
    }

    pub fn addrs(&mut self) -> SResult<Vec<u64>> {
        let mut out = Vec::new();
        for slot in 0..self.slots.len() as u32 {
            self.ensure(&[slot])?;
            let base = self.base(slot);
            out.extend(self.seg(slot).by_addr.keys().map(|&lo| base | lo as u64));
        }
        Ok(out)
    }

    pub fn remove_node(&mut self, id: u64) -> SResult<bool> {
        let (slot, local) = split_id(id);
        if (slot as usize) >= self.slots.len() {
            return Ok(false);
        }
        self.ensure(&[slot])?;
        if !self.seg(slot).is_live(local) {
            return Ok(false);
        }
        let (addr_lo, _, seq, _) = self.seg(slot).live_fields(local);

        // phase 1: this segment. Record cross-segment endpoints to mirror afterwards.
        let outs = self.seg(slot).out_with_rec(local);
        let ins = self.seg(slot).in_with_rec(local);
        let mut foreign: Vec<(u64, bool)> = Vec::new(); // (foreign id, this node called it)
        let mut local_call_dsts: Vec<u32> = Vec::new();
        let mut removed = 0usize;
        for (dst, rec) in &outs {
            removed += 1;
            let is_call = self.rec_is_call(rec);
            match self.seg(slot).g.node(*dst) {
                Some(NodeRec::Proxy { slot: s, local: l }) => {
                    foreign.push((node_id(*s, *l), is_call))
                }
                _ => {
                    if is_call && *dst != local {
                        local_call_dsts.push(*dst);
                    }
                }
            }
        }
        for (src, _) in &ins {
            if *src == local {
                continue; // self loop counted once
            }
            removed += 1;
            if let Some(NodeRec::Proxy { slot: s, local: l }) = self.seg(slot).g.node(*src) {
                foreign.push((node_id(*s, *l), false));
            }
        }
        {
            let seg = self.seg_mut(slot);
            seg.unlink_addr(local, addr_lo);
            seg.drop_side(local);
            seg.g.remove_node(local);
            let proxies: Vec<u32> = outs
                .iter()
                .map(|(d, _)| *d)
                .chain(ins.iter().map(|(s, _)| *s))
                .collect();
            for p in proxies {
                seg.gc_proxy(p);
            }
        }
        for d in local_call_dsts {
            self.recheck_call_dst(slot, d);
        }
        self.order[seq as usize] = NIL_ID;
        self.n_live -= 1;
        self.n_edges -= removed;
        self.finish(&[slot])?;

        // phase 2: mirrors in the other segments.
        foreign.sort_unstable();
        foreign.dedup_by_key(|f| f.0);
        for (fid, called) in foreign {
            let (fslot, flocal) = split_id(fid);
            self.ensure(&[fslot])?;
            let seg = self.seg_mut(fslot);
            if let Some(p) = seg.proxy_of.remove(&id) {
                seg.g.remove_node(p);
            }
            if called {
                self.recheck_call_dst(fslot, flocal);
            }
            self.finish(&[fslot])?;
        }
        Ok(true)
    }

    // --- edges -----------------------------------------------------------------------------------

    /// Clear `dst`'s sticky flag if no call edge into it remains.
    fn recheck_call_dst(&mut self, slot: u32, local: u32) {
        let seg = self.seg(slot);
        let (_, _, _, call_dst) = seg.live_fields(local);
        if !call_dst {
            return;
        }
        let other = seg
            .g
            .edges(local, IN)
            .any(|e| self.rec_is_call(&seg.edge_rec(e.id)));
        if !other {
            self.seg_mut(slot).set_call_dst(local, false);
        }
    }

    pub fn add_edge(
        &mut self,
        src: u64,
        dst: u64,
        present: u8,
        jumpkind: Option<&str>,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
    ) -> SResult<bool> {
        let stmt_idx = match stmt_idx {
            None => NO_STMT_IDX,
            Some(v) => i32::try_from(v)
                .map_err(|_| StoreError::Range(format!("stmt_idx {v} does not fit in 32 bits")))?,
        };
        let (a, sl) = split_id(src);
        let (b, dl) = split_id(dst);
        if (a as usize) >= self.slots.len() {
            return Err(StoreError::NotLive(src));
        }
        if (b as usize) >= self.slots.len() {
            return Err(StoreError::NotLive(dst));
        }
        self.ensure(&[a, b])?;
        if !self.seg(a).is_live(sl) {
            return Err(StoreError::NotLive(src));
        }
        if !self.seg(b).is_live(dl) {
            return Err(StoreError::NotLive(dst));
        }
        let jk = self.intern_jk(jumpkind);
        let rec = EdgeRec {
            ins_addr: ins_addr.unwrap_or(NO_INS_ADDR),
            stmt_idx,
            jk,
            present: Present::from_bits(present),
        };
        let is_call = present & PRESENT_JUMPKIND != 0 && self.rec_is_call(&rec);
        let new = if a == b {
            self.seg_mut(a).put_edge(sl, dl, rec)
        } else {
            let seg = self.seg_mut(a);
            let p = seg.proxy(dst);
            let new = seg.put_edge(sl, p, rec);
            let seg = self.seg_mut(b);
            let p = seg.proxy(src);
            seg.put_edge(p, dl, rec);
            new
        };
        if is_call {
            self.seg_mut(b).set_call_dst(dl, true);
        }
        if new {
            self.n_edges += 1;
        }
        self.finish(&[a, b])?;
        Ok(new)
    }

    /// Local index of `dst` as seen from `src`'s segment (itself, or its proxy), if any.
    fn local_in(&self, slot: u32, other: u64) -> Option<u32> {
        let (s, l) = split_id(other);
        if s == slot {
            Some(l)
        } else {
            self.seg(slot).proxy_of.get(&other).copied()
        }
    }

    pub fn has_edge(&mut self, src: u64, dst: u64) -> SResult<bool> {
        let (a, sl) = split_id(src);
        if (a as usize) >= self.slots.len() {
            return Ok(false);
        }
        self.ensure(&[a])?;
        if !self.seg(a).is_live(sl) {
            return Ok(false);
        }
        Ok(match self.local_in(a, dst) {
            Some(dl) => self.seg(a).find(sl, dl).is_some(),
            None => false,
        })
    }

    pub fn edge_rec(&mut self, src: u64, dst: u64) -> SResult<Option<EdgeRec>> {
        let (a, sl) = split_id(src);
        if (a as usize) >= self.slots.len() {
            return Ok(None);
        }
        self.ensure(&[a])?;
        if !self.seg(a).is_live(sl) {
            return Ok(None);
        }
        Ok(match self.local_in(a, dst) {
            Some(dl) => self.seg(a).rec(sl, dl),
            None => None,
        })
    }

    pub fn remove_edge(&mut self, src: u64, dst: u64) -> SResult<bool> {
        let (a, sl) = split_id(src);
        let (b, dl) = split_id(dst);
        if (a as usize) >= self.slots.len() || (b as usize) >= self.slots.len() {
            return Ok(false);
        }
        self.ensure(&[a, b])?;
        if !self.seg(a).is_live(sl) || !self.seg(b).is_live(dl) {
            return Ok(false);
        }
        let Some(dl_in_a) = self.local_in(a, dst) else {
            return Ok(false);
        };
        let Some(rec) = self.seg_mut(a).del_edge(sl, dl_in_a) else {
            return Ok(false);
        };
        if a != b {
            self.seg_mut(a).gc_proxy(dl_in_a);
            let sl_in_b = self.local_in(b, src).expect("mirror proxy missing");
            let seg = self.seg_mut(b);
            seg.del_edge(sl_in_b, dl);
            seg.gc_proxy(sl_in_b);
        }
        if self.rec_is_call(&rec) {
            self.recheck_call_dst(b, dl);
        }
        self.n_edges -= 1;
        self.finish(&[a, b])?;
        Ok(true)
    }

    pub fn successors(&mut self, id: u64) -> SResult<Vec<u64>> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        Ok(seg
            .out_locals(local)
            .into_iter()
            .map(|l| seg.id_of_local(slot, l))
            .collect())
    }

    pub fn predecessors(&mut self, id: u64) -> SResult<Vec<u64>> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        Ok(seg
            .in_locals(local)
            .into_iter()
            .map(|l| seg.id_of_local(slot, l))
            .collect())
    }

    pub fn out_edges_rec(&mut self, id: u64) -> SResult<Vec<(u64, EdgeRec)>> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        Ok(seg
            .out_with_rec(local)
            .into_iter()
            .map(|(l, r)| (seg.id_of_local(slot, l), r))
            .collect())
    }

    pub fn in_edges_rec(&mut self, id: u64) -> SResult<Vec<(u64, EdgeRec)>> {
        let (slot, local) = self.check_live_loaded(id)?;
        let seg = self.seg(slot);
        Ok(seg
            .in_with_rec(local)
            .into_iter()
            .map(|(l, r)| (seg.id_of_local(slot, l), r))
            .collect())
    }

    pub fn out_degree(&mut self, id: u64) -> SResult<usize> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).g.edges(local, OUT).count())
    }

    pub fn in_degree(&mut self, id: u64) -> SResult<usize> {
        let (slot, local) = self.check_live_loaded(id)?;
        Ok(self.seg(slot).g.edges(local, IN).count())
    }

    fn check_live_loaded(&mut self, id: u64) -> SResult<(u32, u32)> {
        let (slot, _) = split_id(id);
        if (slot as usize) >= self.slots.len() {
            return Err(StoreError::NotLive(id));
        }
        self.ensure(&[slot])?;
        self.check_live(id)
    }

    /// `(src, dst, rec)` for every edge: nodes in insertion order, successors in insertion order.
    pub fn edges_rec(&mut self) -> SResult<Vec<(u64, u64, EdgeRec)>> {
        let mut out = Vec::with_capacity(self.n_edges);
        if self.all_resident() {
            for &id in &self.order {
                if id == NIL_ID {
                    continue;
                }
                let (slot, local) = split_id(id);
                let seg = self.seg(slot);
                for (l, r) in seg.out_with_rec(local) {
                    out.push((id, seg.id_of_local(slot, l), r));
                }
            }
            return Ok(out);
        }
        for (_, slot, local) in self.live_by_seq()? {
            self.ensure(&[slot])?;
            let seg = self.seg(slot);
            let id = node_id(slot, local);
            for (l, r) in seg.out_with_rec(local) {
                out.push((id, seg.id_of_local(slot, l), r));
            }
        }
        Ok(out)
    }

    pub fn is_call_destination(&mut self, id: u64) -> SResult<bool> {
        let (slot, local) = split_id(id);
        if (slot as usize) >= self.slots.len() {
            return Ok(false);
        }
        self.ensure(&[slot])?;
        let seg = self.seg(slot);
        Ok(seg.is_live(local) && seg.live_fields(local).3)
    }

    pub fn call_destinations(&mut self) -> SResult<Vec<u64>> {
        let mut out: Vec<(u32, u64)> = Vec::new();
        for slot in 0..self.slots.len() as u32 {
            self.ensure(&[slot])?;
            let seg = self.seg(slot);
            for n in seg.g.node_indices() {
                if let Some(NodeRec::Live { seq, flags, .. }) = seg.g.node(n)
                    && *flags & FLAG_CALL_DST != 0
                {
                    out.push((*seq, node_id(slot, n)));
                }
            }
        }
        out.sort_unstable();
        Ok(out.into_iter().map(|(_, id)| id).collect())
    }

    // --- whole-store operations ------------------------------------------------------------------

    pub fn clear(&mut self) -> SResult<()> {
        if let Some(b) = self.backend.as_mut() {
            b.delete_all()?;
        }
        let shift = self.shift;
        let backend = self.backend.take();
        let budget = self.budget;
        *self = Store::new(shift);
        self.backend = backend;
        self.budget = budget;
        Ok(())
    }

    /// A fully resident copy without a backend.
    pub fn copy(&mut self) -> SResult<Store> {
        let mut slots = Vec::with_capacity(self.slots.len());
        for i in 0..self.slots.len() {
            slots.push(match &self.slots[i] {
                Slot::Resident(s) => Slot::Resident(s.clone()),
                Slot::Cold(d) => Slot::Cold(d.clone()),
                Slot::Evicted => Slot::Cold(self.blob_of(i as u32)?),
            });
        }
        Ok(Store {
            shift: self.shift,
            windows: self.windows.clone(),
            slot_windows: self.slot_windows.clone(),
            slots,
            reach: self.reach.clone(),
            order: self.order.clone(),
            n_live: self.n_live,
            n_edges: self.n_edges,
            jumpkinds: self.jumpkinds.clone(),
            jk_index: self.jk_index.clone(),
            jk_is_call: self.jk_is_call.clone(),
            backend: None,
            budget: usize::MAX,
            resident_bytes: 0,
            tick: 0,
            stats: Stats::default(),
        }
        .with_resident_bytes())
    }

    fn with_resident_bytes(mut self) -> Store {
        self.resident_bytes = self
            .slots
            .iter()
            .map(|s| match s {
                Slot::Resident(seg) => seg.bytes,
                _ => 0,
            })
            .sum();
        self
    }

    /// True if every node record has a function address. No segment becomes resident.
    pub fn node_functions_complete(&mut self) -> SResult<bool> {
        for i in 0..self.slots.len() {
            let complete = match &self.slots[i] {
                Slot::Resident(s) => {
                    s.g.node_indices()
                        .filter_map(|n| s.g.node(n))
                        .all(rec_has_func)
                }
                Slot::Cold(d) => blob_has_all_funcs(d)?,
                Slot::Evicted => blob_has_all_funcs(&self.blob_of(i as u32)?)?,
            };
            if !complete {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The postcard blob of one segment (encoded, cloned or fetched; never decoded).
    fn blob_of(&mut self, slot: u32) -> SResult<Vec<u8>> {
        match &self.slots[slot as usize] {
            Slot::Resident(s) => s.encode(),
            Slot::Cold(d) => Ok(d.clone()),
            Slot::Evicted => {
                let window = self.slot_windows[slot as usize];
                self.backend
                    .as_mut()
                    .expect("evicted without backend")
                    .get(window)?
                    .ok_or_else(|| StoreError::Backend(format!("segment {window:#x} missing")))
            }
        }
    }

    pub fn header_bytes(&self) -> SResult<Vec<u8>> {
        let h = Header {
            shift: self.shift,
            slot_windows: self.slot_windows.clone(),
            order: self.order.clone(),
            n_live: self.n_live,
            n_edges: self.n_edges,
            jumpkinds: self.jumpkinds.clone(),
        };
        let mut out = vec![FORMAT_VERSION];
        postcard::to_io(&h, &mut out).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Ok(out)
    }

    pub fn segment_blobs(&mut self) -> SResult<Vec<Vec<u8>>> {
        (0..self.slots.len() as u32)
            .map(|s| self.blob_of(s))
            .collect()
    }

    pub fn header_version(header: &[u8]) -> SResult<u8> {
        match header.first() {
            Some(&v) if (OLDEST_READABLE_VERSION..=FORMAT_VERSION).contains(&v) => Ok(v),
            Some(v) => Err(StoreError::Corrupt(format!(
                "unsupported blob format version {v}; versions {OLDEST_READABLE_VERSION}..={FORMAT_VERSION} are readable"
            ))),
            None => Err(StoreError::Corrupt("empty header".into())),
        }
    }

    /// Rebuild from a header and one blob per segment; segments stay cold until first touched. Version 2 blobs
    /// are upgraded right away (their node fields are empty until set).
    pub fn from_blobs(header: &[u8], blobs: Vec<Vec<u8>>) -> SResult<Store> {
        let version = Self::header_version(header)?;
        let h: Header =
            postcard::from_bytes(&header[1..]).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        if h.slot_windows.len() != blobs.len() {
            return Err(StoreError::Corrupt("segment count mismatch".into()));
        }
        let mut s = Store::new(h.shift);
        for jk in &h.jumpkinds {
            s.intern_jk(Some(jk));
        }
        for (i, &w) in h.slot_windows.iter().enumerate() {
            s.windows.insert(w, i as u32);
        }
        s.slot_windows = h.slot_windows;
        s.reach = vec![None; blobs.len()];
        s.slots = if version == FORMAT_VERSION {
            blobs.into_iter().map(Slot::Cold).collect()
        } else {
            // re-encoded as current blobs, so that segments stay cold (attaching a backend must not write)
            blobs
                .into_iter()
                .map(|b| Ok(Slot::Cold(Segment::decode_v2(&b)?.encode()?)))
                .collect::<SResult<Vec<Slot>>>()?
        };
        s.order = h.order;
        s.n_live = h.n_live;
        s.n_edges = h.n_edges;
        Ok(s.with_resident_bytes())
    }

    pub fn to_bytes(&mut self) -> SResult<Vec<u8>> {
        let blobs = self.segment_blobs()?;
        let header = self.header_bytes()?;
        postcard::to_stdvec(&(header, blobs)).map_err(|e| StoreError::Corrupt(e.to_string()))
    }

    pub fn from_bytes(data: &[u8]) -> SResult<Store> {
        let (header, blobs): (Vec<u8>, Vec<Vec<u8>>) =
            postcard::from_bytes(data).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        Store::from_blobs(&header, blobs)
    }
}

// --- Python class ------------------------------------------------------------------------------

#[pyclass(module = "angr.rustylib.cfg.graph", frozen)]
pub struct CfgGraph {
    /// Backend calls run Python (py-lmdb releases the GIL), so another thread may call in while an operation
    /// is in flight; a mutex (not pyo3's borrow checker) makes that wait instead of raising.
    inner: Mutex<Inner>,
    /// Token of the thread holding `inner` (0: none); see `lock`.
    owner: AtomicU64,
}

struct Inner {
    store: Store,
    /// Interned jumpkind strings, parallel to `Store::jumpkinds`.
    jk_py: Vec<Py<PyString>>,
}

static NEXT_THREAD_TOKEN: AtomicU64 = AtomicU64::new(1);
thread_local! {
    static THREAD_TOKEN: u64 = NEXT_THREAD_TOKEN.fetch_add(1, Ordering::Relaxed);
}

fn thread_token() -> u64 {
    THREAD_TOKEN.with(|t| *t)
}

/// A held `CfgGraph` lock; records the owning thread for re-entrancy detection.
struct Locked<'a> {
    guard: MutexGuard<'a, Inner>,
    owner: &'a AtomicU64,
}

impl<'a> Locked<'a> {
    fn new(guard: MutexGuard<'a, Inner>, owner: &'a AtomicU64, me: u64) -> Self {
        owner.store(me, Ordering::Release);
        Locked { guard, owner }
    }
}

impl Deref for Locked<'_> {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.guard
    }
}

impl DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.guard
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.owner.store(0, Ordering::Release);
    }
}

impl CfgGraph {
    /// `(addr, size, flags)` of a node and whether the node has a SimProcedure name.
    pub(crate) fn node_spec_fields(&self, id: u64) -> PyResult<(u64, i64, u16, bool)> {
        let mut g = self.lock()?;
        Ok(g.store.node_spec_fields(id)?)
    }

    /// The first node at an address with the function of the node.
    pub(crate) fn first_node_and_func_at_addr(
        &self,
        addr: u64,
    ) -> PyResult<Option<(u64, Option<u64>)>> {
        let mut g = self.lock()?;
        Ok(g.store.first_node_and_func_at_addr(addr)?)
    }

    /// Interns the Python strings of jumpkinds that Rust callers added through `with_store`.
    pub fn sync_jumpkinds(&self, py: Python<'_>) -> PyResult<()> {
        let mut g = self.lock()?;
        g.sync_jk(py);
        Ok(())
    }

    /// Runs `f` on the store under the graph lock, for Rust callers outside this module. `f` must not run Python code
    /// that uses this graph.
    pub fn with_store<R>(&self, f: impl FnOnce(&mut Store) -> SResult<R>) -> PyResult<R> {
        let mut g = self.lock()?;
        Ok(f(&mut g.store)?)
    }

    /// `(bytes_mode, manual_bytes)` of a live node, from Rust.
    pub fn node_bytes_rec(&self, id: u64) -> PyResult<(u8, Option<Vec<u8>>)> {
        self.with_store(|s| s.node_bytes(id))
    }

    /// `CFGModel.add_node` from Rust: inserts (or overwrites) a node record, makes it the owner of the block ID of
    /// its address, and returns its id.
    pub fn add_model_node(&self, addr: u64, size: i64, fields: &NodeFields) -> PyResult<u64> {
        self.with_store(|s| {
            let id = s.add_node_rec(addr, size, fields)?.0;
            s.set_block_id_node(id)?;
            Ok(id)
        })
    }

    fn sole_boring_successors_of(&self, addrs: Vec<u64>) -> PyResult<Vec<(u64, Option<u64>)>> {
        let mut g = self.lock()?;
        let boring = g.store.jk_index.get("Ijk_Boring").copied();
        let fakeret = g.store.jk_index.get("Ijk_FakeRet").copied();
        let mut out = Vec::new();
        for addr in addrs {
            let Some(idx) = g.store.first_node_at_addr(addr)? else {
                out.push((addr, None));
                continue;
            };
            let mut count = 0;
            let mut target = None;
            for (dst, e) in g.store.out_edges_rec(idx)? {
                let jk = (e.has(PRESENT_JUMPKIND) && e.jk != NO_JK).then_some(e.jk);
                if jk.is_some() && jk == fakeret {
                    continue;
                }
                count += 1;
                if jk.is_some() && jk == boring {
                    target = Some(dst);
                }
            }
            if count == 1
                && let Some(dst) = target
            {
                out.push((addr, Some(g.store.node_key(dst)?.0)));
            }
        }
        Ok(out)
    }

    fn wrap(py: Python<'_>, store: Store) -> CfgGraph {
        let jk_py = store
            .jumpkinds
            .iter()
            .map(|s| PyString::new(py, s).unbind())
            .collect();
        CfgGraph {
            inner: Mutex::new(Inner { store, jk_py }),
            owner: AtomicU64::new(0),
        }
    }

    /// Lock without holding the GIL while waiting, so a thread blocked inside a backend call can finish. The
    /// thread that holds the lock must not re-enter (e.g. from a finalizer run inside a backend call): that would
    /// spin forever, so it raises instead.
    fn lock(&self) -> PyResult<Locked<'_>> {
        let me = thread_token();
        loop {
            match self.inner.try_lock() {
                Ok(g) => return Ok(Locked::new(g, &self.owner, me)),
                Err(TryLockError::Poisoned(p)) => {
                    return Ok(Locked::new(p.into_inner(), &self.owner, me));
                }
                Err(TryLockError::WouldBlock) => {
                    if self.owner.load(Ordering::Acquire) == me {
                        return Err(PyRuntimeError::new_err(
                            "re-entrant CfgGraph access: the graph is being modified by a call on this thread",
                        ));
                    }
                    Python::attach(|py| py.detach(std::thread::yield_now));
                }
            }
        }
    }
}

impl Inner {
    fn sync_jk(&mut self, py: Python<'_>) {
        while self.jk_py.len() < self.store.jumpkinds.len() {
            let s = &self.store.jumpkinds[self.jk_py.len()];
            self.jk_py.push(PyString::new(py, s).unbind());
        }
    }

    fn budget_bytes(&self) -> Option<usize> {
        self.store.is_paged().then_some(self.store.budget())
    }

    fn blobs_out<'py>(&mut self, py: Python<'py>) -> PyResult<ReduceArgs<'py>> {
        let blobs = self.store.segment_blobs()?;
        let header = PyBytes::new(py, &self.store.header_bytes()?);
        let list = PyList::new(py, blobs.iter().map(|b| PyBytes::new(py, b)))?;
        Ok((header, list))
    }

    fn edge_dict<'py>(&self, py: Python<'py>, e: &EdgeRec) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        if e.has(PRESENT_JUMPKIND) {
            if e.jk == NO_JK {
                d.set_item(intern!(py, "jumpkind"), py.None())?;
            } else {
                d.set_item(intern!(py, "jumpkind"), self.jk_py[e.jk as usize].bind(py))?;
            }
        }
        if e.has(PRESENT_INS_ADDR) {
            d.set_item(
                intern!(py, "ins_addr"),
                (e.ins_addr != NO_INS_ADDR).then_some(e.ins_addr),
            )?;
        }
        if e.has(PRESENT_STMT_IDX) {
            d.set_item(
                intern!(py, "stmt_idx"),
                (e.stmt_idx != NO_STMT_IDX).then_some(e.stmt_idx),
            )?;
        }
        Ok(d)
    }

    /// `(jumpkind, ins_addr, stmt_idx)` with None for absent or None-valued attributes.
    fn rec_tuple<'py>(&self, py: Python<'py>, e: &EdgeRec) -> EdgeTuple<'py> {
        let jk = (e.has(PRESENT_JUMPKIND) && e.jk != NO_JK)
            .then(|| self.jk_py[e.jk as usize].bind(py).clone());
        let ins = (e.has(PRESENT_INS_ADDR) && e.ins_addr != NO_INS_ADDR).then_some(e.ins_addr);
        let si =
            (e.has(PRESENT_STMT_IDX) && e.stmt_idx != NO_STMT_IDX).then_some(e.stmt_idx as i64);
        (jk, ins, si)
    }
}

type EdgeTuple<'py> = (Option<Bound<'py, PyString>>, Option<u64>, Option<i64>);
/// `(func, ins_base, ins_sizes, thumb, is_syscall, no_ret, bytes_mode, manual_bytes, name, simprocedure_name,
/// uses_x87_stack)`.
type FieldsTuple<'py> = (
    Option<u64>,
    u64,
    Bound<'py, PyBytes>,
    bool,
    bool,
    Option<bool>,
    u8,
    Option<Bound<'py, PyBytes>>,
    Option<String>,
    Option<String>,
    Option<bool>,
);
type RecordRow<'py> = (u64, u64, i64, FieldsTuple<'py>);

fn fields_tuple<'py>(py: Python<'py>, f: NodeFields) -> FieldsTuple<'py> {
    (
        f.func,
        f.ins_base,
        PyBytes::new(py, &f.ins_sizes),
        f.thumb,
        f.is_syscall,
        f.no_ret,
        f.bytes_mode,
        f.manual_bytes.map(|b| PyBytes::new(py, &b)),
        f.name,
        f.simprocedure_name,
        f.uses_x87_stack,
    )
}

#[expect(clippy::too_many_arguments)]
fn fields_of(
    func: Option<u64>,
    ins_base: u64,
    ins_sizes: &[u8],
    thumb: bool,
    is_syscall: bool,
    no_ret: Option<bool>,
    bytes_mode: u8,
    manual_bytes: Option<&[u8]>,
    name: Option<&str>,
    simprocedure_name: Option<&str>,
    uses_x87_stack: Option<bool>,
) -> PyResult<NodeFields> {
    if bytes_mode > BYTES_MANUAL {
        return Err(PyValueError::new_err("invalid bytes mode"));
    }
    Ok(NodeFields {
        func,
        ins_base,
        ins_sizes: ins_sizes.to_vec(),
        thumb,
        is_syscall,
        no_ret,
        bytes_mode,
        manual_bytes: manual_bytes.map(|b| b.to_vec()),
        name: name.map(str::to_owned),
        simprocedure_name: simprocedure_name.map(str::to_owned),
        uses_x87_stack,
    })
}
type EdgeRow<'py> = (
    u64,
    u64,
    Option<Bound<'py, PyString>>,
    Option<u64>,
    Option<i64>,
);
type ReduceArgs<'py> = (Bound<'py, PyBytes>, Bound<'py, PyList>);

#[pymethods]
impl CfgGraph {
    #[new]
    #[pyo3(signature = (window_shift=DEFAULT_WINDOW_SHIFT))]
    pub fn new(window_shift: u32) -> PyResult<Self> {
        if !(1..=32).contains(&window_shift) {
            return Err(PyValueError::new_err("window_shift must be in 1..=32"));
        }
        Python::attach(|py| Ok(Self::wrap(py, Store::new(window_shift))))
    }

    /// A fully resident copy (no backend).
    pub fn copy(&self, py: Python<'_>) -> PyResult<Self> {
        let mut g = self.lock()?;
        Ok(Self::wrap(py, g.store.copy()?))
    }

    fn __repr__(&self) -> PyResult<String> {
        let g = self.lock()?;
        Ok(format!(
            "<CfgGraph: {} nodes, {} edges, {} segments{}>",
            g.store.n_live,
            g.store.n_edges,
            g.store.segment_count(),
            if g.store.is_paged() { ", paged" } else { "" }
        ))
    }

    pub fn clear(&self) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.clear()?)
    }

    #[getter]
    pub fn window_shift(&self) -> PyResult<u32> {
        let g = self.lock()?;
        Ok(g.store.shift())
    }

    // --- paging ----------------------------------------------------------------------------------

    /// Attach a segment backend (`get(window) -> bytes | None`, `put(window, bytes)`, `delete(window)`,
    /// `delete_all()`) and keep resident segments under `budget_bytes`.
    pub fn attach_backend(&self, backend: Py<PyAny>, budget_bytes: usize) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store
            .attach_backend(Box::new(PyBackend { obj: backend }), budget_bytes)?)
    }

    /// Attach an in-process backend (tests).
    pub fn attach_memory_backend(&self, budget_bytes: usize) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store
            .attach_backend(Box::new(MemoryBackend::default()), budget_bytes)?)
    }

    /// Load everything back and drop the backend.
    pub fn detach_backend(&self) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.detach_backend()?)
    }

    #[getter]
    pub fn paged(&self) -> PyResult<bool> {
        let g = self.lock()?;
        Ok(g.store.is_paged())
    }

    #[getter]
    pub fn budget_bytes(&self) -> PyResult<Option<usize>> {
        let g = self.lock()?;
        Ok(g.store.is_paged().then_some(g.store.budget()))
    }

    #[setter]
    pub fn set_budget_bytes(&self, value: usize) -> PyResult<()> {
        let mut g = self.lock()?;
        if !g.store.is_paged() {
            return Err(PyValueError::new_err("no backend attached"));
        }
        g.store.budget = value;
        Ok(g.store.evict_beyond_budget(&[])?)
    }

    pub fn flush(&self, py: Python<'_>) -> PyResult<()> {
        let slots = self.lock()?.store.slots.len();
        for slot in 0..slots {
            py.detach(|| self.with_store(|s| s.flush_slot(slot)))?;
        }
        Ok(())
    }

    pub fn evict_all(&self) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.evict_all()?)
    }

    /// Drop allocation slack in every resident segment (call once a graph stops changing).
    pub fn compact(&self, py: Python<'_>) -> PyResult<()> {
        let slots = self.lock()?.store.slots.len();
        for slot in 0..slots {
            py.detach(|| self.with_store(|s| s.compact_slot(slot)))?;
        }
        Ok(())
    }

    pub fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let g = self.lock()?;
        let d = PyDict::new(py);
        let s = g.store.stats();
        d.set_item("loads", s.loads)?;
        d.set_item("evictions", s.evictions)?;
        d.set_item("writebacks", s.writebacks)?;
        d.set_item("put_batches", s.put_batches)?;
        d.set_item("encode_ns", s.encode_ns)?;
        d.set_item("decode_ns", s.decode_ns)?;
        d.set_item("get_ns", s.get_ns)?;
        d.set_item("put_ns", s.put_ns)?;
        d.set_item("segments", g.store.segment_count())?;
        d.set_item("resident_segments", g.store.resident_segments())?;
        d.set_item("resident_bytes", g.store.resident_bytes())?;
        d.set_item("paged", g.store.is_paged())?;
        d.set_item("budget_bytes", g.budget_bytes())?;
        Ok(d)
    }

    // --- nodes -----------------------------------------------------------------------------------

    pub fn number_of_nodes(&self) -> PyResult<usize> {
        let g = self.lock()?;
        Ok(g.store.number_of_nodes())
    }

    pub fn number_of_edges(&self) -> PyResult<usize> {
        let g = self.lock()?;
        Ok(g.store.number_of_edges())
    }

    /// Insert `(addr, size)` (networkx `add_node`). Returns `(id, created)`.
    pub fn add_node(&self, addr: u64, size: i64) -> PyResult<(u64, bool)> {
        let mut g = self.lock()?;
        Ok(g.store.add_node(addr, size)?)
    }

    pub fn find_node(&self, addr: u64, size: i64) -> PyResult<Option<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.find_node(addr, size)?)
    }

    pub fn contains_node(&self, idx: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.contains_node(idx)?)
    }

    /// `(addr, size)` of a live node id.
    pub fn node_key(&self, idx: u64) -> PyResult<(u64, i64)> {
        let mut g = self.lock()?;
        Ok(g.store.node_key(idx)?)
    }

    pub fn node_addr(&self, idx: u64) -> PyResult<u64> {
        let mut g = self.lock()?;
        Ok(g.store.node_key(idx)?.0)
    }

    /// Live node ids in insertion order.
    pub fn nodes(&self) -> PyResult<Vec<u64>> {
        let g = self.lock()?;
        Ok(g.store.nodes())
    }

    /// `(addr, size)` keys of live nodes in insertion order.
    pub fn node_keys(&self) -> PyResult<Vec<(u64, i64)>> {
        let mut g = self.lock()?;
        Ok(g.store.node_keys()?)
    }

    /// Remove a node and its edges. Returns False if the id is not a live node.
    pub fn remove_node(&self, idx: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.remove_node(idx)?)
    }

    pub fn nodes_at_addr(&self, addr: u64) -> PyResult<Vec<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.nodes_at_addr(addr)?)
    }

    pub fn first_node_at_addr(&self, addr: u64) -> PyResult<Option<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.first_node_at_addr(addr)?)
    }

    pub fn has_addr(&self, addr: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.has_addr(addr)?)
    }

    /// Ids of the live nodes that intersect `[addr, end)`, or None if a node of unknown size may intersect it.
    pub fn nodes_intersecting(&self, addr: u64, end: u64) -> PyResult<Option<Vec<u64>>> {
        let mut g = self.lock()?;
        Ok(g.store.nodes_intersecting(addr, end)?)
    }

    /// See `Store::funcs_with_last_ins_at`.
    pub fn funcs_with_last_ins_at(
        &self,
        py: Python<'_>,
        ins_addrs: Vec<u64>,
        max_span: u64,
    ) -> PyResult<Option<Vec<u64>>> {
        py.detach(|| self.with_store(|s| s.funcs_with_last_ins_at(&ins_addrs, max_span)))
    }

    /// Keys of the first node at each address in `[min_start, addr]` whose block starts at or contains `addr`.
    pub fn first_keys_containing(
        &self,
        addr: u64,
        min_start: u64,
        arm: bool,
        anyaddr: bool,
    ) -> PyResult<Vec<(u64, i64)>> {
        let mut g = self.lock()?;
        Ok(g.store
            .first_keys_containing(addr, min_start, arm, anyaddr)?)
    }

    /// Distinct addresses of live nodes.
    pub fn addrs(&self) -> PyResult<Vec<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.addrs()?)
    }

    /// The largest node address that is not above `addr`.
    pub fn floor_addr(&self, addr: u64) -> PyResult<Option<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.nearest_addr(addr, true)?)
    }

    /// The smallest node address that is not below `addr`.
    pub fn ceil_addr(&self, addr: u64) -> PyResult<Option<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.nearest_addr(addr, false)?)
    }

    /// The node that owns the block ID `addr`: the one `CFGModel.get_node(addr)` returns.
    pub fn block_id_node(&self, addr: u64) -> PyResult<Option<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.block_id_node(addr)?)
    }

    /// Makes a node the owner of the block ID of its address.
    pub fn set_block_id_node(&self, idx: u64) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.set_block_id_node(idx)?)
    }

    /// Leaves the block ID `addr` without an owner.
    pub fn clear_block_id(&self, addr: u64) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.clear_block_id(addr)?)
    }

    // --- node fields -----------------------------------------------------------------------------

    /// Insert `(addr, size)` with its CFGNode fields; an existing node's fields are overwritten (its edges and
    /// call-destination flag are kept). Returns `(id, created)`.
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (addr, size, func, ins_base, ins_sizes, thumb, is_syscall, no_ret, bytes_mode, manual_bytes,
                        name, simprocedure_name, uses_x87_stack=None))]
    pub fn add_node_rec(
        &self,
        addr: u64,
        size: i64,
        func: Option<u64>,
        ins_base: u64,
        ins_sizes: &[u8],
        thumb: bool,
        is_syscall: bool,
        no_ret: Option<bool>,
        bytes_mode: u8,
        manual_bytes: Option<&[u8]>,
        name: Option<&str>,
        simprocedure_name: Option<&str>,
        uses_x87_stack: Option<bool>,
    ) -> PyResult<(u64, bool)> {
        let f = fields_of(
            func,
            ins_base,
            ins_sizes,
            thumb,
            is_syscall,
            no_ret,
            bytes_mode,
            manual_bytes,
            name,
            simprocedure_name,
            uses_x87_stack,
        )?;
        let mut g = self.lock()?;
        Ok(g.store.add_node_rec(addr, size, &f)?)
    }

    /// Overwrite every field of a live node.
    #[expect(clippy::too_many_arguments)]
    #[pyo3(signature = (idx, func, ins_base, ins_sizes, thumb, is_syscall, no_ret, bytes_mode, manual_bytes, name,
                        simprocedure_name, uses_x87_stack=None))]
    pub fn set_node_fields(
        &self,
        idx: u64,
        func: Option<u64>,
        ins_base: u64,
        ins_sizes: &[u8],
        thumb: bool,
        is_syscall: bool,
        no_ret: Option<bool>,
        bytes_mode: u8,
        manual_bytes: Option<&[u8]>,
        name: Option<&str>,
        simprocedure_name: Option<&str>,
        uses_x87_stack: Option<bool>,
    ) -> PyResult<()> {
        let f = fields_of(
            func,
            ins_base,
            ins_sizes,
            thumb,
            is_syscall,
            no_ret,
            bytes_mode,
            manual_bytes,
            name,
            simprocedure_name,
            uses_x87_stack,
        )?;
        let mut g = self.lock()?;
        Ok(g.store.set_node_fields(idx, &f)?)
    }

    /// `(func, ins_base, ins_sizes, thumb, is_syscall, no_ret, bytes_mode, manual_bytes, name, simprocedure_name,
    /// uses_x87_stack)`.
    pub fn node_fields<'py>(&self, py: Python<'py>, idx: u64) -> PyResult<FieldsTuple<'py>> {
        let mut g = self.lock()?;
        let f = g.store.node_fields(idx)?;
        Ok(fields_tuple(py, f))
    }

    /// `(addr, size, simprocedure_name)` of a live node.
    pub fn node_view(&self, idx: u64) -> PyResult<(u64, i64, Option<String>)> {
        let mut g = self.lock()?;
        Ok(g.store.node_view(idx)?)
    }

    /// `(id, addr, size, simprocedure_name)` of every live node in insertion order.
    pub fn node_views(&self) -> PyResult<Vec<NodeView>> {
        let mut g = self.lock()?;
        Ok(g.store.node_views()?)
    }

    /// `(id, addr, size, fields)` of every live node in insertion order; see `node_fields` for `fields`.
    pub fn node_records<'py>(&self, py: Python<'py>) -> PyResult<Vec<RecordRow<'py>>> {
        let mut g = self.lock()?;
        Ok(g.store
            .node_records()?
            .into_iter()
            .map(|(id, addr, size, f)| (id, addr, size, fields_tuple(py, f)))
            .collect())
    }

    pub fn node_func(&self, idx: u64) -> PyResult<Option<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.node_func(idx)?)
    }

    pub fn set_node_func(&self, idx: u64, value: Option<u64>) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.set_node_func(idx, value)?)
    }

    /// `(ins_base, ins_sizes)`.
    pub fn node_ins<'py>(&self, py: Python<'py>, idx: u64) -> PyResult<(u64, Bound<'py, PyBytes>)> {
        let mut g = self.lock()?;
        let (base, sizes) = g.store.node_ins(idx)?;
        Ok((base, PyBytes::new(py, &sizes)))
    }

    pub fn set_node_ins(&self, idx: u64, ins_base: u64, ins_sizes: &[u8]) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.set_node_ins(idx, ins_base, ins_sizes)?)
    }

    pub fn node_thumb(&self, idx: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.node_flags(idx)? & FLAG_THUMB != 0)
    }

    pub fn node_is_syscall(&self, idx: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.node_flags(idx)? & FLAG_SYSCALL != 0)
    }

    pub fn node_no_ret(&self, idx: u64) -> PyResult<Option<bool>> {
        let mut g = self.lock()?;
        Ok(no_ret_of(g.store.node_flags(idx)?))
    }

    pub fn set_node_no_ret(&self, idx: u64, value: Option<bool>) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.set_node_no_ret(idx, value)?)
    }

    pub fn node_uses_x87_stack(&self, idx: u64) -> PyResult<Option<bool>> {
        let mut g = self.lock()?;
        Ok(uses_x87_stack_of(g.store.node_flags(idx)?))
    }

    pub fn set_node_uses_x87_stack(&self, idx: u64, value: Option<bool>) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.set_node_uses_x87_stack(idx, value)?)
    }

    pub fn node_name(&self, idx: u64) -> PyResult<Option<String>> {
        let mut g = self.lock()?;
        Ok(g.store.node_name(idx)?)
    }

    pub fn set_node_name(&self, idx: u64, value: Option<&str>) -> PyResult<()> {
        let mut g = self.lock()?;
        Ok(g.store.set_node_name(idx, value)?)
    }

    pub fn node_simprocedure_name(&self, idx: u64) -> PyResult<Option<String>> {
        let mut g = self.lock()?;
        Ok(g.store.node_simprocedure_name(idx)?)
    }

    /// `(bytes_mode, manual_bytes)`.
    pub fn node_bytes<'py>(
        &self,
        py: Python<'py>,
        idx: u64,
    ) -> PyResult<(u8, Option<Bound<'py, PyBytes>>)> {
        let mut g = self.lock()?;
        let (mode, manual) = g.store.node_bytes(idx)?;
        Ok((mode, manual.map(|b| PyBytes::new(py, &b))))
    }

    pub fn set_node_bytes(&self, idx: u64, mode: u8, manual: Option<&[u8]>) -> PyResult<()> {
        if mode > BYTES_MANUAL {
            return Err(PyValueError::new_err("invalid bytes mode"));
        }
        let mut g = self.lock()?;
        Ok(g.store.set_node_bytes(idx, mode, manual)?)
    }

    // --- edges -----------------------------------------------------------------------------------

    /// networkx `add_edge`: attributes whose `present` bit is set overwrite, the others are kept.
    /// Both endpoints must be live nodes. Returns True if the edge is new.
    #[pyo3(signature = (src, dst, present=0, jumpkind=None, ins_addr=None, stmt_idx=None))]
    #[expect(clippy::too_many_arguments)]
    pub fn add_edge(
        &self,
        py: Python<'_>,
        src: u64,
        dst: u64,
        present: u8,
        jumpkind: Option<&str>,
        ins_addr: Option<u64>,
        stmt_idx: Option<i64>,
    ) -> PyResult<bool> {
        let mut g = self.lock()?;
        let r = g
            .store
            .add_edge(src, dst, present, jumpkind, ins_addr, stmt_idx)?;
        if g.jk_py.len() < g.store.jumpkinds.len() {
            g.sync_jk(py);
        }
        Ok(r)
    }

    pub fn remove_edge(&self, src: u64, dst: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.remove_edge(src, dst)?)
    }

    pub fn has_edge(&self, src: u64, dst: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.has_edge(src, dst)?)
    }

    /// The edge-data dict of an edge, or None.
    pub fn edge_data<'py>(
        &self,
        py: Python<'py>,
        src: u64,
        dst: u64,
    ) -> PyResult<Option<Bound<'py, PyDict>>> {
        let mut g = self.lock()?;
        match g.store.edge_rec(src, dst)? {
            Some(e) => Ok(Some(g.edge_dict(py, &e)?)),
            None => Ok(None),
        }
    }

    /// `(jumpkind, ins_addr, stmt_idx)` of an edge (None for absent attributes), or None.
    pub fn edge_tuple<'py>(
        &self,
        py: Python<'py>,
        src: u64,
        dst: u64,
    ) -> PyResult<Option<EdgeTuple<'py>>> {
        let mut g = self.lock()?;
        Ok(g.store.edge_rec(src, dst)?.map(|e| g.rec_tuple(py, &e)))
    }

    pub fn edge_jumpkind<'py>(
        &self,
        py: Python<'py>,
        src: u64,
        dst: u64,
    ) -> PyResult<Option<Bound<'py, PyString>>> {
        let mut g = self.lock()?;
        Ok(g.store
            .edge_rec(src, dst)?
            .and_then(|e| (e.jk != NO_JK).then(|| g.jk_py[e.jk as usize].bind(py).clone())))
    }

    /// `(src, dst)` pairs: nodes in insertion order, successors in insertion order.
    pub fn edges(&self) -> PyResult<Vec<(u64, u64)>> {
        let mut g = self.lock()?;
        Ok(g.store
            .edges_rec()?
            .into_iter()
            .map(|(s, d, _)| (s, d))
            .collect())
    }

    pub fn edges_with_data<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<Vec<(u64, u64, Bound<'py, PyDict>)>> {
        let mut g = self.lock()?;
        g.store
            .edges_rec()?
            .into_iter()
            .map(|(s, d, e)| Ok((s, d, g.edge_dict(py, &e)?)))
            .collect()
    }

    /// `(src, dst, jumpkind, ins_addr, stmt_idx)` for every edge; cheaper than `edges_with_data`.
    pub fn edges_with_tuples<'py>(&self, py: Python<'py>) -> PyResult<Vec<EdgeRow<'py>>> {
        let mut g = self.lock()?;
        Ok(g.store
            .edges_rec()?
            .into_iter()
            .map(|(s, d, e)| {
                let (jk, ia, si) = g.rec_tuple(py, &e);
                (s, d, jk, ia, si)
            })
            .collect())
    }

    pub fn out_edges(&self, idx: u64) -> PyResult<Vec<(u64, u64)>> {
        let mut g = self.lock()?;
        Ok(g.store
            .out_edges_rec(idx)?
            .into_iter()
            .map(|(d, _)| (idx, d))
            .collect())
    }

    pub fn in_edges(&self, idx: u64) -> PyResult<Vec<(u64, u64)>> {
        let mut g = self.lock()?;
        Ok(g.store
            .in_edges_rec(idx)?
            .into_iter()
            .map(|(s, _)| (s, idx))
            .collect())
    }

    pub fn out_edges_with_data<'py>(
        &self,
        py: Python<'py>,
        idx: u64,
    ) -> PyResult<Vec<(u64, u64, Bound<'py, PyDict>)>> {
        let mut g = self.lock()?;
        g.store
            .out_edges_rec(idx)?
            .into_iter()
            .map(|(d, e)| Ok((idx, d, g.edge_dict(py, &e)?)))
            .collect()
    }

    pub fn in_edges_with_data<'py>(
        &self,
        py: Python<'py>,
        idx: u64,
    ) -> PyResult<Vec<(u64, u64, Bound<'py, PyDict>)>> {
        let mut g = self.lock()?;
        g.store
            .in_edges_rec(idx)?
            .into_iter()
            .map(|(s, e)| Ok((s, idx, g.edge_dict(py, &e)?)))
            .collect()
    }

    /// `(dst, jumpkind)` of every out-edge.
    pub fn out_edges_jumpkinds<'py>(
        &self,
        py: Python<'py>,
        idx: u64,
    ) -> PyResult<Vec<(u64, Option<Bound<'py, PyString>>)>> {
        let mut g = self.lock()?;
        Ok(g.store
            .out_edges_rec(idx)?
            .into_iter()
            .map(|(d, e)| (d, g.rec_tuple(py, &e).0))
            .collect())
    }

    /// Find the nodes whose only out-edge that is not a fake return is a Boring edge. Each address stands for the
    /// first node at the address. Returns `(addr, successor address)` for each node that is found, and `(addr, None)`
    /// for each address without a node.
    pub fn sole_boring_successors(
        &self,
        py: Python<'_>,
        addrs: Vec<u64>,
    ) -> PyResult<Vec<(u64, Option<u64>)>> {
        py.detach(|| self.sole_boring_successors_of(addrs))
    }

    /// `(src, jumpkind)` of every in-edge.
    pub fn in_edges_jumpkinds<'py>(
        &self,
        py: Python<'py>,
        idx: u64,
    ) -> PyResult<Vec<(u64, Option<Bound<'py, PyString>>)>> {
        let mut g = self.lock()?;
        Ok(g.store
            .in_edges_rec(idx)?
            .into_iter()
            .map(|(s, e)| (s, g.rec_tuple(py, &e).0))
            .collect())
    }

    /// Returns the addresses of the blocks that have `insn_count` instructions and only jump to `target_addr`. A jump
    /// to the next instruction does not count.
    pub fn jump_thunk_addrs(&self, target_addr: u64, insn_count: usize) -> PyResult<Vec<u64>> {
        let mut g = self.lock()?;
        let mut out = Vec::new();
        for target in g.store.nodes_at_addr(target_addr)? {
            for (src, edge) in g.store.in_edges_rec(target)? {
                let is_jump = edge
                    .jumpkind_code()
                    .is_some_and(|code| g.store.jumpkind_str(code) == Some("Ijk_Boring"));
                if !is_jump {
                    continue;
                }
                let (addr, size, flags, insns, has_simprocedure_name) = g.store.node_brief(src)?;
                if insns == insn_count
                    && flags & FLAG_SYSCALL == 0
                    && !has_simprocedure_name
                    && addr as i128 + size as i128 != target_addr as i128
                    && g.store.out_degree(src)? == 1
                {
                    out.push(addr);
                }
            }
        }
        Ok(out)
    }

    pub fn successors(&self, idx: u64) -> PyResult<Vec<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.successors(idx)?)
    }

    pub fn predecessors(&self, idx: u64) -> PyResult<Vec<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.predecessors(idx)?)
    }

    pub fn out_degree(&self, idx: u64) -> PyResult<usize> {
        let mut g = self.lock()?;
        Ok(g.store.out_degree(idx)?)
    }

    pub fn in_degree(&self, idx: u64) -> PyResult<usize> {
        let mut g = self.lock()?;
        Ok(g.store.in_degree(idx)?)
    }

    // --- call destinations -----------------------------------------------------------------------

    pub fn is_call_destination(&self, idx: u64) -> PyResult<bool> {
        let mut g = self.lock()?;
        Ok(g.store.is_call_destination(idx)?)
    }

    pub fn call_destinations(&self) -> PyResult<Vec<u64>> {
        let mut g = self.lock()?;
        Ok(g.store.call_destinations()?)
    }

    // --- serialization ---------------------------------------------------------------------------

    /// One blob holding the header and every segment.
    pub fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let mut g = self.lock()?;
        Ok(PyBytes::new(py, &g.store.to_bytes()?))
    }

    #[classmethod]
    pub fn from_bytes(_cls: &Bound<'_, PyType>, py: Python<'_>, data: &[u8]) -> PyResult<Self> {
        Ok(Self::wrap(py, Store::from_bytes(data)?))
    }

    /// `(header, [segment blob, ...])`: segment blobs come straight from the backend when evicted, so
    /// saving never needs the whole graph resident.
    pub fn to_blobs<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyList>)> {
        let mut g = self.lock()?;
        let blobs = g.store.segment_blobs()?;
        let header = PyBytes::new(py, &g.store.header_bytes()?);
        let list = PyList::new(py, blobs.iter().map(|b| PyBytes::new(py, b)))?;
        Ok((header, list))
    }

    /// True if every node record has a function address. No segment is loaded.
    pub fn node_functions_complete(&self) -> PyResult<bool> {
        Ok(self.lock()?.store.node_functions_complete()?)
    }

    /// The format version of a `to_blobs` header (readable versions only).
    #[staticmethod]
    pub fn header_version(header: &[u8]) -> PyResult<u8> {
        Ok(Store::header_version(header)?)
    }

    /// Inverse of `to_blobs`; segments are decoded lazily on first touch (version 2 blobs are upgraded on load).
    #[classmethod]
    pub fn from_blobs(
        _cls: &Bound<'_, PyType>,
        py: Python<'_>,
        header: &[u8],
        blobs: Vec<Vec<u8>>,
    ) -> PyResult<Self> {
        Ok(Self::wrap(py, Store::from_blobs(header, blobs)?))
    }

    fn __reduce__<'py>(slf: Bound<'py, Self>) -> PyResult<(Bound<'py, PyAny>, ReduceArgs<'py>)> {
        let py = slf.py();
        let (header, blobs) = slf.get().lock()?.blobs_out(py)?;
        let from_blobs = slf.get_type().getattr("from_blobs")?;
        Ok((from_blobs, (header, blobs)))
    }
}

pub fn import(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CfgGraph>()?;
    m.add("PRESENT_JUMPKIND", PRESENT_JUMPKIND)?;
    m.add("PRESENT_INS_ADDR", PRESENT_INS_ADDR)?;
    m.add("PRESENT_STMT_IDX", PRESENT_STMT_IDX)?;
    m.add("DEFAULT_WINDOW_SHIFT", DEFAULT_WINDOW_SHIFT)?;
    m.add("BYTES_NONE", BYTES_NONE)?;
    m.add("BYTES_LOADER", BYTES_LOADER)?;
    m.add("BYTES_MANUAL", BYTES_MANUAL)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: u8 = PRESENT_JUMPKIND | PRESENT_INS_ADDR | PRESENT_STMT_IDX;

    fn edge(g: &mut Store, a: u64, b: u64, jk: &str) -> bool {
        g.add_edge(a, b, PRESENT_JUMPKIND, Some(jk), None, None)
            .unwrap()
    }

    #[test]
    fn nodes_edges_and_addr_index() {
        let mut g = Store::new(DEFAULT_WINDOW_SHIFT);
        let (a, _) = g.add_node(0x1000, 8).unwrap();
        let (b, _) = g.add_node(0x1008, 4).unwrap();
        let (b2, created) = g.add_node(0x1008, 6).unwrap();
        assert!(created);
        assert_eq!(g.add_node(0x1000, 8).unwrap(), (a, false));
        assert_eq!(g.nodes_at_addr(0x1008).unwrap(), vec![b, b2]);
        assert!(
            g.add_edge(a, b, ALL, Some("Ijk_Boring"), Some(0x1004), Some(3))
                .unwrap()
        );
        assert!(
            !g.add_edge(a, b, PRESENT_JUMPKIND, Some("Ijk_Call"), None, None)
                .unwrap()
        );
        let e = g.edge_rec(a, b).unwrap().unwrap();
        assert_eq!(g.jumpkind_str(e.jk), Some("Ijk_Call"));
        assert_eq!(e.ins_addr, 0x1004);
        assert_eq!(e.present.bits(), ALL);
        assert_eq!(g.out_degree(a).unwrap(), 1);
        assert_eq!(g.in_degree(b).unwrap(), 1);
        assert!(g.is_call_destination(b).unwrap());
        assert!(g.remove_edge(a, b).unwrap());
        assert!(!g.is_call_destination(b).unwrap());
        assert!(!g.remove_edge(a, b).unwrap());
        assert_eq!(g.node_key(a).unwrap(), (0x1000, 8));
    }

    #[test]
    fn remove_node_detaches_and_keeps_order() {
        let mut g = Store::new(DEFAULT_WINDOW_SHIFT);
        let (a, _) = g.add_node(0x10, 2).unwrap();
        let (b, _) = g.add_node(0x12, 2).unwrap();
        let (c, _) = g.add_node(0x14, 2).unwrap();
        edge(&mut g, a, b, "Ijk_Call");
        edge(&mut g, c, b, "Ijk_Call");
        assert!(g.remove_node(a).unwrap());
        assert!(g.is_call_destination(b).unwrap());
        assert!(g.remove_node(c).unwrap());
        assert!(!g.is_call_destination(b).unwrap());
        assert_eq!(g.number_of_edges(), 0);
        assert_eq!(g.nodes(), vec![b]);
        assert!(!g.has_addr(0x10).unwrap());
        let (a2, created) = g.add_node(0x10, 2).unwrap();
        assert!(created);
        assert_eq!(g.nodes(), vec![b, a2]);
        assert_eq!(g.node_keys().unwrap(), vec![(0x12, 2), (0x10, 2)]);
        assert_eq!(g.nodes_at_addr(0x10).unwrap(), vec![a2]);
    }

    #[test]
    fn sticky_call_destination_survives_jumpkind_change() {
        let mut g = Store::new(DEFAULT_WINDOW_SHIFT);
        let (a, _) = g.add_node(1, 1).unwrap();
        let (b, _) = g.add_node(2, 1).unwrap();
        edge(&mut g, a, b, "Ijk_Sys_syscall");
        edge(&mut g, a, b, "Ijk_Boring");
        assert!(g.is_call_destination(b).unwrap());
        // only re-checked when the removed edge is a call at removal time
        assert!(g.remove_edge(a, b).unwrap());
        assert!(g.is_call_destination(b).unwrap());
        assert!(g.remove_node(b).unwrap());
        assert!(!g.is_call_destination(b).unwrap());
    }

    /// Two windows of 16 bytes: nodes straddle the boundary, edges cross it.
    fn cross_graph() -> (Store, u64, u64, u64, u64) {
        let mut g = Store::new(4);
        let (a, _) = g.add_node(0x0c, 8).unwrap(); // window 0, extends into window 1
        let (b, _) = g.add_node(0x14, 4).unwrap(); // window 1
        let (c, _) = g.add_node(0x18, 4).unwrap(); // window 1
        let (d, _) = g.add_node(0x02, 2).unwrap(); // window 0
        assert_ne!(split_id(a).0, split_id(b).0);
        g.add_edge(a, b, ALL, Some("Ijk_Call"), Some(0x10), Some(1))
            .unwrap();
        edge(&mut g, b, c, "Ijk_Boring");
        edge(&mut g, c, a, "Ijk_Ret");
        edge(&mut g, c, d, "Ijk_Boring");
        edge(&mut g, a, a, "Ijk_Boring");
        (g, a, b, c, d)
    }

    #[test]
    fn cross_segment_edges() {
        let (mut g, a, b, c, d) = cross_graph();
        assert_eq!(g.number_of_edges(), 5);
        assert_eq!(g.successors(a).unwrap(), vec![b, a]);
        assert_eq!(g.predecessors(a).unwrap(), vec![c, a]);
        assert_eq!(g.out_degree(c).unwrap(), 2);
        assert_eq!(g.in_degree(a).unwrap(), 2);
        assert!(g.has_edge(a, b).unwrap() && !g.has_edge(b, a).unwrap());
        let e = g.edge_rec(a, b).unwrap().unwrap();
        assert_eq!((e.ins_addr, e.stmt_idx), (0x10, 1));
        // merge through the mirror: data must agree from both sides
        g.add_edge(a, b, PRESENT_STMT_IDX, None, None, Some(7))
            .unwrap();
        assert_eq!(g.edge_rec(a, b).unwrap().unwrap().stmt_idx, 7);
        assert_eq!(g.in_edges_rec(b).unwrap()[0].1.stmt_idx, 7);
        assert!(g.is_call_destination(b).unwrap());
        let pairs: Vec<(u64, u64)> = g.edges_rec().unwrap().iter().map(|e| (e.0, e.1)).collect();
        assert_eq!(pairs, vec![(a, b), (a, a), (b, c), (c, a), (c, d)]);

        assert!(g.remove_edge(a, b).unwrap());
        assert!(!g.is_call_destination(b).unwrap());
        assert_eq!(g.predecessors(b).unwrap(), Vec::<u64>::new());
        assert_eq!(g.number_of_edges(), 4);
        assert_eq!(g.seg(split_id(a).0).proxy_of.len(), 1); // only c remains foreign to a's segment

        assert!(g.remove_node(c).unwrap());
        assert_eq!(g.number_of_edges(), 1);
        assert_eq!(g.predecessors(a).unwrap(), vec![a]);
        assert_eq!(g.successors(b).unwrap(), Vec::<u64>::new());
        assert_eq!(g.predecessors(d).unwrap(), Vec::<u64>::new());
        assert!(g.seg(split_id(a).0).proxy_of.is_empty());
        assert!(g.seg(split_id(b).0).proxy_of.is_empty());
        assert_eq!(g.nodes(), vec![a, b, d]);
    }

    #[test]
    fn blob_round_trip() {
        let (mut g, a, b, c, d) = cross_graph();
        let header = g.header_bytes().unwrap();
        let blobs = g.segment_blobs().unwrap();
        let mut back = Store::from_blobs(&header, blobs).unwrap();
        assert_eq!(back.nodes(), g.nodes());
        assert_eq!(back.edges_rec().unwrap(), g.edges_rec().unwrap());
        assert_eq!(back.node_keys().unwrap(), g.node_keys().unwrap());
        assert_eq!(back.call_destinations().unwrap(), vec![b]);
        assert_eq!(back.predecessors(a).unwrap(), vec![c, a]);
        assert_eq!(back.successors(a).unwrap(), vec![b, a]);
        assert_eq!(back.find_node(0x02, 2).unwrap(), Some(d));
        assert_eq!(back.number_of_edges(), 5);
        let bytes = g.to_bytes().unwrap();
        let mut back2 = Store::from_bytes(&bytes).unwrap();
        assert_eq!(back2.edges_rec().unwrap(), g.edges_rec().unwrap());
    }

    #[test]
    fn address_chains_survive_reload() {
        let mut g = Store::new(4);
        let (a, _) = g.add_node(0x10, 4).unwrap();
        let (b, _) = g.add_node(0x10, 8).unwrap();
        let (c, _) = g.add_node(0x10, 2).unwrap();
        g.attach_backend(Box::new(MemoryBackend::default()), 1)
            .unwrap();
        assert_eq!(g.nodes_at_addr(0x10).unwrap(), vec![a, b, c]);
        assert!(g.remove_node(a).unwrap());
        assert_eq!(g.nodes_at_addr(0x10).unwrap(), vec![b, c]);
        assert_eq!(g.first_node_at_addr(0x10).unwrap(), Some(b));
        assert!(g.remove_node(c).unwrap());
        assert_eq!(g.nodes_at_addr(0x10).unwrap(), vec![b]);
        assert_eq!(g.find_node(0x10, 8).unwrap(), Some(b));
        assert_eq!(g.find_node(0x10, 2).unwrap(), None);
        let (d, _) = g.add_node(0x10, 6).unwrap();
        assert_eq!(g.nodes_at_addr(0x10).unwrap(), vec![b, d]);
        assert!(g.remove_node(b).unwrap());
        assert!(g.remove_node(d).unwrap());
        assert!(!g.has_addr(0x10).unwrap());
    }

    #[test]
    fn node_fields_round_trip_and_upgrade() {
        let mut g = Store::new(4);
        let f = NodeFields {
            func: Some(0x10),
            ins_base: 0x10,
            ins_sizes: vec![2, 2, 0],
            thumb: true,
            is_syscall: false,
            no_ret: None,
            bytes_mode: BYTES_MANUAL,
            manual_bytes: Some(vec![1, 2, 3, 4]),
            name: Some("main".into()),
            simprocedure_name: None,
            uses_x87_stack: Some(false),
        };
        let (a, created) = g.add_node_rec(0x10, 4, &f).unwrap();
        assert!(created);
        assert_eq!(g.node_fields(a).unwrap(), f);
        // overwrite keeps the id and the call_dst flag
        let (b, _) = g.add_node(0x20, 2).unwrap();
        edge(&mut g, b, a, "Ijk_Call");
        let f2 = NodeFields {
            bytes_mode: BYTES_LOADER,
            manual_bytes: None,
            ins_sizes: vec![4, 0],
            ..f.clone()
        };
        assert_eq!(g.add_node_rec(0x10, 4, &f2).unwrap(), (a, false));
        assert_eq!(g.node_fields(a).unwrap(), f2);
        assert!(g.is_call_destination(a).unwrap());
        g.set_node_func(a, None).unwrap();
        g.set_node_uses_x87_stack(a, Some(true)).unwrap();
        assert_eq!(g.node_fields(a).unwrap().uses_x87_stack, Some(true));
        g.set_node_no_ret(a, Some(true)).unwrap();
        g.set_node_ins(a, 0x11, &[1, 1, 1, 1, 0]).unwrap();
        g.set_node_name(a, None).unwrap();
        let got = g.node_fields(a).unwrap();
        assert_eq!(got.func, None);
        assert_eq!(got.no_ret, Some(true));
        assert_eq!(
            (got.ins_base, got.ins_sizes.as_slice()),
            (0x11, &[1u8, 1, 1, 1, 0][..])
        );
        assert_eq!(got.name, None);
        // blob round trip (compacts the pool) and paging keep the fields
        let header = g.header_bytes().unwrap();
        let blobs = g.segment_blobs().unwrap();
        let mut back = Store::from_blobs(&header, blobs).unwrap();
        assert_eq!(back.node_fields(a).unwrap(), got);
        assert_eq!(back.node_view(a).unwrap(), (0x10, 4, None));
        assert_eq!(back.node_views().unwrap().len(), 2);
        g.attach_backend(Box::new(MemoryBackend::default()), 1)
            .unwrap();
        assert_eq!(g.node_fields(a).unwrap(), got);
        assert!(g.remove_node(a).unwrap());
        let (a2, _) = g.add_node(0x10, 4).unwrap();
        assert_eq!(a2, a);
        assert_eq!(g.node_fields(a2).unwrap(), NodeFields::default());

        // a version 2 blob upgrades to empty fields
        let v2 = SegPayloadV2Enc {
            nodes: vec![
                Some(NodeRecV2Enc::Live {
                    addr_lo: 0x3,
                    size: 2,
                    next_at_addr: NIL,
                    seq: 0,
                    call_dst: true,
                }),
                None,
            ],
            edges: vec![(
                0,
                0,
                EdgeRec {
                    ins_addr: NO_INS_ADDR,
                    stmt_idx: NO_STMT_IDX,
                    jk: 0,
                    present: Present::P1,
                },
            )],
        };
        let blob = postcard::to_stdvec(&v2).unwrap();
        let h = Header {
            shift: 4,
            slot_windows: vec![0],
            order: vec![node_id(0, 0)],
            n_live: 1,
            n_edges: 1,
            jumpkinds: vec!["Ijk_Call".into()],
        };
        let mut header = vec![2u8];
        postcard::to_io(&h, &mut header).unwrap();
        let mut up = Store::from_blobs(&header, vec![blob]).unwrap();
        let id = node_id(0, 0);
        assert_eq!(up.node_key(id).unwrap(), (0x3, 2));
        assert_eq!(up.node_fields(id).unwrap(), NodeFields::default());
        assert!(up.is_call_destination(id).unwrap());
        assert_eq!(up.successors(id).unwrap(), vec![id]);
        assert_eq!(up.header_bytes().unwrap()[0], FORMAT_VERSION);
        let (nid, created) = up.add_node(0x3, 4).unwrap();
        assert!(created && nid != id);
        assert!(Store::from_blobs(&[9u8], vec![]).is_err());
    }

    /// Serializable twins of the version 2 types (the real ones only derive `Deserialize`).
    #[derive(Serialize)]
    enum NodeRecV2Enc {
        Live {
            addr_lo: u32,
            size: i32,
            next_at_addr: u32,
            seq: u32,
            call_dst: bool,
        },
        #[expect(dead_code)]
        Proxy { slot: u32, local: u32 },
    }

    #[derive(Serialize)]
    struct SegPayloadV2Enc {
        nodes: Vec<Option<NodeRecV2Enc>>,
        edges: Vec<(u32, u32, EdgeRec)>,
    }

    #[test]
    fn paged_matches_resident() {
        let (mut r, a, b, c, d) = cross_graph();
        let mut p = Store::new(4);
        p.attach_backend(Box::new(MemoryBackend::default()), 1)
            .unwrap(); // at most one segment resident
        let (pa, _) = p.add_node(0x0c, 8).unwrap();
        let (pb, _) = p.add_node(0x14, 4).unwrap();
        let (pc, _) = p.add_node(0x18, 4).unwrap();
        let (pd, _) = p.add_node(0x02, 2).unwrap();
        assert_eq!((pa, pb, pc, pd), (a, b, c, d));
        p.add_edge(a, b, ALL, Some("Ijk_Call"), Some(0x10), Some(1))
            .unwrap();
        edge(&mut p, b, c, "Ijk_Boring");
        edge(&mut p, c, a, "Ijk_Ret");
        edge(&mut p, c, d, "Ijk_Boring");
        edge(&mut p, a, a, "Ijk_Boring");
        assert!(p.stats().evictions > 0 && p.stats().loads > 0);
        assert!(p.resident_segments() <= 1);
        assert_eq!(p.edges_rec().unwrap(), r.edges_rec().unwrap());
        assert_eq!(p.node_keys().unwrap(), r.node_keys().unwrap());
        assert_eq!(
            p.call_destinations().unwrap(),
            r.call_destinations().unwrap()
        );
        p.remove_node(c).unwrap();
        r.remove_node(c).unwrap();
        assert_eq!(p.edges_rec().unwrap(), r.edges_rec().unwrap());
        assert_eq!(p.number_of_edges(), r.number_of_edges());
        // promotion mid-build: attach after the fact, then detach
        let mut q = cross_graph().0;
        q.attach_backend(Box::new(MemoryBackend::default()), 1)
            .unwrap();
        assert!(q.resident_segments() <= 1);
        q.remove_node(c).unwrap();
        assert_eq!(q.edges_rec().unwrap(), r.edges_rec().unwrap());
        q.detach_backend().unwrap();
        assert!(!q.is_paged() && q.all_resident());
        assert_eq!(q.edges_rec().unwrap(), r.edges_rec().unwrap());
        q.compact().unwrap();
        assert_eq!(q.edges_rec().unwrap(), r.edges_rec().unwrap());
        assert_eq!(q.node_keys().unwrap(), r.node_keys().unwrap());
        assert_eq!(q.predecessors(a).unwrap(), r.predecessors(a).unwrap());
    }

    fn reach_end(g: &Store, window: u64) -> Option<u32> {
        g.reach[g.windows[&window] as usize].map(|r| r.end)
    }

    #[test]
    fn reach_follows_nodes_evictions_and_blobs() {
        let mut g = Store::new(8);
        g.attach_backend(Box::new(MemoryBackend::default()), usize::MAX)
            .unwrap();
        g.add_node(0x110, 0x20).unwrap();
        let (big, _) = g.add_node(0x1f8, 0x300).unwrap();
        g.add_node(0x900, 4).unwrap();
        assert_eq!(reach_end(&g, 1), Some(0xf8 + 0x300));
        assert_eq!(reach_end(&g, 9), Some(4));
        // a removed node lowers the reach when the segment is loaded again
        g.remove_node(big).unwrap();
        assert_eq!(reach_end(&g, 1), Some(0xf8 + 0x300));
        g.evict_all().unwrap();
        assert_eq!(reach_end(&g, 1), Some(0xf8 + 0x300));
        g.has_addr(0x110).unwrap();
        assert_eq!(reach_end(&g, 1), Some(0x30));

        let (unsized_id, _) = g.add_node(0x120, -1).unwrap();
        assert!(g.reach[g.windows[&1] as usize].unwrap().unsized_node);
        g.remove_node(unsized_id).unwrap();

        // a cold segment is read from its blob and stays cold
        let blobs = g.segment_blobs().unwrap();
        let mut cold = Store::from_blobs(&g.header_bytes().unwrap(), blobs).unwrap();
        assert_eq!(reach_end(&cold, 1), None);
        let slot = cold.windows[&1];
        assert_eq!(
            cold.reach_of(slot).unwrap(),
            Reach {
                end: 0x30,
                unsized_node: false
            }
        );
        assert_eq!(cold.resident_segments(), 0);
        assert_eq!(cold.copy().unwrap().reach, cold.reach);
    }

    /// The region and containing-address queries agree with a scan of all node keys under random mutations.
    #[test]
    fn region_queries_match_a_full_scan() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut g = Store::new(8);
        g.attach_backend(Box::new(MemoryBackend::default()), 1)
            .unwrap();
        let mut ids = Vec::new();
        for round in 0..400 {
            let size = if next(20) == 0 {
                0x100 + next(0x400)
            } else {
                1 + next(0x18)
            };
            ids.push(g.add_node(next(0x1000), size as i64).unwrap().0);
            if next(4) == 0 {
                let victim = ids.swap_remove(next(ids.len() as u64) as usize);
                g.remove_node(victim).unwrap();
            }
            if round % 50 == 49 {
                let blobs = g.segment_blobs().unwrap();
                g = Store::from_blobs(&g.header_bytes().unwrap(), blobs).unwrap();
                g.attach_backend(Box::new(MemoryBackend::default()), 1)
                    .unwrap();
            }
            if round % 5 != 0 {
                continue;
            }
            let keys = g.node_keys().unwrap();
            let (addr, len) = (next(0x1100), 1 + next(0x40));
            let mut expected: Vec<(u64, i64)> = keys
                .iter()
                .copied()
                .filter(|&(a, s)| a < addr + len && addr < a + s as u64)
                .collect();
            expected.sort_unstable();
            let found = g.nodes_intersecting(addr, addr + len).unwrap().unwrap();
            let mut found: Vec<(u64, i64)> = found
                .into_iter()
                .map(|id| g.node_key(id).unwrap())
                .collect();
            found.sort_unstable();
            assert_eq!(found, expected);

            let min_start = addr.saturating_sub(0x60);
            let mut firsts: Vec<(u64, i64)> = Vec::new();
            for &(a, s) in &keys {
                if !firsts.iter().any(|&(b, _)| b == a) {
                    firsts.push((a, s));
                }
            }
            firsts.retain(|&(a, s)| {
                min_start <= a && a <= addr && (a == addr || addr < a + s as u64)
            });
            firsts.sort_unstable();
            assert_eq!(
                g.first_keys_containing(addr, min_start, false, true)
                    .unwrap(),
                firsts
            );
        }
    }

    #[test]
    fn region_queries_load_only_reachable_segments() {
        let mut g = Store::new(8);
        g.attach_backend(Box::new(MemoryBackend::default()), usize::MAX)
            .unwrap();
        let (spanning, _) = g.add_node(0x1f8, 0x10).unwrap();
        let (inside, _) = g.add_node(0x204, 4).unwrap();
        let (huge, _) = g.add_node(0x080, 0x400).unwrap();
        g.add_node(0x310, 4).unwrap();
        g.add_node(0x700, 4).unwrap();
        g.evict_all().unwrap();
        let loads = g.stats().loads;
        let mut found = g.nodes_intersecting(0x204, 0x206).unwrap().unwrap();
        found.sort_unstable();
        let mut expected = vec![spanning, inside, huge];
        expected.sort_unstable();
        assert_eq!(found, expected);
        assert_eq!(g.stats().loads - loads, 3);

        g.evict_all().unwrap();
        let loads = g.stats().loads;
        assert!(
            g.nodes_intersecting(0x704, 0x708)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert_eq!(g.stats().loads - loads, 0);
        // the window before the address is loaded only when one of its nodes reaches the address
        assert_eq!(
            g.first_keys_containing(0x312, 0x2f0, false, true).unwrap(),
            vec![(0x310, 4)]
        );
        assert_eq!(g.stats().loads - loads, 1);
        assert_eq!(
            g.first_keys_containing(0x204, 0x1f0, true, true).unwrap(),
            vec![(0x1f8, 0x10), (0x204, 4)]
        );

        let (unsized_id, _) = g.add_node(0x320, -1).unwrap();
        assert_eq!(g.nodes_intersecting(0x400, 0x404).unwrap(), None);
        assert!(g.nodes_intersecting(0x204, 0x206).unwrap().is_some());
        g.remove_node(unsized_id).unwrap();
    }

    /// `Segment::find` agrees with a walk of the whole out-list under random mutations.
    #[test]
    fn find_matches_out_list_walk() {
        fn check(g: &Store) {
            for slot in &g.slots {
                let Slot::Resident(seg) = slot else { continue };
                let walk = |s: u32, d: u32| seg.g.edges(s, OUT).find(|e| e.dst == d).map(|e| e.id);
                let degree = |l: u32| seg.g.edges(l, OUT).count() + seg.g.edges(l, IN).count();
                let mut locals: Vec<u32> = seg.g.node_indices().collect();
                // big segments: pair everything with the highest-degree nodes only
                locals.sort_by_key(|&l| std::cmp::Reverse(degree(l)));
                let hubs = &locals[..locals.len().min(64)];
                for &s in &locals {
                    for &d in hubs {
                        assert_eq!(seg.find(s, d), walk(s, d));
                        assert_eq!(seg.find(d, s), walk(d, s));
                    }
                }
            }
        }
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        // windows of 64 bytes: many edges cross segments through proxies
        let mut g = Store::new(6);
        let mut ids: Vec<u64> = (0..40u64)
            .map(|i| g.add_node(i * 8, 8).unwrap().0)
            .collect();
        for step in 0..3000 {
            let (a, b) = (ids[rnd(ids.len())], ids[rnd(ids.len())]);
            match rnd(10) {
                0..=4 => {
                    edge(&mut g, a, b, "Ijk_Boring");
                }
                5 => {
                    edge(&mut g, a, a, "Ijk_Boring");
                }
                6..=8 => {
                    g.remove_edge(a, b).unwrap();
                }
                _ => {
                    g.remove_node(a).unwrap();
                    let addr = (rnd(40) * 8) as u64;
                    let n = g.add_node(addr, 8).unwrap().0;
                    ids.iter_mut().filter(|i| **i == a).for_each(|i| *i = n);
                }
            }
            if step % 100 == 0 {
                check(&g);
            }
        }
        check(&g);
        // fan-out hub and fan-in sink
        let mut g = Store::new(DEFAULT_WINDOW_SHIFT);
        let (hub, _) = g.add_node(0x10_0000, 4).unwrap();
        let (sink, _) = g.add_node(0x20_0000, 4).unwrap();
        let ts: Vec<u64> = (0..5000u64)
            .map(|i| g.add_node(0x1000 + i * 4, 4).unwrap().0)
            .collect();
        for &t in &ts {
            edge(&mut g, hub, t, "Ijk_Boring");
            edge(&mut g, t, sink, "Ijk_Boring");
        }
        for &t in ts.iter().step_by(3) {
            assert!(g.has_edge(hub, t).unwrap() && g.has_edge(t, sink).unwrap());
            assert!(!g.has_edge(t, hub).unwrap());
            assert!(g.remove_edge(hub, t).unwrap());
            assert!(!g.has_edge(hub, t).unwrap());
        }
        check(&g);
    }
}
