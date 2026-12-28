//! Cross references: the immutable `XRef` and the `XRefStore` that backs `XRefManager`.
//!
//! The store keeps one 32-byte record per xref and two sorted indexes, by instruction address and by destination.
//! `XRef` objects are created when Python asks for them.

use std::collections::BTreeMap;
use std::ops::Bound as RangeBound;

use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyInt, PySet, PyType};

use crate::cfg::jobs::{PY_HASH_NONE, py_hash_tuple, py_hash_u64};

/// `XRefType.Offset`
pub const XREF_OFFSET: i8 = 0;

const F_BLOCK_NONE: u8 = 1;
const F_STMT_NONE: u8 = 2;
const F_OP_NONE: u8 = 4;
const F_TYPE_NONE: u8 = 8;

const REC_BYTES: usize = 32;

/// `hash(v)` of an int.
fn py_hash_i64(v: i64) -> i64 {
    if v >= 0 {
        return py_hash_u64(v as u64);
    }
    match -py_hash_u64(v.unsigned_abs()) {
        -1 => -2,
        h => h,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// XRef
// ---------------------------------------------------------------------------------------------------------------

/// Where an `XRef` gets its `memory_data` from.
enum Md {
    None,
    /// The object the XRef was constructed with.
    Object(Py<PyAny>),
    /// A mapping from address to MemoryData. We look `dst` up in it on every access.
    Source(Py<PyAny>),
}

impl Md {
    fn clone_ref(&self, py: Python<'_>) -> Md {
        match self {
            Md::None => Md::None,
            Md::Object(o) => Md::Object(o.clone_ref(py)),
            Md::Source(s) => Md::Source(s.clone_ref(py)),
        }
    }
}

/// A reference from an instruction to an address, optionally with the MemoryData at that address.
#[pyclass(module = "angr.rustylib.xrefs", frozen)]
pub struct XRef {
    ins_addr: Option<u64>,
    block_addr: Option<u64>,
    stmt_idx: Option<i64>,
    insn_op_idx: Option<i64>,
    dst: Option<u64>,
    ty: Option<i64>,
    md: Md,
}

impl XRef {
    fn clone_ref(&self, py: Python<'_>) -> XRef {
        XRef {
            ins_addr: self.ins_addr,
            block_addr: self.block_addr,
            stmt_idx: self.stmt_idx,
            insn_op_idx: self.insn_op_idx,
            dst: self.dst,
            ty: self.ty,
            md: self.md.clone_ref(py),
        }
    }

    fn set_memory_data(&mut self, memory_data: Option<Bound<'_, PyAny>>) -> PyResult<()> {
        match memory_data {
            Some(md) => {
                if self.dst.is_none() {
                    self.dst = Some(md.getattr(intern!(md.py(), "addr"))?.extract()?);
                }
                self.md = Md::Object(md.unbind());
            }
            None => self.md = Md::None,
        }
        Ok(())
    }
}

fn extract_dst(dst: Option<Bound<'_, PyAny>>) -> PyResult<Option<u64>> {
    match dst {
        None => Ok(None),
        Some(d) if d.is_instance_of::<PyInt>() => Ok(Some(d.extract()?)),
        Some(d) => Err(PyTypeError::new_err(format!(
            "XRefs must be pointing to a constant target. Target {} is not supported.",
            d.repr()?
        ))),
    }
}

/// The protobuf code of XRef lives in Python.
fn proto_helpers(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    PyModule::import(py, "angr.knowledge_plugins.xrefs.xref")
}

#[pymethods]
impl XRef {
    #[new]
    #[pyo3(signature = (ins_addr=None, block_addr=None, stmt_idx=None, insn_op_idx=None, memory_data=None, dst=None,
                        xref_type=None))]
    fn new(
        ins_addr: Option<u64>,
        block_addr: Option<u64>,
        stmt_idx: Option<i64>,
        insn_op_idx: Option<i64>,
        memory_data: Option<Bound<'_, PyAny>>,
        dst: Option<Bound<'_, PyAny>>,
        xref_type: Option<i64>,
    ) -> PyResult<Self> {
        let mut xref = XRef {
            ins_addr,
            block_addr,
            stmt_idx,
            insn_op_idx,
            dst: extract_dst(dst)?,
            ty: xref_type,
            md: Md::None,
        };
        xref.set_memory_data(memory_data)?;
        Ok(xref)
    }

    #[getter]
    fn ins_addr(&self) -> Option<u64> {
        self.ins_addr
    }

    #[getter]
    fn block_addr(&self) -> Option<u64> {
        self.block_addr
    }

    #[getter]
    fn stmt_idx(&self) -> Option<i64> {
        self.stmt_idx
    }

    #[getter]
    fn insn_op_idx(&self) -> Option<i64> {
        self.insn_op_idx
    }

    #[getter]
    fn dst(&self) -> Option<u64> {
        self.dst
    }

    #[getter(r#type)]
    fn ty(&self) -> Option<i64> {
        self.ty
    }

    #[getter]
    fn type_string(&self) -> &'static str {
        match self.ty {
            Some(0) => "offset",
            Some(1) => "read",
            Some(2) => "write",
            _ => "unknown",
        }
    }

    #[getter]
    fn memory_data(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        match (&self.md, self.dst) {
            (Md::Object(o), _) => Ok(Some(o.clone_ref(py))),
            (Md::Source(s), Some(dst)) => {
                let md = s.bind(py).call_method1(intern!(py, "get"), (dst,))?;
                Ok((!md.is_none()).then(|| md.unbind()))
            }
            _ => Ok(None),
        }
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let dst = match (self.dst, &self.md) {
            (Some(d), _) => format!("{d:#x}"),
            (None, Md::Object(o)) => {
                let addr: u64 = o.bind(py).getattr(intern!(py, "addr"))?.extract()?;
                format!("{addr:#x}")
            }
            _ => "unknown".to_owned(),
        };
        let src = match (self.ins_addr, self.block_addr) {
            (Some(a), _) => format!("{a:#x}"),
            (None, Some(b)) => match self.stmt_idx {
                Some(s) => format!("{b:#x}[{s}]"),
                None => format!("{b:#x}[None]"),
            },
            (None, None) => return Err(PyTypeError::new_err("XRef without a source address")),
        };
        Ok(format!("<XRef {}: {src}->{dst}>", self.type_string()))
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        match other.cast_exact::<XRef>() {
            Ok(o) => {
                let o = o.get();
                o.ty == self.ty && o.ins_addr == self.ins_addr && o.dst == self.dst
            }
            Err(_) => false,
        }
    }

    /// The same value as `hash((type, ins_addr, dst))`, so that sets of XRefs iterate in the same order in every
    /// process.
    fn __hash__(&self) -> i64 {
        py_hash_tuple(&[
            self.ty.map_or(PY_HASH_NONE, py_hash_i64),
            self.ins_addr.map_or(PY_HASH_NONE, py_hash_u64),
            self.dst.map_or(PY_HASH_NONE, py_hash_u64),
        ])
    }

    fn copy(&self, py: Python<'_>) -> XRef {
        self.clone_ref(py)
    }

    /// A copy with the given constructor arguments changed.
    #[pyo3(signature = (**kwargs))]
    fn replace(&self, py: Python<'_>, kwargs: Option<&Bound<'_, PyDict>>) -> PyResult<XRef> {
        let mut xref = self.clone_ref(py);
        let Some(kwargs) = kwargs else {
            return Ok(xref);
        };
        let mut memory_data = None;
        for (key, value) in kwargs.iter() {
            let key: String = key.extract()?;
            match key.as_str() {
                "ins_addr" => xref.ins_addr = value.extract()?,
                "block_addr" => xref.block_addr = value.extract()?,
                "stmt_idx" => xref.stmt_idx = value.extract()?,
                "insn_op_idx" => xref.insn_op_idx = value.extract()?,
                "dst" => xref.dst = extract_dst((!value.is_none()).then_some(value))?,
                "xref_type" => xref.ty = value.extract()?,
                "memory_data" => memory_data = Some(value),
                _ => {
                    return Err(PyTypeError::new_err(format!(
                        "replace() got an unexpected keyword argument '{key}'"
                    )));
                }
            }
        }
        if let Some(md) = memory_data {
            xref.set_memory_data((!md.is_none()).then_some(md))?;
        }
        Ok(xref)
    }

    #[classmethod]
    fn _get_cmsg<'py>(cls: &Bound<'py, PyType>) -> PyResult<Bound<'py, PyAny>> {
        proto_helpers(cls.py())?.call_method0("xref_cmsg")
    }

    /// The `primitives_pb2.CodeReference` message of this XRef.
    fn serialize_to_cmessage<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        proto_helpers(slf.py())?.call_method1("xref_to_cmessage", (slf,))
    }

    fn serialize<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyAny>> {
        Self::serialize_to_cmessage(slf)?.call_method0("SerializeToString")
    }

    #[classmethod]
    #[pyo3(signature = (cmsg, bits=None, **_kwargs))]
    fn parse_from_cmessage<'py>(
        cls: &Bound<'py, PyType>,
        cmsg: &Bound<'py, PyAny>,
        bits: Option<&Bound<'py, PyAny>>,
        _kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        proto_helpers(cls.py())?.call_method1("xref_from_cmessage", (cmsg, bits))
    }

    #[classmethod]
    #[pyo3(signature = (s, **kwargs))]
    fn parse<'py>(
        cls: &Bound<'py, PyType>,
        s: &Bound<'py, PyAny>,
        kwargs: Option<&Bound<'py, PyDict>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let cmsg = Self::_get_cmsg(cls)?;
        cmsg.call_method1("ParseFromString", (s,))?;
        cls.call_method("parse_from_cmessage", (cmsg,), kwargs)
    }

    #[expect(clippy::type_complexity)]
    fn __reduce__<'py>(
        slf: &Bound<'py, Self>,
    ) -> PyResult<(
        Bound<'py, PyType>,
        (
            Option<u64>,
            Option<u64>,
            Option<i64>,
            Option<i64>,
            Option<Py<PyAny>>,
            Option<u64>,
            Option<i64>,
        ),
    )> {
        let py = slf.py();
        let x = slf.get();
        Ok((
            slf.get_type(),
            (
                x.ins_addr,
                x.block_addr,
                x.stmt_idx,
                x.insn_op_idx,
                x.memory_data(py)?,
                x.dst,
                x.ty,
            ),
        ))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The store
// ---------------------------------------------------------------------------------------------------------------

/// One xref. `flags` says which of the optional fields are None.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XRec {
    pub ins_addr: u64,
    pub dst: u64,
    pub block_addr: u64,
    pub stmt_idx: i32,
    pub insn_op_idx: i16,
    pub ty: i8,
    pub flags: u8,
}

impl XRec {
    /// An Offset xref as the CFG scan creates it.
    pub fn offset(ins_addr: u64, block_addr: u64, stmt_idx: i32, dst: u64) -> XRec {
        XRec {
            ins_addr,
            dst,
            block_addr,
            stmt_idx,
            insn_op_idx: 0,
            ty: XREF_OFFSET,
            flags: F_OP_NONE,
        }
    }

    fn ty(&self) -> Option<i8> {
        (self.flags & F_TYPE_NONE == 0).then_some(self.ty)
    }

    fn to_bytes(self) -> [u8; REC_BYTES] {
        let mut b = [0u8; REC_BYTES];
        b[0..8].copy_from_slice(&self.ins_addr.to_le_bytes());
        b[8..16].copy_from_slice(&self.dst.to_le_bytes());
        b[16..24].copy_from_slice(&self.block_addr.to_le_bytes());
        b[24..28].copy_from_slice(&self.stmt_idx.to_le_bytes());
        b[28..30].copy_from_slice(&self.insn_op_idx.to_le_bytes());
        b[30] = self.ty as u8;
        b[31] = self.flags;
        b
    }

    fn from_bytes(b: &[u8; REC_BYTES]) -> XRec {
        XRec {
            ins_addr: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            dst: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            block_addr: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            stmt_idx: i32::from_le_bytes(b[24..28].try_into().unwrap()),
            insn_op_idx: i16::from_le_bytes(b[28..30].try_into().unwrap()),
            ty: b[30] as i8,
            flags: b[31],
        }
    }
}

/// The record ids of one key in insertion order. Nearly every instruction has a single xref.
#[derive(Clone, Debug)]
enum Ids {
    One(u32),
    Many(Vec<u32>),
}

impl Ids {
    fn as_slice(&self) -> &[u32] {
        match self {
            Ids::One(i) => std::slice::from_ref(i),
            Ids::Many(v) => v,
        }
    }

    fn push(&mut self, id: u32) {
        match self {
            Ids::One(i) => *self = Ids::Many(vec![*i, id]),
            Ids::Many(v) => v.push(id),
        }
    }

    /// Removes `id`. Returns true when no id is left.
    fn remove(&mut self, id: u32) -> bool {
        match self {
            Ids::One(i) => *i == id,
            Ids::Many(v) => {
                v.retain(|&i| i != id);
                v.is_empty()
            }
        }
    }
}

type Index = BTreeMap<u64, Ids>;

fn index_add(index: &mut Index, key: u64, id: u32) {
    match index.get_mut(&key) {
        Some(ids) => ids.push(id),
        None => {
            index.insert(key, Ids::One(id));
        }
    }
}

fn index_remove(index: &mut Index, key: u64, id: u32) {
    if index.get_mut(&key).is_some_and(|ids| ids.remove(id)) {
        index.remove(&key);
    }
}

/// The xrefs of a knowledge base with the set semantics of `XRefManager`: xrefs are equal when their type,
/// instruction address and destination are equal.
#[derive(Clone, Default)]
pub struct XStore {
    recs: Vec<XRec>,
    free: Vec<u32>,
    by_ins: Index,
    by_dst: Index,
}

impl XStore {
    pub fn len(&self) -> usize {
        self.recs.len() - self.free.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `XRefManager.add_xref`. An equal xref that is already there stays. An xref that is not an Offset replaces
    /// the Offset xref with the same instruction and destination. Returns true when the xref was inserted.
    pub fn add(&mut self, rec: XRec) -> bool {
        let ty = rec.ty();
        let mut exists = false;
        let mut stale = None;
        if let Some(ids) = self.by_ins.get(&rec.ins_addr) {
            for &id in ids.as_slice() {
                let old = &self.recs[id as usize];
                if old.dst != rec.dst {
                    continue;
                }
                if old.ty() == ty {
                    exists = true;
                } else if old.ty() == Some(XREF_OFFSET) {
                    stale = Some(id);
                }
            }
        }
        if !exists {
            let id = match self.free.pop() {
                Some(id) => {
                    self.recs[id as usize] = rec;
                    id
                }
                None => {
                    let id = u32::try_from(self.recs.len()).expect("too many xrefs");
                    self.recs.push(rec);
                    id
                }
            };
            index_add(&mut self.by_ins, rec.ins_addr, id);
            index_add(&mut self.by_dst, rec.dst, id);
        }
        if let Some(id) = stale {
            index_remove(&mut self.by_ins, rec.ins_addr, id);
            index_remove(&mut self.by_dst, rec.dst, id);
            self.free.push(id);
        }
        !exists
    }

    fn index(&self, by_dst: bool) -> &Index {
        if by_dst { &self.by_dst } else { &self.by_ins }
    }

    /// The xrefs of a key in insertion order.
    pub fn get(&self, by_dst: bool, key: u64) -> impl Iterator<Item = &XRec> {
        self.index(by_dst)
            .get(&key)
            .map_or(&[][..], Ids::as_slice)
            .iter()
            .map(|&id| &self.recs[id as usize])
    }

    /// The first destination at or after `addr`.
    pub fn next_dst(&self, addr: u64) -> Option<u64> {
        self.by_dst.range(addr..).next().map(|(&k, _)| k)
    }

    fn range(
        &self,
        by_dst: bool,
        lo: RangeBound<u64>,
        hi: RangeBound<u64>,
    ) -> impl DoubleEndedIterator<Item = (&u64, &Ids)> {
        // BTreeMap::range panics on an inverted range
        let empty = match (lo, hi) {
            (RangeBound::Included(a), RangeBound::Included(b)) => a > b,
            (RangeBound::Included(a), RangeBound::Excluded(b))
            | (RangeBound::Excluded(a), RangeBound::Included(b))
            | (RangeBound::Excluded(a), RangeBound::Excluded(b)) => a >= b,
            _ => false,
        };
        let bounds = if empty {
            (RangeBound::Included(1), RangeBound::Excluded(1))
        } else {
            (lo, hi)
        };
        self.index(by_dst).range(bounds)
    }

    /// The live records ordered by instruction address, then by insertion.
    fn live(&self) -> impl Iterator<Item = &XRec> {
        self.by_ins
            .values()
            .flat_map(|ids| ids.as_slice().iter().map(|&id| &self.recs[id as usize]))
    }
}

fn too_big(what: &str) -> PyErr {
    PyOverflowError::new_err(format!("XRefStore cannot hold this {what}"))
}

fn rec_of(x: &XRef) -> PyResult<XRec> {
    let (Some(ins_addr), Some(dst)) = (x.ins_addr, x.dst) else {
        return Err(PyTypeError::new_err(
            "XRefStore needs xrefs with an instruction address and a destination",
        ));
    };
    let mut flags = 0;
    if x.block_addr.is_none() {
        flags |= F_BLOCK_NONE;
    }
    if x.stmt_idx.is_none() {
        flags |= F_STMT_NONE;
    }
    if x.insn_op_idx.is_none() {
        flags |= F_OP_NONE;
    }
    if x.ty.is_none() {
        flags |= F_TYPE_NONE;
    }
    Ok(XRec {
        ins_addr,
        dst,
        block_addr: x.block_addr.unwrap_or(0),
        stmt_idx: i32::try_from(x.stmt_idx.unwrap_or(0)).map_err(|_| too_big("stmt_idx"))?,
        insn_op_idx: i16::try_from(x.insn_op_idx.unwrap_or(0))
            .map_err(|_| too_big("insn_op_idx"))?,
        ty: i8::try_from(x.ty.unwrap_or(0)).map_err(|_| too_big("type"))?,
        flags,
    })
}

fn xref_of(r: &XRec, source: Option<&Bound<'_, PyAny>>) -> XRef {
    XRef {
        ins_addr: Some(r.ins_addr),
        block_addr: (r.flags & F_BLOCK_NONE == 0).then_some(r.block_addr),
        stmt_idx: (r.flags & F_STMT_NONE == 0).then_some(i64::from(r.stmt_idx)),
        insn_op_idx: (r.flags & F_OP_NONE == 0).then_some(i64::from(r.insn_op_idx)),
        dst: Some(r.dst),
        ty: r.ty().map(i64::from),
        md: source.map_or(Md::None, |s| Md::Source(s.clone().unbind())),
    }
}

fn xref_set<'py, 'a>(
    py: Python<'py>,
    recs: impl Iterator<Item = &'a XRec>,
    source: Option<&Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PySet>> {
    let set = PySet::empty(py)?;
    for r in recs {
        set.add(Py::new(py, xref_of(r, source))?)?;
    }
    Ok(set)
}

fn range_bound(v: Option<u64>, inclusive: bool) -> RangeBound<u64> {
    match v {
        None => RangeBound::Unbounded,
        Some(v) if inclusive => RangeBound::Included(v),
        Some(v) => RangeBound::Excluded(v),
    }
}

/// The xrefs behind an `XRefManager`. Every method that returns xrefs takes `source`, the mapping from address to
/// MemoryData that the returned xrefs read their `memory_data` from, or None.
#[pyclass(module = "angr.rustylib.xrefs")]
#[derive(Default)]
pub struct XRefStore {
    pub inner: XStore,
}

#[pymethods]
impl XRefStore {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn copy(&self) -> Self {
        XRefStore {
            inner: self.inner.clone(),
        }
    }

    fn clear(&mut self) {
        self.inner = XStore::default();
    }

    /// `XRefManager.add_xref`. Returns True when the xref was inserted.
    fn add(&mut self, xref: &Bound<'_, XRef>) -> PyResult<bool> {
        Ok(self.inner.add(rec_of(xref.get())?))
    }

    /// The set of xrefs at an instruction address, or to a destination with `by_dst`.
    #[pyo3(signature = (by_dst, key, source=None))]
    fn get<'py>(
        &self,
        py: Python<'py>,
        by_dst: bool,
        key: u64,
        source: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PySet>> {
        xref_set(py, self.inner.get(by_dst, key), source)
    }

    fn contains(&self, by_dst: bool, key: u64) -> bool {
        self.inner.index(by_dst).contains_key(&key)
    }

    fn num_keys(&self, by_dst: bool) -> usize {
        self.inner.index(by_dst).len()
    }

    /// All keys in ascending order.
    fn keys(&self, by_dst: bool) -> Vec<u64> {
        self.inner.index(by_dst).keys().copied().collect()
    }

    /// The xref sets of all keys in ascending key order.
    #[pyo3(signature = (by_dst, source=None))]
    fn values<'py>(
        &self,
        py: Python<'py>,
        by_dst: bool,
        source: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Vec<Bound<'py, PySet>>> {
        self.inner
            .index(by_dst)
            .values()
            .map(|ids| {
                let recs = ids
                    .as_slice()
                    .iter()
                    .map(|&id| &self.inner.recs[id as usize]);
                xref_set(py, recs, source)
            })
            .collect()
    }

    /// `SortedDict.irange` over the keys.
    #[pyo3(signature = (by_dst, minimum=None, maximum=None, inclusive=(true, true), reverse=false))]
    fn irange(
        &self,
        by_dst: bool,
        minimum: Option<u64>,
        maximum: Option<u64>,
        inclusive: (bool, bool),
        reverse: bool,
    ) -> Vec<u64> {
        let it = self
            .inner
            .range(
                by_dst,
                range_bound(minimum, inclusive.0),
                range_bound(maximum, inclusive.1),
            )
            .map(|(&k, _)| k);
        if reverse {
            it.rev().collect()
        } else {
            it.collect()
        }
    }

    /// The first key at or after `key`.
    fn next_key(&self, by_dst: bool, key: u64) -> Option<u64> {
        self.inner
            .range(by_dst, RangeBound::Included(key), RangeBound::Unbounded)
            .next()
            .map(|(&k, _)| k)
    }

    /// The set of xrefs of all keys in `[start, end]`.
    #[pyo3(signature = (by_dst, start, end, source=None))]
    fn in_range<'py>(
        &self,
        py: Python<'py>,
        by_dst: bool,
        start: u64,
        end: u64,
        source: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PySet>> {
        let recs = self
            .inner
            .range(
                by_dst,
                RangeBound::Included(start),
                RangeBound::Included(end),
            )
            .flat_map(|(_, ids)| {
                ids.as_slice()
                    .iter()
                    .map(|&id| &self.inner.recs[id as usize])
            });
        xref_set(py, recs, source)
    }

    /// The records as bytes, ordered by instruction address and then by insertion.
    fn __getstate__<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        let mut out = Vec::with_capacity(self.inner.len() * REC_BYTES);
        for r in self.inner.live() {
            out.extend_from_slice(&r.to_bytes());
        }
        PyBytes::new(py, &out)
    }

    fn __setstate__(&mut self, state: &[u8]) -> PyResult<()> {
        if !state.len().is_multiple_of(REC_BYTES) {
            return Err(PyValueError::new_err("bad XRefStore state"));
        }
        self.inner = XStore::default();
        for chunk in state.as_chunks::<REC_BYTES>().0 {
            self.inner.add(XRec::from_bytes(chunk));
        }
        Ok(())
    }
}

pub fn xrefs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<XRef>()?;
    m.add_class::<XRefStore>()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(ins_addr: u64, dst: u64, ty: i8) -> XRec {
        XRec {
            ty,
            ..XRec::offset(ins_addr, ins_addr & !0xf, 1, dst)
        }
    }

    #[test]
    fn record_is_32_bytes() {
        assert_eq!(std::mem::size_of::<XRec>(), REC_BYTES);
        let r = rec(0x401000, 0x601000, 2);
        assert_eq!(XRec::from_bytes(&r.to_bytes()), r);
    }

    #[test]
    fn add_keeps_the_first_of_equal_xrefs() {
        let mut s = XStore::default();
        assert!(s.add(XRec::offset(0x10, 0x10, 1, 0x100)));
        assert!(!s.add(XRec::offset(0x10, 0x20, 7, 0x100)));
        assert_eq!(s.len(), 1);
        assert_eq!(s.get(false, 0x10).next().unwrap().block_addr, 0x10);
    }

    #[test]
    fn other_types_replace_offset_but_not_the_reverse() {
        let mut s = XStore::default();
        s.add(rec(0x10, 0x100, 0));
        s.add(rec(0x10, 0x100, 1));
        assert_eq!(s.get(true, 0x100).map(|r| r.ty).collect::<Vec<_>>(), [1]);
        s.add(rec(0x10, 0x100, 0));
        assert_eq!(s.get(false, 0x10).map(|r| r.ty).collect::<Vec<_>>(), [1, 0]);
        // adding an equal xref again still drops the Offset one
        assert!(!s.add(rec(0x10, 0x100, 1)));
        assert_eq!(s.get(false, 0x10).map(|r| r.ty).collect::<Vec<_>>(), [1]);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn indexes_follow_removals() {
        let mut s = XStore::default();
        s.add(rec(0x10, 0x100, 0));
        s.add(rec(0x20, 0x100, 0));
        s.add(rec(0x20, 0x200, 0));
        s.add(rec(0x20, 0x200, 2));
        assert_eq!(s.len(), 3);
        assert_eq!(s.get(true, 0x200).count(), 1);
        assert_eq!(s.next_dst(0x101), Some(0x200));
        assert_eq!(s.next_dst(0x201), None);
        // the freed slot is used again
        s.add(rec(0x30, 0x300, 0));
        assert_eq!(s.recs.len(), 4);
    }
}
