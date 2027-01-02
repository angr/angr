//! Core state of `Function` and the address index of `FunctionManager`.
//!
//! Exposed as `angr.rustylib.function_core`:
//! - `FunctionCore`: the plain-data state of a function (address, names, flags, returning status, dirty
//!   bookkeeping, the `FunctionGraph`). The Python `Function` subclasses it and keeps the Python-object state
//!   (prototypes, calling convention, info, tags, back-references, CodeNode caches, networkx mirrors) in slots.
//!   The getters and setters use the names of the former Python slots, so `func._is_plt = v` still works.
//! - Bulk construction (`FunctionCore._bulk_new`, `FunctionCore._bulk_from_store`, and `new_function_objects`
//!   for Rust callers): many function objects from records in one call, without `Function.__init__`.
//! - `FunctionIndex`: the ordered address set of a function map plus the address-keyed caches of
//!   `FunctionManager` (returning sets, block counts, names, signature sources, key functions, binary-name and
//!   PLT ranges), and an opt-in log of address-set changes (`changes_cursor` / `changes_since`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound as RangeBound;
use std::sync::atomic::{AtomicU64, Ordering};

use indexmap::{IndexMap, IndexSet};
use pyo3::exceptions::PyValueError;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyList, PySet, PyTuple, PyType};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::background_drop::{BACKGROUND_DROP_MIN_LEN, drop_in_background};
use crate::function_graph::FunctionGraph;
use crate::recovery_functions::RecoveryFunctions;
use crate::shared_borrow::SharedBorrow;

#[pyclass(subclass, module = "angr.rustylib.function_core")]
pub struct FunctionCore {
    #[pyo3(get, set)]
    pub addr: u64,
    #[pyo3(get, set, name = "_name")]
    pub name: String,
    #[pyo3(get, set, name = "_is_default_name")]
    pub is_default_name: bool,
    /// A Python list so that in-place changes (`func.previous_names.append(...)`) stick; created on demand.
    pub previous_names: Option<Py<PyList>>,
    #[pyo3(get, set, name = "_binary_name")]
    pub binary_name: Option<String>,
    #[pyo3(get, set, name = "_from_signature")]
    pub from_signature: Option<String>,
    #[pyo3(get, set, name = "_prototype_libname")]
    pub prototype_libname: Option<String>,
    #[pyo3(get, set, name = "_is_syscall")]
    pub is_syscall: bool,
    #[pyo3(get, set, name = "_is_simprocedure")]
    pub is_simprocedure: bool,
    #[pyo3(get, set, name = "_is_plt")]
    pub is_plt: bool,
    #[pyo3(get, set, name = "_is_alignment")]
    pub is_alignment: bool,
    #[pyo3(get, set, name = "_returning")]
    pub returning: Option<bool>,
    #[pyo3(get, set, name = "_normalized")]
    pub normalized: bool,
    #[pyo3(get, set, name = "_ran_cca")]
    pub ran_cca: bool,
    #[pyo3(get, set)]
    pub bp_on_stack: bool,
    #[pyo3(get, set)]
    pub retaddr_on_stack: bool,
    #[pyo3(get, set, name = "_dirty")]
    pub dirty: bool,
    #[pyo3(get, set)]
    pub meta_only: bool,
    #[pyo3(get, set)]
    pub read_only: bool,
    #[pyo3(get, set)]
    pub evicted: bool,
    /// A meta-only function does not have a graph. Use `checked_graph` to read the graph for Python callers.
    pub graph: Option<Py<FunctionGraph>>,
}

impl Default for FunctionCore {
    fn default() -> Self {
        FunctionCore {
            addr: 0,
            name: String::new(),
            is_default_name: false,
            previous_names: None,
            binary_name: None,
            from_signature: None,
            prototype_libname: None,
            is_syscall: false,
            is_simprocedure: false,
            is_plt: false,
            is_alignment: false,
            returning: None,
            normalized: false,
            ran_cca: false,
            bp_on_stack: false,
            retaddr_on_stack: false,
            dirty: true,
            meta_only: false,
            read_only: false,
            evicted: false,
            graph: None,
        }
    }
}

/// The fields a bulk-created function gets; everything else keeps its default.
pub struct CoreRecord {
    pub addr: u64,
    pub name: String,
    pub is_default_name: bool,
    pub binary_name: Option<String>,
    pub is_syscall: bool,
    pub is_simprocedure: bool,
    pub is_plt: bool,
    pub is_alignment: bool,
    pub returning: Option<bool>,
    pub graph: Py<FunctionGraph>,
}

impl FunctionCore {
    fn apply(&mut self, rec: CoreRecord) {
        self.addr = rec.addr;
        self.name = rec.name;
        self.is_default_name = rec.is_default_name;
        self.binary_name = rec.binary_name;
        self.is_syscall = rec.is_syscall;
        self.is_simprocedure = rec.is_simprocedure;
        self.is_plt = rec.is_plt;
        self.is_alignment = rec.is_alignment;
        self.returning = rec.returning;
        self.graph = Some(rec.graph);
    }

    /// Sets a field. A new value marks the function as modified. Raises AngrReadOnlyFunctionError when a
    /// read-only function gets a new value.
    fn set_field<T: PartialEq>(
        slf: &Bound<'_, Self>,
        field: impl FnOnce(&mut Self) -> &mut T,
        v: T,
    ) -> PyResult<()> {
        let read_only = {
            let mut core = slf.shared_mut()?;
            let read_only = core.read_only;
            let slot = field(&mut core);
            if *slot == v {
                return Ok(());
            }
            if !read_only {
                *slot = v;
            }
            read_only
        };
        if read_only {
            return Self::_check_writable(slf);
        }
        Self::mark_dirty(slf)
    }

    /// Returns the graph. Raises AngrMetaOnlyFunctionError for a meta-only function.
    pub fn checked_graph(&self, py: Python<'_>) -> PyResult<Option<&Py<FunctionGraph>>> {
        self.graph_or_meta_only().map_err(|e| e.into_pyerr(py))
    }

    /// Returns the graph, or a `MetaOnly` error for a meta-only function. A caller that holds a borrow of the function
    /// must release the borrow before it calls `into_pyerr`, because creating the exception runs Python code.
    fn graph_or_meta_only(&self) -> Result<Option<&Py<FunctionGraph>>, MetaOnly> {
        if self.meta_only {
            return Err(MetaOnly {
                name: self.name.clone(),
                addr: self.addr,
            });
        }
        Ok(self.graph.as_ref())
    }
}

struct MetaOnly {
    name: String,
    addr: u64,
}

impl MetaOnly {
    fn into_pyerr(self, py: Python<'_>) -> PyErr {
        let msg = format!(
            "Function {} ({:#x}) was loaded with meta_only=True and has no graph. Load it with \
             kb.functions.get_by_addr({:#x}) to access its blocks, edges, endpoints or call sites.",
            self.name, self.addr, self.addr
        );
        let cls = py
            .import(intern!(py, "angr.errors"))
            .and_then(|m| m.getattr(intern!(py, "AngrMetaOnlyFunctionError")));
        match cls.and_then(|cls| cls.call1((msg,))) {
            Ok(exc) => PyErr::from_value(exc),
            Err(e) => e,
        }
    }
}

/// Creates instances of `cls` (a `FunctionCore` subclass) from records, without running `cls.__init__`.
/// The Python-side state of the objects is left uninitialized; the caller initializes it.
pub fn new_function_objects<'py>(
    cls: &Bound<'py, PyType>,
    records: Vec<CoreRecord>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    let py = cls.py();
    if !cls.is_subclass_of::<FunctionCore>()? {
        return Err(PyValueError::new_err(
            "cls must be a subclass of FunctionCore",
        ));
    }
    let new = cls.getattr(intern!(py, "__new__"))?;
    let args = PyTuple::new(py, [cls])?;
    let mut out = Vec::with_capacity(records.len());
    for rec in records {
        let obj = new.call1(&args)?;
        obj.cast::<FunctionCore>()?.borrow_mut().apply(rec);
        out.push(obj);
    }
    Ok(out)
}

/// `(functions, their info dicts)`
type BulkFunctions<'py> = (Vec<Bound<'py, PyAny>>, Vec<Bound<'py, PyDict>>);

type RecordTuple = (
    u64,
    String,
    bool,
    Option<String>,
    bool,
    bool,
    bool,
    bool,
    Option<bool>,
    Py<FunctionGraph>,
);

#[pymethods]
impl FunctionCore {
    /// Arguments are accepted and ignored so that subclass constructors keep their own signatures.
    #[new]
    #[pyo3(signature = (*_args, **_kwargs))]
    fn py_new(_args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>) -> Self {
        FunctionCore::default()
    }

    fn __traverse__(&self, visit: pyo3::PyVisit<'_>) -> Result<(), pyo3::PyTraverseError> {
        if let Some(g) = &self.graph {
            visit.call(g)?;
        }
        if let Some(l) = &self.previous_names {
            visit.call(l)?;
        }
        Ok(())
    }

    fn __clear__(&mut self) {
        self.graph = None;
        self.previous_names = None;
    }

    #[getter(_graph)]
    fn get_graph(slf: &Bound<'_, Self>) -> PyResult<Option<Py<FunctionGraph>>> {
        let py = slf.py();
        let graph = slf
            .shared()?
            .graph_or_meta_only()
            .map(|g| g.map(|g| g.clone_ref(py)));
        graph.map_err(|e| e.into_pyerr(py))
    }

    #[setter(_graph)]
    fn set_graph(slf: &Bound<'_, Self>, graph: Option<Py<FunctionGraph>>) -> PyResult<()> {
        let old = {
            let mut core = slf.shared_mut()?;
            match core.graph_or_meta_only() {
                Ok(_) => Ok(std::mem::replace(&mut core.graph, graph)),
                Err(e) => Err(e),
            }
        };
        // We free the old graph and create the exception after the borrow is released
        old.map(drop).map_err(|e| e.into_pyerr(slf.py()))
    }

    #[getter]
    fn _has_previous_names(&self, py: Python<'_>) -> bool {
        self.previous_names
            .as_ref()
            .is_some_and(|l| !l.bind(py).is_empty())
    }

    #[getter]
    fn previous_names<'py>(&mut self, py: Python<'py>) -> Bound<'py, PyList> {
        self.previous_names
            .get_or_insert_with(|| PyList::empty(py).unbind())
            .bind(py)
            .clone()
    }

    /// Lists are kept as they are (aliased, like a plain attribute); other iterables are copied into a list.
    #[setter]
    fn set_previous_names(slf: &Bound<'_, Self>, names: &Bound<'_, PyAny>) -> PyResult<()> {
        // Iterating runs Python code, so we borrow the function after the iteration
        let list = match names.cast::<PyList>() {
            Ok(l) => l.clone(),
            Err(_) => PyList::new(names.py(), names.try_iter()?.collect::<PyResult<Vec<_>>>()?)?,
        };
        let old = slf.shared_mut()?.previous_names.replace(list.unbind());
        drop(old);
        Ok(())
    }

    /// Records `name` as a previous name unless it already is one.
    fn _add_previous_name(slf: &Bound<'_, Self>, name: &Bound<'_, PyAny>) -> PyResult<()> {
        let list = slf.shared_mut()?.previous_names(slf.py());
        // Comparing names runs Python code, so we must not borrow the function here
        if !list.contains(name)? {
            list.append(name)?;
        }
        Ok(())
    }

    #[getter]
    fn name(&self) -> &str {
        &self.name
    }

    #[getter]
    fn returning(&self) -> Option<bool> {
        self.returning
    }

    #[getter(from_signature)]
    fn get_from_signature(&self) -> Option<&str> {
        self.from_signature.as_deref()
    }

    #[getter]
    fn prototype_libname(&self) -> Option<&str> {
        self.prototype_libname.as_deref()
    }

    #[getter]
    fn dirty(&self) -> bool {
        self.dirty
    }

    /// Records that this function was modified. We must call this method after the modification, so that the
    /// function manager can put an evicted function back into the cache.
    fn mark_dirty(slf: &Bound<'_, Self>) -> PyResult<()> {
        let evicted = {
            let mut core = slf.shared_mut()?;
            core.dirty = true;
            core.evicted
        };
        if evicted {
            slf.call_method0(intern!(slf.py(), "_readopt"))?;
        }
        Ok(())
    }

    /// Puts this evicted function back into the cache of its function manager. `Function` overrides this method.
    fn _readopt(&self) {}

    /// Raises AngrReadOnlyFunctionError if this function is read-only.
    fn _check_writable(slf: &Bound<'_, Self>) -> PyResult<()> {
        let py = slf.py();
        let msg = {
            let core = slf.shared()?;
            if !core.read_only {
                return Ok(());
            }
            format!(
                "Function {} ({:#x}) is read-only. Get it with kb.functions.get_by_addr({:#x}) to modify it.",
                core.name, core.addr, core.addr
            )
        };
        // We create the exception after the borrow is released
        let cls = py
            .import(intern!(py, "angr.errors"))?
            .getattr(intern!(py, "AngrReadOnlyFunctionError"))?;
        Err(PyErr::from_value(cls.call1((msg,))?))
    }

    #[getter]
    fn is_plt(&self) -> bool {
        self.is_plt
    }

    #[setter]
    fn set_is_plt(slf: &Bound<'_, Self>, v: bool) -> PyResult<()> {
        Self::set_field(slf, |core| &mut core.is_plt, v)
    }

    #[getter]
    fn normalized(&self) -> bool {
        self.normalized
    }

    #[setter]
    fn set_normalized(slf: &Bound<'_, Self>, v: bool) -> PyResult<()> {
        Self::set_field(slf, |core| &mut core.normalized, v)
    }

    #[getter]
    fn is_default_name(&self) -> bool {
        self.is_default_name
    }

    #[setter]
    fn set_is_default_name(slf: &Bound<'_, Self>, v: bool) -> PyResult<()> {
        Self::set_field(slf, |core| &mut core.is_default_name, v)
    }

    #[getter]
    fn binary_name(&self) -> Option<&str> {
        self.binary_name.as_deref()
    }

    #[setter]
    fn set_binary_name(slf: &Bound<'_, Self>, v: Option<String>) -> PyResult<()> {
        Self::set_field(slf, |core| &mut core.binary_name, v)
    }

    #[getter]
    fn ran_cca(&self) -> bool {
        self.ran_cca
    }

    #[setter]
    fn set_ran_cca(slf: &Bound<'_, Self>, v: bool) -> PyResult<()> {
        Self::set_field(slf, |core| &mut core.ran_cca, v)
    }

    #[getter]
    fn is_simprocedure(&self) -> bool {
        self.is_simprocedure
    }

    #[setter]
    fn set_is_simprocedure(&mut self, v: bool) {
        if self.is_simprocedure != v {
            self.is_simprocedure = v;
            self.dirty = true;
        }
    }

    #[getter]
    fn is_syscall(&self) -> bool {
        self.is_syscall
    }

    #[setter]
    fn set_is_syscall(&mut self, v: bool) {
        if self.is_syscall != v {
            self.is_syscall = v;
            self.dirty = true;
        }
    }

    #[getter]
    fn is_alignment(&self) -> bool {
        self.is_alignment
    }

    #[setter]
    fn set_is_alignment(&mut self, v: bool) {
        if self.is_alignment != v {
            self.is_alignment = v;
            self.dirty = true;
        }
    }

    /// The core fields as a dict keyed by the former slot names (pickling). Raises AngrMetaOnlyFunctionError
    /// for a meta-only function.
    fn _core_state<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyDict>> {
        let py = slf.py();
        // Building the dict may run Python code, so we copy the fields and release the borrow before we build the dict
        let state = {
            let mut core = slf.shared_mut()?;
            match core.graph_or_meta_only() {
                Ok(graph) => {
                    let graph = graph.map(|g| g.clone_ref(py));
                    let previous_names = core.previous_names(py);
                    Ok((
                        graph,
                        previous_names,
                        core.addr,
                        core.name.clone(),
                        core.is_default_name,
                        core.binary_name.clone(),
                        core.from_signature.clone(),
                        core.prototype_libname.clone(),
                        [
                            core.is_syscall,
                            core.is_simprocedure,
                            core.is_plt,
                            core.is_alignment,
                            core.normalized,
                            core.ran_cca,
                            core.bp_on_stack,
                            core.retaddr_on_stack,
                            core.dirty,
                            core.meta_only,
                            core.evicted,
                        ],
                        core.returning,
                    ))
                }
                Err(e) => Err(e),
            }
        };
        let (
            graph,
            previous_names,
            addr,
            name,
            is_default_name,
            binary_name,
            from_signature,
            prototype_libname,
            flags,
            returning,
        ) = state.map_err(|e| e.into_pyerr(py))?;
        let [
            is_syscall,
            is_simprocedure,
            is_plt,
            is_alignment,
            normalized,
            ran_cca,
            bp_on_stack,
            retaddr_on_stack,
            dirty,
            meta_only,
            evicted,
        ] = flags;
        let d = PyDict::new(py);
        d.set_item(intern!(py, "addr"), addr)?;
        d.set_item(intern!(py, "_name"), name)?;
        d.set_item(intern!(py, "is_default_name"), is_default_name)?;
        d.set_item(intern!(py, "previous_names"), previous_names)?;
        d.set_item(intern!(py, "binary_name"), binary_name)?;
        d.set_item(intern!(py, "_from_signature"), from_signature)?;
        d.set_item(intern!(py, "_prototype_libname"), prototype_libname)?;
        d.set_item(intern!(py, "_is_syscall"), is_syscall)?;
        d.set_item(intern!(py, "_is_simprocedure"), is_simprocedure)?;
        d.set_item(intern!(py, "_is_plt"), is_plt)?;
        d.set_item(intern!(py, "_is_alignment"), is_alignment)?;
        d.set_item(intern!(py, "_returning"), returning)?;
        d.set_item(intern!(py, "normalized"), normalized)?;
        d.set_item(intern!(py, "ran_cca"), ran_cca)?;
        d.set_item(intern!(py, "bp_on_stack"), bp_on_stack)?;
        d.set_item(intern!(py, "retaddr_on_stack"), retaddr_on_stack)?;
        d.set_item(intern!(py, "_dirty"), dirty)?;
        d.set_item(intern!(py, "meta_only"), meta_only)?;
        d.set_item(intern!(py, "evicted"), evicted)?;
        d.set_item(intern!(py, "_graph"), graph)?;
        Ok(d)
    }

    /// Instances of `cls` from `(addr, name, is_default_name, binary_name, is_syscall, is_simprocedure, is_plt,
    /// is_alignment, returning, graph)` records. Only the core is initialized.
    #[classmethod]
    fn _bulk_new<'py>(
        cls: &Bound<'py, PyType>,
        records: Vec<RecordTuple>,
    ) -> PyResult<Vec<Bound<'py, PyAny>>> {
        let recs = records
            .into_iter()
            .map(|r| CoreRecord {
                addr: r.0,
                name: r.1,
                is_default_name: r.2,
                binary_name: r.3,
                is_syscall: r.4,
                is_simprocedure: r.5,
                is_plt: r.6,
                is_alignment: r.7,
                returning: r.8,
                graph: r.9,
            })
            .collect();
        new_function_objects(cls, recs)
    }

    /// Instances of `cls` from the records of a RecoveryFunctions store (all of them, in address order, or the
    /// given addresses), and the info dict of each. Graphs are shared with the store.
    #[classmethod]
    #[pyo3(signature = (store, addrs=None))]
    fn _bulk_from_store<'py>(
        cls: &Bound<'py, PyType>,
        store: &Bound<'py, RecoveryFunctions>,
        addrs: Option<Vec<u64>>,
    ) -> PyResult<BulkFunctions<'py>> {
        let py = cls.py();
        let mut recs = Vec::new();
        let mut extra = Vec::new();
        // Creating the functions runs Python code, so we only borrow the store while we copy the records
        let store = store.try_borrow()?;
        let addrs = addrs.unwrap_or_else(|| store.funcs.keys().copied().collect());
        recs.reserve(addrs.len());
        extra.reserve(addrs.len());
        for addr in addrs {
            let r = store
                .funcs
                .get(&addr)
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(addr))?;
            recs.push(CoreRecord {
                addr,
                name: r.name.clone(),
                is_default_name: r.is_default_name,
                binary_name: r.binary_name.as_deref().map(str::to_owned),
                is_syscall: r.is_syscall,
                is_simprocedure: r.is_simprocedure,
                is_plt: r.is_plt,
                is_alignment: r.is_alignment,
                returning: r.returning,
                graph: r.graph.clone_ref(py),
            });
            extra.push((r.previous_names.clone(), store.info_dict(py, addr)?));
        }
        drop(store);
        let objs = new_function_objects(cls, recs)?;
        let mut infos = Vec::with_capacity(objs.len());
        for (obj, (previous_names, info)) in objs.iter().zip(extra) {
            if !previous_names.is_empty() {
                obj.cast::<FunctionCore>()?.borrow_mut().previous_names =
                    Some(PyList::new(py, previous_names)?.unbind());
            }
            infos.push(info);
        }
        Ok((objs, infos))
    }
}

/// The addresses of a name in insertion order. Nearly every name has one address, which needs no allocation.
#[derive(Clone, Default)]
enum AddrSet {
    #[default]
    Empty,
    One(u64),
    Many(Box<IndexSet<u64>>),
}

impl AddrSet {
    fn insert(&mut self, addr: u64) {
        match self {
            AddrSet::Empty => *self = AddrSet::One(addr),
            AddrSet::One(first) => {
                if *first != addr {
                    let mut set = IndexSet::new();
                    set.insert(*first);
                    set.insert(addr);
                    *self = AddrSet::Many(Box::new(set));
                }
            }
            AddrSet::Many(set) => {
                set.insert(addr);
            }
        }
    }

    fn shift_remove(&mut self, addr: &u64) {
        match self {
            AddrSet::One(first) if first == addr => *self = AddrSet::Empty,
            AddrSet::Many(set) => {
                set.shift_remove(addr);
            }
            _ => {}
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            AddrSet::Empty => true,
            AddrSet::One(_) => false,
            AddrSet::Many(set) => set.is_empty(),
        }
    }

    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        let (one, many) = match self {
            AddrSet::Empty => (None, None),
            AddrSet::One(addr) => (Some(*addr), None),
            AddrSet::Many(set) => (None, Some(set.iter().copied())),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }
}

/// An address-keyed map that iterates in insertion order like a Python dict (re-inserting a removed key moves it
/// to the end; updating a key keeps its place), with O(1) removal.
#[derive(Clone)]
struct SeqMap<V> {
    map: FxHashMap<u64, (u64, V)>,
    next: u64,
}

impl<V> Default for SeqMap<V> {
    fn default() -> Self {
        SeqMap {
            map: FxHashMap::default(),
            next: 0,
        }
    }
}

impl<V> SeqMap<V> {
    fn insert(&mut self, k: u64, v: V) {
        match self.map.get_mut(&k) {
            Some(e) => e.1 = v,
            None => {
                self.map.insert(k, (self.next, v));
                self.next += 1;
            }
        }
    }

    fn get(&self, k: u64) -> Option<&V> {
        self.map.get(&k).map(|e| &e.1)
    }

    fn remove(&mut self, k: u64) {
        self.map.remove(&k);
    }

    /// Entries in insertion order.
    fn ordered(&self) -> Vec<(u64, &V)> {
        let mut v: Vec<(u64, u64, &V)> =
            self.map.iter().map(|(&k, (seq, v))| (*seq, k, v)).collect();
        v.sort_unstable_by_key(|e| e.0);
        v.into_iter().map(|(_, k, v)| (k, v)).collect()
    }
}

static NEXT_CHANGE_EPOCH: AtomicU64 = AtomicU64::new(1);

/// A process-wide unique epoch for a change log.
#[pyfunction]
pub fn new_change_epoch() -> u64 {
    NEXT_CHANGE_EPOCH.fetch_add(1, Ordering::Relaxed)
}

/// `(epoch, position)` in a change log.
pub type ChangeCursor = (u64, usize);
/// Net `(added, removed, new_cursor)` since a cursor.
pub type NetChanges = (Vec<u64>, Vec<u64>, ChangeCursor);

/// Opt-in log of address-set membership changes. Logging starts with the first cursor. Every log gets a fresh
/// epoch, including clones, so a cursor never reads the log of a copied, cleared or replaced address set.
pub struct ChangeLog {
    epoch: u64,
    enabled: bool,
    entries: Vec<(u64, bool)>,
}

impl Default for ChangeLog {
    fn default() -> Self {
        ChangeLog {
            epoch: new_change_epoch(),
            enabled: false,
            entries: Vec::new(),
        }
    }
}

impl Clone for ChangeLog {
    /// A fresh log: cursors of the original are not valid on the clone.
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl ChangeLog {
    /// Records a successful insertion (`added`) or removal.
    #[inline]
    pub fn record(&mut self, addr: u64, added: bool) {
        if self.enabled {
            self.entries.push((addr, added));
        }
    }

    pub fn cursor(&mut self) -> ChangeCursor {
        self.enabled = true;
        (self.epoch, self.entries.len())
    }

    /// Net membership changes since `cursor`, in ascending address order; None if the cursor is from another log.
    pub fn since(&self, cursor: ChangeCursor) -> Option<NetChanges> {
        let (epoch, pos) = cursor;
        if epoch != self.epoch || !self.enabled || pos > self.entries.len() {
            return None;
        }
        // addr -> (first op was an insertion, last op was an insertion); ops on one address alternate
        let mut net: FxHashMap<u64, (bool, bool)> = FxHashMap::default();
        for &(addr, added) in &self.entries[pos..] {
            net.entry(addr)
                .and_modify(|e| e.1 = added)
                .or_insert((added, added));
        }
        let mut added = Vec::new();
        let mut removed = Vec::new();
        for (addr, (first, last)) in net {
            match (first, last) {
                (true, true) => added.push(addr),
                (false, false) => removed.push(addr),
                _ => {}
            }
        }
        added.sort_unstable();
        removed.sort_unstable();
        Some((added, removed, (self.epoch, self.entries.len())))
    }
}

/// The ordered address set of a function map and the address-keyed caches of its FunctionManager.
///
/// The caches follow the Python containers they replace: dict-like caches keep insertion order, and set results
/// are built in insertion order so that the returned Python sets iterate as before.
#[pyclass(module = "angr.rustylib.function_core")]
#[derive(Clone, Default)]
pub struct FunctionIndex {
    addrs: BTreeSet<u64>,
    nonreturning: FxHashSet<u64>,
    unknown_returning: FxHashSet<u64>,
    block_counts: SeqMap<usize>,
    names: FxHashMap<u64, String>,
    name_to_addrs: FxHashMap<String, AddrSet>,
    old_name_to_addrs: FxHashMap<String, AddrSet>,
    from_signature: SeqMap<Option<String>>,
    /// The FLAG_* bits of each function.
    flags: FxHashMap<u64, u8>,
    /// (size, cyclomatic complexity) of each function that is not in memory.
    size_info: FxHashMap<u64, (u64, i64)>,
    key_funcs: IndexMap<String, IndexSet<u64>>,
    /// min_addr -> (max_addr, binary basename) of objects whose binary name was looked up.
    binnames: BTreeMap<u64, (u64, Option<String>)>,
    /// min_addr -> max_addr of objects whose PLT stubs were collected, and the stubs.
    plt_ranges: BTreeMap<u64, u64>,
    plt_addrs: FxHashSet<u64>,
    changes: ChangeLog,
}

impl Drop for FunctionIndex {
    fn drop(&mut self) {
        if self.names.len() >= BACKGROUND_DROP_MIN_LEN {
            drop_in_background((
                std::mem::take(&mut self.names),
                std::mem::take(&mut self.name_to_addrs),
                std::mem::take(&mut self.old_name_to_addrs),
                std::mem::take(&mut self.addrs),
                std::mem::take(&mut self.nonreturning),
                std::mem::take(&mut self.unknown_returning),
            ));
        }
    }
}

fn set_of<'py>(
    py: Python<'py>,
    items: impl IntoIterator<Item = u64>,
) -> PyResult<Bound<'py, PySet>> {
    let s = PySet::empty(py)?;
    for a in items {
        s.add(a)?;
    }
    Ok(s)
}

#[pymethods]
impl FunctionIndex {
    #[new]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn copy(&self) -> Self {
        self.clone()
    }

    // --- ordered addresses ----------------------------------------------------------------------

    /// Returns True if the address is new.
    pub fn add(&mut self, addr: u64) -> bool {
        let new = self.addrs.insert(addr);
        if new {
            self.changes.record(addr, true);
        }
        new
    }

    /// Returns True if the address was present.
    pub fn discard(&mut self, addr: u64) -> bool {
        let present = self.addrs.remove(&addr);
        if present {
            self.changes.record(addr, false);
        }
        present
    }

    /// Also starts a new change log: cursors taken before are invalid.
    pub fn clear_addrs(&mut self) {
        self.addrs.clear();
        self.changes = ChangeLog::default();
    }

    /// Starts logging address changes (if not yet) and returns the current `(epoch, position)`.
    pub fn changes_cursor(&mut self) -> ChangeCursor {
        self.changes.cursor()
    }

    /// `(added, removed, new_cursor)`: the net address changes since `cursor`, in ascending order. None if the
    /// cursor belongs to another epoch (the index was copied or cleared since); the caller then reloads in full.
    pub fn changes_since(&self, cursor: ChangeCursor) -> Option<NetChanges> {
        self.changes.since(cursor)
    }

    pub fn __contains__(&self, addr: &Bound<'_, PyAny>) -> bool {
        match addr.extract::<u64>() {
            Ok(a) => self.addrs.contains(&a),
            Err(_) => false,
        }
    }

    pub fn __len__(&self) -> usize {
        self.addrs.len()
    }

    pub fn addrs(&self) -> Vec<u64> {
        self.addrs.iter().copied().collect()
    }

    /// The smallest address greater than `addr` (or the smallest address if `addr` is None). Iterating with it
    /// sees insertions after the current position and skips removed addresses.
    #[pyo3(signature = (addr=None))]
    pub fn next_addr(&self, addr: Option<u64>) -> Option<u64> {
        match addr {
            None => self.addrs.first().copied(),
            Some(a) => self
                .addrs
                .range((RangeBound::Excluded(a), RangeBound::Unbounded))
                .next()
                .copied(),
        }
    }

    pub fn floor(&self, addr: u64) -> Option<u64> {
        self.addrs.range(..=addr).next_back().copied()
    }

    pub fn ceiling(&self, addr: u64) -> Option<u64> {
        self.addrs.range(addr..).next().copied()
    }

    /// `SortedList.irange`
    #[pyo3(signature = (minimum=None, maximum=None, inclusive=(true, true), reverse=false))]
    pub fn irange(
        &self,
        minimum: Option<u64>,
        maximum: Option<u64>,
        inclusive: (bool, bool),
        reverse: bool,
    ) -> Vec<u64> {
        if let (Some(a), Some(b)) = (minimum, maximum)
            && (a > b || (a == b && !(inclusive.0 && inclusive.1)))
        {
            return Vec::new();
        }
        let lo = match (minimum, inclusive.0) {
            (None, _) => RangeBound::Unbounded,
            (Some(m), true) => RangeBound::Included(m),
            (Some(m), false) => RangeBound::Excluded(m),
        };
        let hi = match (maximum, inclusive.1) {
            (None, _) => RangeBound::Unbounded,
            (Some(m), true) => RangeBound::Included(m),
            (Some(m), false) => RangeBound::Excluded(m),
        };
        let it = self.addrs.range((lo, hi)).copied();
        if reverse {
            it.rev().collect()
        } else {
            it.collect()
        }
    }

    // --- returning status -----------------------------------------------------------------------

    pub fn set_returning(&mut self, addr: u64, v: Option<bool>) {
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

    pub fn is_nonreturning(&self, addr: u64) -> bool {
        self.nonreturning.contains(&addr)
    }

    pub fn is_returning_unknown(&self, addr: u64) -> bool {
        self.unknown_returning.contains(&addr)
    }

    pub fn nonreturning_addrs(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.nonreturning.iter().copied().collect();
        v.sort_unstable();
        v
    }

    pub fn unknown_returning_addrs(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.unknown_returning.iter().copied().collect();
        v.sort_unstable();
        v
    }

    // --- block counts ---------------------------------------------------------------------------

    pub fn set_block_count(&mut self, addr: u64, count: usize) {
        self.block_counts.insert(addr, count);
    }

    pub fn block_count(&self, addr: u64) -> Option<usize> {
        self.block_counts.get(addr).copied()
    }

    /// The block counts as a dict, in insertion order.
    pub fn block_counts<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (a, c) in self.block_counts.ordered() {
            d.set_item(a, *c)?;
        }
        Ok(d)
    }

    pub fn addrs_with_block_count<'py>(
        &self,
        py: Python<'py>,
        count: usize,
    ) -> PyResult<Bound<'py, PySet>> {
        set_of(
            py,
            self.block_counts
                .ordered()
                .into_iter()
                .filter(|&(_, &c)| c == count)
                .map(|(a, _)| a),
        )
    }

    // --- names ----------------------------------------------------------------------------------

    /// `FunctionManager.function_name_changed`
    #[pyo3(signature = (addr, old_name, new_name))]
    pub fn name_changed(&mut self, addr: u64, old_name: Option<&str>, new_name: &str) {
        if let Some(old) = old_name {
            if let Some(addrs) = self.name_to_addrs.get_mut(old) {
                addrs.shift_remove(&addr);
                if addrs.is_empty() {
                    self.name_to_addrs.remove(old);
                }
            }
            self.old_name_to_addrs
                .entry(old.to_owned())
                .or_default()
                .insert(addr);
        }
        self.name_to_addrs
            .entry(new_name.to_owned())
            .or_default()
            .insert(addr);
        self.names.insert(addr, new_name.to_owned());
    }

    /// Adds an address under a name without touching the address-to-name cache (bulk loading).
    pub fn add_name_addr(&mut self, name: &str, addr: u64) {
        self.name_to_addrs
            .entry(name.to_owned())
            .or_default()
            .insert(addr);
    }

    /// Adds an address under a previous name.
    pub fn add_old_name_addr(&mut self, name: &str, addr: u64) {
        self.old_name_to_addrs
            .entry(name.to_owned())
            .or_default()
            .insert(addr);
    }

    pub fn name(&self, addr: u64) -> Option<&str> {
        self.names.get(&addr).map(String::as_str)
    }

    /// Addresses of the functions named `name` (and, optionally, previously named `name`), in ascending order.
    #[pyo3(signature = (name, check_previous_names=false))]
    pub fn addrs_by_name(&self, name: &str, check_previous_names: bool) -> Vec<u64> {
        let mut out: Vec<u64> = self
            .name_to_addrs
            .get(name)
            .into_iter()
            .flat_map(AddrSet::iter)
            .collect();
        if check_previous_names {
            out.extend(
                self.old_name_to_addrs
                    .get(name)
                    .into_iter()
                    .flat_map(AddrSet::iter),
            );
            out.sort_unstable();
            out.dedup();
        } else {
            out.sort_unstable();
        }
        out
    }

    /// The same addresses as a set: the current-name set or, with previous names, the previous-name set updated
    /// with the current-name set, each in insertion order.
    #[pyo3(signature = (name, check_previous_names=false))]
    pub fn addrs_by_name_set<'py>(
        &self,
        py: Python<'py>,
        name: &str,
        check_previous_names: bool,
    ) -> PyResult<Bound<'py, PySet>> {
        let cur = self
            .name_to_addrs
            .get(name)
            .into_iter()
            .flat_map(AddrSet::iter);
        if check_previous_names {
            set_of(
                py,
                self.old_name_to_addrs
                    .get(name)
                    .into_iter()
                    .flat_map(AddrSet::iter)
                    .chain(cur),
            )
        } else {
            set_of(py, cur)
        }
    }

    // --- signature sources ----------------------------------------------------------------------

    #[pyo3(signature = (addr, from_signature))]
    pub fn set_from_signature(&mut self, addr: u64, from_signature: Option<String>) {
        self.from_signature.insert(addr, from_signature);
    }

    pub fn from_signature(&self, addr: u64) -> Option<&str> {
        self.from_signature.get(addr).and_then(|s| s.as_deref())
    }

    pub fn addrs_from_signature<'py>(
        &self,
        py: Python<'py>,
        from_signature: &str,
    ) -> PyResult<Bound<'py, PySet>> {
        set_of(
            py,
            self.from_signature
                .ordered()
                .into_iter()
                .filter(|(_, s)| s.as_deref() == Some(from_signature))
                .map(|(a, _)| a),
        )
    }

    // --- key functions --------------------------------------------------------------------------

    pub fn add_key_func(&mut self, func_type: &str, addr: u64) {
        self.key_funcs
            .entry(func_type.to_owned())
            .or_default()
            .insert(addr);
    }

    pub fn key_func_addrs<'py>(
        &self,
        py: Python<'py>,
        func_type: &str,
    ) -> PyResult<Bound<'py, PySet>> {
        set_of(
            py,
            self.key_funcs.get(func_type).into_iter().flatten().copied(),
        )
    }

    pub fn key_funcs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        for (t, addrs) in &self.key_funcs {
            d.set_item(t, set_of(py, addrs.iter().copied())?)?;
        }
        Ok(d)
    }

    /// Indexes every `is_<type>` entry of an info dict whose value is True.
    pub fn index_info(&mut self, addr: u64, info: &Bound<'_, PyDict>) -> PyResult<()> {
        for (k, v) in info.iter() {
            let Ok(key) = k.extract::<&str>() else {
                continue;
            };
            if let Some(t) = key.strip_prefix("is_")
                && v.is_exact_instance_of::<PyBool>()
                && v.is_truthy()?
            {
                self.add_key_func(t, addr);
            }
        }
        Ok(())
    }

    // --- flags ----------------------------------------------------------------------------------

    /// The FLAG_* bits of a function, or None if the function's flags were never recorded.
    pub fn flags(&self, addr: u64) -> Option<u8> {
        self.flags.get(&addr).copied()
    }

    pub fn set_flags(&mut self, addr: u64, flags: u8) {
        self.flags.insert(addr, flags);
    }

    /// Sets or clears one flag of a function whose flags are recorded.
    pub fn set_flag(&mut self, addr: u64, flag: u8, v: bool) {
        if let Some(f) = self.flags.get_mut(&addr) {
            if v {
                *f |= flag;
            } else {
                *f &= !flag;
            }
        }
    }

    // --- sizes ----------------------------------------------------------------------------------

    /// The recorded (size, cyclomatic complexity) of a function, or None.
    pub fn size_info(&self, addr: u64) -> Option<(u64, i64)> {
        self.size_info.get(&addr).copied()
    }

    pub fn set_size_info(&mut self, addr: u64, size: u64, complexity: i64) {
        self.size_info.insert(addr, (size, complexity));
    }

    pub fn discard_size_info(&mut self, addr: u64) {
        self.size_info.remove(&addr);
    }

    // --- function addition and removal ----------------------------------------------------------

    /// `FunctionManager._function_added` for the cached parts: returning status, block count, signature source
    /// name and flags. Key functions are indexed separately (index_info).
    #[pyo3(signature = (addr, returning, block_count, from_signature, name, flags))]
    pub fn function_added(
        &mut self,
        addr: u64,
        returning: Option<bool>,
        block_count: usize,
        from_signature: Option<String>,
        name: &str,
        flags: u8,
    ) {
        self.flags.insert(addr, flags);
        self.set_returning(addr, returning);
        self.block_counts.insert(addr, block_count);
        self.from_signature.insert(addr, from_signature);
        self.name_changed(addr, None, name);
    }

    /// The cache part of `FunctionManager.__delitem__`.
    pub fn function_removed(&mut self, addr: u64, previous_names: Vec<String>) {
        self.nonreturning.remove(&addr);
        self.unknown_returning.remove(&addr);
        self.block_counts.remove(addr);
        if let Some(name) = self.names.remove(&addr)
            && let Some(addrs) = self.name_to_addrs.get_mut(&name)
        {
            addrs.shift_remove(&addr);
            if addrs.is_empty() {
                self.name_to_addrs.remove(&name);
            }
        }
        self.from_signature.remove(addr);
        self.flags.remove(&addr);
        self.size_info.remove(&addr);
        for old in previous_names {
            if let Some(s) = self.old_name_to_addrs.get_mut(&old) {
                s.shift_remove(&addr);
            }
        }
        for addrs in self.key_funcs.values_mut() {
            addrs.shift_remove(&addr);
        }
    }

    /// Drops every cache, keeping the addresses.
    pub fn clear_caches(&mut self) {
        let addrs = std::mem::take(&mut self.addrs);
        let changes = std::mem::take(&mut self.changes);
        *self = Self::default();
        self.addrs = addrs;
        self.changes = changes;
    }

    // --- binary names and PLT stubs -------------------------------------------------------------

    /// `(True, name)` if `addr` is in a cached object range, else `(False, None)`.
    pub fn binary_name_cached(&self, addr: u64) -> (bool, Option<&str>) {
        match self.binnames.range(..=addr).next_back() {
            Some((_, (max_addr, name))) if addr < *max_addr => (true, name.as_deref()),
            _ => (false, None),
        }
    }

    #[pyo3(signature = (min_addr, max_addr, name))]
    pub fn cache_binary_name(&mut self, min_addr: u64, max_addr: u64, name: Option<String>) {
        self.binnames.insert(min_addr, (max_addr, name));
    }

    /// None if no cached object range contains `addr`; otherwise whether `addr` is a known PLT stub.
    pub fn plt_cached(&self, addr: u64) -> Option<bool> {
        match self.plt_ranges.range(..=addr).next_back() {
            Some((_, &max_addr)) if addr < max_addr => Some(self.plt_addrs.contains(&addr)),
            _ => None,
        }
    }

    pub fn is_plt_addr(&self, addr: u64) -> bool {
        self.plt_addrs.contains(&addr)
    }

    /// Caches an object range and, for objects with PLT information, its stubs.
    #[pyo3(signature = (min_addr, max_addr, plt_addrs=None))]
    pub fn cache_plt_range(&mut self, min_addr: u64, max_addr: u64, plt_addrs: Option<Vec<u64>>) {
        self.plt_ranges.entry(min_addr).or_insert(max_addr);
        if let Some(stubs) = plt_addrs {
            self.plt_addrs.extend(stubs);
        }
    }

    fn __repr__(&self) -> String {
        format!("<FunctionIndex: {} functions>", self.addrs.len())
    }
}

pub fn function_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<FunctionCore>()?;
    m.add_class::<FunctionIndex>()?;
    m.add_function(wrap_pyfunction!(new_change_epoch, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_floor_ceiling_and_cursor() {
        let mut idx = FunctionIndex::new();
        for a in [0x30, 0x10, 0x20] {
            idx.add(a);
        }
        assert_eq!(idx.floor(0x1f), Some(0x10));
        assert_eq!(idx.floor(0x0f), None);
        assert_eq!(idx.ceiling(0x11), Some(0x20));
        assert_eq!(idx.ceiling(0x31), None);
        assert_eq!(idx.next_addr(None), Some(0x10));
        assert_eq!(idx.next_addr(Some(0x10)), Some(0x20));
        idx.discard(0x20);
        assert_eq!(idx.next_addr(Some(0x10)), Some(0x30));
        assert_eq!(
            idx.irange(Some(0x10), Some(0x30), (false, true), true),
            vec![0x30]
        );
    }

    #[test]
    fn change_log_net_changes_and_epochs() {
        let mut idx = FunctionIndex::new();
        idx.add(0x10);
        let c = idx.changes_cursor();
        idx.add(0x20);
        idx.add(0x30);
        idx.discard(0x30);
        idx.discard(0x10);
        idx.add(0x10);
        idx.discard(0x40);
        let (added, removed, c2) = idx.changes_since(c).unwrap();
        assert_eq!((added, removed), (vec![0x20], vec![]));
        idx.discard(0x20);
        assert_eq!(idx.changes_since(c2).unwrap().1, vec![0x20]);
        assert!(idx.copy().changes_since(c2).is_none());
        idx.clear_caches();
        assert!(idx.changes_since(c2).is_some());
        idx.clear_addrs();
        assert!(idx.changes_since(c2).is_none());
    }

    #[test]
    fn name_changes_track_previous_names() {
        let mut idx = FunctionIndex::new();
        idx.name_changed(0x10, None, "a");
        idx.name_changed(0x10, Some("a"), "b");
        assert_eq!(idx.addrs_by_name("a", false), Vec::<u64>::new());
        assert_eq!(idx.addrs_by_name("a", true), vec![0x10]);
        assert_eq!(idx.name(0x10), Some("b"));
        idx.function_removed(0x10, vec!["a".into()]);
        assert!(idx.addrs_by_name("b", false).is_empty());
        assert_eq!(idx.addrs_by_name("a", true), Vec::<u64>::new());
    }
}
