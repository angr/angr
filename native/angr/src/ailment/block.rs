//! Block class.

use std::hash::{Hash, Hasher};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList, PyType};

use crate::ailment::ail_stmt::{AilStatement, Statement, StmtInner};
use crate::ailment::ssa::BlockDefUse;
use crate::ailment::stmt_list::StatementList;
use crate::ailment::{CachedHash, hash_of};

#[pyclass(
    name = "Block",
    module = "angr.rustylib.ailment",
    subclass,
    from_py_object
)]
#[derive(Debug)]
pub struct Block {
    #[pyo3(get)]
    pub addr: i64,
    #[pyo3(get, set)]
    pub original_size: Option<i64>,
    /// Always a [`StatementList`].
    #[pyo3(get)]
    pub statements: Py<PyList>,
    #[pyo3(get)]
    pub idx: i64,
    pub cached_hash: CachedHash,
    /// Memoized def/use lists, valid while the statements list keeps its version (see ``ssa.rs``).
    pub defuse: Mutex<Option<Arc<BlockDefUse>>>,
}

/// ``hash((Block, self.addr, self.idx))`` -- the "Block" marker keeps
/// block hashes from clustering with expression / statement hashes in
/// mixed-key dicts. Statements are deliberately excluded, matching the
/// legacy Python ``Block.__hash__``.
impl Hash for Block {
    fn hash<H: Hasher>(&self, h: &mut H) {
        "Block".hash(h);
        self.addr.hash(h);
        self.idx.hash(h);
    }
}

impl Clone for Block {
    fn clone(&self) -> Self {
        Python::attach(|py| Self {
            addr: self.addr,
            original_size: self.original_size,
            statements: self.statements.clone_ref(py),
            idx: self.idx,
            cached_hash: self.cached_hash.clone(),
            defuse: Mutex::new(self.defuse.lock().expect("defuse lock").clone()),
        })
    }
}

#[pymethods]
impl Block {
    #[new]
    #[pyo3(signature = (addr, original_size=None, statements=None, idx=0))]
    fn new(
        py: Python<'_>,
        addr: i64,
        original_size: Option<i64>,
        statements: Option<Bound<'_, PyAny>>,
        idx: i64,
    ) -> PyResult<Self> {
        let stmts_list = match statements {
            Some(s) if !s.is_none() => StatementList::of(&s)?,
            _ => StatementList::of(PyList::empty(py).as_any())?,
        };
        Ok(Self {
            addr,
            original_size,
            statements: stmts_list.unbind(),
            idx,
            cached_hash: CachedHash::new(),
            defuse: Mutex::new(None),
        })
    }

    #[setter]
    fn set_statements(&mut self, value: &Bound<'_, PyAny>) -> PyResult<()> {
        let py = value.py();
        self.statements = StatementList::replacing(value, self.statements.bind(py))?.unbind();
        Ok(())
    }
    #[setter]
    fn set_addr(&mut self, value: i64) {
        self.addr = value;
        self.cached_hash.clear();
        *self.defuse.lock().expect("defuse lock") = None;
    }
    #[setter]
    fn set_idx(&mut self, value: i64) {
        self.idx = value;
        self.cached_hash.clear();
        *self.defuse.lock().expect("defuse lock") = None;
    }

    #[pyo3(signature = (statements=None))]
    fn copy(&self, py: Python<'_>, statements: Option<Bound<'_, PyAny>>) -> PyResult<Self> {
        let stmts_list = match statements {
            Some(s) if !s.is_none() => StatementList::replacing(&s, self.statements.bind(py))?,
            // Shallow copy of self.statements; same items, so same version
            _ => StatementList::copy_of(self.statements.bind(py))?,
        };
        Ok(Self {
            addr: self.addr,
            original_size: self.original_size,
            statements: stmts_list.unbind(),
            idx: self.idx,
            cached_hash: CachedHash::new(),
            defuse: Mutex::new(self.defuse.lock().expect("defuse lock").clone()),
        })
    }

    fn deep_copy(&self, py: Python<'_>, manager: &Bound<'_, PyAny>) -> PyResult<Self> {
        let new_list = PyList::empty(py);
        for stmt in self.statements.bind(py).iter() {
            if stmt.is_none() {
                new_list.append(&stmt)?;
            } else {
                let st = stmt.cast::<Statement>()?;
                new_list.append(st.borrow().stmt.deep_copy_ail_stmt(manager)?)?;
            }
        }
        Ok(Self {
            addr: self.addr,
            original_size: self.original_size,
            statements: StatementList::of(new_list.as_any())?.unbind(),
            idx: self.idx,
            cached_hash: CachedHash::new(),
            defuse: Mutex::new(None),
        })
    }

    /// The number of phi assignments. They sit together at the start of a block, after any leading labels, so
    /// the scan stops at the first statement that is neither.
    #[getter]
    fn phi_stmt_count(&self, py: Python<'_>) -> usize {
        let mut count = 0;
        for stmt in self.statements.bind(py).iter() {
            let Ok(stmt) = stmt.cast::<Statement>() else {
                break;
            };
            let stmt = &stmt.borrow().stmt;
            if stmt.is_phi_assignment() {
                count += 1;
            } else if count != 0 || !matches!(stmt.inner, StmtInner::Label { .. }) {
                break;
            }
        }
        count
    }

    /// The number of statements that are not phi assignments.
    #[getter]
    fn non_phi_stmt_count(&self, py: Python<'_>) -> usize {
        self.statements.bind(py).len() - self.phi_stmt_count(py)
    }

    #[getter]
    fn sort_key(&self) -> (i64, i64) {
        (self.addr, self.idx)
    }

    fn __lt__(&self, other: &Self) -> bool {
        self.sort_key() < other.sort_key()
    }

    fn __repr__(self_: PyRef<'_, Self>) -> PyResult<String> {
        let py = self_.py();
        let n = self_.statements.bind(py).len();
        Ok(match self_.idx {
            0 => format!("<AILBlock {:#x} of {} statements>", self_.addr, n),
            i => format!("<AILBlock {:#x}.{} of {} statements>", self_.addr, i, n),
        })
    }

    #[pyo3(signature = (indent=0))]
    fn dbg_repr(self_: PyRef<'_, Self>, indent: usize) -> PyResult<String> {
        let py = self_.py();
        let indent_str = " ".repeat(indent);
        let mut s = match self_.idx {
            0 => format!("{indent_str}## Block {:x}\n", self_.addr),
            i => format!("{indent_str}## Block {:x}.{}\n", self_.addr, i),
        };
        let stmts = self_.statements.bind(py);
        let mut parts = Vec::with_capacity(stmts.len());
        for (i, stmt) in stmts.iter().enumerate() {
            // Native `ins_addr` read off the statement's tags (now a plain
            // field), avoiding a `getattr("tags")` + `tags.get(...)` round-trip.
            let ins_addr = stmt
                .cast::<Statement>()
                .ok()
                .and_then(|st| st.borrow().stmt.header.tags.ins_addr)
                .unwrap_or(0);
            parts.push(format!(
                "{indent_str}{i:02} | {ins_addr:#x} | {}",
                stmt.str()?
            ));
        }
        s.push_str(&parts.join("\n"));
        s.push('\n');
        Ok(s)
    }

    fn pp(self_: PyRef<'_, Self>) -> PyResult<()> {
        let s = Self::dbg_repr(self_, 0)?;
        println!("{s}");
        Ok(())
    }

    fn __str__(self_: PyRef<'_, Self>) -> String {
        match self_.idx {
            0 => format!("<AILBlock {:#x}>", self_.addr),
            i => format!("<AILBlock {:#x}.{}>", self_.addr, i),
        }
    }

    fn __eq__(slf: Bound<'_, Self>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        let py = slf.py();
        if slf.is(other) {
            return Ok(true);
        }
        if !py.get_type::<Block>().is(other.get_type()) {
            return Ok(false);
        }
        let s = slf.borrow();
        let o = other.cast::<Block>()?.borrow();
        if s.addr != o.addr || s.idx != o.idx {
            return Ok(false);
        }
        s.statements.bind(py).as_any().eq(o.statements.bind(py))
    }

    fn likes(slf: Bound<'_, Self>, other: &Bound<'_, Self>) -> PyResult<bool> {
        let py = slf.py();
        let s = slf.borrow();
        let o = other.borrow();
        let sa = s.statements.bind(py);
        let ob = o.statements.bind(py);
        if sa.len() != ob.len() {
            return Ok(false);
        }
        for (xa, xb) in sa.iter().zip(ob.iter()) {
            // `Block.statements` only holds AIL Statements; compare via the native `AilStatement::likes` directly.
            if !xa
                .cast::<Statement>()?
                .borrow()
                .stmt
                .likes(&xb.cast::<Statement>()?.borrow().stmt)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn clear_hash(&self) {
        self.cached_hash.clear();
    }

    fn __hash__(&self) -> i64 {
        if let Some(h) = self.cached_hash.get() {
            return h;
        }
        let h = hash_of(self);
        self.cached_hash.set(h);
        // suppress the unused-import lint for Ordering when atomic isn't used directly
        let _ = Ordering::Relaxed;
        h
    }

    fn __deepcopy__<'py>(slf: Bound<'py, Self>, memo: Bound<'py, PyAny>) -> PyResult<Py<PyAny>> {
        let py = slf.py();
        let helper = py
            .import("angr.ailment._deepcopy")?
            .getattr("deepcopy_via_deep_copy")?;
        Ok(helper.call1((slf, memo))?.unbind())
    }

    fn __copy__<'py>(slf: Bound<'py, Self>) -> PyResult<Py<PyAny>> {
        Ok(slf.call_method0("copy")?.unbind())
    }

    // --- Byte serialization --------------------------------------------

    /// Postcard-encode the full Block state -- ``(addr, original_size,
    /// idx, statements)``, with statements embedded as their
    /// [`AilStatement`] payloads. ``cached_hash`` is transient and is
    /// recomputed after ``from_bytes``. Every statement must be an AIL
    /// ``Statement``; anything else raises ``TypeError``.
    pub fn to_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let stmt_list = self.statements.bind(py);
        let mut stmts: Vec<AilStatement> = Vec::with_capacity(stmt_list.len());
        for item in stmt_list.iter() {
            let st = item.cast::<Statement>().map_err(|_| {
                PyTypeError::new_err(format!(
                    "Block.to_bytes: statements must all be AIL Statements, got {}",
                    item.get_type()
                ))
            })?;
            stmts.push(st.borrow().stmt.clone());
        }
        let payload = (self.addr, self.original_size, self.idx, stmts);
        let bytes = postcard::to_stdvec(&payload)
            .map_err(|e| PyTypeError::new_err(format!("serialize: {}", e)))?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// Inverse of ``to_bytes``.
    #[classmethod]
    pub fn from_bytes<'py>(
        _cls: &Bound<'_, pyo3::types::PyType>,
        py: Python<'py>,
        data: &[u8],
    ) -> PyResult<Py<Block>> {
        let (addr, original_size, idx, stmts): (i64, Option<i64>, i64, Vec<AilStatement>) =
            postcard::from_bytes(data)
                .map_err(|e| PyTypeError::new_err(format!("deserialize: {}", e)))?;
        let list = PyList::new(py, stmts)?;
        Py::new(
            py,
            Self {
                addr,
                original_size,
                statements: StatementList::of(list.as_any())?.unbind(),
                idx,
                cached_hash: CachedHash::new(),
                defuse: Mutex::new(None),
            },
        )
    }

    #[expect(clippy::type_complexity)]
    fn __reduce__<'py>(
        slf: Bound<'py, Self>,
    ) -> PyResult<(
        Bound<'py, PyType>,
        (i64, Option<i64>, Bound<'py, PyList>, i64),
    )> {
        let py = slf.py();
        let cls = slf.get_type();
        let s = slf.borrow();
        let stmts = s.statements.bind(py).clone();
        Ok((cls, (s.addr, s.original_size, stmts, s.idx)))
    }
}
