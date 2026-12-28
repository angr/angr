//! Rust copies of the Python containers that the block scan reads for every job.
//!
//! Each copy is filled from its Python object. The block scan checks every copy at each `BlockScanner.run` entry and
//! after each call into Python code from inside a run, because Python code may have changed the object.
//! A change of a set or a dict is a new object or a new length. A change of the hooks is a new
//! `Project._hook_version`.
//! Remember to replace the object or to change `Project._hook_version` if you add Python code that changes one of
//! these containers without changing its length.
//!
//! We do not copy a container with a key that is not a u64. Lookups then go to the Python object.

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyString};
use pyo3::{PyTraverseError, PyVisit, intern};
use rustc_hash::{FxHashMap, FxHashSet};

/// A Python container of addresses.
#[derive(Default)]
pub struct IntSetMirror {
    obj: Option<Py<PyAny>>,
    len: usize,
    set: FxHashSet<u64>,
    exotic: bool,
}

impl IntSetMirror {
    pub fn sync(&mut self, obj: &Bound<'_, PyAny>) -> PyResult<()> {
        let len = obj.len()?;
        if len == self.len && self.obj.as_ref().is_some_and(|o| o.bind(obj.py()).is(obj)) {
            return Ok(());
        }
        self.set.clear();
        self.exotic = false;
        for item in obj.try_iter()? {
            match item?.extract::<u64>() {
                Ok(v) => {
                    self.set.insert(v);
                }
                Err(_) => {
                    self.exotic = true;
                    self.set.clear();
                    break;
                }
            }
        }
        self.len = len;
        self.obj = Some(obj.clone().unbind());
        Ok(())
    }

    pub fn contains(&self, py: Python<'_>, addr: u64) -> PyResult<bool> {
        match &self.obj {
            Some(obj) if self.exotic => obj.bind(py).contains(addr),
            _ => Ok(self.set.contains(&addr)),
        }
    }

    /// `obj.add(addr)` on the Python set and on the copy.
    pub fn add(&mut self, obj: &Bound<'_, PyAny>, addr: u64) -> PyResult<()> {
        obj.call_method1(intern!(obj.py(), "add"), (addr,))?;
        if !self.exotic {
            self.set.insert(addr);
        }
        self.len = obj.len()?;
        Ok(())
    }

    pub fn traverse(&self, visit: &PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Some(o) = &self.obj {
            visit.call(o)?;
        }
        Ok(())
    }
}

/// What the scan reads from a hook.
#[derive(Clone, Copy)]
struct HookFacts {
    length: u32,
    dynamic_ret: bool,
}

/// `hooker.kwargs.get("length", 0)` as the size of a hook node.
fn hook_length(hooker: &Bound<'_, PyAny>) -> PyResult<u32> {
    let py = hooker.py();
    let length = hooker
        .getattr(intern!(py, "kwargs"))?
        .call_method1(intern!(py, "get"), (intern!(py, "length"), 0))?;
    if length.is_truthy()? {
        length.extract()
    } else {
        Ok(0)
    }
}

fn hook_dynamic_ret(hooker: &Bound<'_, PyAny>) -> PyResult<bool> {
    hooker
        .getattr(intern!(hooker.py(), "DYNAMIC_RET"))?
        .is_truthy()
}

/// `project._sim_procedures`: the hooked addresses with the length and `DYNAMIC_RET` of each hook.
#[derive(Default)]
pub struct HookMirror {
    dict: Option<Py<PyDict>>,
    version: u64,
    len: usize,
    table: FxHashMap<u64, HookFacts>,
    exotic: bool,
}

impl HookMirror {
    /// `version` is `Project._hook_version`.
    pub fn sync(&mut self, dict: &Bound<'_, PyDict>, version: u64) -> PyResult<()> {
        let len = dict.len();
        if version == self.version
            && len == self.len
            && self
                .dict
                .as_ref()
                .is_some_and(|d| d.bind(dict.py()).is(dict))
        {
            return Ok(());
        }
        self.table.clear();
        self.exotic = false;
        for (addr, hooker) in dict.iter() {
            // a hook whose facts cannot be read raises where the scan uses it
            let facts = addr.extract::<u64>().and_then(|addr| {
                Ok((
                    addr,
                    HookFacts {
                        length: hook_length(&hooker)?,
                        dynamic_ret: hook_dynamic_ret(&hooker)?,
                    },
                ))
            });
            match facts {
                Ok((addr, facts)) => {
                    self.table.insert(addr, facts);
                }
                Err(_) => {
                    self.exotic = true;
                    self.table.clear();
                    break;
                }
            }
        }
        self.version = version;
        self.len = len;
        self.dict = Some(dict.clone().unbind());
        Ok(())
    }

    fn hooker<'py>(&self, py: Python<'py>, addr: u64) -> PyResult<Option<Bound<'py, PyAny>>> {
        match &self.dict {
            Some(d) => d.bind(py).get_item(addr),
            None => Ok(None),
        }
    }

    pub fn contains(&self, py: Python<'_>, addr: u64) -> PyResult<bool> {
        if self.exotic {
            return Ok(self.hooker(py, addr)?.is_some());
        }
        Ok(self.table.contains_key(&addr))
    }

    /// The node size of the hook at `addr`, or None if the address is not hooked.
    pub fn length(&self, py: Python<'_>, addr: u64) -> PyResult<Option<u32>> {
        if self.exotic {
            return self.hooker(py, addr)?.map(|h| hook_length(&h)).transpose();
        }
        Ok(self.table.get(&addr).map(|f| f.length))
    }

    /// `DYNAMIC_RET` of the hook at `addr`, or None if the address is not hooked.
    pub fn dynamic_ret(&self, py: Python<'_>, addr: u64) -> PyResult<Option<bool>> {
        if self.exotic {
            return self
                .hooker(py, addr)?
                .map(|h| hook_dynamic_ret(&h))
                .transpose();
        }
        Ok(self.table.get(&addr).map(|f| f.dynamic_ret))
    }

    pub fn traverse(&self, visit: &PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Some(d) = &self.dict {
            visit.call(d)?;
        }
        Ok(())
    }
}

/// The kind of a known thunk (`_known_thunks[addr][0]`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ThunkKind {
    Ret,
    Jmp,
    Other,
}

fn thunk_kind(thunk: &Bound<'_, PyAny>) -> PyResult<ThunkKind> {
    let kind = thunk.get_item(0)?;
    Ok(match kind.cast::<PyString>()?.to_str()? {
        "ret" => ThunkKind::Ret,
        "jmp" => ThunkKind::Jmp,
        _ => ThunkKind::Other,
    })
}

/// `CFGFast._known_thunks`
#[derive(Default)]
pub struct ThunkMirror {
    dict: Option<Py<PyDict>>,
    len: usize,
    table: FxHashMap<u64, ThunkKind>,
    exotic: bool,
}

impl ThunkMirror {
    pub fn sync(&mut self, dict: &Bound<'_, PyDict>) -> PyResult<()> {
        let len = dict.len();
        if len == self.len
            && self
                .dict
                .as_ref()
                .is_some_and(|d| d.bind(dict.py()).is(dict))
        {
            return Ok(());
        }
        self.table.clear();
        self.exotic = false;
        for (addr, thunk) in dict.iter() {
            match addr
                .extract::<u64>()
                .and_then(|addr| Ok((addr, thunk_kind(&thunk)?)))
            {
                Ok((addr, kind)) => {
                    self.table.insert(addr, kind);
                }
                Err(_) => {
                    self.exotic = true;
                    self.table.clear();
                    break;
                }
            }
        }
        self.len = len;
        self.dict = Some(dict.clone().unbind());
        Ok(())
    }

    pub fn kind(&self, py: Python<'_>, addr: u64) -> PyResult<Option<ThunkKind>> {
        if self.exotic
            && let Some(d) = &self.dict
        {
            return d
                .bind(py)
                .get_item(addr)?
                .map(|t| thunk_kind(&t))
                .transpose();
        }
        Ok(self.table.get(&addr).copied())
    }

    pub fn traverse(&self, visit: &PyVisit<'_>) -> Result<(), PyTraverseError> {
        if let Some(d) = &self.dict {
            visit.call(d)?;
        }
        Ok(())
    }
}
