//! Borrows of objects that more than one thread can reach.
//!
//! `Bound::borrow()` panics when the object is borrowed in a conflicting way, and Python sees a PanicException,
//! which `except Exception` does not catch. The methods here raise a RuntimeError instead.

use pyo3::PyClass;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::pyclass::boolean_struct::False;

fn in_use<T: PyClass>() -> PyErr {
    PyRuntimeError::new_err(format!(
        "{} is in use by another thread (already borrowed)",
        <T as PyClass>::NAME
    ))
}

pub trait SharedBorrow<'py, T: PyClass<Frozen = False>> {
    fn shared(&self) -> PyResult<PyRef<'py, T>>;
    fn shared_mut(&self) -> PyResult<PyRefMut<'py, T>>;
}

impl<'py, T: PyClass<Frozen = False>> SharedBorrow<'py, T> for Bound<'py, T> {
    fn shared(&self) -> PyResult<PyRef<'py, T>> {
        self.try_borrow().map_err(|_| in_use::<T>())
    }

    fn shared_mut(&self) -> PyResult<PyRefMut<'py, T>> {
        self.try_borrow_mut().map_err(|_| in_use::<T>())
    }
}
