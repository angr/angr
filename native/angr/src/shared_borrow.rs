//! Borrows of objects that more than one thread can reach.
//!
//! Use `shared()` and `shared_mut()` instead of `Bound::borrow()` and `Bound::borrow_mut()` on these objects.
//! `Bound::borrow()` panics when another borrow conflicts with it, and Python gets a PanicException, which
//! `except Exception` does not catch. `shared()` and `shared_mut()` raise a RuntimeError.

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
