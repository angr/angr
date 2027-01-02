//! Lets other threads take the GIL during a long native loop.
//!
//! A thread that waits for the GIL asks the thread that holds the GIL to release it, but only the Python interpreter
//! loop answers this request. A long native loop uses `GilYield` to answer it.

use std::time::{Duration, Instant};

use pyo3::intern;
use pyo3::prelude::*;

/// The shortest time between two releases.
const MIN_INTERVAL: Duration = Duration::from_micros(500);

pub(crate) struct GilYield {
    interval: Duration,
    last: Instant,
}

impl GilYield {
    /// A waiting thread asks for the GIL after one switch interval, and each release restarts this interval. The time
    /// between two releases must be longer than the switch interval, or the waiting thread never asks.
    pub(crate) fn new(py: Python<'_>) -> PyResult<Self> {
        let switch_interval: f64 = py
            .import(intern!(py, "sys"))?
            .call_method0(intern!(py, "getswitchinterval"))?
            .extract()?;
        Ok(GilYield {
            interval: Duration::from_secs_f64(switch_interval * 1.25).max(MIN_INTERVAL),
            last: Instant::now(),
        })
    }

    pub(crate) fn due(&self) -> bool {
        self.last.elapsed() >= self.interval
    }

    /// Releases the GIL and takes it again. Another thread runs in between if it asked for the GIL.
    /// The caller must not hold a borrow or a lock that another Python thread may need.
    pub(crate) fn release(&mut self, py: Python<'_>) {
        py.detach(|| ());
        self.last = Instant::now();
    }

    /// Releases the GIL if the last release was long enough ago.
    pub(crate) fn poll(&mut self, py: Python<'_>) {
        if self.due() {
            self.release(py);
        }
    }
}
