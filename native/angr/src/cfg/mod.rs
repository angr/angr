//! Native core of CFG recovery (CFGFast), exposed to Python as the `angr.rustylib.cfg` package.

pub mod block;
pub mod funcs;
pub mod graph;
pub mod jobs;
pub mod mirror;
pub mod normalize;
pub mod post;
pub mod returning;
pub mod scan;

use pyo3::prelude::*;

use crate::import_submodule;

const PACKAGE: &str = "angr.rustylib.cfg";

pub fn import(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    import_submodule(py, m, PACKAGE, "graph", graph::import)?;
    import_submodule(py, m, PACKAGE, "scan", scan::import)?;
    import_submodule(py, m, PACKAGE, "jobs", jobs::import)?;
    import_submodule(py, m, PACKAGE, "block", block::import)?;
    import_submodule(py, m, PACKAGE, "post", post::import)?;
    import_submodule(py, m, PACKAGE, "returning", returning::import)?;
    import_submodule(py, m, PACKAGE, "funcs", funcs::import)?;
    import_submodule(py, m, PACKAGE, "normalize", normalize::import)?;
    Ok(())
}
