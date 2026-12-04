#[macro_use]
mod macros;

pub mod annotation;
pub mod ast;
mod dynsolver;
pub mod error;
pub mod prelude;
pub mod py_err;
pub mod pyslicemethodsext;
pub mod solver;
pub mod vsa;

use prelude::*;

/// Register `module` in `sys.modules` under `full_name`, so that
/// `import <full_name>` and pickle lookups find it.
fn register_module(py: Python<'_>, full_name: &str, module: &Bound<'_, PyModule>) -> PyResult<()> {
    py.import("sys")?
        .getattr("modules")?
        .set_item(full_name, module)
}

/// Create `{package}.{name}`, populate it with `import_func`, register it in
/// `sys.modules` and attach it to `m` as `name`.
fn import_submodule<'py>(
    py: Python<'py>,
    m: &Bound<'py, PyModule>,
    package: &str,
    name: &str,
    import_func: impl FnOnce(Python<'py>, &Bound<'py, PyModule>) -> PyResult<()>,
) -> PyResult<Bound<'py, PyModule>> {
    let full_name = format!("{package}.{name}");
    let submodule = PyModule::new(py, &full_name)?;
    import_func(py, &submodule)?;
    register_module(py, &full_name, &submodule)?;
    m.add(name, &submodule)?;
    Ok(submodule)
}

#[pyfunction(name = "simplify")]
fn py_simplify<'py>(
    py: Python<'py>,
    expr: Bound<'py, Base>,
) -> Result<Bound<'py, Base>, ClaripyError> {
    Base::from_ast(py, expr.get().ast().simplify()?)
}

#[pyfunction(name = "replace")]
fn py_replace<'py>(
    expr: Bound<'py, Base>,
    old: Bound<'py, Base>,
    new: Bound<'py, Base>,
) -> Result<Bound<'py, Base>, ClaripyError> {
    let old_dyn = old.get().ast();
    let new_dyn = new.get().ast();

    // Convert new type to old type, if they do not match and both are BV or FP
    let new_coerced = match (old_dyn.ast_type(), new_dyn.ast_type()) {
        (AstType::BitVec(_), AstType::Float(_)) => new_dyn.context().fp_to_ieeebv(&new_dyn)?,
        (AstType::Float(_), AstType::BitVec(_)) => {
            new_dyn.context().bv_to_fp(&new_dyn, old_dyn.sort())?
        }
        _ => new_dyn.clone(),
    };

    Base::from_ast(
        expr.py(),
        expr.get()
            .ast()
            .replace(&old_dyn, &new_coerced)?
            .simplify()?,
    )
}

#[pyfunction(name = "excavate_ite")]
fn py_excavate_ite<'py>(
    py: Python<'py>,
    expr: Bound<'py, Base>,
) -> Result<Bound<'py, Base>, ClaripyError> {
    Base::from_ast(py, expr.get().ast().excavate_ite()?.simplify()?)
}

/// Minimize the boolean structure of `expr` over its predicates (every
/// subexpression that is not an `And`, `Or` or `Not`), as a minimal sum of
/// products or product of sums when it has at most `max_predicates` of them.
#[pyfunction(name = "minimize_boolean", signature = (expr, max_predicates = 8))]
fn py_minimize_boolean<'py>(
    py: Python<'py>,
    expr: Bound<'py, Bool>,
    max_predicates: usize,
) -> Result<Bound<'py, Base>, ClaripyError> {
    Base::from_ast(py, expr.get().inner.minimize_boolean(max_predicates)?)
}

/// Whether `expr` simplifies to the constant true.
#[pyfunction]
fn is_true(expr: Bool) -> Result<bool, ClaripyError> {
    Ok(expr.inner.simplify()?.is_true())
}

/// Whether `expr` simplifies to the constant false.
#[pyfunction]
fn is_false(expr: Bool) -> Result<bool, ClaripyError> {
    Ok(expr.inner.simplify()?.is_false())
}

/// Whether linear simplification is enabled.
#[pyfunction]
fn get_linear_simplification() -> bool {
    ast::GLOBAL_CONTEXT.linear_simplification()
}

/// Enable or disable linear simplification for every AST of the process, and return the previous setting.
/// Linear simplification is disabled by default.
///
/// Linear simplification changes two rewrites of the simplifier.
///
/// - Linear term cancellation. The simplifier flattens a chain of additions, subtractions, negations and
///   multiplications by a constant into a sum of terms with coefficients and merges equal terms, so `x + x`
///   becomes `x * 2` and `(k - (c + y)) + y + c` becomes `k`.
/// - Wide arithmetic under an extract. Without linear simplification, `(a + b)[n:0]` always becomes
///   `a[n:0] + b[n:0]`. With linear simplification, the simplifier keeps the wide sum unless every operand
///   is a leaf or a zero or sign extension.
///
/// Expressions that were built under the other setting keep their structure until they are simplified again.
#[pyfunction]
fn set_linear_simplification(enabled: bool) -> bool {
    ast::GLOBAL_CONTEXT.set_linear_simplification(enabled)
}

/// A context manager that sets linear simplification to `enabled`, and restores the previous setting on
/// exit. See `set_linear_simplification`.
#[pyclass(name = "linear_simplification", module = "angr.rustylib.claripy")]
struct LinearSimplification {
    enabled: bool,
    previous: Vec<bool>,
}

#[pymethods]
impl LinearSimplification {
    #[new]
    #[pyo3(signature = (enabled = true))]
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            previous: Vec::new(),
        }
    }

    fn __enter__(&mut self) {
        self.previous
            .push(ast::GLOBAL_CONTEXT.set_linear_simplification(self.enabled));
    }

    #[pyo3(signature = (*_args))]
    fn __exit__(&mut self, _args: &Bound<'_, pyo3::types::PyTuple>) -> bool {
        if let Some(previous) = self.previous.pop() {
            ast::GLOBAL_CONTEXT.set_linear_simplification(previous);
        }
        false
    }
}

/// Whether single values are evaluated on a fresh z3 solver in the whole process.
#[pyfunction]
fn get_fresh_solver_for_single_eval() -> bool {
    clarirs_z3::fresh_solver_for_single_eval()
}

/// Turn the evaluation of single values on a fresh z3 solver on or off for the whole process, and return the
/// previous setting. The setting is off by default.
///
/// While the setting is on, `eval(expr, 1)` of every solver solves on a fresh z3 solver, whatever the
/// `fresh_solver_for_single_eval` flag of the solver is. Every solver that is created or unpickled during this
/// time gets the flag, so the solver keeps this behavior after the setting is turned off.
#[pyfunction]
fn set_fresh_solver_for_single_eval(enabled: bool) -> bool {
    clarirs_z3::set_fresh_solver_for_single_eval(enabled)
}

/// A context manager that sets the process-wide evaluation of single values on a fresh z3 solver to `enabled`,
/// and restores the previous setting on exit. See `set_fresh_solver_for_single_eval`.
#[pyclass(
    name = "fresh_solver_for_single_eval",
    module = "angr.rustylib.claripy"
)]
struct FreshSolverForSingleEval {
    enabled: bool,
    previous: Vec<bool>,
}

#[pymethods]
impl FreshSolverForSingleEval {
    #[new]
    #[pyo3(signature = (enabled = true))]
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            previous: Vec::new(),
        }
    }

    fn __enter__(&mut self) {
        self.previous
            .push(clarirs_z3::set_fresh_solver_for_single_eval(self.enabled));
    }

    #[pyo3(signature = (*_args))]
    fn __exit__(&mut self, _args: &Bound<'_, pyo3::types::PyTuple>) -> bool {
        if let Some(previous) = self.previous.pop() {
            clarirs_z3::set_fresh_solver_for_single_eval(previous);
        }
        false
    }
}

/// Whether every solver of the process enumerates several values on a packed bitvector.
#[pyfunction]
fn get_packed_batch_eval() -> bool {
    clarirs_z3::packed_batch_eval()
}

/// Turn the packed enumeration of several values on or off for the whole process, and return the previous
/// setting. The setting is off by default.
///
/// While the setting is on, every solver evaluates as a solver with the `packed_batch_eval` flag does, whatever
/// the flag of the solver is. See `Solver.packed_batch_eval`. Every solver that is created or unpickled during
/// this time gets the flag, so the solver keeps this behavior after the setting is turned off.
#[pyfunction]
fn set_packed_batch_eval(enabled: bool) -> bool {
    clarirs_z3::set_packed_batch_eval(enabled)
}

/// A context manager that sets the process-wide packed enumeration of several values to `enabled`, and
/// restores the previous setting on exit. See `set_packed_batch_eval`.
#[pyclass(name = "packed_batch_eval", module = "angr.rustylib.claripy")]
struct PackedBatchEval {
    enabled: bool,
    previous: Vec<bool>,
}

#[pymethods]
impl PackedBatchEval {
    #[new]
    #[pyo3(signature = (enabled = true))]
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            previous: Vec::new(),
        }
    }

    fn __enter__(&mut self) {
        self.previous
            .push(clarirs_z3::set_packed_batch_eval(self.enabled));
    }

    #[pyo3(signature = (*_args))]
    fn __exit__(&mut self, _args: &Bound<'_, pyo3::types::PyTuple>) -> bool {
        if let Some(previous) = self.previous.pop() {
            clarirs_z3::set_packed_batch_eval(previous);
        }
        false
    }
}

/// Populate the `claripy` module. Its canonical home is
/// `angr.rustylib.claripy` (pickled objects reference these paths);
/// `angr/__init__.py` additionally aliases it as `angr.claripy`. There is
/// no top-level `claripy` module.
pub fn claripy(py: Python, m: &Bound<'_, PyModule>) -> PyResult<()> {
    let annotation = import_submodule(
        py,
        m,
        "angr.rustylib.claripy",
        "annotation",
        annotation::import,
    )?;
    import_submodule(py, m, "angr.rustylib.claripy", "ast", ast::import)?;
    import_submodule(py, m, "angr.rustylib.claripy", "solver", solver::import)?;
    import_submodule(py, m, "angr.rustylib.claripy", "vsa", vsa::import)?;

    add_pyfunctions!(
        m,
        // Bool
        ast::bool::BoolS,
        ast::bool::BoolV,
        ast::bool::true_op,
        ast::bool::false_op,
        // BV
        ast::bv::BVS,
        ast::bv::BVV,
        ast::bv::Add,
        ast::bv::Sub,
        ast::bv::Mul,
        ast::bv::UDiv,
        ast::bv::SDiv,
        ast::bv::UMod,
        ast::bv::SMod,
        ast::bv::ShL,
        ast::bv::LShR,
        ast::bv::AShR,
        ast::bv::RotateLeft,
        ast::bv::RotateRight,
        ast::bv::Concat,
        ast::bv::Extract,
        ast::bv::ZeroExt,
        ast::bv::SignExt,
        ast::bv::Reverse,
        ast::bv::Eq_,
        ast::bv::Neq,
        ast::bv::ULT,
        ast::bv::ULE,
        ast::bv::UGT,
        ast::bv::UGE,
        ast::bv::SLT,
        ast::bv::SLE,
        ast::bv::SGT,
        ast::bv::SGE,
        ast::bv::SI,
        ast::bv::ESI,
        ast::bv::VS,
        ast::bv::union,
        ast::bv::intersection,
        ast::bv::widen,
        // FP
        ast::fp::FPS,
        ast::fp::FPV,
        ast::fp::fpFP,
        ast::fp::FpToFP,
        ast::fp::BvToFpUnsigned,
        ast::fp::fpToIEEEBV,
        ast::fp::FpToUbv,
        ast::fp::FpToBv,
        ast::fp::FpNeg,
        ast::fp::FpAbs,
        ast::fp::FpAdd,
        ast::fp::FpSub,
        ast::fp::FpMul,
        ast::fp::FpDiv,
        ast::fp::FpSqrt,
        ast::fp::FpMin,
        ast::fp::FpMax,
        ast::fp::FpFma,
        ast::fp::FpRoundToIntegral,
        ast::fp::FpEq,
        ast::fp::FpLt,
        ast::fp::FpLeq,
        ast::fp::FpGt,
        ast::fp::FpGeq,
        ast::fp::FpIsNan,
        ast::fp::FpIsInf,
        // String
        ast::string::StringS,
        ast::string::StringV,
        ast::string::StrLen,
        ast::string::StrConcat,
        ast::string::StrSubstr,
        ast::string::StrContains,
        ast::string::StrIndexOf,
        ast::string::StrReplace,
        ast::string::StrPrefixOf,
        ast::string::StrSuffixOf,
        ast::string::StrToInt,
        ast::string::IntToStr,
        ast::string::StrIsDigit,
        ast::string::StrEq,
        ast::string::StrNeq,
        // Shared
        ast::r#if,
        ast::not,
        ast::and,
        ast::or,
        ast::xor,
    );

    m.add_class::<ast::base::Base>()?;
    m.add_class::<ast::bits::Bits>()?;
    m.add_class::<ast::bool::Bool>()?;
    m.add_class::<ast::bv::BV>()?;
    m.add_class::<ast::fp::FP>()?;
    m.add_class::<ast::string::PyAstString>()?;

    m.add("Annotation", annotation.getattr("Annotation")?)?;
    m.add(
        "SimplificationAvoidanceAnnotation",
        annotation.getattr("SimplificationAvoidanceAnnotation")?,
    )?;
    m.add(
        "StridedIntervalAnnotation",
        annotation.getattr("StridedIntervalAnnotation")?,
    )?;
    m.add("RegionAnnotation", annotation.getattr("RegionAnnotation")?)?;
    m.add(
        "UninitializedAnnotation",
        annotation.getattr("UninitializedAnnotation")?,
    )?;

    m.add("ClaripyError", py.get_type::<py_err::ClaripyError>())?;
    m.add(
        "ClaripyTypeError",
        py.get_type::<py_err::ClaripyTypeError>(),
    )?;
    m.add("UnsatError", py.get_type::<py_err::UnsatError>())?;
    m.add(
        "ClaripyFrontendError",
        py.get_type::<py_err::ClaripyFrontendError>(),
    )?;
    m.add(
        "ClaripySolverInterruptError",
        py.get_type::<py_err::ClaripySolverInterruptError>(),
    )?;
    m.add(
        "ClaripyOperationError",
        py.get_type::<py_err::ClaripyOperationError>(),
    )?;
    m.add(
        "ClaripyZeroDivisionError",
        py.get_type::<py_err::ClaripyZeroDivisionError>(),
    )?;
    m.add(
        "InvalidExtractBounds",
        py.get_type::<py_err::InvalidExtractBoundsError>(),
    )?;

    m.add("FSORT_FLOAT", ast::fp::fsort_float())?;
    m.add("FSORT_DOUBLE", ast::fp::fsort_double())?;

    m.add_function(wrap_pyfunction!(py_simplify, m)?)?;
    m.add_function(wrap_pyfunction!(py_replace, m)?)?;
    m.add_function(wrap_pyfunction!(py_excavate_ite, m)?)?;
    m.add_function(wrap_pyfunction!(py_minimize_boolean, m)?)?;
    m.add_function(wrap_pyfunction!(is_true, m)?)?;
    m.add_function(wrap_pyfunction!(is_false, m)?)?;
    m.add_function(wrap_pyfunction!(get_linear_simplification, m)?)?;
    m.add_function(wrap_pyfunction!(set_linear_simplification, m)?)?;
    m.add_class::<LinearSimplification>()?;
    m.add_function(wrap_pyfunction!(get_fresh_solver_for_single_eval, m)?)?;
    m.add_function(wrap_pyfunction!(set_fresh_solver_for_single_eval, m)?)?;
    m.add_class::<FreshSolverForSingleEval>()?;
    m.add_function(wrap_pyfunction!(get_packed_batch_eval, m)?)?;
    m.add_function(wrap_pyfunction!(set_packed_batch_eval, m)?)?;
    m.add_class::<PackedBatchEval>()?;
    m.add_function(wrap_pyfunction!(ast::bool::ite_cases, m)?)?;
    m.add_function(wrap_pyfunction!(ast::bool::reverse_ite_cases, m)?)?;
    m.add_function(wrap_pyfunction!(ast::bool::ite_dict, m)?)?;
    m.add_class::<solver::PySolver>()?;
    m.add_class::<solver::PyConcreteSolver>()?;
    m.add_class::<solver::PyVSASolver>()?;
    m.add_class::<solver::PyZ3Solver>()?;
    m.add_class::<solver::PyCachelessSolver>()?;
    m.add_class::<solver::PyHybridSolver>()?;
    m.add_class::<solver::PyReplacementSolver>()?;
    m.add_class::<solver::PyCompositeSolver>()?;

    // Compat

    // fp
    import_submodule(py, m, "angr.rustylib.claripy", "fp", |py, fp| {
        fp.add_class::<ast::fp::PyRM>()?;
        fp.add_class::<ast::fp::PyFSort>()?;
        fp.add("FSORT_FLOAT", ast::fp::fsort_float())?;
        fp.add("FSORT_DOUBLE", ast::fp::fsort_double())?;
        register_module(py, "clarirs.fp", fp)
    })?;

    // errors
    import_submodule(py, m, "angr.rustylib.claripy", "errors", |py, errors| {
        errors.add("ClaripyError", py.get_type::<py_err::ClaripyError>())?;
        errors.add(
            "ClaripyTypeError",
            py.get_type::<py_err::ClaripyTypeError>(),
        )?;
        errors.add("UnsatError", py.get_type::<py_err::UnsatError>())?;
        errors.add(
            "ClaripyFrontendError",
            py.get_type::<py_err::ClaripyFrontendError>(),
        )?;
        errors.add(
            "ClaripySolverInterruptError",
            py.get_type::<py_err::ClaripySolverInterruptError>(),
        )?;
        errors.add(
            "ClaripyOperationError",
            py.get_type::<py_err::ClaripyOperationError>(),
        )?;
        errors.add(
            "ClaripyZeroDivisionError",
            py.get_type::<py_err::ClaripyZeroDivisionError>(),
        )?;
        errors.add(
            "InvalidExtractBounds",
            py.get_type::<py_err::InvalidExtractBoundsError>(),
        )?;
        Ok(())
    })?;

    Ok(())
}
