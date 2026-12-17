use std::ffi::CStr;
use std::ops::{Deref, DerefMut};
use std::rc::{Rc, Weak};

use crate::{Z3_CONTEXT, check_context_error, check_z3_error, release, require};
use clarirs_core::error::ClarirsError;
use z3_sys::*;

/// Owns one Z3 reference count on the wrapped AST, plus strong references to
/// the node's children so a subterm's handle (and cache entry) stays alive
/// while any Rust-held ancestor is, mirroring Z3's internal retention.
struct AstHandle {
    ast: Z3_ast,
    children: Vec<RcAst>,
}

impl AstHandle {
    /// Takes ownership of one Z3 reference count already acquired by the caller.
    fn new(ast: Z3_ast) -> Self {
        AstHandle {
            ast,
            children: Vec::new(),
        }
    }
}

impl Drop for AstHandle {
    fn drop(&mut self) {
        release(|ctx| unsafe { Z3_dec_ref(ctx, self.ast) });
        // Iterative so deep expression chains can't overflow the stack.
        let mut stack = std::mem::take(&mut self.children);
        while let Some(child) = stack.pop() {
            if let Some(mut handle) = Rc::into_inner(child.0) {
                stack.append(&mut handle.children);
            }
        }
    }
}

/// A shared handle to a Z3 AST. All clones share a single Z3 reference count,
/// released when the last clone drops; [`RcAst::downgrade`] gives a [`WeakAst`]
/// that observes that release without delaying it.
pub struct RcAst(Rc<AstHandle>);

impl RcAst {
    /// The raw Z3 pointer. Only valid while `self` (or another strong clone)
    /// is alive.
    fn raw(&self) -> Z3_ast {
        self.0.ast
    }

    pub fn downgrade(&self) -> WeakAst {
        WeakAst(Rc::downgrade(&self.0))
    }

    /// Attaches converted children so their cache entries live as long as this
    /// node is reachable from a live `RcAst`.
    pub(crate) fn with_children(mut self, children: &[RcAst]) -> RcAst {
        if children.is_empty() {
            return self;
        }
        match Rc::get_mut(&mut self.0) {
            Some(handle) => {
                handle.children = children.to_vec();
                self
            }
            // Shared handle (the node collapsed to one of its children):
            // make a fresh one with its own Z3 reference.
            None => {
                Z3_CONTEXT.with(|&ctx| unsafe { Z3_inc_ref(ctx, self.raw()) });
                RcAst(Rc::new(AstHandle {
                    ast: self.raw(),
                    children: children.to_vec(),
                }))
            }
        }
    }

    /// Returns the `DeclKind` of this AST node (assumes it is an application).
    pub fn decl_kind(&self) -> DeclKind {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let app = Z3_to_app(ctx, self.raw()).expect("decl_kind: not an application");
            let decl = Z3_get_app_decl(ctx, app).expect("decl_kind: no declaration");
            Z3_get_decl_kind(ctx, decl)
        })
    }

    /// Returns the number of arguments (assumes it is an application).
    pub fn num_args(&self) -> u32 {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let app = Z3_to_app(ctx, self.raw()).expect("num_args: not an application");
            Z3_get_app_num_args(ctx, app)
        })
    }

    /// Returns the argument at `index` as a new `RcAst`, or `None` if out of
    /// bounds or the node is not an application.
    pub fn arg(&self, index: u32) -> Option<RcAst> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let ast_kind = Z3_get_ast_kind(ctx, self.raw());
            if ast_kind != AstKind::App {
                return None;
            }
            let app = Z3_to_app(ctx, self.raw())?;
            let num_args = Z3_get_app_num_args(ctx, app);
            if index >= num_args {
                return None;
            }
            RcAst::try_from(Z3_get_app_arg(ctx, app, index)).ok()
        })
    }

    /// Returns the symbol name if this is an uninterpreted constant, or `None`
    /// otherwise.
    pub fn symbol_name(&self) -> Option<String> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            if Z3_get_ast_kind(ctx, self.raw()) != AstKind::App {
                return None;
            }
            let app = Z3_to_app(ctx, self.raw())?;
            let decl = Z3_get_app_decl(ctx, app)?;
            if Z3_get_decl_kind(ctx, decl) != DeclKind::Uninterpreted {
                return None;
            }
            let sym = Z3_get_decl_name(ctx, decl)?;
            let name = Z3_get_symbol_string(ctx, sym);
            CStr::from_ptr(name).to_str().ok().map(|s| s.to_owned())
        })
    }

    /// Creates an uninterpreted constant with the given name and sort.
    #[cfg(test)]
    pub fn mk_symbol(name: &str, sort: Z3_sort) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let c_name = std::ffi::CString::new(name).unwrap();
            let sym = Z3_mk_string_symbol(ctx, c_name.as_ptr()).unwrap();
            let decl = Z3_mk_func_decl(ctx, sym, 0, std::ptr::null(), sort).unwrap();
            RcAst::try_from(Z3_mk_app(ctx, decl, 0, std::ptr::null())).unwrap()
        })
    }

    /// Creates a Z3 boolean symbol.
    #[cfg(test)]
    pub fn mk_bool(name: &str) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe { Self::mk_symbol(name, Z3_mk_bool_sort(ctx).unwrap()) })
    }

    /// Creates a Z3 bitvector symbol.
    #[cfg(test)]
    pub fn mk_bv(name: &str, width: u32) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe { Self::mk_symbol(name, Z3_mk_bv_sort(ctx, width).unwrap()) })
    }

    /// Creates a Z3 floating-point symbol. Z3's sbits includes the implicit
    /// leading bit, so `mantissa + 1` is passed to `mk_fpa_sort`.
    #[cfg(test)]
    pub fn mk_fp(name: &str, sort: clarirs_core::prelude::FSort) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe {
            Self::mk_symbol(
                name,
                Z3_mk_fpa_sort(ctx, sort.exponent, sort.mantissa + 1).unwrap(),
            )
        })
    }

    /// Creates a Z3 bitvector numeral from a decimal string value and width.
    #[cfg(test)]
    pub fn mk_bv_val(value: &str, width: u32) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let sort = Z3_mk_bv_sort(ctx, width).unwrap();
            let c_val = std::ffi::CString::new(value).unwrap();
            RcAst::try_from(Z3_mk_numeral(ctx, c_val.as_ptr(), sort)).unwrap()
        })
    }

    /// Creates a Z3 floating-point numeral from an `f32`.
    #[cfg(test)]
    pub fn mk_fp_val_f32(value: f32) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let sort = Z3_mk_fpa_sort(ctx, 8, 24).unwrap(); // f32: 8 exponent, 24 sbits (23 mantissa + 1)
            RcAst::try_from(Z3_mk_fpa_numeral_float(ctx, value, sort)).unwrap()
        })
    }

    /// Creates a Z3 floating-point numeral from an `f64`.
    #[cfg(test)]
    pub fn mk_fp_val_f64(value: f64) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let sort = Z3_mk_fpa_sort(ctx, 11, 53).unwrap(); // f64: 11 exponent, 53 sbits (52 mantissa + 1)
            RcAst::try_from(Z3_mk_fpa_numeral_double(ctx, value, sort)).unwrap()
        })
    }

    /// Creates a Z3 rounding mode AST.
    #[cfg(test)]
    pub fn mk_fprm(rm: clarirs_core::prelude::FPRM) -> RcAst {
        use clarirs_core::prelude::FPRM;
        Z3_CONTEXT.with(|&ctx| unsafe {
            RcAst::try_from(match rm {
                FPRM::NearestTiesToEven => Z3_mk_fpa_rne(ctx),
                FPRM::TowardPositive => Z3_mk_fpa_rtp(ctx),
                FPRM::TowardNegative => Z3_mk_fpa_rtn(ctx),
                FPRM::TowardZero => Z3_mk_fpa_rtz(ctx),
                FPRM::NearestTiesToAway => Z3_mk_fpa_rna(ctx),
            })
            .unwrap()
        })
    }

    /// Creates a Z3 string (sequence of chars) symbol.
    #[cfg(test)]
    pub fn mk_string(name: &str) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe {
            Self::mk_symbol(
                name,
                Z3_mk_seq_sort(ctx, Z3_mk_char_sort(ctx).unwrap()).unwrap(),
            )
        })
    }

    /// Creates a Z3 string constant (literal value).
    #[cfg(test)]
    pub fn mk_string_val(value: &str) -> RcAst {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let c_val = std::ffi::CString::new(value).unwrap();
            RcAst::try_from(Z3_mk_string(ctx, c_val.as_ptr())).unwrap()
        })
    }
}

impl Clone for RcAst {
    fn clone(&self) -> Self {
        RcAst(self.0.clone())
    }
}

impl From<&RcAst> for RcAst {
    fn from(val: &RcAst) -> Self {
        val.clone()
    }
}

impl TryFrom<Z3_ast> for RcAst {
    type Error = ClarirsError;

    fn try_from(ast: Z3_ast) -> Result<Self, Self::Error> {
        check_z3_error()?;
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_inc_ref(ctx, ast) });
        Ok(RcAst(Rc::new(AstHandle::new(ast))))
    }
}

impl TryFrom<Option<Z3_ast>> for RcAst {
    type Error = ClarirsError;

    /// Z3 pointer constructors return `None` on failure. The error code is read
    /// first (via `check_z3_error`) so a Z3-reported reason wins over the generic
    /// null-pointer message from [`require`].
    fn try_from(ast: Option<Z3_ast>) -> Result<Self, Self::Error> {
        check_z3_error()?;
        let ast = require(ast)?;
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_inc_ref(ctx, ast) });
        Ok(RcAst(Rc::new(AstHandle::new(ast))))
    }
}

impl From<RcAst> for Z3_ast {
    fn from(ast: RcAst) -> Self {
        ast.raw()
    }
}

impl Deref for RcAst {
    type Target = Z3_ast;

    fn deref(&self) -> &Self::Target {
        &self.0.ast
    }
}

/// A non-owning handle to a Z3 AST that never prevents Z3 from reclaiming the
/// node. `upgrade` returns `None` once the last strong handle has dropped
/// (the Z3 pointer may then be dangling), so a failed upgrade marks a cache
/// entry as invalid.
#[derive(Clone)]
pub struct WeakAst(Weak<AstHandle>);

impl WeakAst {
    pub fn upgrade(&self) -> Option<RcAst> {
        self.0.upgrade().map(RcAst)
    }
}

impl From<&RcAst> for WeakAst {
    fn from(ast: &RcAst) -> Self {
        ast.downgrade()
    }
}

/// A cache from clarirs AST hashes to Z3 ASTs with [`WeakAst`] values, so it
/// never keeps a Z3 AST alive on its own. An entry stays live while its node
/// is reachable from any Rust-held [`RcAst`] (handles retain their children);
/// after that it fails to upgrade and is dropped instead of returned. Dead
/// entries are removed on lookup, plus a bulk sweep once the map grows past a
/// high-water mark. Single-threaded, like the Z3 context.
pub struct WeakAstCache {
    map: std::cell::RefCell<std::collections::HashMap<u64, WeakAst>>,
    sweep_at: std::cell::Cell<usize>,
}

const WEAK_CACHE_MIN_SWEEP: usize = 1024;

impl Default for WeakAstCache {
    fn default() -> Self {
        WeakAstCache {
            map: std::cell::RefCell::new(std::collections::HashMap::new()),
            sweep_at: std::cell::Cell::new(WEAK_CACHE_MIN_SWEEP),
        }
    }
}

impl WeakAstCache {
    /// Number of entries currently stored (live or dead).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.borrow().len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl clarirs_core::cache::Cache<u64, RcAst> for WeakAstCache {
    fn get(&self, key: &u64) -> Option<RcAst> {
        let mut map = self.map.borrow_mut();
        match map.get(key)?.upgrade() {
            Some(ast) => Some(ast),
            None => {
                map.remove(key);
                None
            }
        }
    }

    fn insert(&self, key: u64, value: &RcAst) {
        let mut map = self.map.borrow_mut();
        if map.len() >= self.sweep_at.get() {
            map.retain(|_, weak| weak.upgrade().is_some());
            self.sweep_at.set((map.len() * 2).max(WEAK_CACHE_MIN_SWEEP));
        }
        map.insert(key, value.downgrade());
    }
}

#[repr(transparent)]
pub struct RcParamSet(Z3_params);

impl RcParamSet {
    pub fn new() -> Result<Self, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let params = RcParamSet(require(Z3_mk_params(ctx))?);
            Z3_params_inc_ref(ctx, params.0);
            check_z3_error()?;
            Ok(params)
        })
    }

    pub fn set_bool(&mut self, key: &str, value: bool) -> Result<(), ClarirsError> {
        let key_cstr = std::ffi::CString::new(key).map_err(|_| {
            ClarirsError::BackendError("Z3", "Failed to convert key to CString".into())
        })?;
        Z3_CONTEXT.with(|&ctx| unsafe {
            let symbol = require(Z3_mk_string_symbol(ctx, key_cstr.as_ptr()))?;
            Z3_params_set_bool(ctx, self.0, symbol, value);
            Ok::<(), ClarirsError>(())
        })?;
        check_z3_error()
    }

    pub fn set_u32(&mut self, key: &str, value: u32) -> Result<(), ClarirsError> {
        let key_cstr = std::ffi::CString::new(key).map_err(|_| {
            ClarirsError::BackendError("Z3", "Failed to convert key to CString".into())
        })?;
        Z3_CONTEXT.with(|&ctx| unsafe {
            let symbol = require(Z3_mk_string_symbol(ctx, key_cstr.as_ptr()))?;
            Z3_params_set_uint(ctx, self.0, symbol, value);
            Ok::<(), ClarirsError>(())
        })?;
        check_z3_error()
    }
}

impl Clone for RcParamSet {
    fn clone(&self) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_params_inc_ref(ctx, self.0) });
        RcParamSet(self.0)
    }
}

impl Deref for RcParamSet {
    type Target = Z3_params;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for RcParamSet {
    fn drop(&mut self) {
        release(|ctx| unsafe { Z3_params_dec_ref(ctx, self.0) });
    }
}

#[repr(transparent)]
pub struct RcSolver(Z3_solver);

impl RcSolver {
    pub const MAX_ROUNDS: u32 = 1;

    pub fn new() -> Result<Self, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let solver = Z3_mk_solver(ctx);
            check_z3_error()?;
            Ok(RcSolver::from(require(solver)?))
        })
    }

    pub fn set_params(&mut self, param: RcParamSet) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_solver_set_params(ctx, self.0, *param) });
        check_z3_error()
    }

    pub fn assert(&mut self, ast: &RcAst) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_solver_assert(ctx, self.0, **ast) });
        check_z3_error()
    }

    pub fn push(&mut self) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_solver_push(ctx, self.0) });
        check_z3_error()
    }

    pub fn pop(&mut self, scopes: u32) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_solver_pop(ctx, self.0, scopes) });
        check_z3_error()
    }

    pub fn assert_and_track(&mut self, ast: &RcAst, track: &RcAst) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_solver_assert_and_track(ctx, self.0, **ast, **track) });
        check_z3_error()
    }

    pub fn check(&mut self) -> Result<Z3_lbool, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let result = Z3_solver_check(ctx, self.0);
            check_z3_error()?;
            Ok(result)
        })
    }

    pub fn check_assumptions(&mut self, assumptions: &[RcAst]) -> Result<Z3_lbool, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let ast_array: Vec<Z3_ast> = assumptions.iter().map(|a| **a).collect();
            let result = Z3_solver_check_assumptions(
                ctx,
                self.0,
                ast_array.len() as u32,
                ast_array.as_ptr(),
            );
            check_z3_error()?;
            Ok(result)
        })
    }

    /// Why the last check() returned Z3_L_UNDEF (e.g. "timeout", "canceled").
    pub fn reason_unknown(&self) -> String {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let reason = Z3_solver_get_reason_unknown(ctx, self.0);
            if reason.is_null() {
                "unknown".to_string()
            } else {
                CStr::from_ptr(reason).to_string_lossy().into_owned()
            }
        })
    }

    pub fn get_unsat_core(&mut self) -> Result<RcAstVector, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let core = Z3_solver_get_unsat_core(ctx, self.0);
            check_z3_error()?;
            Ok(RcAstVector::from(require(core)?))
        })
    }

    pub fn model(&mut self) -> Result<RcModel, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let model = Z3_solver_get_model(ctx, self.0);
            check_z3_error()?;
            Ok(RcModel::from(require(model)?))
        })
    }

    /// The incremental checker keeps ASTs alive in a different order from
    /// the final path. Z3 uses AST ids to break ties between models. Import
    /// the roots in assertion order into a clean context for a fresh model.
    /// Only the translated result can outlive that context.
    pub fn isolated_model(roots: &[RcAst]) -> Result<Option<RcModel>, ClarirsError> {
        struct TemporaryContext(Z3_context);
        impl Drop for TemporaryContext {
            fn drop(&mut self) {
                unsafe { Z3_del_context(self.0) };
            }
        }

        Z3_CONTEXT.with(|&source| unsafe {
            let config = require(Z3_mk_config())?;
            let ctx = Z3_mk_context_rc(config);
            Z3_del_config(config);
            let temporary = TemporaryContext(require(ctx)?);
            let ctx = temporary.0;
            Z3_set_error_handler(ctx, None);
            let solver = require(Z3_mk_solver(ctx))?;
            Z3_solver_inc_ref(ctx, solver);
            let params = require(Z3_mk_params(ctx))?;
            Z3_params_inc_ref(ctx, params);
            let key = require(Z3_mk_string_symbol(ctx, c"max_rounds".as_ptr()))?;
            Z3_params_set_uint(ctx, params, key, Self::MAX_ROUNDS);
            Z3_solver_set_params(ctx, solver, params);
            check_context_error(ctx)?;
            Z3_params_dec_ref(ctx, params);
            for root in roots {
                let translated = require(Z3_translate(source, **root, ctx))?;
                Z3_inc_ref(ctx, translated);
                Z3_solver_assert(ctx, solver, translated);
                check_context_error(ctx)?;
                Z3_dec_ref(ctx, translated);
            }
            let verdict = Z3_solver_check(ctx, solver);
            check_context_error(ctx)?;
            let result = match verdict {
                Z3_L_TRUE => {
                    let model = require(Z3_solver_get_model(ctx, solver))?;
                    Z3_model_inc_ref(ctx, model);
                    let translated = require(Z3_model_translate(ctx, model, source))?;
                    let result = RcModel::from(translated);
                    Z3_model_dec_ref(ctx, model);
                    Ok(Some(result))
                }
                Z3_L_FALSE => Err(ClarirsError::Unsat),
                _ => Ok(None),
            };
            Z3_solver_dec_ref(ctx, solver);
            result
        })
    }
}

impl Clone for RcSolver {
    fn clone(&self) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_solver_inc_ref(ctx, self.0) });
        RcSolver(self.0)
    }
}

impl Drop for RcSolver {
    fn drop(&mut self) {
        release(|ctx| unsafe { Z3_solver_dec_ref(ctx, self.0) });
    }
}

impl From<Z3_solver> for RcSolver {
    fn from(solver: Z3_solver) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_solver_inc_ref(ctx, solver) });
        RcSolver(solver)
    }
}

impl From<RcSolver> for Z3_solver {
    fn from(solver: RcSolver) -> Self {
        solver.0
    }
}

impl Deref for RcSolver {
    type Target = Z3_solver;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RcSolver {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[repr(transparent)]
pub struct RcOptimize(Z3_optimize);

impl RcOptimize {
    pub fn new() -> Result<Self, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let optimize = Z3_mk_optimize(ctx);
            check_z3_error()?;
            Ok(RcOptimize::from(require(optimize)?))
        })
    }

    pub fn assert(&mut self, ast: &RcAst) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_optimize_assert(ctx, self.0, **ast) });
        check_z3_error()
    }

    pub fn assert_soft(&mut self, ast: &RcAst, weight: u32) -> Result<(), ClarirsError> {
        let weight_string = std::ffi::CString::new(weight.to_string()).map_err(|_| {
            ClarirsError::BackendError("Z3", "Failed to convert weight to CString".into())
        })?;
        Z3_CONTEXT.with(|&ctx| unsafe {
            Z3_optimize_assert_soft(ctx, self.0, **ast, weight_string.as_ptr(), None);
        });
        check_z3_error()
    }

    pub fn minimize(&mut self, ast: &RcAst) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_optimize_minimize(ctx, self.0, **ast) });
        check_z3_error()
    }

    pub fn maximize(&mut self, ast: &RcAst) -> Result<(), ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_optimize_maximize(ctx, self.0, **ast) });
        check_z3_error()
    }

    pub fn check(&mut self) -> Result<Z3_lbool, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let result = Z3_optimize_check(ctx, self.0, 0, std::ptr::null());
            check_z3_error()?;
            Ok(result)
        })
    }

    /// Why the last check() returned Z3_L_UNDEF (e.g. "timeout", "canceled").
    pub fn reason_unknown(&self) -> String {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let reason = Z3_optimize_get_reason_unknown(ctx, self.0);
            if reason.is_null() {
                "unknown".to_string()
            } else {
                CStr::from_ptr(reason).to_string_lossy().into_owned()
            }
        })
    }

    pub fn get_model(&mut self) -> Result<RcModel, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let model = Z3_optimize_get_model(ctx, self.0);
            check_z3_error()?;
            Ok(RcModel::from(require(model)?))
        })
    }
}

impl Clone for RcOptimize {
    fn clone(&self) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_optimize_inc_ref(ctx, self.0) });
        RcOptimize(self.0)
    }
}

impl Drop for RcOptimize {
    fn drop(&mut self) {
        release(|ctx| unsafe { Z3_optimize_dec_ref(ctx, self.0) });
    }
}

impl From<Z3_optimize> for RcOptimize {
    fn from(optimize: Z3_optimize) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_optimize_inc_ref(ctx, optimize) });
        RcOptimize(optimize)
    }
}

impl From<RcOptimize> for Z3_optimize {
    fn from(optimize: RcOptimize) -> Self {
        optimize.0
    }
}

impl Deref for RcOptimize {
    type Target = Z3_optimize;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RcOptimize {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[repr(transparent)]
pub struct RcModel(Z3_model);

impl RcModel {
    pub fn eval(&self, ast: &RcAst) -> Result<RcAst, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let mut eval_result = std::mem::MaybeUninit::<Z3_ast>::uninit();
            let eval_ret = Z3_model_eval(ctx, self.0, **ast, true, eval_result.as_mut_ptr());
            check_z3_error()?;
            if !eval_ret {
                return Err(ClarirsError::BackendError(
                    "Z3",
                    "Model evaluation failed".into(),
                ));
            }
            // `model_eval` returned true, so it wrote a valid (non-null) AST.
            RcAst::try_from(eval_result.assume_init())
        })
    }
}

impl Clone for RcModel {
    fn clone(&self) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_model_inc_ref(ctx, self.0) });
        RcModel(self.0)
    }
}

impl Drop for RcModel {
    fn drop(&mut self) {
        release(|ctx| unsafe { Z3_model_dec_ref(ctx, self.0) });
    }
}

impl From<Z3_model> for RcModel {
    fn from(model: Z3_model) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_model_inc_ref(ctx, model) });
        RcModel(model)
    }
}

impl From<RcModel> for Z3_model {
    fn from(model: RcModel) -> Self {
        model.0
    }
}

impl Deref for RcModel {
    type Target = Z3_model;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RcModel {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[repr(transparent)]
pub struct RcAstVector(Z3_ast_vector);

impl RcAstVector {
    pub fn size(&self) -> u32 {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_ast_vector_size(ctx, self.0) })
    }

    pub fn get(&self, i: u32) -> Result<RcAst, ClarirsError> {
        Z3_CONTEXT.with(|&ctx| unsafe {
            let ast = Z3_ast_vector_get(ctx, self.0, i);
            check_z3_error()?;
            RcAst::try_from(ast)
        })
    }
}

impl Clone for RcAstVector {
    fn clone(&self) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_ast_vector_inc_ref(ctx, self.0) });
        RcAstVector(self.0)
    }
}

impl Drop for RcAstVector {
    fn drop(&mut self) {
        release(|ctx| unsafe { Z3_ast_vector_dec_ref(ctx, self.0) });
    }
}

impl From<Z3_ast_vector> for RcAstVector {
    fn from(ast_vector: Z3_ast_vector) -> Self {
        Z3_CONTEXT.with(|&ctx| unsafe { Z3_ast_vector_inc_ref(ctx, ast_vector) });
        RcAstVector(ast_vector)
    }
}

impl From<RcAstVector> for Z3_ast_vector {
    fn from(ast_vector: RcAstVector) -> Self {
        ast_vector.0
    }
}

impl Deref for RcAstVector {
    type Target = Z3_ast_vector;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for RcAstVector {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(test)]
mod weak_tests {
    use super::*;
    use clarirs_core::cache::Cache;

    #[test]
    fn upgrade_succeeds_while_strong_handle_lives() {
        let ast = RcAst::mk_bv("weak_live", 64);
        let weak = ast.downgrade();
        let upgraded = weak.upgrade().expect("strong handle still alive");
        assert_eq!(*upgraded, *ast);
    }

    #[test]
    fn upgrade_fails_after_last_strong_handle_drops() {
        let weak = {
            let ast = RcAst::mk_bv("weak_dead", 64);
            ast.downgrade()
        };
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn clones_share_one_handle() {
        let ast = RcAst::mk_bv("weak_shared", 64);
        let weak = ast.downgrade();
        let clone = ast.clone();
        drop(ast);
        assert!(weak.upgrade().is_some());
        drop(clone);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn parent_keeps_child_cache_entry_alive() {
        let cache = WeakAstCache::default();
        let child = RcAst::mk_bv("dep_child", 64);
        cache.insert(1, &child);
        let parent = RcAst::mk_bool("dep_parent").with_children(std::slice::from_ref(&child));
        drop(child);
        assert!(cache.get(&1).is_some());
        drop(parent);
        assert!(cache.get(&1).is_none());
    }

    #[test]
    fn deep_chain_drops_without_stack_overflow() {
        let mut node = RcAst::mk_bv("chain_leaf", 64);
        for _ in 0..200_000 {
            node = RcAst::mk_bool("chain_link").with_children(std::slice::from_ref(&node));
        }
        drop(node);
    }

    #[test]
    fn cache_returns_live_entries() {
        let cache = WeakAstCache::default();
        let ast = RcAst::mk_bv("cache_live", 64);
        cache.insert(1, &ast);
        let hit = cache.get(&1).expect("entry is live");
        assert_eq!(*hit, *ast);
    }

    #[test]
    fn cache_drops_dead_entries_instead_of_returning_them() {
        let cache = WeakAstCache::default();
        {
            let ast = RcAst::mk_bv("cache_dead", 64);
            cache.insert(2, &ast);
        }
        assert!(cache.get(&2).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn cache_get_or_insert_recomputes_after_invalidation() {
        let cache = WeakAstCache::default();
        {
            let ast = RcAst::mk_bv("cache_recompute", 64);
            cache.insert(3, &ast);
        }
        let mut computed = false;
        let ast = cache
            .get_or_insert::<ClarirsError>(3, || {
                computed = true;
                Ok(RcAst::mk_bv("cache_recompute", 64))
            })
            .unwrap();
        assert!(computed, "dead entry must be recomputed, not returned");
        assert_eq!(*cache.get(&3).expect("re-inserted entry is live"), *ast);
    }

    #[test]
    fn cache_sweep_evicts_dead_entries() {
        let cache = WeakAstCache::default();
        for i in 0..WEAK_CACHE_MIN_SWEEP as u64 {
            let ast = RcAst::mk_bv_val(&i.to_string(), 64);
            cache.insert(i, &ast);
        }
        let live = RcAst::mk_bv("cache_survivor", 64);
        cache.insert(u64::MAX, &live);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&u64::MAX).is_some());
    }
}
