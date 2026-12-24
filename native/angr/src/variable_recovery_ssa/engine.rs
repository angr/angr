//! The state of the variable recovery engine and its interface to the Python variable managers.

use std::sync::Arc;

use fixedbitset::FixedBitSet;
use indexmap::IndexMap;
use num_bigint::{BigInt, BigUint};
use num_traits::ToPrimitive;
use pyo3::exceptions::PyRuntimeError;
use pyo3::intern;
use pyo3::types::{PyDict, PyList};
use rustc_hash::{FxHashMap, FxHashSet};

use super::types::{ConstKey, Constraint, Label, Ty, TyKey, TypeVars};
use crate::ailment::ail_expr::{AilExpression, ExprInner, OIdent, ParameterOIdent};
use crate::ailment::ail_stmt::AilStatement;
use crate::ailment::enums::VirtualVariableCategory;
use crate::claripy::prelude::*;

pub type Val = AstRef<'static>;
pub type VarId = u32;
pub type VarList = Vec<(i64, VarId)>;
type StmtKey = (i64, i64, usize);
type VarOffsets = Vec<(VarId, Option<i64>)>;
/// The type variable of an argument, the callee, the index and the type of the parameter, and the identifier of the
/// argument if the argument is a virtual variable.
pub type Observation = (Ty, Py<PyAny>, usize, Py<PyAny>, Option<i64>);
/// A variable of the global variable manager, its recorded offset and the constant byte offset.
pub type GlobalRecord = (VarId, Py<PyAny>, Option<i128>);

pub const MAX_ACCESS_SIZE: i64 = 0x10_0000;
pub const MAX_FIELD_OFFSET: i128 = 0x400_000;
pub const MAX_POINTSTO_BITS: i64 = 0x1FFF_C0DF * 8;
pub const UNDETERMINED_SIZE: i64 = 0x1FFF_C0DE;

pub fn ce<T>(r: Result<T, ClarirsError>) -> PyResult<T> {
    r.map_err(|e| ClaripyError::from(e).into())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VarKind {
    Reg(i64),
    Stack(i64),
    Mem(i128),
    ComboReg,
    Const,
    Other,
}

pub struct VarInfo {
    pub py: Py<PyAny>,
    pub kind: VarKind,
    pub size: i64,
}

/// The value of an expression with its variable, type variable and type constraints.
#[derive(Clone)]
pub struct R {
    pub data: Val,
    pub var: Option<VarId>,
    pub tv: Option<Ty>,
    pub tcs: Option<Vec<Constraint>>,
}

impl R {
    pub fn new(data: Val) -> Self {
        R {
            data,
            var: None,
            tv: None,
            tcs: None,
        }
    }

    pub fn typed(data: Val, tv: Option<Ty>) -> Self {
        R {
            data,
            var: None,
            tv,
            tcs: None,
        }
    }

    pub fn bits(&self) -> u32 {
        self.data.size()
    }

    pub fn concrete(&self) -> bool {
        !self.data.symbolic()
    }
}

/// Byte ranges and the identifiers of the annotation lists that the byte ranges hold.
#[derive(Default)]
pub struct Intervals {
    items: Vec<(i128, i128, u32)>,
}

impl Intervals {
    fn bounds(&self, start: i128, end: i128) -> (usize, usize) {
        let lo = self.items.partition_point(|it| it.1 <= start);
        let hi = self.items.partition_point(|it| it.0 < end);
        (lo, hi)
    }

    pub fn store(&mut self, start: i128, size: i64, list: u32) {
        if size <= 0 {
            return;
        }
        let end = start + size as i128;
        let (lo, hi) = self.bounds(start, end);
        let mut new_items = Vec::with_capacity(3);
        if lo < hi {
            if self.items[lo].0 < start {
                new_items.push((self.items[lo].0, start, self.items[lo].2));
            }
            new_items.push((start, end, list));
            if self.items[hi - 1].1 > end {
                new_items.push((end, self.items[hi - 1].1, self.items[hi - 1].2));
            }
            self.items.splice(lo..hi, new_items);
        } else {
            self.items.insert(lo, (start, end, list));
        }
    }

    /// The identifiers of the annotation lists that cover a byte range, or None if they do not cover the whole
    /// range.
    pub fn load(&self, start: i128, size: i64) -> Option<Vec<u32>> {
        let end = start + size as i128;
        let (lo, hi) = self.bounds(start, end);
        if lo >= hi || self.items[lo].0 > start || self.items[hi - 1].1 < end {
            return None;
        }
        let mut found = Vec::with_capacity(hi - lo);
        for i in lo..hi {
            if i > lo && self.items[i].0 != self.items[i - 1].1 {
                return None;
            }
            found.push(self.items[i].2);
        }
        Some(found)
    }
}

/// A virtual variable expression.
pub struct VVar<'a> {
    pub expr: &'a AilExpression,
    pub varid: i64,
    pub category: VirtualVariableCategory,
    pub oident: &'a OIdent,
    pub bits: u32,
}

impl<'a> VVar<'a> {
    pub fn of(expr: &'a AilExpression) -> Option<Self> {
        match &expr.inner {
            ExprInner::VirtualVariable {
                varid,
                category,
                oident,
                ..
            } => Some(VVar {
                expr,
                varid: *varid,
                category: *category,
                oident,
                bits: expr.header.bits,
            }),
            _ => None,
        }
    }

    pub fn size(&self) -> i64 {
        (self.bits / 8) as i64
    }

    pub fn was_reg(&self) -> bool {
        self.category == VirtualVariableCategory::Register
    }

    pub fn was_stack(&self) -> bool {
        self.category == VirtualVariableCategory::Stack
    }

    pub fn was_parameter(&self) -> bool {
        self.category == VirtualVariableCategory::Parameter
    }

    pub fn was_tmp(&self) -> bool {
        self.category == VirtualVariableCategory::Tmp
    }

    pub fn was_combo_reg(&self) -> bool {
        self.category == VirtualVariableCategory::ComboRegister
    }

    pub fn reg_offset(&self) -> PyResult<i64> {
        match self.oident {
            OIdent::Int(v) if self.was_reg() => Ok(*v),
            OIdent::Parameter(ParameterOIdent::Register(v)) => Ok(*v),
            _ => Err(PyRuntimeError::new_err("Is not a register variable")),
        }
    }

    pub fn stack_offset(&self) -> PyResult<i64> {
        match self.oident {
            OIdent::Int(v) if self.was_stack() => Ok(*v),
            OIdent::Parameter(ParameterOIdent::Stack(v)) => Ok(*v),
            _ => Err(PyRuntimeError::new_err("Is not a stack variable")),
        }
    }

    pub fn reg_offsets(&self) -> PyResult<Vec<i64>> {
        match self.oident {
            OIdent::RegList(v) => Ok(v.clone()),
            OIdent::Parameter(ParameterOIdent::ComboRegister(v)) => Ok(v.clone()),
            _ => Err(PyRuntimeError::new_err("Is not a combo register variable")),
        }
    }

    pub fn is_stack_parameter(&self) -> bool {
        matches!(self.oident, OIdent::Parameter(ParameterOIdent::Stack(_)))
    }

    pub fn is_combo_parameter(&self) -> bool {
        matches!(
            self.oident,
            OIdent::Parameter(ParameterOIdent::ComboRegister(_))
        )
    }
}

/// An AIL object that a variable access is attached to.
#[derive(Clone, Copy)]
pub enum Atom<'a> {
    Expr(&'a AilExpression),
    Stmt(&'a AilStatement),
}

impl Atom<'_> {
    /// The value of `hash(atom) & 0xFFFF_FFFF` in Python.
    pub fn hash(&self) -> u32 {
        let mut h = match self {
            Atom::Expr(e) => e.cached_hash_or_compute(),
            Atom::Stmt(s) => s.cached_hash_or_compute(),
        };
        if h == -1 {
            h = -2;
        }
        (h & 0xFFFF_FFFF) as u32
    }

    pub fn vvar_id(&self) -> Option<i64> {
        match self {
            Atom::Expr(e) => VVar::of(e).map(|v| v.varid),
            Atom::Stmt(_) => None,
        }
    }
}

pub type AtomKey = Option<(u32, Option<i64>)>;

pub fn atom_key(atom: Option<Atom<'_>>) -> AtomKey {
    atom.map(|a| (a.hash(), a.vvar_id()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Write = 0,
    Read = 1,
    Reference = 2,
    Record = 3,
}

pub struct Config {
    pub bits: u32,
    pub bytes: i64,
    pub byte_width: u32,
    pub sp_offset: Option<i64>,
    pub ip_offset: Option<i64>,
    pub lr_offset: Option<i64>,
    pub quad_fp: bool,
    pub multi_value_returns: bool,
    pub loader_min: u64,
    pub loader_max: u64,
}

pub struct VarTypes {
    pub all: Vec<Ty>,
    pub last: Ty,
}

pub struct PendingPhi {
    pub block: usize,
    pub stmt_idx: usize,
    pub ins_addr: Option<i64>,
    pub phi: Arc<AilExpression>,
    pub tv: Ty,
    pub vvars: Vec<Arc<AilExpression>>,
}

pub struct BlockInfo {
    pub addr: i64,
    pub idx: i64,
    pub idx_py: Py<PyAny>,
    pub stmts: Vec<Py<crate::ailment::ail_stmt::Statement>>,
}

pub struct Engine<'py> {
    pub py: Python<'py>,
    pub sup: Bound<'py, PyAny>,
    pub cfg: Config,
    pub tvs: TypeVars,

    pub vars: Vec<VarInfo>,
    var_index: Bound<'py, PyDict>,
    anno_lists: Vec<VarList>,
    anno_index: FxHashMap<VarList, u32>,
    anno_objs: Vec<Arc<Annotation>>,
    anno_name: Option<Arc<str>>,
    anno_hashes: FxHashMap<i64, u32>,
    tops: FxHashMap<u32, Val>,
    stack_base: Val,

    pub vvar_region: FxHashMap<i64, Val>,
    pub vvar_to_vvar: FxHashMap<i64, i64>,
    /// A map of mapped virtual variable IDs -> the widest sizes of the register or temporary variables whose
    /// virtual variables differ in size.
    pub vvar_sizes: FxHashMap<i64, i64>,
    pub stack: Intervals,
    pub globals: Intervals,
    registers: FxHashMap<i64, Vec<(Option<usize>, Val)>>,
    /// The block that is reading an undefined register. None to make every stored value visible.
    pub reg_read_block: Option<usize>,
    /// A map of mapped virtual variable IDs -> the values of the first reads of undefined register virtual variables.
    pub undefined_vvars: FxHashMap<i64, Val>,
    pub succs: Vec<Vec<usize>>,
    descendants: FxHashMap<usize, FixedBitSet>,

    pub var_tvs: IndexMap<VarId, VarTypes>,
    pub tv2var: FxHashMap<TyKey, VarId>,
    pub stack_offset_tvs: IndexMap<i64, Ty>,
    pub constraints: Vec<Constraint>,
    constraint_keys: FxHashSet<(u8, TyKey, TyKey, TyKey)>,

    stmt_vars: FxHashMap<StmtKey, VarOffsets>,
    atom_vars: FxHashMap<(StmtKey, u32), VarOffsets>,
    ops: Bound<'py, PyList>,
    pub counter_register: u32,
    pub counter_stack: u32,
    pub counter_constant: u32,

    pub blocks: Vec<BlockInfo>,
    pub block: usize,
    pub stmt_idx: usize,
    pub ins_addr: Option<i64>,
    pub tmps: FxHashMap<i64, R>,

    pub pending_phis: Vec<PendingPhi>,
    pub pending_phi_vars: FxHashMap<(usize, usize), VarId>,
    pub early_reads: IndexMap<usize, IndexMap<usize, FxHashSet<i64>>>,
    pub defer_early_reads: bool,
    pub require_ssa: bool,
    pub revisited: Vec<bool>,
    pub variable_typevars: FxHashSet<u32>,
    pub carried_bases: FxHashSet<TyKey>,
    pub reference_spoffset: bool,
    pub extra_ret_tvs: FxHashMap<usize, Ty>,
    pub func_ret_var: Option<VarId>,

    pub hints: FxHashMap<i64, (Ty, bool)>,
    pub stack_region_vars: FxHashMap<i64, (VarId, i64)>,
    artificial: FxHashMap<(i64, i64), bool>,
    obj_cache: FxHashMap<u64, bool>,
    seg_cache: FxHashMap<u64, bool>,
    likely_cache: FxHashMap<u64, bool>,
    pub py_consts: Vec<(Py<PyAny>, u8)>,
    py_const_index: FxHashMap<usize, u32>,

    pub observations: Vec<Observation>,
    pub sinks: Vec<Ty>,
}

pub const CONST_FLOAT: u8 = 1;
pub const CONST_STRUCT_LIKE: u8 = 2;
pub const CONST_ACCEPTED: u8 = 4;

impl<'py> Engine<'py> {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        py: Python<'py>,
        sup: Bound<'py, PyAny>,
        cfg: Config,
        blocks: Vec<BlockInfo>,
        succs: Vec<Vec<usize>>,
        revisited: Vec<bool>,
        vvar_to_vvar: FxHashMap<i64, i64>,
        counters: (u32, u32, u32),
        tv_counter: u32,
    ) -> PyResult<Self> {
        let stack_base = ce(GLOBAL_CONTEXT.bvs("stack_base", cfg.bits))?;
        Ok(Engine {
            py,
            sup,
            cfg,
            tvs: TypeVars::new(tv_counter),
            vars: Vec::new(),
            var_index: PyDict::new(py),
            anno_lists: Vec::new(),
            anno_index: FxHashMap::default(),
            anno_objs: Vec::new(),
            anno_name: None,
            anno_hashes: FxHashMap::default(),
            tops: FxHashMap::default(),
            stack_base,
            vvar_region: FxHashMap::default(),
            vvar_to_vvar,
            vvar_sizes: FxHashMap::default(),
            stack: Intervals::default(),
            globals: Intervals::default(),
            registers: FxHashMap::default(),
            reg_read_block: None,
            undefined_vvars: FxHashMap::default(),
            succs,
            descendants: FxHashMap::default(),
            var_tvs: IndexMap::new(),
            tv2var: FxHashMap::default(),
            stack_offset_tvs: IndexMap::new(),
            constraints: Vec::new(),
            constraint_keys: FxHashSet::default(),
            stmt_vars: FxHashMap::default(),
            atom_vars: FxHashMap::default(),
            ops: PyList::empty(py),
            counter_register: counters.0,
            counter_stack: counters.1,
            counter_constant: counters.2,
            blocks,
            block: 0,
            stmt_idx: 0,
            ins_addr: None,
            tmps: FxHashMap::default(),
            pending_phis: Vec::new(),
            pending_phi_vars: FxHashMap::default(),
            early_reads: IndexMap::new(),
            defer_early_reads: true,
            require_ssa: true,
            revisited,
            variable_typevars: FxHashSet::default(),
            carried_bases: FxHashSet::default(),
            reference_spoffset: false,
            extra_ret_tvs: FxHashMap::default(),
            func_ret_var: None,
            hints: FxHashMap::default(),
            stack_region_vars: FxHashMap::default(),
            artificial: FxHashMap::default(),
            obj_cache: FxHashMap::default(),
            seg_cache: FxHashMap::default(),
            likely_cache: FxHashMap::default(),
            py_consts: Vec::new(),
            py_const_index: FxHashMap::default(),
            observations: Vec::new(),
            sinks: Vec::new(),
        })
    }

    pub fn error(&self, msg: String) -> PyErr {
        match self
            .sup
            .call_method1(intern!(self.py, "error"), (msg.clone(),))
        {
            Ok(exc) => PyErr::from_value(exc),
            Err(_) => PyRuntimeError::new_err(msg),
        }
    }

    // Values

    pub fn top(&mut self, bits: u32) -> PyResult<Val> {
        if let Some(v) = self.tops.get(&bits) {
            return Ok(v.clone());
        }
        let v = ce(GLOBAL_CONTEXT.bvs("top", bits))?;
        self.tops.insert(bits, v.clone());
        Ok(v)
    }

    pub fn top_r(&mut self, bits: u32) -> PyResult<R> {
        Ok(R::new(self.top(bits)?))
    }

    pub fn bvv(&self, value: BigUint, bits: u32) -> PyResult<Val> {
        ce(GLOBAL_CONTEXT.bvv(BitVec::from((value, bits))))
    }

    pub fn bvv_signed(&self, value: &BigInt, bits: u32) -> PyResult<Val> {
        let modulus = BigInt::from(1) << bits;
        let v = ((value % &modulus) + &modulus) % &modulus;
        self.bvv(v.to_biguint().unwrap_or_default(), bits)
    }

    /// The concrete value of a value that is not symbolic.
    pub fn concrete_value(&self, v: &Val) -> PyResult<Option<BigUint>> {
        Ok(match ce(v.simplify_ext(false, false))?.op() {
            AstOp::BVV(bv) => Some(bv.to_biguint()),
            _ => None,
        })
    }

    pub fn concrete_u64(&self, v: &Val) -> PyResult<Option<u64>> {
        Ok(self.concrete_value(v)?.and_then(|b| b.to_u64()))
    }

    /// The annotation of a list of variables. We create the annotation in Python to keep the Python order of
    /// annotations.
    fn annotation_for(&mut self, list: VarList) -> PyResult<(u32, Arc<Annotation>)> {
        if let Some(id) = self.anno_index.get(&list) {
            return Ok((*id, self.anno_objs[*id as usize].clone()));
        }
        let id = self.anno_lists.len() as u32;
        let items: Vec<(i64, &Bound<'py, PyAny>)> = list
            .iter()
            .map(|(off, v)| (*off, self.var_py(*v)))
            .collect();
        let obj = self
            .sup
            .call_method1(intern!(self.py, "annotation"), (items,))?
            .cast_into::<PyAnnotation>()?;
        let anno = PyAnnotation::to_annotation(&obj)?;
        if let AnnotationType::PyAnnotation { name, obj_hash, .. } = anno.type_() {
            if self.anno_name.is_none() {
                self.anno_name = Some(name.clone());
            }
            self.anno_hashes.entry(*obj_hash).or_insert(id);
        }
        self.anno_index.insert(list.clone(), id);
        self.anno_lists.push(list);
        self.anno_objs.push(anno.clone());
        Ok((id, anno))
    }

    pub fn list_id(&mut self, list: VarList) -> PyResult<u32> {
        Ok(self.annotation_for(list)?.0)
    }

    /// Annotate a value with a list of variables.
    pub fn annotate(&mut self, v: &Val, list: VarList) -> PyResult<Val> {
        let (_, anno) = self.annotation_for(list)?;
        ce(v.context()
            .make_ast_exact(v.op().clone(), std::iter::once(anno).collect()))
    }

    /// The variables that a value is annotated with.
    pub fn extract(&self, v: &Val) -> VarList {
        let mut out = Vec::new();
        let Some(own) = &self.anno_name else {
            return out;
        };
        for anno in v.annotations() {
            if let AnnotationType::PyAnnotation { name, obj_hash, .. } = anno.type_()
                && name == own
                && let Some(id) = self.anno_hashes.get(obj_hash)
            {
                out.extend_from_slice(&self.anno_lists[*id as usize]);
            }
        }
        out
    }

    pub fn stack_address(&self, offset: i64) -> PyResult<Val> {
        if offset == 0 {
            return Ok(self.stack_base.clone());
        }
        let off = self.bvv_signed(&BigInt::from(offset), self.cfg.bits)?;
        ce(ce(GLOBAL_CONTEXT.add(&self.stack_base, &off))?.simplify_ext(true, true))
    }

    pub fn is_stack_address(&self, v: &Val) -> bool {
        v.variables().iter().any(|s| s.as_str() == "stack_base")
    }

    fn raw_stack_offset(v: &Val) -> Option<BigInt> {
        match v.op() {
            AstOp::BVS(name, _) => {
                if name.as_str() == "stack_base" {
                    Some(BigInt::from(0))
                } else {
                    None
                }
            }
            AstOp::BVV(bv) => Some(BigInt::from(bv.to_biguint())),
            AstOp::Add(args) => {
                let mut sum = BigInt::from(0);
                for a in args {
                    sum += Self::raw_stack_offset(a)?;
                }
                Some(sum)
            }
            AstOp::Sub(a, b) => Some(Self::raw_stack_offset(a)? - Self::raw_stack_offset(b)?),
            _ => None,
        }
    }

    /// The stack offset of a value. None if the value is not a stack address.
    pub fn stack_offset(&self, v: &Val) -> Option<i64> {
        if !self.is_stack_address(v) {
            return None;
        }
        let val = Self::raw_stack_offset(v)?;
        let modulus = BigInt::from(1) << self.cfg.bits;
        let half = BigInt::from(1) << (self.cfg.bits - 1);
        let mut val = ((val % &modulus) + &modulus) % &modulus;
        if val >= half {
            val -= modulus;
        }
        val.to_i64()
    }

    // Loader

    fn loader_query(
        cache: &mut FxHashMap<u64, bool>,
        sup: &Bound<'py, PyAny>,
        name: &Bound<'py, pyo3::types::PyString>,
        min: u64,
        max: u64,
        addr: u64,
    ) -> PyResult<bool> {
        if addr < min || addr > max {
            return Ok(false);
        }
        if let Some(r) = cache.get(&addr) {
            return Ok(*r);
        }
        let r: bool = sup.call_method1(name, (addr,))?.extract()?;
        cache.insert(addr, r);
        Ok(r)
    }

    pub fn object_containing(&mut self, addr: u64) -> PyResult<bool> {
        Self::loader_query(
            &mut self.obj_cache,
            &self.sup,
            intern!(self.py, "object_containing"),
            self.cfg.loader_min,
            self.cfg.loader_max,
            addr,
        )
    }

    pub fn segment_containing(&mut self, addr: u64) -> PyResult<bool> {
        Self::loader_query(
            &mut self.seg_cache,
            &self.sup,
            intern!(self.py, "segment_containing"),
            self.cfg.loader_min,
            self.cfg.loader_max,
            addr,
        )
    }

    pub fn likely_pointer(&mut self, addr: i128) -> PyResult<bool> {
        if addr < 0 || addr > u64::MAX as i128 {
            return Ok(false);
        }
        Self::loader_query(
            &mut self.likely_cache,
            &self.sup,
            intern!(self.py, "likely_pointer"),
            self.cfg.loader_min,
            self.cfg.loader_max,
            addr as u64,
        )
    }

    /// The address of a value if the value is the address of a global variable. None otherwise.
    pub fn global_address(&mut self, v: &Val) -> PyResult<Option<u64>> {
        if let AstOp::BVV(bv) = v.op()
            && let Some(addr) = bv.to_biguint().to_u64()
            && self.object_containing(addr)?
        {
            return Ok(Some(addr));
        }
        Ok(None)
    }

    pub fn is_artificial_register(&mut self, offset: i64, size: i64) -> PyResult<bool> {
        if let Some(r) = self.artificial.get(&(offset, size)) {
            return Ok(*r);
        }
        let r: bool = self
            .sup
            .call_method1(intern!(self.py, "is_artificial_register"), (offset, size))?
            .extract()?;
        self.artificial.insert((offset, size), r);
        Ok(r)
    }

    // Variables

    /// The identifier of a variable that Python created.
    pub fn import_var(&mut self, var: &Bound<'py, PyAny>) -> PyResult<VarId> {
        if let Some(id) = self.var_index.get_item(var)? {
            return id.extract();
        }
        let (kind, a, size): (u8, i128, i64) = self
            .sup
            .call_method1(intern!(self.py, "describe"), (var,))?
            .extract()?;
        let kind = match kind {
            0 => VarKind::Reg(a as i64),
            1 => VarKind::Stack(a as i64),
            2 => VarKind::Mem(a),
            3 => VarKind::ComboReg,
            4 => VarKind::Const,
            _ => VarKind::Other,
        };
        let id = self.vars.len() as VarId;
        self.vars.push(VarInfo {
            py: var.clone().unbind(),
            kind,
            size,
        });
        self.var_index.set_item(var, id)?;
        Ok(id)
    }

    fn add_var(&mut self, var: Bound<'py, PyAny>, kind: VarKind, size: i64) -> PyResult<VarId> {
        if let Some(id) = self.var_index.get_item(&var)? {
            return id.extract();
        }
        let id = self.vars.len() as VarId;
        self.var_index.set_item(&var, id)?;
        self.vars.push(VarInfo {
            py: var.unbind(),
            kind,
            size,
        });
        Ok(id)
    }

    pub fn var_py(&self, id: VarId) -> &Bound<'py, PyAny> {
        self.vars[id as usize].py.bind(self.py)
    }

    pub fn var_size(&self, id: VarId) -> i64 {
        self.vars[id as usize].size
    }

    pub fn var_kind(&self, id: VarId) -> VarKind {
        self.vars[id as usize].kind
    }

    pub fn new_register_var(&mut self, reg: i64, size: i64) -> PyResult<VarId> {
        let ident = format!("ir_{}", self.counter_register);
        self.counter_register += 1;
        let var = self
            .sup
            .call_method1(intern!(self.py, "new_register"), (reg, size, ident))?;
        self.add_var(var, VarKind::Reg(reg), size)
    }

    pub fn new_stack_var(&mut self, offset: i64, size: i64, region: bool) -> PyResult<VarId> {
        let ident = format!("is_{}", self.counter_stack);
        self.counter_stack += 1;
        let var = self
            .sup
            .call_method1(intern!(self.py, "new_stack"), (offset, size, ident, region))?;
        let offset = if offset > 0x100_0000 {
            var.getattr(intern!(self.py, "offset"))?.extract()?
        } else {
            offset
        };
        self.add_var(var, VarKind::Stack(offset), size)
    }

    pub fn new_combo_var(&mut self, regs: Vec<i64>, size: i64) -> PyResult<VarId> {
        let ident = format!("ir_{}", self.counter_register);
        self.counter_register += 1;
        let var = self
            .sup
            .call_method1(intern!(self.py, "new_combo"), (regs, size, ident))?;
        self.add_var(var, VarKind::ComboReg, size)
    }

    pub fn new_const_var(&mut self, size: i64, value: &BigInt) -> PyResult<VarId> {
        let ident = format!("ic_{}", self.counter_constant);
        self.counter_constant += 1;
        let var = self
            .sup
            .call_method1(intern!(self.py, "new_const"), (size, ident, value.clone()))?;
        self.add_var(var, VarKind::Const, size)
    }

    pub fn new_global_var(&mut self, addr: u64, size: i64, set: bool) -> PyResult<VarId> {
        let var = self
            .sup
            .call_method1(intern!(self.py, "g_new"), (addr, size, set))?;
        self.add_var(var, VarKind::Mem(addr as i128), size)
    }

    // The variable manager of the function

    fn key(&self) -> (i64, i64, usize) {
        let b = &self.blocks[self.block];
        (b.addr, b.idx, self.stmt_idx)
    }

    /// The variable that Python gets first when it iterates a set of the variables.
    pub fn first_of_set(&mut self, mut vars: Vec<VarId>) -> PyResult<Option<VarId>> {
        let mut seen = FxHashSet::default();
        vars.retain(|v| seen.insert(*v));
        if vars.len() <= 1 {
            return Ok(vars.first().copied());
        }
        let objs: Vec<&Bound<'py, PyAny>> = vars.iter().map(|v| self.var_py(*v)).collect();
        let first = self
            .sup
            .call_method1(intern!(self.py, "first_of_set"), (objs,))?;
        Ok(Some(self.import_var(&first)?))
    }

    /// The variable and the offset that Python gets first when it iterates a set of the kept pairs.
    pub fn first_of_pairs(
        &mut self,
        pairs: &[(i64, VarId)],
        keep: &[bool],
    ) -> PyResult<Option<(VarId, Option<i64>)>> {
        let mut kept = pairs.iter().zip(keep).filter(|(_, k)| **k).map(|(p, _)| *p);
        let Some(first) = kept.next() else {
            return Ok(None);
        };
        if kept.all(|p| p == first) {
            return Ok(Some((first.1, Some(first.0))));
        }
        let objs: Vec<(i64, &Bound<'py, PyAny>)> =
            pairs.iter().map(|(o, v)| (*o, self.var_py(*v))).collect();
        let (var, off): (Bound<'py, PyAny>, i64) = self
            .sup
            .call_method1(intern!(self.py, "first_of_pairs"), (objs, keep.to_vec()))?
            .extract()?;
        Ok(Some((self.import_var(&var)?, Some(off))))
    }

    /// The variables that Python finds for the current statement, in the order in which Python iterates them.
    fn fm_find(&mut self, atom_hash: Option<u32>, memory: bool) -> PyResult<VarOffsets> {
        self.flush()?;
        let b = &self.blocks[self.block];
        let found = self.sup.call_method1(
            intern!(self.py, "fm_find"),
            (
                b.addr,
                b.idx_py.bind(self.py),
                self.stmt_idx,
                atom_hash,
                memory,
            ),
        )?;
        let mut out = Vec::new();
        for item in found.try_iter()? {
            let (var, off): (Bound<'py, PyAny>, Option<i64>) = item?.extract()?;
            out.push((self.import_var(&var)?, off));
        }
        Ok(out)
    }

    /// The variables that are recorded at the current statement. `memory` selects stack and global variables,
    /// otherwise register variables.
    pub fn find_by_stmt(&mut self, memory: bool) -> PyResult<VarOffsets> {
        let Some(entries) = self.stmt_vars.get(&self.key()) else {
            return Ok(Vec::new());
        };
        if entries.len() > 1 {
            return self.fm_find(None, memory);
        }
        Ok(entries
            .iter()
            .filter(|(v, _)| match self.var_kind(*v) {
                VarKind::Stack(_) | VarKind::Mem(_) => memory,
                VarKind::Reg(_) => !memory,
                _ => false,
            })
            .copied()
            .collect())
    }

    /// The variables that are recorded for an atom of the current statement.
    pub fn find_by_atom(&mut self, atom: Atom<'_>) -> PyResult<VarOffsets> {
        let hash = atom.hash();
        let Some(entries) = self.atom_vars.get(&(self.key(), hash)) else {
            return Ok(Vec::new());
        };
        if entries.len() > 1 {
            return self.fm_find(Some(hash), false);
        }
        Ok(entries.clone())
    }

    /// Add a variable that the variable manager of the function already has at a statement.
    pub fn import_record(
        &mut self,
        block: usize,
        stmt_idx: usize,
        atom_hash: Option<u32>,
        var: VarId,
        offset: Option<i64>,
    ) {
        let b = &self.blocks[block];
        let key = (b.addr, b.idx, stmt_idx);
        let entry = (var, offset);
        let entries = match atom_hash {
            Some(hash) => self.atom_vars.entry((key, hash)).or_default(),
            None => self.stmt_vars.entry(key).or_default(),
        };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }

    pub fn fm_add_variable(&mut self, sort: u8, start: i64, var: VarId) -> PyResult<()> {
        self.ops.append((0u8, sort, start, self.var_py(var)))
    }

    pub fn fm_set_variable(&mut self, sort: u8, start: i64, var: VarId) -> PyResult<()> {
        self.ops.append((1u8, sort, start, self.var_py(var)))
    }

    /// Record an access to a variable of the function. `Access::Record` records the variable itself.
    pub fn fm_access(
        &mut self,
        access: Access,
        var: VarId,
        offset: Option<i64>,
        atom: AtomKey,
    ) -> PyResult<()> {
        let key = self.key();
        let entry = (var, offset);
        let stmt_entries = self.stmt_vars.entry(key).or_default();
        if !stmt_entries.contains(&entry) {
            stmt_entries.push(entry);
        }
        if let Some((hash, _)) = atom {
            let atom_entries = self.atom_vars.entry((key, hash)).or_default();
            if !atom_entries.contains(&entry) {
                atom_entries.push(entry);
            }
        }
        let b = &self.blocks[self.block];
        self.ops.append((
            2u8 + access as u8,
            self.var_py(var),
            offset,
            b.addr,
            b.idx_py.bind(self.py),
            self.stmt_idx,
            self.ins_addr,
            atom.map(|a| a.0),
            atom.and_then(|a| a.1),
        ))
    }

    /// Remove the record of a variable for an atom of the current statement.
    pub fn fm_remove_by_atom(&mut self, var: VarId, atom: AtomKey) -> PyResult<()> {
        let key = self.key();
        if let Some(entries) = self.stmt_vars.get_mut(&key) {
            entries.retain(|(v, _)| *v != var);
            if entries.is_empty() {
                self.stmt_vars.remove(&key);
            }
        }
        if let Some((hash, _)) = atom
            && let Some(entries) = self.atom_vars.get_mut(&(key, hash))
        {
            entries.retain(|(v, _)| *v != var);
            if entries.is_empty() {
                self.atom_vars.remove(&(key, hash));
            }
        }
        let b = &self.blocks[self.block];
        self.ops.append((
            6u8,
            self.var_py(var),
            b.addr,
            b.idx_py.bind(self.py),
            self.stmt_idx,
            atom.map(|a| a.0),
        ))
    }

    /// Bind a stack virtual variable that a call defines to a variable, without an access at the call.
    pub fn fm_bind_clobbered(
        &mut self,
        var: VarId,
        offset: Option<i64>,
        varid: i64,
        stack_offset: i64,
        bits: i64,
    ) -> PyResult<()> {
        self.ops
            .append((8u8, self.var_py(var), offset, varid, stack_offset, bits))
    }

    pub fn fm_phi(&mut self, var: VarId, sub: VarId) -> PyResult<()> {
        self.ops.append((7u8, self.var_py(var), self.var_py(sub)))
    }

    /// Apply the pending operations to the variable manager of the function.
    pub fn flush(&mut self) -> PyResult<()> {
        if !self.ops.is_empty() {
            self.sup
                .call_method1(intern!(self.py, "fm_apply"), (&self.ops,))?;
            self.ops = PyList::empty(self.py);
        }
        Ok(())
    }

    /// The stack variables at a stack offset.
    pub fn fm_stack_vars_at(&mut self, offset: i64) -> PyResult<Vec<VarId>> {
        self.flush()?;
        let found = self
            .sup
            .call_method1(intern!(self.py, "fm_stack_vars_at"), (offset,))?;
        let mut out = Vec::new();
        for var in found.try_iter()? {
            out.push(self.import_var(&var?)?);
        }
        Ok(out)
    }

    pub fn fm_input_variables(&mut self) -> PyResult<Vec<VarId>> {
        self.flush()?;
        let found = self
            .sup
            .call_method0(intern!(self.py, "fm_input_variables"))?;
        let mut out = Vec::new();
        for var in found.try_iter()? {
            out.push(self.import_var(&var?)?);
        }
        Ok(out)
    }

    // The global variable manager

    pub fn g_vars_at(&mut self, addr: u64) -> PyResult<Vec<VarId>> {
        let found = self
            .sup
            .call_method1(intern!(self.py, "g_vars_at"), (addr,))?;
        let mut out = Vec::new();
        for var in found.try_iter()? {
            out.push(self.import_var(&var?)?);
        }
        Ok(out)
    }

    /// The variables that the global variable manager recorded at the current statement, or for an atom of the
    /// current statement. Each entry has the variable, the recorded offset, and the constant byte offset of an
    /// offset that is an `(index, element size)` pair.
    pub fn g_find(&mut self, atom: Option<Atom<'_>>) -> PyResult<Vec<GlobalRecord>> {
        let b = &self.blocks[self.block];
        let found = self.sup.call_method1(
            intern!(self.py, "g_find"),
            (
                b.addr,
                b.idx_py.bind(self.py),
                self.stmt_idx,
                atom.map(|a| a.hash()),
            ),
        )?;
        let mut out = Vec::new();
        for item in found.try_iter()? {
            let (var, off, digest): (Bound<'py, PyAny>, Py<PyAny>, Option<i128>) =
                item?.extract()?;
            out.push((self.import_var(&var)?, off, digest));
        }
        Ok(out)
    }

    pub fn g_access(
        &mut self,
        access: Access,
        var: VarId,
        offset: &Bound<'py, PyAny>,
        atom: AtomKey,
    ) -> PyResult<()> {
        let b = &self.blocks[self.block];
        self.sup.call_method1(
            intern!(self.py, "g_access"),
            (
                access as u8,
                self.var_py(var),
                offset,
                b.addr,
                b.idx_py.bind(self.py),
                self.stmt_idx,
                self.ins_addr,
                atom.map(|a| a.0),
                atom.and_then(|a| a.1),
            ),
        )?;
        Ok(())
    }

    pub fn int_or_none(&self, offset: Option<i64>) -> PyResult<Bound<'py, PyAny>> {
        offset.into_bound_py_any(self.py)
    }

    // The stores of the state

    pub fn byte_size(&self, v: &Val) -> i64 {
        v.size().div_ceil(self.cfg.byte_width) as i64
    }

    pub fn stack_variables_at(&self, offset: i64, size: i64) -> Option<VarList> {
        Self::load_intervals(&self.stack, &self.anno_lists, offset as i128, size)
    }

    pub fn global_variables_at(&self, addr: i128, size: i64) -> Option<VarList> {
        Self::load_intervals(&self.globals, &self.anno_lists, addr, size)
    }

    fn load_intervals(
        store: &Intervals,
        lists: &[VarList],
        start: i128,
        size: i64,
    ) -> Option<VarList> {
        let ids = store.load(start, size)?;
        if ids.len() == 1 {
            return Some(lists[ids[0] as usize].clone());
        }
        let mut found: VarList = Vec::new();
        for id in ids {
            for entry in &lists[id as usize] {
                if !found.contains(entry) {
                    found.push(*entry);
                }
            }
        }
        Some(found)
    }

    pub fn stack_store(&mut self, offset: i64, data: &Val) -> PyResult<()> {
        let list = self.extract(data);
        let id = self.list_id(list)?;
        let size = self.byte_size(data);
        self.stack.store(offset as i128, size, id);
        Ok(())
    }

    pub fn global_store(&mut self, addr: i128, data: &Val) -> PyResult<()> {
        let list = self.extract(data);
        let id = self.list_id(list)?;
        let size = self.byte_size(data);
        self.globals.store(addr, size, id);
        Ok(())
    }

    pub fn stack_pin(&mut self, offset: i64, var: VarId, keep_existing: bool) -> PyResult<()> {
        if keep_existing && self.stack.load(offset as i128, 1).is_some() {
            return Ok(());
        }
        let id = self.list_id(vec![(0, var)])?;
        self.stack.store(offset as i128, 1, id);
        Ok(())
    }

    fn is_visible(&mut self, src: Option<usize>) -> bool {
        let (Some(src), Some(cur)) = (src, self.reg_read_block) else {
            return true;
        };
        if src == cur {
            return true;
        }
        if !self.descendants.contains_key(&src) {
            let mut seen = FixedBitSet::with_capacity(self.succs.len());
            let mut stack: Vec<usize> = self.succs[src].clone();
            while let Some(n) = stack.pop() {
                if n != src && !seen.put(n) {
                    stack.extend(self.succs[n].iter().copied());
                }
            }
            self.descendants.insert(src, seen);
        }
        self.descendants[&src].contains(cur)
    }

    /// Load a value from a register. None if no value is stored.
    pub fn register_load(&mut self, offset: i64, size: i64) -> PyResult<Option<Val>> {
        let Some(entries) = self.registers.get(&offset) else {
            return Ok(None);
        };
        let entries = entries.clone();
        let Some(value) = entries
            .into_iter()
            .find(|(src, _)| self.is_visible(*src))
            .map(|(_, v)| v)
        else {
            return Ok(None);
        };
        let bits = size as u32 * self.cfg.byte_width;
        if value.size() == bits {
            return Ok(Some(value));
        }
        if value.size() < bits {
            return Ok(None);
        }
        let list = self.extract(&value);
        let top = self.top(bits)?;
        Ok(Some(self.annotate(&top, list)?))
    }

    pub fn register_store(&mut self, offset: i64, data: Val) {
        let src = self.reg_read_block;
        self.registers.entry(offset).or_default().push((src, data));
    }

    // Types

    pub fn add_constraint(&mut self, c: Constraint) {
        if self.constraint_keys.insert(c.key()) {
            self.constraints.push(c);
        }
    }

    pub fn sub(&mut self, a: Ty, b: Ty) {
        self.add_constraint(Constraint::Sub(a, b));
    }

    pub fn has_tv(&self, var: VarId) -> bool {
        self.var_tvs.contains_key(&var)
    }

    /// The latest type variable of a variable.
    pub fn tv_of(&self, var: VarId) -> Ty {
        self.var_tvs[&var].last
    }

    /// Add a type variable to a variable.
    pub fn add_tv(&mut self, var: VarId, tv: Ty, latest: bool) {
        match self.var_tvs.get_mut(&var) {
            Some(entry) => {
                if entry.all.iter().any(|t| t.key == tv.key) {
                    return;
                }
                entry.all.push(tv);
                if latest {
                    entry.last = tv;
                }
            }
            None => {
                self.var_tvs.insert(
                    var,
                    VarTypes {
                        all: vec![tv],
                        last: tv,
                    },
                );
            }
        }
        self.tv2var.insert(tv.key, var);
    }

    /// The type variable of a variable. We create the type variable if the variable does not have one.
    pub fn ensure_tv(&mut self, var: VarId) -> Ty {
        if self.has_tv(var) {
            self.tv_of(var)
        } else {
            let tv = self.tvs.new_tv();
            self.add_tv(var, tv, true);
            tv
        }
    }

    pub fn int_ty(bits: u32) -> Ty {
        Ty::constant(ConstKey::int(bits))
    }

    pub fn signed_ty(bits: u32) -> Ty {
        Ty::constant(ConstKey::signed(bits))
    }

    pub fn unsigned_ty(bits: u32) -> Ty {
        Ty::constant(ConstKey::unsigned(bits))
    }

    pub fn top_ty() -> Ty {
        Ty::constant(ConstKey::Top)
    }

    /// The float type of a bit width. None if no float type has the bit width.
    pub fn fp_type(&self, bits: u32) -> Option<Ty> {
        match bits {
            128 => self.cfg.quad_fp.then(|| Ty::constant(ConstKey::Float(128))),
            32 | 64 | 80 => Some(Ty::constant(ConstKey::Float(bits))),
            _ => None,
        }
    }

    pub fn is_float(&self, ty: &Ty) -> bool {
        match ty.key {
            TyKey::Const(ConstKey::Float(_)) => true,
            TyKey::Const(ConstKey::Py(i)) => self.py_consts[i as usize].1 & CONST_FLOAT != 0,
            _ => false,
        }
    }

    /// The type of an object that the type translator returned, with its flags.
    pub fn import_ty(&mut self, obj: &Bound<'py, PyAny>) -> PyResult<(Ty, u8)> {
        // Equal type constants can have different names, so we tell type constants apart by identity
        let key = obj.as_ptr() as usize;
        if let Some(idx) = self.py_const_index.get(&key) {
            return Ok((
                Ty::constant(ConstKey::Py(*idx)),
                self.py_consts[*idx as usize].1,
            ));
        }
        let flags: u8 = self
            .sup
            .call_method1(intern!(self.py, "classify_type"), (obj,))?
            .extract()?;
        let idx = self.py_consts.len() as u32;
        self.py_consts.push((obj.clone().unbind(), flags));
        self.py_const_index.insert(key, idx);
        Ok((Ty::constant(ConstKey::Py(idx)), flags))
    }

    /// Create the type variable of a load or a store at an offset of a pointer type variable.
    pub fn access_tv(
        &mut self,
        tv: Ty,
        is_store: bool,
        size: Option<i64>,
        offset: i128,
    ) -> PyResult<Ty> {
        let mut tv = tv;
        let mut offset = offset;
        if tv.is_derived() {
            let labels = self.tvs.labels_of(&tv).to_vec();
            let delta = match labels.last() {
                Some(Label::AddN(n)) => Some(*n),
                Some(Label::SubN(n)) => Some(-*n),
                _ => None,
            };
            if let Some(delta) = delta {
                offset += delta;
                let base = TypeVars::ty_of_key(self.tvs.base_of(&tv));
                tv = if labels.len() == 1 {
                    base
                } else {
                    self.tvs.new_dtv(base, labels[..labels.len() - 1].to_vec())
                };
            }
        }
        let lbl = if is_store { Label::Store } else { Label::Load };
        let bits = match size {
            Some(size) if 0 < size && size <= MAX_ACCESS_SIZE => size * self.cfg.byte_width as i64,
            _ => MAX_POINTSTO_BITS,
        };

        if offset < 0 {
            if self.likely_pointer(offset + (1i128 << self.cfg.bits))? {
                return Ok(self.tvs.new_tv());
            }
        } else if offset >= 4096 && self.likely_pointer(offset)? {
            return Ok(self.tvs.new_tv());
        }
        if !(-MAX_FIELD_OFFSET..=MAX_FIELD_OFFSET).contains(&offset) {
            return Ok(self.tvs.new_tv());
        }
        Ok(self
            .tvs
            .new_dtv(tv, vec![lbl, Label::HasField(bits, offset as i64)]))
    }

    /// Mark the type variable of a global object as an array.
    pub fn mark_global_array(&mut self, tv: Ty) {
        let is_array = self.tvs.new_dtv(tv, vec![Label::IsArray]);
        self.add_constraint(Constraint::Exist(is_array));
    }
}

#[cfg(test)]
mod tests {
    use super::Intervals;

    #[test]
    fn store_splits_overlapping_intervals() {
        let mut store = Intervals::default();
        store.store(0, 8, 1);
        store.store(2, 2, 2);
        assert_eq!(store.load(0, 2), Some(vec![1]));
        assert_eq!(store.load(2, 2), Some(vec![2]));
        assert_eq!(store.load(0, 8), Some(vec![1, 2, 1]));
    }

    #[test]
    fn load_requires_full_coverage() {
        let mut store = Intervals::default();
        store.store(-8, 4, 1);
        store.store(0, 4, 2);
        assert_eq!(store.load(-8, 4), Some(vec![1]));
        assert_eq!(store.load(-8, 8), None);
        assert_eq!(store.load(-4, 8), None);
        assert_eq!(store.load(4, 1), None);
    }

    #[test]
    fn store_ignores_empty_ranges() {
        let mut store = Intervals::default();
        store.store(0, 0, 1);
        assert_eq!(store.load(0, 1), None);
    }
}
