//! The native engine of `VariableRecoverySSA`.

mod base;
mod engine;
mod handlers;
mod types;

use std::collections::HashMap;

use pyo3::intern;
use pyo3::types::{PyList, PyTuple};
use rustc_hash::FxHashMap;

use crate::ailment::ail_stmt::Statement;
use crate::ailment::block::Block;
use crate::claripy::prelude::*;
use engine::{Atom, BlockInfo, CONST_STRUCT_LIKE, Config, Engine, VVar, ce};
use types::{ConstKey, Constraint, Label, Ty, TyKey};

/// The tag, the value and the instance of a type.
type EncodedTy = (u8, i64, u32);

/// The tag of an encoded label of a derived type variable.
#[pyclass(
    eq,
    eq_int,
    module = "angr.rustylib.variable_recovery_ssa",
    name = "LabelTag"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelTag {
    #[pyo3(name = "ADD_N")]
    AddN = 0,
    #[pyo3(name = "SUB_N")]
    SubN = 1,
    #[pyo3(name = "CONVERT_TO")]
    ConvertTo = 2,
    #[pyo3(name = "REINTERPRET_AS")]
    ReinterpretAs = 3,
    #[pyo3(name = "HAS_FIELD")]
    HasField = 4,
    #[pyo3(name = "LOAD")]
    Load = 5,
    #[pyo3(name = "STORE")]
    Store = 6,
    #[pyo3(name = "IS_ARRAY")]
    IsArray = 7,
}

/// The tag of an encoded type variable or type constant.
#[pyclass(
    eq,
    eq_int,
    module = "angr.rustylib.variable_recovery_ssa",
    name = "TypeTag"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeTag {
    #[pyo3(name = "VAR")]
    Var = 0,
    #[pyo3(name = "DERIVED")]
    Derived = 1,
    #[pyo3(name = "INT")]
    Int = 2,
    #[pyo3(name = "SINT")]
    SInt = 3,
    #[pyo3(name = "UINT")]
    UInt = 4,
    #[pyo3(name = "FLOAT")]
    Float = 5,
    #[pyo3(name = "TOP")]
    Top = 6,
    #[pyo3(name = "PY_CONST")]
    PyConst = 7,
}

/// The kind of an encoded type constraint.
#[pyclass(
    eq,
    eq_int,
    module = "angr.rustylib.variable_recovery_ssa",
    name = "ConstraintKind"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstraintKind {
    #[pyo3(name = "SUBTYPE")]
    Subtype = 0,
    #[pyo3(name = "EQUIVALENCE")]
    Equivalence = 1,
    #[pyo3(name = "ADD")]
    Add = 2,
    #[pyo3(name = "SUB")]
    Sub = 3,
    #[pyo3(name = "EXISTENCE")]
    Existence = 4,
}

fn encode_key(key: TyKey) -> (u8, i64) {
    match key {
        TyKey::Var(id) => (TypeTag::Var as u8, id as i64),
        TyKey::Derived(idx) => (TypeTag::Derived as u8, idx as i64),
        TyKey::Const(ConstKey::Int(b)) => (TypeTag::Int as u8, b as i64),
        TyKey::Const(ConstKey::SInt(b)) => (TypeTag::SInt as u8, b as i64),
        TyKey::Const(ConstKey::UInt(b)) => (TypeTag::UInt as u8, b as i64),
        TyKey::Const(ConstKey::Float(b)) => (TypeTag::Float as u8, b as i64),
        TyKey::Const(ConstKey::Top) => (TypeTag::Top as u8, 0),
        TyKey::Const(ConstKey::Py(idx)) => (TypeTag::PyConst as u8, idx as i64),
    }
}

fn encode(ty: &Ty) -> EncodedTy {
    let (tag, value) = encode_key(ty.key);
    (tag, value, ty.inst)
}

fn encode_label<'py>(py: Python<'py>, label: &Label) -> PyResult<Bound<'py, PyAny>> {
    match label {
        Label::AddN(n) => (LabelTag::AddN, *n).into_bound_py_any(py),
        Label::SubN(n) => (LabelTag::SubN, *n).into_bound_py_any(py),
        Label::ConvertTo(bits) => (LabelTag::ConvertTo, *bits).into_bound_py_any(py),
        Label::ReinterpretAs(to_type, bits) => {
            (LabelTag::ReinterpretAs, to_type.as_str(), *bits).into_bound_py_any(py)
        }
        Label::HasField(bits, offset) => (LabelTag::HasField, *bits, *offset).into_bound_py_any(py),
        Label::Load => (LabelTag::Load,).into_bound_py_any(py),
        Label::Store => (LabelTag::Store,).into_bound_py_any(py),
        Label::IsArray => (LabelTag::IsArray,).into_bound_py_any(py),
    }
}

fn encode_constraint(c: &Constraint) -> (u8, Vec<EncodedTy>) {
    let kind = match c {
        Constraint::Sub(..) => ConstraintKind::Subtype as u8,
        Constraint::Equiv(..) => ConstraintKind::Equivalence as u8,
        Constraint::Add(..) => ConstraintKind::Add as u8,
        Constraint::SubN(..) => ConstraintKind::Sub as u8,
        Constraint::Exist(..) => ConstraintKind::Existence as u8,
    };
    (kind, c.types().iter().map(encode).collect())
}

impl<'py> Engine<'py> {
    fn resolve_pending_phi_sources(&mut self) -> PyResult<()> {
        let pending_phis = std::mem::take(&mut self.pending_phis);
        for pending in &pending_phis {
            self.block = pending.block;
            self.stmt_idx = pending.stmt_idx;
            self.ins_addr = pending.ins_addr;
            let variable = self
                .pending_phi_vars
                .get(&(pending.block, pending.stmt_idx))
                .copied();
            for vvar_expr in &pending.vvars {
                let vv = VVar::of(vvar_expr).expect("a virtual variable");
                let mapped = self.mapped_vvarid(vv.varid);
                let r = self.read_from_vvar(&vv, Some(Atom::Expr(vvar_expr)), mapped)?;
                if let Some(tv) = r.tv {
                    self.sub(pending.tv, tv);
                }
                if let Some(variable) = variable {
                    self.link_phi_source(variable, &pending.phi, &vv)?;
                }
            }
        }
        self.pending_phi_vars.clear();
        Ok(())
    }

    fn replay_early_reads(&mut self) -> PyResult<()> {
        self.defer_early_reads = false;
        self.require_ssa = false;
        let early_reads = std::mem::take(&mut self.early_reads);
        for (block, stmts) in early_reads {
            let whitelist: Vec<usize> = stmts
                .iter()
                .filter(|(_, ids)| ids.iter().any(|id| self.vvar_region.contains_key(id)))
                .map(|(stmt_idx, _)| *stmt_idx)
                .collect();
            if !whitelist.is_empty() {
                self.process_block(block, Some(&whitelist))?;
            }
        }
        Ok(())
    }

    fn export(&mut self) -> PyResult<Bound<'py, PyTuple>> {
        self.flush()?;
        let py = self.py;

        let derived = PyList::empty(py);
        for d in &self.tvs.derived {
            let labels = PyList::empty(py);
            for label in &d.labels {
                labels.append(encode_label(py, label)?)?;
            }
            derived.append((encode_key(d.base), labels))?;
        }

        let constraints: Vec<(u8, Vec<EncodedTy>)> =
            self.constraints.iter().map(encode_constraint).collect();

        let var_tvs = PyList::empty(py);
        for (var, entry) in &self.var_tvs {
            let all: Vec<EncodedTy> = entry.all.iter().map(encode).collect();
            var_tvs.append((self.var_py(*var), all, encode(&entry.last)))?;
        }

        let stack_offset_tvs: Vec<(i64, EncodedTy)> = self
            .stack_offset_tvs
            .iter()
            .map(|(o, t)| (*o, encode(t)))
            .collect();

        let observations = PyList::empty(py);
        for (tv, callee, arg_idx, arg_type, value_id) in &self.observations {
            observations.append((
                encode(tv),
                callee.bind(py),
                *arg_idx,
                arg_type.bind(py),
                *value_id,
            ))?;
        }
        let sinks: Vec<EncodedTy> = self.sinks.iter().map(encode).collect();

        let py_consts = PyList::empty(py);
        for (obj, _) in &self.py_consts {
            py_consts.append(obj.bind(py))?;
        }

        PyTuple::new(
            py,
            [
                derived.into_any(),
                self.tvs.inst_managed_ids.clone().into_bound_py_any(py)?,
                constraints.into_bound_py_any(py)?,
                var_tvs.into_any(),
                stack_offset_tvs.into_bound_py_any(py)?,
                observations.into_any(),
                sinks.into_bound_py_any(py)?,
                py_consts.into_any(),
                (
                    self.counter_register,
                    self.counter_stack,
                    self.counter_constant,
                )
                    .into_bound_py_any(py)?,
                self.tvs.counter.into_bound_py_any(py)?,
            ],
        )
    }
}

/// Run the engine of `VariableRecoverySSA` on the blocks of a function.
///
/// :param support:     The object that gives access to the variable managers, the loader and the prototypes.
/// :param blocks:      The blocks in the order in which the engine processes the blocks.
/// :param successors:  The indices of the successors of each block.
/// :param flags:       For each block, whether VariableRecoveryFast visited the block twice, and whether the function
///                     entry reaches the block.
/// :param records:     The variables that the variable manager of the function already has at statements. Each record
///                     has the index of the block, the index of the statement, the hash of the atom, the variable and
///                     the offset.
/// :param vvar_sizes:  A dict of mapped virtual variable IDs -> the widest sizes of the register or temporary
///                     variables whose virtual variables differ in size.
#[pyfunction]
#[expect(clippy::too_many_arguments, clippy::type_complexity)]
fn run<'py>(
    py: Python<'py>,
    support: Bound<'py, PyAny>,
    blocks: Vec<Bound<'py, Block>>,
    successors: Vec<Vec<usize>>,
    flags: Vec<(bool, bool)>,
    config: (
        i64,
        u32,
        i64,
        u32,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        bool,
        bool,
        u64,
        u64,
    ),
    initial_registers: Vec<(i64, u8, i128, u32)>,
    return_address: Option<(Bound<'py, PyAny>, i64)>,
    arguments: Vec<(i64, Bound<'py, PyAny>, u32, u8, i64)>,
    func_ret_var: Option<Bound<'py, PyAny>>,
    vvar_to_vvar: HashMap<i64, i64>,
    type_hints: Vec<(i64, Bound<'py, PyAny>)>,
    stack_region_vars: Vec<(i64, Bound<'py, PyAny>, i64)>,
    counters: (u32, u32, u32),
    tv_counter: u32,
    records: Vec<(usize, usize, Option<u32>, Bound<'py, PyAny>, Option<i64>)>,
    vvar_sizes: HashMap<i64, i64>,
) -> PyResult<Bound<'py, PyTuple>> {
    let cfg = Config {
        bits: config.1,
        bytes: config.2,
        byte_width: config.3,
        sp_offset: config.4,
        ip_offset: config.5,
        lr_offset: config.6,
        quad_fp: config.7,
        multi_value_returns: config.8,
        loader_min: config.9,
        loader_max: config.10,
    };
    let bits = cfg.bits;

    let mut infos = Vec::with_capacity(blocks.len());
    for block in &blocks {
        let idx_py = block.getattr(intern!(py, "idx"))?.unbind();
        let b = block.borrow();
        let mut stmts = Vec::new();
        for item in b.statements.bind(py).iter() {
            stmts.push(item.cast_into::<Statement>()?.unbind());
        }
        infos.push(BlockInfo {
            addr: b.addr,
            idx: b.idx,
            idx_py,
            stmts,
        });
    }

    let revisited: Vec<bool> = flags.iter().map(|f| f.0).collect();
    let vvar_to_vvar: FxHashMap<i64, i64> = vvar_to_vvar.into_iter().collect();
    let mut engine = Engine::new(
        py,
        support,
        cfg,
        infos,
        successors,
        revisited,
        vvar_to_vvar,
        counters,
        tv_counter,
    )?;

    engine.vvar_sizes = vvar_sizes.into_iter().collect();

    // TODO: This is unnecessary once we port VariableManagerInternal into Rust.
    for (block, stmt_idx, atom_hash, var, offset) in &records {
        let var = engine.import_var(var)?;
        engine.import_record(*block, *stmt_idx, *atom_hash, var, *offset);
    }

    for (varid, lifted) in &type_hints {
        let (ty, type_flags) = engine.import_ty(lifted)?;
        engine
            .hints
            .insert(*varid, (ty, type_flags & CONST_STRUCT_LIKE != 0));
    }
    for (varid, var, offset) in &stack_region_vars {
        let var = engine.import_var(var)?;
        engine.stack_region_vars.insert(*varid, (var, *offset));
    }
    if let Some(var) = &func_ret_var {
        let var = engine.import_var(var)?;
        engine.func_ret_var = Some(var);
        let tv = engine.tvs.new_tv();
        engine.add_tv(var, tv, true);
    }

    for (offset, kind, value, value_bits) in initial_registers {
        let data = if kind == 0 {
            engine.stack_address(value as i64)?
        } else {
            engine.bvv_signed(&value.into(), value_bits)?
        };
        engine.register_store(offset, data);
    }
    if let Some((var, offset)) = &return_address {
        let var = engine.import_var(var)?;
        let symbol = ce(GLOBAL_CONTEXT.bvs("ret_addr", bits))?;
        let value = engine.annotate(&symbol, vec![(0, var)])?;
        engine.stack_store(*offset, &value)?;
        engine.fm_add_variable(0, *offset, var)?;
    }
    for (varid, var, var_bits, sort, start) in &arguments {
        let var = engine.import_var(var)?;
        let symbol = ce(GLOBAL_CONTEXT.bvs("arg", *var_bits))?;
        let value = engine.annotate(&symbol, vec![(0, var)])?;
        engine.vvar_region.insert(*varid, value);
        engine.fm_add_variable(*sort, *start, var)?;
    }

    for (i, (_, reachable)) in flags.iter().enumerate() {
        engine.require_ssa = *reachable;
        engine.process_block(i, None)?;
    }
    engine.resolve_pending_phi_sources()?;
    engine.replay_early_reads()?;
    engine.export()
}

#[pymodule]
pub fn variable_recovery_ssa(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<LabelTag>()?;
    m.add_class::<TypeTag>()?;
    m.add_class::<ConstraintKind>()?;
    m.add_function(wrap_pyfunction!(run, m)?)?;
    Ok(())
}
