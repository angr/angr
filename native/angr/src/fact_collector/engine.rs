//! The abstract state of `FactCollector` and the engine that updates it with a VEX block.

use indexmap::IndexMap;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyInt, PyTuple};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ailment::vex_ffi::{self, JumpKind};

use super::FactCollectorConfig;
use super::vex::{ConstVal, DirtyHelper, Expr, ExprId, OpPrefix, Stmt, VexBlock};

pub const KIND_SP: u8 = 0;
pub const KIND_REG: u8 = 1;
pub const KIND_STACKVAL: u8 = 2;
pub const KIND_CONST: u8 = 3;

const DEREF_LOAD: u8 = 1;
const DEREF_STORE: u8 = 2;

/// A tracked value. Python sees it as the tuple (kind, subkind, offset).
///
/// - `KIND_SP`: the stack pointer at function entry plus `off`.
/// - `KIND_REG`: the entry value of the register at offset `sub`, plus `off`.
/// - `KIND_STACKVAL`: the entry value of the stack slot at offset `sub`, plus `off`.
/// - `KIND_CONST`: the constant `off`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Value {
    pub kind: u8,
    pub repr: OffRepr,
    pub sub: i128,
    pub off: i128,
}

/// A value converts to the tuple `(kind, sub, off)`; a `Fact` that is `None` converts to None.
impl<'py> IntoPyObject<'py> for Value {
    type Target = PyTuple;
    type Output = Bound<'py, PyTuple>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        let off = match self.repr {
            OffRepr::Int => self.off.into_pyobject(py)?.into_any(),
            OffRepr::Float => f64::from_bits(self.off as u64)
                .into_pyobject(py)?
                .into_any(),
            OffRepr::Unsigned => (self.off as u128).into_pyobject(py)?.into_any(),
            OffRepr::ByteMask => {
                let bytes: Vec<u8> = (0..64)
                    .map(|i| if (self.off >> i) & 1 == 1 { 0xFF } else { 0 })
                    .collect();
                py.get_type::<PyInt>()
                    .call_method1("from_bytes", (PyBytes::new(py, &bytes), "little"))?
            }
        };
        PyTuple::new(
            py,
            [
                self.kind.into_pyobject(py)?.into_any(),
                self.sub.into_pyobject(py)?.into_any(),
                off,
            ],
        )
    }
}

impl<'py> IntoPyObject<'py> for &Value {
    type Target = PyTuple;
    type Output = Bound<'py, PyTuple>;
    type Error = PyErr;

    fn into_pyobject(self, py: Python<'py>) -> Result<Self::Output, Self::Error> {
        (*self).into_pyobject(py)
    }
}

/// How `Value::off` encodes the constant of a `KIND_CONST` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OffRepr {
    Int,
    /// The bits of a double.
    Float,
    /// An unsigned 128-bit integer, such as a vector constant.
    Unsigned,
    /// A vector constant wider than 128 bits. Bit i says whether byte i is 0xFF or 0.
    ByteMask,
}

impl Value {
    pub fn new(kind: u8, sub: i128, off: i128) -> Self {
        Self {
            kind,
            repr: OffRepr::Int,
            sub,
            off,
        }
    }
}

/// None is an unknown value.
pub type Fact = Option<Value>;

fn u2s(u: i128, bits: u32) -> i128 {
    if u < 1i128 << (bits - 1) {
        u
    } else {
        (u & ((1i128 << bits) - 1)) - (1i128 << bits)
    }
}

#[derive(Clone, Default)]
pub struct State {
    pub tmps: FxHashMap<u32, Fact>,
    pub simple_stack: FxHashMap<i128, Fact>,
    pub simple_regs: FxHashMap<i64, Fact>,
    /// Stack offsets whose recorded values may be stale because a wider store started at a lower offset.
    pub overlapped_stack_offsets: FxHashSet<i128>,
    pub ins_addr: u64,

    /// Register offset -> the stack offset where the function stores the entry value of the register.
    pub callee_stored_regs: IndexMap<i64, i128>,
    pub reg_reads: IndexMap<i64, u32>,
    pub reg_reads_count: FxHashMap<i64, i64>,
    /// The widest scalar lane that the function reads from each floating-point argument register.
    pub reg_lane_reads: IndexMap<i64, u32>,
    pub reg_writes: FxHashSet<i64>,
    pub stack_reads: IndexMap<i128, u32>,
    pub stack_reads_fp: FxHashSet<i128>,
    pub stack_writes: FxHashSet<i128>,
    pub pointer_arg_derefs: IndexMap<Value, u8>,
    /// The widest access through each pointer argument in bytes.
    pub pointer_arg_deref_sizes: IndexMap<Value, u32>,
    pub sp_value: i128,
    pub bp_value: i128,
    /// The block ends with a call, and the call writes the return register once the callee has read its arguments.
    pub call_ret_pending: bool,
}

impl State {
    /// Write the return register of a call that the state has passed.
    pub fn settle_call_ret(&mut self, ret_offset: Option<i64>, size: u32) {
        if self.call_ret_pending {
            self.call_ret_pending = false;
            if let Some(ret_offset) = ret_offset {
                self.register_written(ret_offset, size);
            }
        }
    }

    pub fn register_read(&mut self, offset: i64, size: u32) {
        *self.reg_reads_count.entry(offset).or_insert(0) += 1;
        if self.reg_writes.contains(&offset) {
            return;
        }
        let read = self.reg_reads.entry(offset).or_insert(size);
        *read = (*read).max(size);
    }

    /// A read of the entry value of a register that precedes any write to the register.
    fn register_entry_read(&mut self, offset: i64, size: u32) {
        *self.reg_reads_count.entry(offset).or_insert(0) += 1;
        let read = self.reg_reads.entry(offset).or_insert(0);
        *read = (*read).max(size);
    }

    fn register_lane_read(&mut self, offset: i64, size: u32) {
        if self.reg_writes.contains(&offset) {
            return;
        }
        let read = self.reg_lane_reads.entry(offset).or_insert(0);
        *read = (*read).max(size);
    }

    fn register_read_undo(&mut self, offset: i64) {
        if !self.reg_reads.contains_key(&offset) {
            return;
        }
        let Some(count) = self.reg_reads_count.get_mut(&offset) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            self.reg_reads.shift_remove(&offset);
            self.reg_reads_count.remove(&offset);
        }
    }

    pub fn register_written(&mut self, offset: i64, size: u32) {
        self.reg_writes.extend(offset..offset + size as i64);
    }

    pub fn stack_read(&mut self, offset: i128, size: u32, fp: bool) {
        if self.stack_writes.contains(&offset) {
            return;
        }
        let read = self.stack_reads.entry(offset).or_insert(size);
        *read = (*read).max(size);
        if fp {
            self.stack_reads_fp.insert(offset);
        }
    }

    fn stack_written(&mut self, offset: i128, size: u32) {
        self.stack_writes.extend(offset..offset + size as i128);
    }
}

/// Where an expression sits in its statement.
#[derive(Clone, Copy)]
enum Position {
    WrTmpData,
    PutData { offset: i64 },
    Other,
}

pub struct Engine<'a> {
    pub config: &'a FactCollectorConfig,
    pub block: &'a VexBlock,
    pub track_arg_uses: bool,
    pub bp_as_gpr: bool,
    pub seen_reg_uses: &'a mut FxHashMap<i64, i64>,
    /// The number of stores of the entry value of each register to the stack.
    pub seen_reg_pushes: &'a mut FxHashMap<i64, i64>,
}

struct BlockRun {
    /// The address after the IMark of the current instruction.
    ins_addr: Option<u64>,
    /// The instruction whose FXSAVE or XSAVE helper we have seen.
    state_save_ins: Option<u64>,
    /// tmp -> (register offset, size) of the register reads that only store the register state to memory.
    state_save_reads: FxHashMap<u32, (i64, u32)>,
}

impl BlockRun {
    fn in_state_save(&self) -> bool {
        self.state_save_ins.is_some() && self.state_save_ins == self.ins_addr
    }
}

impl Engine<'_> {
    pub fn process(&mut self, state: &mut State) {
        let block = self.block;
        // A tmp is local to its block
        state.tmps.clear();
        let mut run = BlockRun {
            ins_addr: None,
            state_save_ins: None,
            state_save_reads: FxHashMap::default(),
        };
        for (stmt_idx, stmt) in block.stmts.iter().enumerate() {
            match stmt {
                Stmt::IMark { addr, delta } => {
                    run.ins_addr = Some(*addr + *delta as u64);
                    state.ins_addr = *addr;
                }
                Stmt::Put { offset, data } => self.put(state, &mut run, stmt_idx, *offset, *data),
                Stmt::Store { addr, data } => self.store(state, &mut run, *addr, *data),
                Stmt::WrTmp { tmp, data } => self.wrtmp(state, &mut run, *tmp, *data),
                Stmt::Dirty {
                    helper, args, tmp, ..
                } => self.dirty(state, &mut run, *helper, args, *tmp),
                Stmt::NoOp
                | Stmt::AbiHint { .. }
                | Stmt::Exit { .. }
                | Stmt::PutI { .. }
                | Stmt::Other { .. } => {}
            }
        }
        if block.jumpkind == JumpKind::Call {
            state.call_ret_pending = true;
        }
    }

    fn size_of(&self, id: ExprId) -> u32 {
        self.block.bits_of(id) / 8
    }

    fn is_fp_arg_reg_value(&self, v: Fact) -> Option<i64> {
        let v = v?;
        (v.kind == KIND_REG
            && v.off == 0
            && self.config.fp_arg_reg_offsets.contains(&(v.sub as i64)))
        .then_some(v.sub as i64)
    }

    fn put(
        &mut self,
        state: &mut State,
        run: &mut BlockRun,
        stmt_idx: usize,
        offset: i64,
        data: ExprId,
    ) {
        let block = self.block;
        let v = self.expr(state, run, data, Position::PutData { offset });
        // A register write can be a no-op, such as `VMOV.F32 S0, S0`
        if let Expr::RdTmp(data_tmp) = block.expr(data)
            && let Some(Some(t)) = state.tmps.get(data_tmp)
            && t.kind == KIND_REG
            && t.sub == offset as i128
        {
            let t = *t;
            let mut same_ins_read = false;
            for prev in block.stmts[..=stmt_idx].iter().rev() {
                match prev {
                    Stmt::IMark { .. } => break,
                    Stmt::WrTmp { tmp, data } if tmp == data_tmp => {
                        if matches!(block.expr(*data), Expr::Get { offset: o, .. } if *o == offset)
                        {
                            same_ins_read = true;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if same_ins_read {
                // We revert the read as well
                state.register_read_undo(offset);
            }
            if t.off == 0
                && state.simple_regs.contains_key(&offset)
                && !self.loaded_from_overlapped_slot(state, stmt_idx, *data_tmp)
            {
                // The register was overwritten and gets its entry value back, reloaded or copied.
                state.simple_regs.insert(offset, Some(t));
            }
            return;
        }

        match v {
            Some(v) if offset == self.config.sp_offset && v.kind == KIND_SP => {
                state.sp_value = v.off;
            }
            Some(v) if offset == self.config.bp_offset && v.sub == KIND_SP as i128 => {
                state.bp_value = v.off;
            }
            _ => {
                state.register_written(offset, self.size_of(data));
                state.simple_regs.insert(offset, v);
            }
        }
    }

    /// Whether `tmp` was loaded in this block from a stack slot that a wider store wrote over.
    fn loaded_from_overlapped_slot(&self, state: &State, stmt_idx: usize, tmp: u32) -> bool {
        for stmt in &self.block.stmts[..stmt_idx] {
            let Stmt::WrTmp {
                tmp: defined_tmp,
                data,
            } = stmt
            else {
                continue;
            };
            if *defined_tmp != tmp {
                continue;
            }
            let Expr::Load { addr, .. } = self.block.expr(*data) else {
                return false;
            };
            let Expr::RdTmp(addr_tmp) = self.block.expr(*addr) else {
                return false;
            };
            return state
                .tmps
                .get(addr_tmp)
                .copied()
                .flatten()
                .is_some_and(|addr| {
                    addr.kind == KIND_SP && state.overlapped_stack_offsets.contains(&addr.off)
                });
        }
        false
    }

    /// Record a load or a store of `size` bytes through a pointer argument.
    fn pointer_arg_deref(&self, state: &mut State, addr: Fact, kind: u8, size: u32) {
        let Some(addr) = addr else { return };
        if !self.track_arg_uses || !matches!(addr.kind, KIND_REG | KIND_STACKVAL) {
            return;
        }
        *state.pointer_arg_derefs.entry(addr).or_insert(0) |= kind;
        let widest = state.pointer_arg_deref_sizes.entry(addr).or_insert(0);
        *widest = (*widest).max(size);
    }

    fn store(&mut self, state: &mut State, run: &mut BlockRun, addr: ExprId, data: ExprId) {
        let addr_v = self.expr(state, run, addr, Position::Other);
        let mut data_v = self.expr(state, run, data, Position::Other);
        if run.in_state_save() {
            data_v = None;
        }
        let Some(addr_v) = addr_v else { return };
        let size = self.size_of(data);
        if addr_v.kind == KIND_SP {
            state.stack_written(addr_v.off, size);
            if let Some(d) = data_v
                && d.kind == KIND_REG
                && d.off == 0
            {
                // push reg
                let reg = d.sub as i64;
                state
                    .callee_stored_regs
                    .insert(reg, u2s(addr_v.off, self.config.bits));
                *self.seen_reg_pushes.entry(reg).or_insert(0) += 1;
            }
            state
                .overlapped_stack_offsets
                .extend(addr_v.off + 1..addr_v.off + size as i128);
            state.simple_stack.insert(addr_v.off, data_v);
        } else {
            self.pointer_arg_deref(state, Some(addr_v), DEREF_STORE, size);
        }
    }

    fn wrtmp(&mut self, state: &mut State, run: &mut BlockRun, tmp: u32, data: ExprId) {
        if let Expr::Get { offset, .. } = self.block.expr(data)
            && run.in_state_save()
        {
            // We only count the read if a later instruction uses the value
            if !state.reg_writes.contains(offset) {
                run.state_save_reads
                    .insert(tmp, (*offset, self.size_of(data)));
            }
            let v = state
                .simple_regs
                .get(offset)
                .copied()
                .unwrap_or(Some(Value::new(KIND_REG, *offset as i128, 0)));
            state.tmps.insert(tmp, v);
            return;
        }
        let v = self.expr(state, run, data, Position::WrTmpData);
        state.tmps.insert(tmp, v);
    }

    fn dirty(
        &mut self,
        state: &mut State,
        run: &mut BlockRun,
        helper: DirtyHelper,
        args: &[ExprId],
        tmp: Option<u32>,
    ) {
        // The x87 long double takes 12 bytes on the stack of x86 and 16 bytes on the stack of amd64
        match helper {
            DirtyHelper::Xsave => run.state_save_ins = run.ins_addr,
            DirtyHelper::X86LoadF80 | DirtyHelper::Amd64LoadF80 => {
                let Some(&arg) = args.first() else { return };
                let slot_size = if helper == DirtyHelper::X86LoadF80 {
                    12
                } else {
                    16
                };
                let addr = self.expr(state, run, arg, Position::Other);
                match addr {
                    Some(a) if a.kind == KIND_SP => state.stack_read(a.off, slot_size, true),
                    _ => self.pointer_arg_deref(state, addr, DEREF_LOAD, 10),
                }
                if let Some(tmp) = tmp {
                    state.tmps.insert(tmp, addr);
                }
            }
            DirtyHelper::X86StoreF80 | DirtyHelper::Amd64StoreF80 => {
                if args.len() < 2 {
                    return;
                }
                let slot_size = if helper == DirtyHelper::X86StoreF80 {
                    12
                } else {
                    16
                };
                let addr = self.expr(state, run, args[0], Position::Other);
                match addr {
                    Some(a) if a.kind == KIND_SP => state.stack_written(a.off, slot_size),
                    _ => self.pointer_arg_deref(state, addr, DEREF_STORE, 10),
                }
            }
            DirtyHelper::Other => {
                if let Some(tmp) = tmp {
                    state.tmps.insert(tmp, None);
                }
            }
        }
    }

    fn expr(&mut self, state: &mut State, run: &mut BlockRun, id: ExprId, pos: Position) -> Fact {
        let r = self.expr_inner(state, run, id);
        if let Some(v) = r
            && v.kind == KIND_REG
        {
            let counted = match pos {
                Position::WrTmpData => false,
                // restoring the entry value of a register is not a use
                Position::PutData { offset } => !(offset as i128 == v.sub && v.off == 0),
                Position::Other => true,
            };
            if counted {
                *self.seen_reg_uses.entry(v.sub as i64).or_insert(0) += 1;
            }
        }
        r
    }

    fn expr_inner(&mut self, state: &mut State, run: &mut BlockRun, id: ExprId) -> Fact {
        let block = self.block;
        match block.expr(id) {
            Expr::Const { val, .. } => Some(match val {
                ConstVal::Int(v) => Value {
                    kind: KIND_CONST,
                    repr: if *v > i128::MAX as u128 {
                        OffRepr::Unsigned
                    } else {
                        OffRepr::Int
                    },
                    sub: 0,
                    off: *v as i128,
                },
                ConstVal::Float(f) => Value {
                    kind: KIND_CONST,
                    repr: OffRepr::Float,
                    sub: 0,
                    off: f.to_bits() as i128,
                },
                ConstVal::ByteMask(mask) => Value {
                    kind: KIND_CONST,
                    repr: OffRepr::ByteMask,
                    sub: 0,
                    off: *mask as i128,
                },
            }),
            Expr::GsPtr => Some(Value::new(KIND_CONST, 0, 0)),
            Expr::Get { offset, ty } => {
                if *offset == self.config.sp_offset {
                    return Some(Value::new(KIND_SP, 0, state.sp_value));
                }
                if *offset == self.config.bp_offset && !self.bp_as_gpr {
                    return Some(Value::new(KIND_SP, 0, state.bp_value));
                }
                let size = vex_ffi::type_size_bits(*ty) / 8;
                state.register_read(*offset, size);
                let v = state
                    .simple_regs
                    .get(offset)
                    .copied()
                    .unwrap_or(Some(Value::new(KIND_REG, *offset as i128, 0)));
                if size <= 8
                    && let Some(reg) = self.is_fp_arg_reg_value(v)
                {
                    // a scalar lane of a floating-point argument register
                    state.register_lane_read(reg, size);
                }
                v
            }
            Expr::Load { ty, addr } => {
                let addr = self.expr(state, run, *addr, Position::Other)?;
                let size = vex_ffi::type_size_bits(*ty) / 8;
                if addr.kind == KIND_SP {
                    let fp = vex_ffi::ity_float_name(*ty).is_some();
                    state.stack_read(addr.off, size, fp);
                    return state
                        .simple_stack
                        .get(&addr.off)
                        .copied()
                        .unwrap_or(Some(Value::new(KIND_STACKVAL, addr.off, 0)));
                }
                self.pointer_arg_deref(state, Some(addr), DEREF_LOAD, size);
                None
            }
            Expr::RdTmp(tmp) => {
                if !run.state_save_reads.is_empty()
                    && !run.in_state_save()
                    && let Some((offset, size)) = run.state_save_reads.remove(tmp)
                {
                    state.register_entry_read(offset, size);
                }
                state.tmps.get(tmp).copied().flatten()
            }
            Expr::Unop { op, arg } => {
                self.record_scalar_in_vector_lanes(state, op.lane_bits, &[*arg]);
                None
            }
            Expr::Binop { op, args } => {
                self.record_scalar_in_vector_lanes(state, op.lane_bits, args);
                if op.prefix == OpPrefix::Other {
                    return None;
                }
                let op0 = self.expr(state, run, args[0], Position::Other);
                let op1 = self.expr(state, run, args[1], Position::Other);
                match op.prefix {
                    OpPrefix::Add | OpPrefix::Sub => {
                        let (op0, op1) = (op0?, op1?);
                        let (base, constant) = if op0.kind == KIND_CONST {
                            (op1, op0)
                        } else if op1.kind == KIND_CONST {
                            (op0, op1)
                        } else {
                            return None;
                        };
                        if base.repr != OffRepr::Int || constant.repr != OffRepr::Int {
                            return None;
                        }
                        let off = if op.prefix == OpPrefix::Add {
                            base.off + constant.off
                        } else {
                            base.off - constant.off
                        };
                        Some(Value::new(base.kind, base.sub, off))
                    }
                    OpPrefix::And => {
                        if let Some(v) = op0
                            && v.kind == KIND_SP
                        {
                            return op0;
                        }
                        if let Some(v) = op1
                            && v.kind == KIND_SP
                        {
                            return op1;
                        }
                        None
                    }
                    OpPrefix::Other => None,
                }
            }
            Expr::GetI { .. }
            | Expr::Triop { .. }
            | Expr::Qop { .. }
            | Expr::Ite { .. }
            | Expr::CCall { .. }
            | Expr::Opaque => None,
        }
    }

    /// A scalar-in-vector SSE operation only uses the low lane of its operands. We record the lane width for
    /// floating-point argument registers.
    fn record_scalar_in_vector_lanes(&self, state: &mut State, lane_bits: u16, args: &[ExprId]) {
        if lane_bits == 0 {
            return;
        }
        for arg in args {
            if let Expr::RdTmp(tmp) = self.block.expr(*arg)
                && let Some(reg) = self.is_fp_arg_reg_value(state.tmps.get(tmp).copied().flatten())
            {
                state.register_lane_read(reg, lane_bits as u32 / 8);
            }
        }
    }
}
