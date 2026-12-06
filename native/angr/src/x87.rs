//! Tracking of the x87 stack pointer `ftop` through a VEX block, for `angr.utils.x87.X87StackModel`.
//!
//! Exposed Python-side as `angr.rustylib.x87`.

use std::ffi::CStr;

use pyo3::buffer::PyBuffer;
use pyo3::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ailment::vex_ffi::{self, IRExpr, IRSB, JumpKind};
use crate::ailment::vex_lift::{LiftOptions, LiftTarget};
use crate::ailment::vexop;

/// The size limit of a lifted block in angr.
const VEX_IRSB_MAX_SIZE: u32 = 400;

/// Dirty helpers after which `ftop` is unknown. Each name follows "dirtyhelper_" in the name of the callee.
/// Remember to update `X87_UNKNOWN_HELPERS` in angr/utils/x87.py and `x87_state_helpers` in pyvex.
const UNKNOWN_HELPERS: [&str; 5] = [
    "FLDENV",
    "FRSTOR",
    "FRSTORS",
    "FXRSTOR",
    "XRSTOR_COMPONENT_0",
];
/// Dirty helpers that empty the x87 register stack.
/// Remember to update `X87_RESET_HELPERS` in angr/utils/x87.py and `x87_state_helpers` in pyvex.
const RESET_HELPERS: [&str; 4] = ["FINIT", "FSAVE", "FNSAVE", "FNSAVES"];

struct Tracker<'a> {
    irsb: *mut IRSB,
    ftop: Option<u64>,
    ftop_offset: i64,
    ftop_size: i64,
    array_bases: &'a [i64],
    add32: u32,
    sub32: u32,
    u1_to_32: u32,
    tmps: FxHashMap<u32, u64>,
    /// tmps holding an unknown 1Uto32(cond)
    flag_tmps: FxHashSet<u32>,
    incoming_depth: u32,
}

impl Tracker<'_> {
    unsafe fn eval(&self, e: *mut IRExpr) -> Option<u64> {
        use vex_ffi::*;
        let (tag, iex) = unsafe { ((*e).tag, &(*e).iex) };
        unsafe {
            match tag {
                IEX_RDTMP => self.tmps.get(&iex.rdtmp.tmp).copied(),
                IEX_CONST => {
                    let con = &*iex.con.con;
                    match con.tag {
                        ICO_U1 => Some(con.ico.u1 as u64),
                        ICO_U8 => Some(con.ico.u8_ as u64),
                        ICO_U16 => Some(con.ico.u16_ as u64),
                        ICO_U32 => Some(con.ico.u32_ as u64),
                        ICO_U64 => Some(con.ico.u64_),
                        _ => None,
                    }
                }
                IEX_GET => {
                    if iex.get.offset as i64 == self.ftop_offset {
                        self.ftop
                    } else {
                        None
                    }
                }
                IEX_BINOP if iex.binop.op == self.add32 || iex.binop.op == self.sub32 => {
                    let is_sub = iex.binop.op == self.sub32;
                    let a = self.eval(iex.binop.arg1);
                    let mut b = self.eval(iex.binop.arg2);
                    let arg2 = &*iex.binop.arg2;
                    if a.is_some()
                        && b.is_none()
                        && is_sub
                        && arg2.tag == IEX_RDTMP
                        && self.flag_tmps.contains(&arg2.iex.rdtmp.tmp)
                    {
                        // VEX fptan: ftop - 1Uto32(in_range). We assume that the push happened.
                        b = Some(1);
                    }
                    let (a, b) = (a?, b?);
                    let v = if is_sub {
                        a.wrapping_sub(b)
                    } else {
                        a.wrapping_add(b)
                    };
                    Some(v & 0xFFFF_FFFF)
                }
                _ => None,
            }
        }
    }

    unsafe fn check_incoming(&mut self, geti: &vex_ffi::ExprGetI) {
        // ftop is 0 at the function entry. Slots 0-3 hold the values of the caller.
        let (Some(ix), Some(_)) = (unsafe { self.eval(geti.ix) }, self.ftop) else {
            return;
        };
        let slot = (ix as i128 + geti.bias as i128).rem_euclid(8) as u32;
        if slot < 4 {
            self.incoming_depth = self.incoming_depth.max(slot + 1);
        }
    }

    /// Process one statement. Returns false once ftop is unknown.
    unsafe fn step(&mut self, i: usize) -> bool {
        use vex_ffi::*;
        let stmt = unsafe { &**(*self.irsb).stmts.add(i) };
        unsafe {
            match stmt.tag {
                IST_WRTMP => {
                    let (tmp, data) = (stmt.ist.wrtmp.tmp, stmt.ist.wrtmp.data);
                    let (tag, iex) = ((*data).tag, &(*data).iex);
                    if tag == IEX_GETI
                        && self.array_bases.contains(&((*iex.geti.descr).base as i64))
                    {
                        self.check_incoming(&iex.geti);
                    }
                    match self.eval(data) {
                        Some(v) => {
                            self.tmps.insert(tmp, v);
                        }
                        None => {
                            self.tmps.remove(&tmp);
                        }
                    }
                    if tag == IEX_UNOP && iex.unop.op == self.u1_to_32 {
                        self.flag_tmps.insert(tmp);
                    }
                }
                IST_PUT => {
                    let offset = stmt.ist.put.offset as i64;
                    let size = (expr_bits(self.irsb, stmt.ist.put.data) / 8) as i64;
                    if offset < self.ftop_offset + self.ftop_size
                        && self.ftop_offset < offset + size
                    {
                        self.ftop = self.eval(stmt.ist.put.data);
                        return self.ftop.is_some();
                    }
                }
                IST_DIRTY => {
                    let cee = &*(*stmt.ist.dirty.details).cee;
                    if !cee.name.is_null() {
                        let name = CStr::from_ptr(cee.name).to_bytes();
                        let marker = b"dirtyhelper_";
                        let helper = name
                            .windows(marker.len())
                            .position(|w| w == marker)
                            .map(|pos| &name[pos + marker.len()..]);
                        if let Some(helper) = helper {
                            if UNKNOWN_HELPERS.iter().any(|h| h.as_bytes() == helper) {
                                self.ftop = None;
                                return false;
                            }
                            if RESET_HELPERS.iter().any(|h| h.as_bytes() == helper) {
                                self.ftop = Some(0);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        true
    }
}

/// The size in bits of the result of a C expression.
unsafe fn expr_bits(irsb: *mut IRSB, e: *mut IRExpr) -> u32 {
    use vex_ffi::*;
    let (tag, iex) = unsafe { ((*e).tag, &(*e).iex) };
    let ty = unsafe {
        match tag {
            IEX_CONST => {
                return match (*iex.con.con).tag {
                    ICO_U1 => 1,
                    ICO_U8 => 8,
                    ICO_U16 => 16,
                    ICO_U32 | ICO_F32 | ICO_F32I => 32,
                    ICO_U64 | ICO_F64 | ICO_F64I => 64,
                    ICO_U128 | ICO_V128 => 128,
                    ICO_V256 => 256,
                    ICO_V512 => 512,
                    _ => 0,
                };
            }
            IEX_RDTMP => (*(*irsb).tyenv).lookup(iex.rdtmp.tmp),
            IEX_GET => iex.get.ty,
            IEX_LOAD => iex.load.ty,
            IEX_GETI => (*iex.geti.descr).elem_ty,
            IEX_CCALL => iex.ccall.retty,
            IEX_UNOP => op_result_type(iex.unop.op),
            IEX_BINOP => op_result_type(iex.binop.op),
            IEX_TRIOP => op_result_type((*iex.triop.details).op),
            IEX_QOP => op_result_type((*iex.qop.details).op),
            IEX_ITE => return expr_bits(irsb, iex.ite.iftrue),
            _ => ITY_INVALID,
        }
    };
    type_size_bits(ty)
}

/// Tracks `ftop` through blocks that it lifts from the loader memory.
#[pyclass(module = "angr.rustylib.x87", frozen)]
pub struct X87BlockTracker {
    target: LiftTarget,
    ftop_offset: i64,
    ftop_size: i64,
    array_bases: Vec<i64>,
    opt_level: i32,
    strict_block_end: bool,
    add32: u32,
    sub32: u32,
    u1_to_32: u32,
}

// SAFETY: `LiftTarget` only holds plain data and a function pointer into libpyvex.
unsafe impl Send for X87BlockTracker {}
unsafe impl Sync for X87BlockTracker {}

#[pymethods]
impl X87BlockTracker {
    #[new]
    #[pyo3(signature = (arch, *, ftop_offset, ftop_size, array_bases, opt_level, strict_block_end))]
    fn new(
        py: Python<'_>,
        arch: Bound<'_, PyAny>,
        ftop_offset: i64,
        ftop_size: i64,
        array_bases: Vec<i64>,
        opt_level: i32,
        strict_block_end: bool,
    ) -> PyResult<Self> {
        let op = |name: &str| vexop::op_int_from_name(name).unwrap_or(u32::MAX);
        Ok(Self {
            target: LiftTarget::new(py, &arch)?,
            ftop_offset,
            ftop_size,
            array_bases,
            opt_level,
            strict_block_end,
            add32: op("Iop_Add32"),
            sub32: op("Iop_Sub32"),
            u1_to_32: op("Iop_1Uto32"),
        })
    }

    /// Lift the block at `addr` and track `ftop` through its statements.
    ///
    /// :param data:        The memory backer that holds the block.
    /// :param data_addr:   The address of the first byte of `data`.
    /// :param ftop:        `ftop` at the beginning of the block. None if it is unknown.
    /// :return:            The jumpkind of the block, `ftop` at the end of the block, and the number of
    ///                     x87 slots of the caller that the block reads. None if the lifted block may differ
    ///                     from the block that pyvex lifts.
    #[pyo3(signature = (addr, size, data, data_addr, ftop))]
    fn track(
        &self,
        addr: u64,
        size: u32,
        data: &Bound<'_, PyAny>,
        data_addr: u64,
        ftop: Option<u32>,
    ) -> PyResult<Option<(String, Option<u32>, u32)>> {
        let buf = PyBuffer::<u8>::get(data)?;
        if !buf.is_c_contiguous() || addr < data_addr {
            return Ok(None);
        }
        let offset = addr - data_addr;
        if offset >= buf.item_count() as u64 {
            return Ok(None);
        }
        let Ok(bytes_offset) = u32::try_from(offset) else {
            return Ok(None);
        };
        let available = buf.item_count() as u64 - offset;
        let options = LiftOptions {
            opt_level: self.opt_level,
            traceflags: 0,
            strict_block_end: self.strict_block_end,
            collect_data_refs: false,
            load_from_ro_regions: false,
            const_prop: false,
            cross_insn_opt: true,
            max_inst: 99,
            max_bytes: Some((size.min(VEX_IRSB_MAX_SIZE) as u64).min(available) as u32),
            bytes_offset,
        };
        // SAFETY: `buf` keeps the bytes alive, and we finish reading the IRSB before the next lift.
        unsafe {
            let Ok(lifted) =
                self.target
                    .lift(addr, buf.buf_ptr() as *const u8, buf.item_count(), &options)
            else {
                return Ok(None);
            };
            if lifted.size != size as i64 {
                return Ok(None);
            }
            let irsb = lifted.irsb;
            let jumpkind = JumpKind::from_repr((*irsb).jumpkind).unwrap_or_default();
            if jumpkind == JumpKind::NoDecode {
                return Ok(None);
            }
            let Some(ftop) = ftop else {
                return Ok(Some((jumpkind.to_string(), None, 0)));
            };
            let mut tracker = Tracker {
                irsb,
                ftop: Some(ftop as u64),
                ftop_offset: self.ftop_offset,
                ftop_size: self.ftop_size,
                array_bases: &self.array_bases,
                add32: self.add32,
                sub32: self.sub32,
                u1_to_32: self.u1_to_32,
                tmps: FxHashMap::default(),
                flag_tmps: FxHashSet::default(),
                incoming_depth: 0,
            };
            for i in 0..(*irsb).stmts_used.max(0) as usize {
                if !tracker.step(i) {
                    break;
                }
            }
            Ok(Some((
                jumpkind.to_string(),
                tracker.ftop.map(|v| (v % 8) as u32),
                tracker.incoming_depth,
            )))
        }
    }
}

pub fn x87(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<X87BlockTracker>()?;
    Ok(())
}
