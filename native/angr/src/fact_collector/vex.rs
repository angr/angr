//! An owned copy of a VEX IRSB.
//!
//! A `VexBlock` is built from a C `IRSB` of libVEX or from a pyvex `IRSB`. It only keeps what `FactCollector` reads.

use std::cell::RefCell;
use std::sync::LazyLock;

use pyo3::prelude::*;
use pyo3::types::{PyFloat, PyList, PyTuple};
use regex::Regex;
use rustc_hash::FxHashMap;

use crate::ailment::vex_ffi::{self, IRExpr, IRSB, JumpKind};
use crate::ailment::vexop;

pub type ExprId = u32;

const IRTEMP_INVALID: u32 = 0xFFFF_FFFF;

/// The value of a VEX constant, as pyvex reports it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConstVal {
    Int(u128),
    Float(f64),
    /// A vector constant wider than 128 bits. Bit i of the mask says whether byte i is 0xFF or 0.
    ByteMask(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpPrefix {
    Add,
    Sub,
    And,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExactOp {
    Add32,
    Add64,
    Sub32,
    Sub64,
    Xor32,
    Xor64,
    S32to64,
    U32to64,
    SetV128lo32,
    SetV128lo64,
    Other,
}

/// The properties of a VEX operation that `FactCollector` reads.
#[derive(Clone, Copy, Debug)]
pub struct OpInfo {
    pub result_ty: u32,
    pub prefix: OpPrefix,
    pub exact: ExactOp,
    /// Lane width in bits of a scalar-in-vector operation such as `Iop_Add32F0x4`. 0 for other operations.
    pub lane_bits: u16,
    /// Whether the operation converts a 64-bit float to a 32-bit float.
    pub f64_to_f32: bool,
}

fn classify_op(name: &str, result_ty: u32) -> OpInfo {
    static SCALAR_IN_VECTOR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^Iop_[A-Za-z]+(\d+)F0x\d+$").expect("valid regex"));
    let prefix = if name.starts_with("Iop_Add") {
        OpPrefix::Add
    } else if name.starts_with("Iop_Sub") {
        OpPrefix::Sub
    } else if name.starts_with("Iop_And") {
        OpPrefix::And
    } else {
        OpPrefix::Other
    };
    let exact = match name {
        "Iop_Add32" => ExactOp::Add32,
        "Iop_Add64" => ExactOp::Add64,
        "Iop_Sub32" => ExactOp::Sub32,
        "Iop_Sub64" => ExactOp::Sub64,
        "Iop_Xor32" => ExactOp::Xor32,
        "Iop_Xor64" => ExactOp::Xor64,
        "Iop_32Sto64" => ExactOp::S32to64,
        "Iop_32Uto64" => ExactOp::U32to64,
        "Iop_SetV128lo32" => ExactOp::SetV128lo32,
        "Iop_SetV128lo64" => ExactOp::SetV128lo64,
        _ => ExactOp::Other,
    };
    let lane_bits = SCALAR_IN_VECTOR
        .captures(name)
        .and_then(|c| c[1].parse::<u16>().ok())
        .unwrap_or(0);
    OpInfo {
        result_ty,
        prefix,
        exact,
        lane_bits,
        f64_to_f32: name.contains("F64toF32"),
    }
}

thread_local! {
    static OP_INFOS: RefCell<FxHashMap<u32, OpInfo>> = RefCell::new(FxHashMap::default());
}

fn op_info(op: u32) -> OpInfo {
    OP_INFOS.with(|cache| {
        *cache.borrow_mut().entry(op).or_insert_with(|| {
            classify_op(
                vexop::op_name(op).unwrap_or("Iop_INVALID"),
                vex_ffi::op_result_type(op),
            )
        })
    })
}

#[derive(Clone, Debug)]
pub enum Expr {
    RdTmp(u32),
    Get {
        offset: i64,
        ty: u32,
    },
    GetI {
        ty: u32,
        ix: ExprId,
    },
    Load {
        ty: u32,
        addr: ExprId,
    },
    Unop {
        op: OpInfo,
        arg: ExprId,
    },
    Binop {
        op: OpInfo,
        args: [ExprId; 2],
    },
    Triop {
        op: OpInfo,
        args: [ExprId; 3],
    },
    Qop {
        op: OpInfo,
        args: [ExprId; 4],
    },
    Const {
        ty: u32,
        val: ConstVal,
    },
    Ite {
        cond: ExprId,
        iffalse: ExprId,
        iftrue: ExprId,
    },
    CCall {
        ty: u32,
        args: Vec<ExprId>,
    },
    /// VECRET, Binder, and unknown expressions.
    Opaque,
    GsPtr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirtyHelper {
    Xsave,
    X86LoadF80,
    X86StoreF80,
    Amd64LoadF80,
    Amd64StoreF80,
    Other,
}

fn classify_dirty(name: &str) -> DirtyHelper {
    const HELPERS: &[(&str, DirtyHelper)] = &[
        ("amd64g_dirtyhelper_XSAVE", DirtyHelper::Xsave),
        ("x86g_dirtyhelper_loadF80le", DirtyHelper::X86LoadF80),
        ("x86g_dirtyhelper_storeF80le", DirtyHelper::X86StoreF80),
        ("amd64g_dirtyhelper_loadF80le", DirtyHelper::Amd64LoadF80),
        ("amd64g_dirtyhelper_storeF80le", DirtyHelper::Amd64StoreF80),
    ];
    HELPERS
        .iter()
        .find(|(prefix, _)| name.starts_with(prefix))
        .map(|(_, helper)| *helper)
        .unwrap_or(DirtyHelper::Other)
}

#[derive(Clone, Debug)]
pub enum Stmt {
    NoOp,
    IMark {
        addr: u64,
        delta: u8,
    },
    AbiHint {
        exprs: [ExprId; 2],
    },
    Put {
        offset: i64,
        data: ExprId,
    },
    WrTmp {
        tmp: u32,
        data: ExprId,
    },
    Store {
        addr: ExprId,
        data: ExprId,
    },
    Exit {
        guard: ExprId,
    },
    Dirty {
        helper: DirtyHelper,
        args: Vec<ExprId>,
        guard: Option<ExprId>,
        tmp: Option<u32>,
    },
    PutI {
        exprs: Vec<ExprId>,
    },
    /// LoadG, StoreG, CAS, LLSC and MBE. `exprs` are the expressions that the statement evaluates.
    Other {
        exprs: Vec<ExprId>,
    },
}

#[derive(Debug)]
pub struct VexBlock {
    pub exprs: Vec<Expr>,
    pub stmts: Vec<Stmt>,
    pub tyenv: Vec<u32>,
    pub jumpkind: JumpKind,
    /// The target of the block if it is a constant.
    pub next_const: Option<u64>,
    pub size: u32,
}

impl VexBlock {
    pub fn expr(&self, id: ExprId) -> &Expr {
        &self.exprs[id as usize]
    }

    /// The VEX type of an expression. `ITY_INVALID` if the expression does not have a type.
    pub fn ty_of(&self, id: ExprId) -> u32 {
        match self.expr(id) {
            Expr::RdTmp(tmp) => self
                .tyenv
                .get(*tmp as usize)
                .copied()
                .unwrap_or(vex_ffi::ITY_INVALID),
            Expr::Get { ty, .. }
            | Expr::GetI { ty, .. }
            | Expr::Load { ty, .. }
            | Expr::Const { ty, .. }
            | Expr::CCall { ty, .. } => *ty,
            Expr::Unop { op, .. }
            | Expr::Binop { op, .. }
            | Expr::Triop { op, .. }
            | Expr::Qop { op, .. } => op.result_ty,
            Expr::Ite { iftrue, .. } => self.ty_of(*iftrue),
            Expr::Opaque | Expr::GsPtr => vex_ffi::ITY_INVALID,
        }
    }

    pub fn bits_of(&self, id: ExprId) -> u32 {
        vex_ffi::type_size_bits(self.ty_of(id))
    }

    pub fn children(&self, id: ExprId, out: &mut Vec<ExprId>) {
        match self.expr(id) {
            Expr::GetI { ix, .. } => out.push(*ix),
            Expr::Load { addr, .. } => out.push(*addr),
            Expr::Unop { arg, .. } => out.push(*arg),
            Expr::Binop { args, .. } => out.extend_from_slice(args),
            Expr::Triop { args, .. } => out.extend_from_slice(args),
            Expr::Qop { args, .. } => out.extend_from_slice(args),
            Expr::Ite {
                cond,
                iffalse,
                iftrue,
            } => out.extend_from_slice(&[*cond, *iffalse, *iftrue]),
            Expr::CCall { args, .. } => out.extend_from_slice(args),
            Expr::RdTmp(_) | Expr::Get { .. } | Expr::Const { .. } | Expr::Opaque | Expr::GsPtr => {
            }
        }
    }

    /// The expressions that a statement evaluates, without their sub-expressions.
    pub fn stmt_roots(&self, stmt: &Stmt, out: &mut Vec<ExprId>) {
        match stmt {
            Stmt::NoOp | Stmt::IMark { .. } => {}
            Stmt::AbiHint { exprs } => out.extend_from_slice(exprs),
            Stmt::Put { data, .. } | Stmt::WrTmp { data, .. } => out.push(*data),
            Stmt::Store { addr, data } => out.extend_from_slice(&[*addr, *data]),
            Stmt::Exit { guard } => out.push(*guard),
            Stmt::Dirty { args, guard, .. } => {
                out.extend_from_slice(args);
                out.extend(guard.iter());
            }
            Stmt::PutI { exprs } | Stmt::Other { exprs } => out.extend_from_slice(exprs),
        }
    }

    /// Whether any expression of a statement, sub-expressions included, satisfies `pred`.
    pub fn any_stmt_expr(&self, stmt: &Stmt, mut pred: impl FnMut(&Expr) -> bool) -> bool {
        let mut stack = Vec::new();
        self.stmt_roots(stmt, &mut stack);
        while let Some(id) = stack.pop() {
            if pred(self.expr(id)) {
                return true;
            }
            self.children(id, &mut stack);
        }
        false
    }

    /// How many times the block reads temporary `tmp`.
    pub fn tmp_uses(&self, tmp: u32) -> usize {
        let mut uses = 0;
        let mut stack = Vec::new();
        for stmt in &self.stmts {
            self.stmt_roots(stmt, &mut stack);
            while let Some(id) = stack.pop() {
                if matches!(self.expr(id), Expr::RdTmp(t) if *t == tmp) {
                    uses += 1;
                }
                self.children(id, &mut stack);
            }
        }
        uses
    }

    /// The address of the last instruction in this block.
    pub fn last_instruction_addr(&self) -> Option<u64> {
        self.stmts.iter().rev().find_map(|stmt| match stmt {
            Stmt::IMark { addr, delta } => Some(*addr + *delta as u64),
            _ => None,
        })
    }
}

//
// Building from a C IRSB
//

struct CBuilder {
    irsb: *mut IRSB,
    exprs: Vec<Expr>,
}

impl CBuilder {
    fn push(&mut self, expr: Expr) -> ExprId {
        self.exprs.push(expr);
        (self.exprs.len() - 1) as ExprId
    }

    unsafe fn opt_expr(&mut self, e: *mut IRExpr, out: &mut Vec<ExprId>) {
        if !e.is_null() {
            let id = unsafe { self.expr(e) };
            out.push(id);
        }
    }

    unsafe fn expr(&mut self, e: *mut IRExpr) -> ExprId {
        use vex_ffi::*;
        let tag = unsafe { (*e).tag };
        let iex = unsafe { &(*e).iex };
        let expr = unsafe {
            match tag {
                IEX_RDTMP => Expr::RdTmp(iex.rdtmp.tmp),
                IEX_GET => Expr::Get {
                    offset: iex.get.offset as i64,
                    ty: iex.get.ty,
                },
                IEX_GETI => Expr::GetI {
                    ty: (*iex.geti.descr).elem_ty,
                    ix: self.expr(iex.geti.ix),
                },
                IEX_LOAD => Expr::Load {
                    ty: iex.load.ty,
                    addr: self.expr(iex.load.addr),
                },
                IEX_UNOP => Expr::Unop {
                    op: op_info(iex.unop.op),
                    arg: self.expr(iex.unop.arg),
                },
                IEX_BINOP => Expr::Binop {
                    op: op_info(iex.binop.op),
                    args: [self.expr(iex.binop.arg1), self.expr(iex.binop.arg2)],
                },
                IEX_TRIOP => {
                    let d = &*iex.triop.details;
                    Expr::Triop {
                        op: op_info(d.op),
                        args: [self.expr(d.arg1), self.expr(d.arg2), self.expr(d.arg3)],
                    }
                }
                IEX_QOP => {
                    let d = &*iex.qop.details;
                    Expr::Qop {
                        op: op_info(d.op),
                        args: [
                            self.expr(d.arg1),
                            self.expr(d.arg2),
                            self.expr(d.arg3),
                            self.expr(d.arg4),
                        ],
                    }
                }
                IEX_CONST => const_expr(iex.con.con),
                IEX_ITE => Expr::Ite {
                    cond: self.expr(iex.ite.cond),
                    iffalse: self.expr(iex.ite.iffalse),
                    iftrue: self.expr(iex.ite.iftrue),
                },
                IEX_CCALL => {
                    let mut args = Vec::new();
                    let mut p = iex.ccall.args;
                    while !(*p).is_null() {
                        args.push(self.expr(*p));
                        p = p.add(1);
                    }
                    Expr::CCall {
                        ty: iex.ccall.retty,
                        args,
                    }
                }
                IEX_GSPTR => Expr::GsPtr,
                _ => Expr::Opaque,
            }
        };
        self.push(expr)
    }

    unsafe fn stmt(&mut self, i: usize) -> Stmt {
        use vex_ffi::*;
        let stmt: *mut IRStmt = unsafe { *(*self.irsb).stmts.add(i) };
        let tag = unsafe { (*stmt).tag };
        let ist = unsafe { &(*stmt).ist };
        unsafe {
            match tag {
                IST_NOOP => Stmt::NoOp,
                IST_IMARK => Stmt::IMark {
                    addr: ist.imark.addr,
                    delta: ist.imark.delta,
                },
                IST_ABIHINT => Stmt::AbiHint {
                    exprs: [self.expr(ist.abi_hint.base), self.expr(ist.abi_hint.nia)],
                },
                IST_PUT => Stmt::Put {
                    offset: ist.put.offset as i64,
                    data: self.expr(ist.put.data),
                },
                IST_WRTMP => Stmt::WrTmp {
                    tmp: ist.wrtmp.tmp,
                    data: self.expr(ist.wrtmp.data),
                },
                IST_STORE => Stmt::Store {
                    addr: self.expr(ist.store.addr),
                    data: self.expr(ist.store.data),
                },
                IST_EXIT => Stmt::Exit {
                    guard: self.expr(ist.exit.guard),
                },
                IST_DIRTY => {
                    let d = &*ist.dirty.details;
                    let mut args = Vec::new();
                    let mut p = d.args;
                    while !(*p).is_null() {
                        args.push(self.expr(*p));
                        p = p.add(1);
                    }
                    let guard = if d.guard.is_null() {
                        None
                    } else {
                        Some(self.expr(d.guard))
                    };
                    Stmt::Dirty {
                        helper: classify_dirty(&cstr((*d.cee).name)),
                        args,
                        guard,
                        tmp: (d.tmp != IRTEMP_INVALID).then_some(d.tmp),
                    }
                }
                IST_PUTI => {
                    let d = &*ist.puti.details;
                    Stmt::PutI {
                        exprs: vec![self.expr(d.ix), self.expr(d.data)],
                    }
                }
                IST_LOADG => {
                    let d = &*ist.loadg.details;
                    Stmt::Other {
                        exprs: vec![self.expr(d.addr), self.expr(d.alt), self.expr(d.guard)],
                    }
                }
                IST_STOREG => {
                    let d = &*ist.storeg.details;
                    Stmt::Other {
                        exprs: vec![self.expr(d.addr), self.expr(d.data), self.expr(d.guard)],
                    }
                }
                IST_CAS => {
                    let d = &*ist.cas.details;
                    let mut exprs = Vec::new();
                    for e in [d.addr, d.data_lo, d.data_hi, d.expd_lo, d.expd_hi] {
                        self.opt_expr(e, &mut exprs);
                    }
                    Stmt::Other { exprs }
                }
                IST_LLSC => {
                    let mut exprs = Vec::new();
                    self.opt_expr(ist.llsc.addr, &mut exprs);
                    self.opt_expr(ist.llsc.storedata, &mut exprs);
                    Stmt::Other { exprs }
                }
                _ => Stmt::Other { exprs: Vec::new() },
            }
        }
    }
}

unsafe fn const_expr(c: *const vex_ffi::IRConst) -> Expr {
    use vex_ffi::*;
    let tag = unsafe { (*c).tag };
    let ico = unsafe { &(*c).ico };
    let expand = |mask: u64, bytes: u32| -> u128 {
        let mut value = 0u128;
        for i in 0..bytes {
            if (mask >> i) & 1 == 1 {
                value |= 0xFF << (8 * i);
            }
        }
        value
    };
    let (ty, val) = unsafe {
        match tag {
            ICO_U1 => (ITY_I1, ConstVal::Int(ico.u1 as u128)),
            ICO_U8 => (ITY_I8, ConstVal::Int(ico.u8_ as u128)),
            ICO_U16 => (ITY_I16, ConstVal::Int(ico.u16_ as u128)),
            ICO_U32 => (ITY_I32, ConstVal::Int(ico.u32_ as u128)),
            ICO_U64 => (ITY_I64, ConstVal::Int(ico.u64_ as u128)),
            ICO_U128 => (ITY_I128, ConstVal::Int(ico.u128 as u128)),
            ICO_F32 | ICO_F32I => (ITY_F32, ConstVal::Float(ico.f32_ as f64)),
            ICO_F64 | ICO_F64I => (ITY_F64, ConstVal::Float(ico.f64_)),
            ICO_V128 => (ITY_V128, ConstVal::Int(expand(ico.v128 as u64, 16))),
            ICO_V256 => (ITY_V256, ConstVal::ByteMask(ico.v256 as u64)),
            ICO_V512 => (ITY_V512, ConstVal::ByteMask(ico.v512)),
            _ => (ITY_INVALID, ConstVal::Int(0)),
        }
    };
    Expr::Const { ty, val }
}

/// Copy a C `IRSB` of `size` bytes.
///
/// # Safety
///
/// `irsb` must be the live result of the latest lift.
pub unsafe fn block_from_c(irsb: *mut IRSB, size: u32) -> VexBlock {
    let mut builder = CBuilder {
        irsb,
        exprs: Vec::new(),
    };
    let num_stmts = unsafe { (*irsb).stmts_used as usize };
    let mut stmts = Vec::with_capacity(num_stmts);
    for i in 0..num_stmts {
        stmts.push(unsafe { builder.stmt(i) });
    }
    let tyenv = unsafe {
        let env = &*(*irsb).tyenv;
        std::slice::from_raw_parts(env.types, env.types_used.max(0) as usize).to_vec()
    };
    let next_const = unsafe {
        let next = (*irsb).next;
        if !next.is_null() && (*next).tag == vex_ffi::IEX_CONST {
            match const_expr((*next).iex.con.con) {
                Expr::Const {
                    val: ConstVal::Int(v),
                    ..
                } => u64::try_from(v).ok(),
                _ => None,
            }
        } else {
            None
        }
    };
    VexBlock {
        exprs: builder.exprs,
        stmts,
        tyenv,
        jumpkind: JumpKind::from_repr(unsafe { (*irsb).jumpkind }).unwrap_or_default(),
        next_const,
        size,
    }
}

//
// Building from a pyvex IRSB
//

fn ity_from_name(name: &str) -> u32 {
    use vex_ffi::*;
    match name {
        "Ity_I1" => ITY_I1,
        "Ity_I8" => ITY_I8,
        "Ity_I16" => ITY_I16,
        "Ity_I32" => ITY_I32,
        "Ity_I64" => ITY_I64,
        "Ity_I128" => ITY_I128,
        "Ity_F16" => ITY_F16,
        "Ity_F32" => ITY_F32,
        "Ity_F64" => ITY_F64,
        "Ity_D32" => ITY_D32,
        "Ity_D64" => ITY_D64,
        "Ity_D128" => ITY_D128,
        "Ity_F128" => ITY_F128,
        "Ity_V128" => ITY_V128,
        "Ity_V256" => ITY_V256,
        "Ity_V512" => ITY_V512,
        _ => ITY_INVALID,
    }
}

struct PyBuilder<'py> {
    tyenv: Bound<'py, PyAny>,
    exprs: Vec<Expr>,
}

impl<'py> PyBuilder<'py> {
    fn push(&mut self, expr: Expr) -> ExprId {
        self.exprs.push(expr);
        (self.exprs.len() - 1) as ExprId
    }

    fn ty_attr(&self, obj: &Bound<'py, PyAny>, name: &str) -> PyResult<u32> {
        Ok(ity_from_name(&obj.getattr(name)?.extract::<String>()?))
    }

    fn op(&self, e: &Bound<'py, PyAny>) -> PyResult<OpInfo> {
        let name: String = e.getattr("op")?.extract()?;
        if let Some(op) = vexop::op_int_from_name(&name) {
            return Ok(op_info(op));
        }
        // An operation that libVEX does not know. We ask pyvex for its type.
        let result_ty = e
            .call_method1("result_type", (&self.tyenv,))
            .and_then(|ty| ty.extract::<String>())
            .map(|ty| ity_from_name(&ty))
            .unwrap_or(vex_ffi::ITY_INVALID);
        Ok(classify_op(&name, result_ty))
    }

    fn args<const N: usize>(&mut self, e: &Bound<'py, PyAny>) -> PyResult<[ExprId; N]> {
        let args = e.getattr("args")?;
        let mut out = [0; N];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.expr(&args.get_item(i)?)?;
        }
        Ok(out)
    }

    fn arg_list(&mut self, args: &Bound<'py, PyAny>) -> PyResult<Vec<ExprId>> {
        let mut out = Vec::new();
        for arg in args.try_iter()? {
            out.push(self.expr(&arg?)?);
        }
        Ok(out)
    }

    fn opt_attrs(&mut self, obj: &Bound<'py, PyAny>, names: &[&str]) -> PyResult<Vec<ExprId>> {
        let mut out = Vec::new();
        for name in names {
            let v = obj.getattr(*name)?;
            if !v.is_none() {
                out.push(self.expr(&v)?);
            }
        }
        Ok(out)
    }

    fn expr(&mut self, e: &Bound<'py, PyAny>) -> PyResult<ExprId> {
        let tag: String = e.getattr("tag")?.extract()?;
        let expr = match tag.as_str() {
            "Iex_RdTmp" => Expr::RdTmp(e.getattr("tmp")?.extract()?),
            "Iex_Get" => Expr::Get {
                offset: e.getattr("offset")?.extract()?,
                ty: self.ty_attr(e, "ty")?,
            },
            "Iex_GetI" => Expr::GetI {
                ty: self.ty_attr(&e.getattr("descr")?, "elemTy")?,
                ix: self.expr(&e.getattr("ix")?)?,
            },
            "Iex_Load" => Expr::Load {
                ty: self.ty_attr(e, "ty")?,
                addr: self.expr(&e.getattr("addr")?)?,
            },
            "Iex_Unop" => {
                let [arg] = self.args::<1>(e)?;
                Expr::Unop {
                    op: self.op(e)?,
                    arg,
                }
            }
            "Iex_Binop" => Expr::Binop {
                op: self.op(e)?,
                args: self.args(e)?,
            },
            "Iex_Triop" => Expr::Triop {
                op: self.op(e)?,
                args: self.args(e)?,
            },
            "Iex_Qop" => Expr::Qop {
                op: self.op(e)?,
                args: self.args(e)?,
            },
            "Iex_Const" => {
                let con = e.getattr("con")?;
                let value = con.getattr("value")?;
                let val = if let Ok(v) = value.extract::<u128>() {
                    ConstVal::Int(v)
                } else if value.is_instance_of::<PyFloat>() {
                    ConstVal::Float(value.extract()?)
                } else {
                    let bytes: Vec<u8> =
                        value.call_method1("to_bytes", (64, "little"))?.extract()?;
                    let mut mask = 0u64;
                    for (i, byte) in bytes.iter().enumerate() {
                        if *byte != 0 {
                            mask |= 1 << i;
                        }
                    }
                    ConstVal::ByteMask(mask)
                };
                Expr::Const {
                    ty: self.ty_attr(&con, "type")?,
                    val,
                }
            }
            "Iex_ITE" => Expr::Ite {
                cond: self.expr(&e.getattr("cond")?)?,
                iffalse: self.expr(&e.getattr("iffalse")?)?,
                iftrue: self.expr(&e.getattr("iftrue")?)?,
            },
            "Iex_CCall" => Expr::CCall {
                ty: self.ty_attr(e, "retty")?,
                args: self.arg_list(&e.getattr("args")?)?,
            },
            "Iex_GSPTR" => Expr::GsPtr,
            _ => Expr::Opaque,
        };
        Ok(self.push(expr))
    }

    fn stmt(&mut self, s: &Bound<'py, PyAny>) -> PyResult<Stmt> {
        let tag: String = s.getattr("tag")?.extract()?;
        Ok(match tag.as_str() {
            "Ist_NoOp" => Stmt::NoOp,
            "Ist_IMark" => Stmt::IMark {
                addr: s.getattr("addr")?.extract()?,
                delta: s.getattr("delta")?.extract()?,
            },
            "Ist_AbiHint" => Stmt::AbiHint {
                exprs: [
                    self.expr(&s.getattr("base")?)?,
                    self.expr(&s.getattr("nia")?)?,
                ],
            },
            "Ist_Put" => Stmt::Put {
                offset: s.getattr("offset")?.extract()?,
                data: self.expr(&s.getattr("data")?)?,
            },
            "Ist_WrTmp" => Stmt::WrTmp {
                tmp: s.getattr("tmp")?.extract()?,
                data: self.expr(&s.getattr("data")?)?,
            },
            "Ist_Store" => Stmt::Store {
                addr: self.expr(&s.getattr("addr")?)?,
                data: self.expr(&s.getattr("data")?)?,
            },
            "Ist_Exit" => Stmt::Exit {
                guard: self.expr(&s.getattr("guard")?)?,
            },
            "Ist_Dirty" => {
                let name: String = s.getattr("cee")?.getattr("name")?.extract()?;
                let guard = s.getattr("guard")?;
                let tmp: i64 = s.getattr("tmp")?.extract()?;
                Stmt::Dirty {
                    helper: classify_dirty(&name),
                    args: self.arg_list(&s.getattr("args")?)?,
                    guard: if guard.is_none() {
                        None
                    } else {
                        Some(self.expr(&guard)?)
                    },
                    tmp: (tmp != -1 && tmp != IRTEMP_INVALID as i64).then_some(tmp as u32),
                }
            }
            "Ist_PutI" => Stmt::PutI {
                exprs: self.opt_attrs(s, &["ix", "data"])?,
            },
            "Ist_LoadG" => Stmt::Other {
                exprs: self.opt_attrs(s, &["addr", "alt", "guard"])?,
            },
            "Ist_StoreG" => Stmt::Other {
                exprs: self.opt_attrs(s, &["addr", "data", "guard"])?,
            },
            "Ist_CAS" => Stmt::Other {
                exprs: self.opt_attrs(s, &["addr", "dataLo", "dataHi", "expdLo", "expdHi"])?,
            },
            "Ist_LLSC" => Stmt::Other {
                exprs: self.opt_attrs(s, &["addr", "storedata"])?,
            },
            _ => Stmt::Other { exprs: Vec::new() },
        })
    }
}

/// Copy a pyvex `IRSB`.
pub fn block_from_py(irsb: &Bound<'_, PyAny>) -> PyResult<VexBlock> {
    let tyenv = irsb.getattr("tyenv")?;
    let mut builder = PyBuilder {
        tyenv: tyenv.clone(),
        exprs: Vec::new(),
    };
    let mut stmts = Vec::new();
    let statements = irsb.getattr("statements")?;
    if !statements.is_none() {
        if let Ok(list) = statements.cast::<PyList>() {
            for s in list.iter() {
                stmts.push(builder.stmt(&s)?);
            }
        } else {
            for s in statements.cast::<PyTuple>()?.iter() {
                stmts.push(builder.stmt(&s)?);
            }
        }
    }
    let mut types = Vec::new();
    if !tyenv.is_none() {
        for ty in tyenv.getattr("types")?.try_iter()? {
            types.push(ity_from_name(&ty?.extract::<String>()?));
        }
    }
    let jumpkind: String = irsb.getattr("jumpkind")?.extract()?;
    let next = irsb.getattr("next")?;
    let next_const = if !next.is_none() && next.hasattr("con")? {
        next.getattr("con")?.getattr("value")?.extract::<u64>().ok()
    } else {
        None
    };
    Ok(VexBlock {
        exprs: builder.exprs,
        stmts,
        tyenv: types,
        jumpkind: jumpkind.parse().unwrap_or_default(),
        next_const,
        size: irsb.getattr("size")?.extract()?,
    })
}
