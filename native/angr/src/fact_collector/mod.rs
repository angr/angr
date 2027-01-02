//! The core of `angr.analyses.calling_convention.fact_collector.FactCollector`.
//!
//! Exposed Python-side as `angr.rustylib.fact_collector`.

mod engine;
mod vex;

use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use indexmap::{IndexMap, IndexSet};
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyAssertionError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::ailment::vex_ffi::{self, JumpKind};
use crate::ailment::vex_lift::{LiftOptions, LiftTarget};
use crate::function_graph::{EdgeKind, EndpointKind, FunctionGraph, NodeKind, SiteKind};

use engine::{Engine, Fact, KIND_REG, KIND_STACKVAL, State, Value};
use vex::{ConstVal, ExactOp, Expr, ExprId, OpPrefix, Stmt, VexBlock};

/// The size limit of a lifted block in angr.
const VEX_IRSB_MAX_SIZE: u32 = 400;
/// The maximum number of predecessor hops that we walk back from an endpoint.
const ENDPOINT_LOOKBACK: u32 = 3;

const SP_MASKS: [u128; 8] = [
    0xFFFF_FFFE,
    0xFFFF_FFFC,
    0xFFFF_FFF8,
    0xFFFF_FFF0,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFC,
    0xFFFF_FFFF_FFFF_FFF8,
    0xFFFF_FFFF_FFFF_FFF0,
];

/// The properties of an architecture and its default calling convention that `FactCollectorCore` reads.
#[pyclass(module = "angr.rustylib.fact_collector", frozen)]
pub struct FactCollectorConfig {
    target: Option<LiftTarget>,
    is_arm: bool,
    bits: u32,
    bytes: u32,
    sp_offset: i64,
    bp_offset: i64,
    ret_offset: Option<i64>,
    call_pushes_ret: bool,
    fp_arg_reg_offsets: FxHashSet<i64>,
    default_cc_clobbers: Option<Vec<(i64, u32)>>,
    caller_saved_offsets: FxHashSet<i64>,
    retreg_offset: Option<i64>,
    fp_retreg_offset: Option<i64>,
    overflow_retreg_offset: Option<i64>,
    first_arg_offset: Option<i64>,
    canary_tls: Option<(i64, u128)>,
    opt_level: i32,
    strict_block_end: bool,
}

// SAFETY: the raw pointers of `LiftTarget` point into the permanently loaded libpyvex.
unsafe impl Send for FactCollectorConfig {}
unsafe impl Sync for FactCollectorConfig {}

#[pymethods]
impl FactCollectorConfig {
    /// :param arch:                    The archinfo.Arch of the project.
    /// :param vex_engine:              True if the default engine of the project lifts blocks with libVEX.
    /// :param default_cc_clobbers:     Spans of the registers that a call with the default calling convention
    ///                                 clobbers. None if the default calling convention is unknown.
    /// :param retreg_offset:           Offset of the return register. None to skip the return value analysis.
    /// :param canary_tls:              The TLS register offset and the offset of the stack canary in TLS.
    #[new]
    #[pyo3(signature = (
        arch, *, vex_engine, opt_level, strict_block_end, fp_arg_reg_offsets, default_cc_clobbers,
        caller_saved_offsets, retreg_offset, fp_retreg_offset, overflow_retreg_offset, first_arg_offset, canary_tls
    ))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        py: Python<'_>,
        arch: Bound<'_, PyAny>,
        vex_engine: bool,
        opt_level: i32,
        strict_block_end: bool,
        fp_arg_reg_offsets: Vec<i64>,
        default_cc_clobbers: Option<Vec<(i64, u32)>>,
        caller_saved_offsets: Vec<i64>,
        retreg_offset: Option<i64>,
        fp_retreg_offset: Option<i64>,
        overflow_retreg_offset: Option<i64>,
        first_arg_offset: Option<i64>,
        canary_tls: Option<(i64, u128)>,
    ) -> PyResult<Self> {
        let target = if vex_engine {
            LiftTarget::new(py, &arch).ok()
        } else {
            None
        };
        let name: String = arch.getattr("name")?.extract()?;
        Ok(Self {
            target,
            is_arm: name.starts_with("ARM"),
            bits: arch.getattr("bits")?.extract()?,
            bytes: arch.getattr("bytes")?.extract()?,
            sp_offset: arch.getattr("sp_offset")?.extract()?,
            bp_offset: arch.getattr("bp_offset")?.extract()?,
            ret_offset: arch.getattr("ret_offset")?.extract()?,
            call_pushes_ret: arch.getattr("call_pushes_ret")?.extract()?,
            fp_arg_reg_offsets: fp_arg_reg_offsets.into_iter().collect(),
            default_cc_clobbers,
            caller_saved_offsets: caller_saved_offsets.into_iter().collect(),
            retreg_offset,
            fp_retreg_offset,
            overflow_retreg_offset,
            first_arg_offset,
            canary_tls,
            opt_level,
            strict_block_end,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetKind {
    NoProto,
    Void,
    Bottom,
    Float,
    Other,
}

/// What we know about a callee without resolving its prototype.
#[derive(Clone)]
struct Callee {
    has_cc: bool,
    proto_trusted: bool,
    is_syscall: bool,
    never_returns: bool,
    ret_kind: RetKind,
    proto_guessed: bool,
    is_security_check_cookie: bool,
}

impl Callee {
    fn has_proto(&self) -> bool {
        self.ret_kind != RetKind::NoProto
    }
}

enum ArgLoc {
    Reg {
        base_offset: i64,
        reg_offset: i64,
        size: u32,
    },
    Stack {
        stack_offset: i128,
        size: u32,
    },
}

struct CalleeArgs {
    /// The footprint of each argument.
    arg_locs: Vec<Vec<ArgLoc>>,
    clobbers: Vec<(i64, u32)>,
}

/// A walk into the code of a tail-jump target whose prototype is guessed.
///
/// The jumping function passes on the registers and stack slots that the target reads before writing them, but the
/// target's code alone overstates them: a variadic function spills every argument register into its register save
/// area, and other reads feed only register saves. The target's guessed prototype has already sorted these out, so
/// a read inside the target counts only if one of the target's guessed arguments covers it.
struct TailWalk {
    /// The address of the target.
    addr: u64,
    graph: FunctionGraph,
    startpoint: u32,
    /// The sole successor if the entire target is an unconditional jump with no argument effects.
    forward_to: Option<u32>,
    bp_as_gpr: bool,
    /// The [start, end) register offsets of the target's guessed register arguments.
    reg_spans: Vec<(i64, i64)>,
    /// The [start, end) stack offsets of the target's guessed stack arguments, in the jumping function's frame.
    stack_spans: Vec<(i128, i128)>,
    /// The reads of the jumping function before the tail jump.
    reg_reads_before: FxHashSet<i64>,
    reg_lane_reads_before: FxHashSet<i64>,
    stack_reads_before: FxHashSet<i128>,
}

impl TailWalk {
    fn is_reg_argument(&self, offset: i64) -> bool {
        self.reg_spans
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
    }

    fn is_stack_argument(&self, offset: i128) -> bool {
        self.stack_spans
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
    }

    /// Drop the reads made inside the target that none of the target's guessed arguments covers.
    fn keep_argument_reads(&self, state: &mut State) {
        state.reg_reads.retain(|offset, _| {
            self.reg_reads_before.contains(offset) || self.is_reg_argument(*offset)
        });
        state.reg_lane_reads.retain(|offset, _| {
            self.reg_lane_reads_before.contains(offset) || self.is_reg_argument(*offset)
        });
        state.stack_reads.retain(|offset, _| {
            self.stack_reads_before.contains(offset) || self.is_stack_argument(*offset)
        });
        let stack_reads = &state.stack_reads;
        state
            .stack_reads_fp
            .retain(|offset| stack_reads.contains_key(offset));
    }
}

/// (depth, state, node, the node to return to, is a tail call, the walk whose graph holds the nodes)
type QueueItem = (u32, State, u32, Option<u32>, bool, Option<Rc<TailWalk>>);

const QUERY_INFO: u8 = 0;
const QUERY_ARGS: u8 = 1;
const QUERY_RET_BITS: u8 = 2;
const QUERY_RET_BITS_DEREF: u8 = 3;
const QUERY_WALK: u8 = 4;

#[derive(Default)]
struct RetvalFacts {
    retval_size: Option<u32>,
    propagated_retval_size: Option<u32>,
    overflow_retval_size: u32,
    incidental: bool,
}

/// Collect facts of one function. `FactCollector` wraps this class.
#[pyclass(module = "angr.rustylib.fact_collector")]
pub struct FactCollectorCore {
    /// A copy of the graph of the function. We analyze the copy so that we do not keep the graph borrowed while we
    /// call into Python.
    graph: Arc<FunctionGraph>,
    config: Py<FactCollectorConfig>,
    callee_query: Py<PyAny>,
    get_backer: Py<PyAny>,
    py_lift: Py<PyAny>,
    max_depth: u32,
    track_arg_uses: bool,
    track_arg_passthru: bool,
    bp_as_gpr: bool,
    direct_lift: bool,

    blocks: FxHashMap<(u64, u32, bool), Arc<VexBlock>>,
    backers: Vec<(u64, PyBuffer<u8>)>,
    callees: FxHashMap<u64, Option<Arc<Callee>>>,
    callee_args: FxHashMap<u64, Option<Arc<CalleeArgs>>>,

    seen_reg_uses: FxHashMap<i64, i64>,
    seen_reg_pushes: FxHashMap<i64, i64>,
    end_states: Vec<State>,
    callsites: IndexMap<u64, (u64, Vec<Fact>)>,
    pushed_arg_callsites: IndexMap<u64, (u64, Vec<Fact>)>,
    tail_calls: Vec<(i128, u64)>,
    ret_values: Vec<Fact>,
    retval: RetvalFacts,
    restored_regs: Option<FxHashSet<i64>>,
}

/// (call site, callee address, values)
type PyCallsite<'a> = (u64, u64, &'a [Fact]);
/// (popped bytes, (address, size) of the ret instructions that we cannot analyze)
type RetPops = (Vec<i128>, Vec<(u64, u32)>);
/// (addresses of the blocks that write the register, callee addresses, whether a block narrows a float)
type FpReturnHints = (Vec<u64>, Vec<u64>, bool);

/// Collect an expression and its sub-expressions. We replace each tmp with its definition.
fn walk_expr(
    block: &VexBlock,
    defs: &FxHashMap<u32, ExprId>,
    id: ExprId,
    seen: &mut Vec<u32>,
    out: &mut Vec<ExprId>,
) {
    if let Expr::RdTmp(tmp) = block.expr(id) {
        if seen.contains(tmp) {
            return;
        }
        if let Some(def) = defs.get(tmp) {
            seen.push(*tmp);
            walk_expr(block, defs, *def, seen, out);
            seen.pop();
            return;
        }
    }
    out.push(id);
    let mut children = Vec::new();
    block.children(id, &mut children);
    for child in children {
        walk_expr(block, defs, child, seen, out);
    }
}

fn resolve_tmp(block: &VexBlock, defs: &FxHashMap<u32, ExprId>, mut id: ExprId) -> ExprId {
    let mut seen = Vec::new();
    while let Expr::RdTmp(tmp) = block.expr(id) {
        if seen.contains(tmp) {
            break;
        }
        let Some(def) = defs.get(tmp) else { break };
        seen.push(*tmp);
        id = *def;
    }
    id
}

fn tmp_definitions(block: &VexBlock) -> FxHashMap<u32, ExprId> {
    let mut defs = FxHashMap::default();
    for stmt in &block.stmts {
        if let Stmt::WrTmp { tmp, data } = stmt {
            defs.insert(*tmp, *data);
        }
    }
    defs
}

impl FactCollectorCore {
    //
    // Lifting
    //

    fn find_backer(&mut self, py: Python<'_>, addr: u64) -> PyResult<Option<usize>> {
        if let Some(i) = self
            .backers
            .iter()
            .position(|(start, buf)| *start <= addr && addr - *start < buf.item_count() as u64)
        {
            return Ok(Some(i));
        }
        let r = self.get_backer.bind(py).call1((addr,))?;
        if r.is_none() {
            return Ok(None);
        }
        let (start, backer): (u64, Bound<'_, PyAny>) = r.extract()?;
        let buf = PyBuffer::<u8>::get(&backer)?;
        if !buf.is_c_contiguous() || start > addr || addr - start >= buf.item_count() as u64 {
            return Ok(None);
        }
        self.backers.push((start, buf));
        Ok(Some(self.backers.len() - 1))
    }

    /// Lift a block from the loader memory. Returns None if the result may differ from the block that pyvex lifts.
    fn lift_fast(
        &mut self,
        py: Python<'_>,
        addr: u64,
        size: u32,
        opt_level: i32,
    ) -> PyResult<Option<VexBlock>> {
        let config = self.config.clone_ref(py);
        let config = config.get();
        if !self.direct_lift {
            return Ok(None);
        }
        let Some(target) = &config.target else {
            return Ok(None);
        };
        let thumb = (config.is_arm && addr & 1 == 1) as u64;
        let base_addr = addr - thumb;
        let Some(backer) = self.find_backer(py, base_addr)? else {
            return Ok(None);
        };
        let (start, buf) = &self.backers[backer];
        let offset = base_addr - start;
        let available = buf.item_count() as u64 - offset;
        let Ok(bytes_offset) = u32::try_from(offset + thumb) else {
            return Ok(None);
        };
        let options = LiftOptions {
            opt_level,
            traceflags: 0,
            strict_block_end: config.strict_block_end,
            collect_data_refs: false,
            load_from_ro_regions: false,
            const_prop: false,
            cross_insn_opt: true,
            max_inst: 99,
            max_bytes: Some((size.min(VEX_IRSB_MAX_SIZE) as u64).min(available) as u32),
            bytes_offset,
        };
        // SAFETY: `buf` keeps the bytes alive and we copy the IRSB before the next lift.
        let block = unsafe {
            let Ok(lifted) =
                target.lift(addr, buf.buf_ptr() as *const u8, buf.item_count(), &options)
            else {
                return Ok(None);
            };
            if lifted.size != size as i64 {
                return Ok(None);
            }
            vex::block_from_c(lifted.irsb, size)
        };
        if block.jumpkind == JumpKind::NoDecode {
            return Ok(None);
        }
        Ok(Some(block))
    }

    fn lift(
        &mut self,
        py: Python<'_>,
        addr: u64,
        size: u32,
        unoptimized: bool,
    ) -> PyResult<Arc<VexBlock>> {
        let key = (addr, size, unoptimized);
        if let Some(block) = self.blocks.get(&key) {
            return Ok(block.clone());
        }
        let opt_level = if unoptimized {
            0
        } else {
            self.config.get().opt_level
        };
        let block = match self.lift_fast(py, addr, size, opt_level)? {
            Some(block) => block,
            None => {
                let irsb = self.py_lift.bind(py).call1((addr, size, unoptimized))?;
                vex::block_from_py(&irsb)?
            }
        };
        let block = Arc::new(block);
        self.blocks.insert(key, block.clone());
        Ok(block)
    }

    //
    // Callees
    //

    fn callee(&mut self, py: Python<'_>, addr: u64) -> PyResult<Option<Arc<Callee>>> {
        if let Some(c) = self.callees.get(&addr) {
            return Ok(c.clone());
        }
        let r = self.callee_query.bind(py).call1((addr, QUERY_INFO))?;
        let callee = if r.is_none() {
            None
        } else {
            let (has_cc, proto_trusted, is_syscall, never_returns, ret_kind, proto_guessed, cookie): (
                bool,
                bool,
                bool,
                bool,
                u8,
                bool,
                bool,
            ) = r.extract()?;
            Some(Arc::new(Callee {
                has_cc,
                proto_trusted,
                is_syscall,
                never_returns,
                ret_kind: match ret_kind {
                    0 => RetKind::NoProto,
                    1 => RetKind::Void,
                    2 => RetKind::Bottom,
                    3 => RetKind::Float,
                    _ => RetKind::Other,
                },
                proto_guessed,
                is_security_check_cookie: cookie,
            }))
        };
        self.callees.insert(addr, callee.clone());
        Ok(callee)
    }

    fn is_function(&mut self, py: Python<'_>, addr: u64) -> PyResult<bool> {
        Ok(self.callee(py, addr)?.is_some())
    }

    fn callee_args(&mut self, py: Python<'_>, addr: u64) -> PyResult<Option<Arc<CalleeArgs>>> {
        if let Some(c) = self.callee_args.get(&addr) {
            return Ok(c.clone());
        }
        let r = self.callee_query.bind(py).call1((addr, QUERY_ARGS))?;
        let args = if r.is_none() {
            None
        } else {
            type RawLoc = (u8, i128, i64, u32);
            let (raw_locs, clobbers): (Vec<Vec<RawLoc>>, Vec<(i64, u32)>) = r.extract()?;
            let arg_locs = raw_locs
                .into_iter()
                .map(|footprint| {
                    footprint
                        .into_iter()
                        .map(|(kind, a, b, size)| {
                            if kind == 0 {
                                ArgLoc::Reg {
                                    base_offset: a as i64,
                                    reg_offset: b,
                                    size,
                                }
                            } else {
                                ArgLoc::Stack {
                                    stack_offset: a,
                                    size,
                                }
                            }
                        })
                        .collect()
                })
                .collect();
            Some(Arc::new(CalleeArgs { arg_locs, clobbers }))
        };
        self.callee_args.insert(addr, args.clone());
        Ok(args)
    }

    fn callee_ret_bits(&self, py: Python<'_>, addr: u64, deref: bool) -> PyResult<Option<u32>> {
        let what = if deref {
            QUERY_RET_BITS_DEREF
        } else {
            QUERY_RET_BITS
        };
        self.callee_query.bind(py).call1((addr, what))?.extract()
    }

    //
    // Forward traversal
    //

    fn clobber(state: &mut State, spans: &[(i64, u32)]) {
        for (offset, size) in spans {
            state.register_written(*offset, *size);
            state.simple_regs.insert(*offset, None);
        }
    }

    fn handle_function(
        &mut self,
        py: Python<'_>,
        state: &mut State,
        addr: u64,
        record_callsite: bool,
    ) -> PyResult<()> {
        let Some(args) = self.callee_args(py, addr)? else {
            return Ok(());
        };
        let mut vals = Vec::new();
        for footprint in &args.arg_locs {
            let mut val: Fact = None;
            for loc in footprint {
                match loc {
                    ArgLoc::Reg {
                        base_offset,
                        reg_offset,
                        size,
                    } => {
                        state.register_read(base_offset + reg_offset, *size);
                        if self.track_arg_passthru {
                            val = state
                                .simple_regs
                                .get(base_offset)
                                .copied()
                                .unwrap_or(Some(Value::new(KIND_REG, *base_offset as i128, 0)));
                        }
                    }
                    ArgLoc::Stack { stack_offset, size } => {
                        let offset = state.sp_value + stack_offset;
                        state.stack_read(offset, *size, false);
                        if self.track_arg_passthru {
                            val = state
                                .simple_stack
                                .get(&offset)
                                .copied()
                                .unwrap_or(Some(Value::new(KIND_STACKVAL, offset, 0)));
                        }
                    }
                }
            }
            if self.track_arg_passthru {
                if let Some(v) = val
                    && v.kind == KIND_REG
                {
                    *self.seen_reg_uses.entry(v.sub as i64).or_insert(0) += 1;
                }
                vals.push(val);
            }
        }
        if self.track_arg_passthru && record_callsite {
            self.callsites.insert(state.ins_addr, (addr, vals));
        }
        Self::clobber(state, &args.clobbers);
        Ok(())
    }

    /// The walk into the target of a tail jump whose prototype is guessed, or None if the target is not walkable.
    fn tail_walk(
        &mut self,
        py: Python<'_>,
        addr: u64,
        state: &State,
    ) -> PyResult<Option<Rc<TailWalk>>> {
        let r = self.callee_query.bind(py).call1((addr, QUERY_WALK))?;
        if r.is_none() {
            return Ok(None);
        }
        let (graph, bp_as_gpr): (Py<FunctionGraph>, bool) = r.extract()?;
        let graph = graph.borrow(py).clone();
        let Some(startpoint) = graph.get_startpoint() else {
            return Ok(None);
        };
        let Some(args) = self.callee_args(py, addr)? else {
            return Ok(None);
        };
        let mut reg_spans = Vec::new();
        let mut stack_spans = Vec::new();
        for footprint in &args.arg_locs {
            for loc in footprint {
                match loc {
                    ArgLoc::Reg {
                        base_offset,
                        reg_offset,
                        size,
                    } => {
                        let start = base_offset + reg_offset;
                        reg_spans.push((start, start + *size as i64));
                    }
                    ArgLoc::Stack { stack_offset, size } => {
                        // the target starts with our stack pointer: a tail jump pushes nothing
                        let start = state.sp_value + stack_offset;
                        stack_spans.push((start, start + *size as i128));
                    }
                }
            }
        }
        // A jump-only thunk provides no evidence about which arguments are passed. In this case we can
        // replace its walk (including the filter on reads) with the next target's walk at the next depth.
        let forward_to = if let [succ] = graph.successors(startpoint)?.as_slice()
            && graph.edge_kind(startpoint, *succ) == Some(EdgeKind::Transition)
            && graph.edge_is_outside(startpoint, *succ) == Some(true)
            && let (NodeKind::Block, entry, size, _) = graph.node(startpoint)?
            && size != 0
        {
            let block = self.lift(py, entry, size, false)?;
            (block.jumpkind == JumpKind::Boring
                && block
                    .stmts
                    .iter()
                    .all(|stmt| matches!(stmt, Stmt::IMark { .. } | Stmt::NoOp)))
            .then_some(*succ)
        } else {
            None
        };
        Ok(Some(Rc::new(TailWalk {
            addr,
            graph,
            startpoint,
            forward_to,
            bp_as_gpr,
            reg_spans,
            stack_spans,
            reg_reads_before: state.reg_reads.keys().copied().collect(),
            reg_lane_reads_before: state.reg_lane_reads.keys().copied().collect(),
            stack_reads_before: state.stack_reads.keys().copied().collect(),
        })))
    }

    fn analyze_startpoint(&mut self, py: Python<'_>) -> PyResult<()> {
        let own_graph = Arc::clone(&self.graph);
        let config = self.config.clone_ref(py);
        let config = config.get();
        let Some(startpoint) = own_graph.get_startpoint() else {
            return Ok(());
        };

        let mut init_state = State::default();
        if config.call_pushes_ret {
            init_state.sp_value = config.bytes as i128;
        }
        init_state.bp_value = init_state.sp_value;

        // (the tail-jump target whose graph holds the node, or None for our own graph; node)
        let mut traversed: FxHashSet<(Option<u64>, u32)> = FxHashSet::default();
        // (depth, state, node, the node to return to, is a tail call, the walk whose graph holds the nodes)
        let mut queue: VecDeque<QueueItem> = VecDeque::new();
        queue.push_back((0, init_state, startpoint, None, false, None));
        while let Some((depth, mut state, mut node, retnode, is_tailcall, mut walk)) =
            queue.pop_front()
        {
            let graph = walk.as_ref().map_or(own_graph.as_ref(), |w| &w.graph);
            let (mut kind, mut addr, mut size, _) = graph.node(node)?;
            let is_block = kind == NodeKind::Block;
            let walk_key = walk.as_ref().map(|w| w.addr);
            if is_block && traversed.contains(&(walk_key, node)) {
                continue;
            }
            traversed.insert((walk_key, node));

            if depth > self.max_depth {
                state.settle_call_ret(config.ret_offset, config.bytes);
                self.end_states.push(state);
                break;
            }
            if is_block && size == 0 {
                continue;
            }

            let mut func: Option<Arc<Callee>> = None;
            if !is_block {
                func = self.callee(py, addr)?;
                if func.is_none() {
                    continue;
                }
            }
            if is_tailcall && let Some(tail_func) = self.callee(py, addr)? {
                if walk.is_none() {
                    self.tail_calls.push((state.sp_value, addr));
                }
                if func.is_none() {
                    if (tail_func.has_cc && tail_func.has_proto() && tail_func.proto_trusted)
                        || walk.as_ref().is_some_and(|w| w.forward_to != Some(node))
                    {
                        // Stop at a trusted prototype or a nested tail jump out of a nontrivial target.
                        func = Some(tail_func);
                    } else if let Some(w) = self.tail_walk(py, addr, &state)? {
                        // Otherwise the target's prototype is a guess, which can be too wide, and its first block
                        // alone misses an argument it reads further on. Walk the target's own graph (in ours, the
                        // target's entry block has no successors) and keep a read made there only when one of the
                        // guessed arguments covers it; see `TailWalk`.
                        node = w.startpoint;
                        if !traversed.insert((Some(w.addr), node)) {
                            continue;
                        }
                        (kind, addr, size, _) = w.graph.node(node)?;
                        walk = Some(w);
                        if kind != NodeKind::Block || size == 0 {
                            self.end_states.push(state);
                            continue;
                        }
                        // The target sees which registers we wrote, not the values we wrote to them, which would
                        // otherwise feed its frame-pointer and register-save bookkeeping.
                        let written: Vec<i64> = state
                            .simple_regs
                            .keys()
                            .copied()
                            .filter(|offset| state.reg_writes.contains(offset))
                            .collect();
                        for offset in written {
                            state.simple_regs.insert(offset, None);
                        }
                    } else if walk.is_some() {
                        // An unwalkable target behind a thunk is still a nested call.
                        func = Some(tail_func);
                    }
                }
            }
            if let Some(func) = func {
                let known = func.has_cc && func.has_proto();
                // Inside a walked target, a callee's prototype is used only when it is trusted and not a guess; any
                // other call or further tail jump only clobbers. The target's guess, which filters what the walk
                // keeps, is often built from that same callee, so it would not catch a callee guess that is too wide.
                let consume = walk.is_none() || (func.proto_trusted && !func.proto_guessed);
                if consume && known {
                    // the target's call sites are not ours, and the callee's arguments count only where the target's
                    // own guessed arguments cover them
                    self.handle_function(py, &mut state, addr, walk.is_none())?;
                    if let Some(w) = &walk {
                        w.keep_argument_reads(&mut state);
                    }
                } else if walk.is_none() && self.track_arg_passthru {
                    let mut offsets: Vec<i128> = state
                        .simple_stack
                        .keys()
                        .copied()
                        .filter(|off| *off >= state.sp_value)
                        .collect();
                    offsets.sort_unstable();
                    let pushed_args: Vec<Fact> = offsets
                        .iter()
                        .map(|off| state.simple_stack[off])
                        .filter(Option::is_some)
                        .collect();
                    if !pushed_args.is_empty() {
                        self.pushed_arg_callsites
                            .insert(state.ins_addr, (addr, pushed_args));
                    }
                }
                if (!consume || !known)
                    && !func.is_syscall
                    && let Some(clobbers) = &config.default_cc_clobbers
                {
                    Self::clobber(&mut state, clobbers);
                }
                // the callee has read its arguments, which may include the return register
                state.settle_call_ret(config.ret_offset, config.bytes);
                match retnode {
                    Some(retnode) if !func.never_returns => {
                        if config.call_pushes_ret && !func.is_syscall {
                            state.sp_value += config.bytes as i128;
                        }
                        if let Some(ret_offset) = config.ret_offset {
                            state.simple_regs.insert(ret_offset, None);
                        }
                        queue.push_back((depth, state, retnode, None, false, walk));
                    }
                    _ => self.end_states.push(state),
                }
                continue;
            }

            state.settle_call_ret(config.ret_offset, config.bytes);
            let block = self.lift(py, addr, size, false)?;
            Engine {
                config,
                block: &block,
                track_arg_uses: self.track_arg_uses,
                // a tail-jump target may use the frame pointer differently from us
                bp_as_gpr: walk.as_ref().map_or(self.bp_as_gpr, |w| w.bp_as_gpr),
                seen_reg_uses: &mut self.seen_reg_uses,
                seen_reg_pushes: &mut self.seen_reg_pushes,
            }
            .process(&mut state);
            if let Some(w) = &walk {
                w.keep_argument_reads(&mut state);
            }
            if block.jumpkind == JumpKind::Ret
                && let Some(ret_offset) = config.ret_offset
            {
                self.ret_values
                    .push(state.simple_regs.get(&ret_offset).copied().flatten());
            }

            let graph = walk.as_ref().map_or(own_graph.as_ref(), |w| &w.graph);
            let walk_key = walk.as_ref().map(|w| w.addr);
            let mut next: Vec<(u32, Option<u32>, bool)> = Vec::new();
            let mut call_succ = None;
            let mut ret_succ = None;
            let mut call_is_tail = false;
            if depth < self.max_depth {
                for succ in graph.successors(node)? {
                    let edge_kind = graph.edge_kind(node, succ);
                    let outside = graph.edge_is_outside(node, succ).unwrap_or(false);
                    match edge_kind {
                        Some(EdgeKind::FakeReturn) => {
                            if !traversed.contains(&(walk_key, succ)) {
                                ret_succ = Some(succ);
                            }
                        }
                        Some(EdgeKind::Transition) if !outside => {
                            if !traversed.contains(&(walk_key, succ)) {
                                next.push((succ, None, false));
                            }
                        }
                        Some(EdgeKind::Call | EdgeKind::Syscall | EdgeKind::Transition) => {
                            let (succ_kind, succ_addr, _, _) = graph.node(succ)?;
                            if succ_kind != NodeKind::Func && !self.is_function(py, succ_addr)? {
                                // We do not know the callee
                                continue;
                            }
                            call_succ = Some(succ);
                            call_is_tail = edge_kind == Some(EdgeKind::Transition);
                        }
                        _ => {}
                    }
                }
            }
            if let Some(call_succ) = call_succ {
                next.push((call_succ, ret_succ, call_is_tail));
            }
            let mut state = Some(state);
            let last = next.len().wrapping_sub(1);
            for (i, (succ, retnode, is_tail)) in next.into_iter().enumerate() {
                let succ_state = if i == last {
                    state.take().expect("the state is moved once")
                } else {
                    state.as_ref().expect("the state is moved last").clone()
                };
                queue.push_back((depth + 1, succ_state, succ, retnode, is_tail, walk.clone()));
            }
            if let Some(mut state) = state {
                state.settle_call_ret(config.ret_offset, config.bytes);
                self.end_states.push(state);
            }
        }
        Ok(())
    }

    //
    // Return values
    //

    fn is_tls_canary_load(
        block: &VexBlock,
        defs: &FxHashMap<u32, ExprId>,
        id: ExprId,
        tls: (i64, u128),
    ) -> bool {
        let Expr::Load { addr, .. } = block.expr(resolve_tmp(block, defs, id)) else {
            return false;
        };
        let mut nodes = Vec::new();
        walk_expr(block, defs, *addr, &mut Vec::new(), &mut nodes);
        nodes
            .iter()
            .any(|n| matches!(block.expr(*n), Expr::Get { offset, .. } if *offset == tls.0))
            && nodes.iter().any(
                |n| matches!(block.expr(*n), Expr::Const { val: ConstVal::Int(v), .. } if *v == tls.1),
            )
    }

    fn is_stack_load(
        block: &VexBlock,
        defs: &FxHashMap<u32, ExprId>,
        id: ExprId,
        stack_regs: [i64; 2],
    ) -> bool {
        let Expr::Load { addr, .. } = block.expr(resolve_tmp(block, defs, id)) else {
            return false;
        };
        let mut nodes = Vec::new();
        walk_expr(block, defs, *addr, &mut Vec::new(), &mut nodes);
        nodes.iter().any(
            |n| matches!(block.expr(*n), Expr::Get { offset, .. } if stack_regs.contains(offset)),
        )
    }

    fn has_terminal_call_successor(
        &mut self,
        py: Python<'_>,
        graph: &FunctionGraph,
        node: u32,
    ) -> PyResult<bool> {
        for succ in graph.successors(node)? {
            let (kind, addr, size, _) = graph.node(succ)?;
            if graph.edge_kind(node, succ) != Some(EdgeKind::Transition)
                || graph.edge_is_outside(node, succ).unwrap_or(false)
                || kind != NodeKind::Block
            {
                continue;
            }
            if self.lift(py, addr, size, false)?.jumpkind != JumpKind::Call {
                continue;
            }
            let mut has_fake_return = false;
            for succ_succ in graph.successors(succ)? {
                if graph.edge_kind(succ, succ_succ) == Some(EdgeKind::FakeReturn) {
                    has_fake_return = true;
                    break;
                }
            }
            if !has_fake_return {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether a write to the return register only compares the stack canary.
    fn is_stack_canary_retval_write(
        &mut self,
        py: Python<'_>,
        graph: &FunctionGraph,
        node: u32,
        block: &VexBlock,
        defs: &FxHashMap<u32, ExprId>,
        data: ExprId,
    ) -> PyResult<bool> {
        let config = self.config.clone_ref(py);
        let config = config.get();
        let Some(tls) = config.canary_tls else {
            return Ok(false);
        };
        let Expr::Binop { op, args } = block.expr(resolve_tmp(block, defs, data)) else {
            return Ok(false);
        };
        if !matches!(
            op.exact,
            ExactOp::Sub32 | ExactOp::Sub64 | ExactOp::Xor32 | ExactOp::Xor64
        ) {
            return Ok(false);
        }
        let stack_regs = [config.sp_offset, config.bp_offset];
        let [op0, op1] = *args;
        if !((Self::is_tls_canary_load(block, defs, op0, tls)
            && Self::is_stack_load(block, defs, op1, stack_regs))
            || (Self::is_tls_canary_load(block, defs, op1, tls)
                && Self::is_stack_load(block, defs, op0, stack_regs)))
        {
            return Ok(false);
        }
        if !self.has_terminal_call_successor(py, graph, node)? {
            return Ok(false);
        }
        for stmt in &block.stmts {
            let Stmt::Exit { guard } = stmt else { continue };
            let mut nodes = Vec::new();
            walk_expr(block, defs, *guard, &mut Vec::new(), &mut nodes);
            if nodes
                .iter()
                .any(|n| Self::is_tls_canary_load(block, defs, *n, tls))
                && nodes
                    .iter()
                    .any(|n| Self::is_stack_load(block, defs, *n, stack_regs))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether the write to the return register at `put_idx` is a leftover and not a return value.
    fn retval_write_is_incidental(
        &mut self,
        py: Python<'_>,
        addr: u64,
        block: &VexBlock,
        put_idx: usize,
        retreg_offset: i64,
        retreg_size: u32,
    ) -> PyResult<bool> {
        let fp_retreg_offset = self.config.get().fp_retreg_offset;
        let ins_addr = block.stmts[..put_idx]
            .iter()
            .rev()
            .find_map(|stmt| match stmt {
                Stmt::IMark { addr, .. } => Some(*addr),
                _ => None,
            });
        let irsb = self.lift(py, addr, block.size, true)?;
        // the last write to the return register within the same instruction
        let mut put: Option<(usize, ExprId)> = None;
        let mut in_ins = ins_addr.is_none();
        for (idx, stmt) in irsb.stmts.iter().enumerate() {
            match stmt {
                Stmt::IMark { addr, .. } => {
                    if in_ins && ins_addr.is_some() {
                        break;
                    }
                    in_ins = Some(*addr) == ins_addr;
                }
                Stmt::Put { offset, data } if in_ins && *offset == retreg_offset => {
                    put = Some((idx, *data));
                }
                _ => {}
            }
        }
        let Some((put_idx, put_data)) = put else {
            return Ok(false);
        };
        let mut derived: FxHashSet<u32> = FxHashSet::default();
        if let Expr::RdTmp(tmp) = irsb.expr(put_data) {
            derived.insert(*tmp);
        }
        let retreg_end = retreg_offset + retreg_size as i64;
        for stmt in &irsb.stmts[put_idx + 1..] {
            if matches!(stmt, Stmt::IMark { .. } | Stmt::AbiHint { .. } | Stmt::NoOp) {
                continue;
            }
            let reads_retval = irsb.any_stmt_expr(stmt, |expr| match expr {
                Expr::RdTmp(tmp) => derived.contains(tmp),
                Expr::Get { offset, ty } => {
                    *offset < retreg_end
                        && *offset + (vex_ffi::type_size_bits(*ty) / 8) as i64 > retreg_offset
                }
                _ => false,
            });
            if let Stmt::WrTmp { tmp, .. } = stmt {
                if reads_retval {
                    derived.insert(*tmp);
                }
                continue;
            }
            if reads_retval {
                return Ok(!matches!(
                    stmt,
                    Stmt::Put { offset, .. } if Some(*offset) == fp_retreg_offset
                ));
            }
        }
        Ok(false)
    }

    fn analyze_endpoints_for_retval_size(&mut self, py: Python<'_>) -> PyResult<()> {
        let graph = Arc::clone(&self.graph);
        let config = self.config.clone_ref(py);
        let config = config.get();
        let Some(retreg_offset) = config.retreg_offset else {
            return Ok(());
        };

        let mut retval_sizes: Vec<u32> = Vec::new();
        let mut propagated_retval_sizes: Vec<u32> = Vec::new();
        let mut overflow_retval_sizes: Vec<u32> = Vec::new();
        let mut incidental_flags: Vec<bool> = Vec::new();
        for endpoint in endpoint_nodes(&graph) {
            let mut traversed: FxHashSet<u32> = FxHashSet::default();
            let mut queue: VecDeque<(u32, u32)> = VecDeque::new();
            queue.push_back((0, endpoint));
            while let Some((depth, node)) = queue.pop_front() {
                let (kind, addr, size, _) = graph.node(node)?;
                let is_block = kind == NodeKind::Block;
                if is_block && traversed.contains(&node) {
                    continue;
                }
                traversed.insert(node);
                if depth > ENDPOINT_LOOKBACK {
                    break;
                }
                if is_block && size == 0 {
                    continue;
                }

                if !is_block {
                    let Some(func) = self.callee(py, addr)? else {
                        continue;
                    };
                    if func.never_returns {
                        continue;
                    }
                    if func.has_cc && func.ret_kind == RetKind::Other {
                        // We assume that the function overwrites the return register
                        let bits = self.callee_ret_bits(py, addr, false)?.ok_or_else(|| {
                            PyAssertionError::new_err("the return type does not have a size")
                        })?;
                        propagated_retval_sizes.push(bits / 8);
                        incidental_flags.push(depth > 0);
                    } else if matches!(func.ret_kind, RetKind::Void | RetKind::Bottom)
                        && !func.proto_guessed
                    {
                        // A known void callee leaves a leftover in the return register
                        incidental_flags.push(true);
                    }
                    continue;
                }

                // If this block ends with a call to a function, we process the function first
                let mut func_succs: Vec<u64> = Vec::new();
                for succ in graph.successors(node)? {
                    let (succ_kind, succ_addr, _, _) = graph.node(succ)?;
                    if succ_kind != NodeKind::Block || self.is_function(py, succ_addr)? {
                        func_succs.push(succ_addr);
                    }
                }
                if let [succ_addr] = func_succs[..]
                    && let Some(func_succ) = self.callee(py, succ_addr)?
                    && !func_succ.is_security_check_cookie
                {
                    if func_succ.never_returns {
                        // A block that calls a non-returning function is not on a path to a return site
                        continue;
                    }
                    if func_succ.has_cc && func_succ.ret_kind == RetKind::Other {
                        let retval_size = match self.callee_ret_bits(py, succ_addr, true)? {
                            Some(bits) => bits / 8,
                            // We cannot resolve the type. We fall back to the size of a machine word.
                            None => config.bytes,
                        };
                        propagated_retval_sizes.push(retval_size);
                        incidental_flags.push(depth > 0);
                        continue;
                    }
                    if func_succ.has_proto() && func_succ.ret_kind != RetKind::Other {
                        // The callee is void or returns in a floating-point register
                        if func_succ.ret_kind != RetKind::Float && !func_succ.proto_guessed {
                            incidental_flags.push(true);
                        }
                        continue;
                    }
                }

                let block = self.lift(py, addr, size, false)?;
                let defs = tmp_definitions(&block);

                // We scan the statements backwards and keep the size of the first write to the return register
                let mut block_retval: Option<(u32, usize)> = None;
                let mut stack_canary_barrier = false;
                for (stmt_idx, stmt) in block.stmts.iter().enumerate().rev() {
                    let Stmt::Put { offset, data } = stmt else {
                        continue;
                    };
                    let mut put_size = block.bits_of(*data) / 8;
                    if put_size == 8 && config.bits == 64 && block.ty_of(*data) == vex_ffi::ITY_I64
                    {
                        // Is this 64-bit write a sign-extended or zero-extended 32-bit value?
                        let mut expr = *data;
                        if let Expr::RdTmp(tmp) = block.expr(expr) {
                            expr = defs.get(tmp).copied().unwrap_or(expr);
                        }
                        match block.expr(expr) {
                            Expr::Unop { op, .. }
                                if matches!(op.exact, ExactOp::S32to64 | ExactOp::U32to64) =>
                            {
                                put_size = 4;
                            }
                            Expr::Const {
                                val: ConstVal::Int(v),
                                ..
                            } if v & 0xFFFF_FFFF_0000_0000 == 0 => {
                                put_size = 4;
                            }
                            _ => {}
                        }
                    }
                    if *offset == retreg_offset {
                        if self
                            .is_stack_canary_retval_write(py, &graph, node, &block, &defs, *data)?
                        {
                            stack_canary_barrier = true;
                            break;
                        }
                        block_retval = Some((put_size.max(1), stmt_idx));
                    }
                    if Some(*offset) == config.overflow_retreg_offset {
                        overflow_retval_sizes.push(put_size.max(1));
                    }
                }

                if let Some((block_retval_size, retval_stmt_idx)) = block_retval {
                    retval_sizes.push(block_retval_size);
                    // A block that ends in a call cannot vouch for a return value
                    let incidental = !func_succs.is_empty()
                        || self.retval_write_is_incidental(
                            py,
                            addr,
                            &block,
                            retval_stmt_idx,
                            retreg_offset,
                            block_retval_size,
                        )?;
                    incidental_flags.push(incidental);
                    continue;
                }
                if stack_canary_barrier {
                    continue;
                }

                if depth < self.max_depth {
                    let mut preds = graph.predecessors(node)?;
                    preds.sort_unstable();
                    for pred in preds {
                        if !traversed.contains(&pred)
                            && matches!(
                                graph.edge_kind(pred, node),
                                Some(EdgeKind::Transition | EdgeKind::FakeReturn)
                            )
                        {
                            queue.push_back((depth + 1, pred));
                        }
                    }
                }
            }
        }

        // On ARM and AArch64, the first argument and the return value share a register
        if retval_sizes.is_empty()
            && config.first_arg_offset == Some(retreg_offset)
            && !self
                .end_states
                .iter()
                .any(|state| state.reg_writes.contains(&retreg_offset))
        {
            retval_sizes.push(config.bytes);
        }

        self.retval = RetvalFacts {
            retval_size: retval_sizes.iter().copied().max(),
            propagated_retval_size: propagated_retval_sizes.iter().copied().max(),
            overflow_retval_size: overflow_retval_sizes.iter().copied().max().unwrap_or(0),
            incidental: !incidental_flags.is_empty() && incidental_flags.iter().all(|f| *f),
        };
        Ok(())
    }

    //
    // Restored registers
    //

    /// The registers that a block restores from the stack.
    fn block_restored_regs(config: &FactCollectorConfig, block: &VexBlock) -> FxHashSet<i64> {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Tmp {
            Sp,
            StackValue,
            Const,
        }
        let mut regs = FxHashSet::default();
        let mut tmps: FxHashMap<u32, Tmp> = FxHashMap::default();
        let is_sp = |tmps: &FxHashMap<u32, Tmp>, id: ExprId| matches!(block.expr(id), Expr::RdTmp(tmp) if tmps.get(tmp) == Some(&Tmp::Sp));
        let is_mask = |id: ExprId| matches!(block.expr(id), Expr::Const { val: ConstVal::Int(v), .. } if SP_MASKS.contains(v));
        for stmt in &block.stmts {
            match stmt {
                Stmt::WrTmp { tmp, data } => match block.expr(*data) {
                    Expr::Get { offset, .. }
                        if *offset == config.bp_offset || *offset == config.sp_offset =>
                    {
                        tmps.insert(*tmp, Tmp::Sp);
                    }
                    Expr::Load { addr, .. } if is_sp(&tmps, *addr) => {
                        tmps.insert(*tmp, Tmp::StackValue);
                    }
                    Expr::Const { .. } => {
                        tmps.insert(*tmp, Tmp::Const);
                    }
                    Expr::Binop { op, args } => {
                        let [a0, a1] = *args;
                        let derives_sp = match op.prefix {
                            OpPrefix::Add | OpPrefix::Sub => is_sp(&tmps, a0) || is_sp(&tmps, a1),
                            OpPrefix::And => {
                                (is_sp(&tmps, a0) && is_mask(a1))
                                    || (is_sp(&tmps, a1) && is_mask(a0))
                            }
                            OpPrefix::Other => false,
                        };
                        if derives_sp {
                            tmps.insert(*tmp, Tmp::Sp);
                        }
                    }
                    _ => {}
                },
                Stmt::Put { offset, data }
                    if block.bits_of(*data) / 8 == config.bytes
                        && matches!(
                            block.expr(*data),
                            Expr::RdTmp(tmp) if tmps.get(tmp) == Some(&Tmp::StackValue)
                        ) =>
                {
                    regs.insert(*offset);
                }
                _ => {}
            }
        }
        regs
    }

    fn analyze_endpoints_for_restored_regs(&mut self, py: Python<'_>) -> PyResult<()> {
        let graph = Arc::clone(&self.graph);
        let config = self.config.clone_ref(py);
        let config = config.get();

        let mut restored: FxHashSet<i64> = FxHashSet::default();
        let mut done: FxHashSet<u32> = FxHashSet::default();
        for endpoint in endpoint_nodes(&graph) {
            let mut traversed: FxHashSet<u32> = FxHashSet::default();
            let mut queue: VecDeque<(u32, u32)> = VecDeque::new();
            queue.push_back((0, endpoint));
            while let Some((depth, node)) = queue.pop_front() {
                if depth > ENDPOINT_LOOKBACK {
                    break;
                }
                if !traversed.insert(node) {
                    continue;
                }
                let (kind, addr, size, _) = graph.node(node)?;
                if kind != NodeKind::Block || size == 0 {
                    continue;
                }
                if done.insert(node) {
                    let block = self.lift(py, addr, size, false)?;
                    restored.extend(Self::block_restored_regs(config, &block));
                }
                if depth < self.max_depth {
                    for pred in graph.predecessors(node)? {
                        if !traversed.contains(&pred)
                            && graph.edge_kind(pred, node) == Some(EdgeKind::Transition)
                        {
                            queue.push_back((depth + 1, pred));
                        }
                    }
                }
            }
        }
        // Caller-saved registers are not callee-saved registers, even if the function restores them
        restored.retain(|offset| !config.caller_saved_offsets.contains(offset));
        self.restored_regs = Some(restored);
        Ok(())
    }

    //
    // Stack pointer changes
    //

    /// The stack pointer change of a block that only sets sp to sp plus a constant. None for any other block.
    fn simple_sp_delta(config: &FactCollectorConfig, block: &VexBlock) -> Option<i128> {
        let (word_ty, add_op) = match config.bits {
            32 => (vex_ffi::ITY_I32, ExactOp::Add32),
            64 => (vex_ffi::ITY_I64, ExactOp::Add64),
            _ => return None,
        };
        let mut sp_tmps: FxHashMap<u32, i128> = FxHashMap::default();
        let mut delta = None;
        for stmt in &block.stmts {
            match stmt {
                Stmt::WrTmp { tmp, data } => match block.expr(*data) {
                    Expr::Get { offset, ty } if *offset == config.sp_offset && *ty == word_ty => {
                        sp_tmps.insert(*tmp, 0);
                    }
                    Expr::Binop { op, args } if op.exact == add_op => {
                        if let Expr::RdTmp(base) = block.expr(args[0])
                            && let Some(base_delta) = sp_tmps.get(base).copied()
                            && let Expr::Const {
                                val: ConstVal::Int(v),
                                ..
                            } = block.expr(args[1])
                        {
                            sp_tmps.insert(*tmp, base_delta + *v as i128);
                        }
                    }
                    _ => {}
                },
                Stmt::Put { offset, data } => {
                    if *offset == config.sp_offset {
                        let Expr::RdTmp(tmp) = block.expr(*data) else {
                            return None;
                        };
                        delta = Some(*sp_tmps.get(tmp)?);
                    } else if *offset < config.sp_offset + config.bytes as i64
                        && config.sp_offset < *offset + (block.bits_of(*data) / 8) as i64
                    {
                        // a write that overlaps sp
                        return None;
                    }
                }
                Stmt::IMark { .. } | Stmt::AbiHint { .. } | Stmt::NoOp | Stmt::Store { .. } => {}
                _ => return None,
            }
        }
        delta.filter(|d| *d < 1i128 << (config.bits - 1))
    }
}

/// The nodes that are endpoints of any type.
fn endpoint_nodes(graph: &FunctionGraph) -> IndexSet<u32> {
    let mut nodes = IndexSet::new();
    for kind in [
        EndpointKind::Transition,
        EndpointKind::Call,
        EndpointKind::Return,
        EndpointKind::Exception,
    ] {
        nodes.extend(graph.endpoints(kind));
    }
    nodes
}

#[pymethods]
impl FactCollectorCore {
    /// :param graph:           The graph of the function. We analyze a copy of this graph.
    /// :param callee_query:    A callable that takes a function address and a query ID.
    /// :param get_backer:      A callable that returns the start address and the buffer of the memory backer at an
    ///                         address.
    /// :param py_lift:         A callable that lifts a block with pyvex.
    /// :param direct_lift:     True if we can lift blocks directly from the loader memory.
    #[new]
    #[pyo3(signature = (
        graph, config, callee_query, get_backer, py_lift, *, max_depth, track_arg_uses, track_arg_passthru, bp_as_gpr,
        direct_lift
    ))]
    #[expect(clippy::too_many_arguments)]
    fn new(
        graph: PyRef<'_, FunctionGraph>,
        config: Py<FactCollectorConfig>,
        callee_query: Py<PyAny>,
        get_backer: Py<PyAny>,
        py_lift: Py<PyAny>,
        max_depth: u32,
        track_arg_uses: bool,
        track_arg_passthru: bool,
        bp_as_gpr: bool,
        direct_lift: bool,
    ) -> Self {
        Self {
            graph: Arc::new(graph.clone()),
            config,
            callee_query,
            get_backer,
            py_lift,
            max_depth,
            track_arg_uses,
            track_arg_passthru,
            bp_as_gpr,
            direct_lift,
            blocks: FxHashMap::default(),
            backers: Vec::new(),
            callees: FxHashMap::default(),
            callee_args: FxHashMap::default(),
            seen_reg_uses: FxHashMap::default(),
            seen_reg_pushes: FxHashMap::default(),
            end_states: Vec::new(),
            callsites: IndexMap::new(),
            pushed_arg_callsites: IndexMap::new(),
            tail_calls: Vec::new(),
            ret_values: Vec::new(),
            retval: RetvalFacts::default(),
            restored_regs: None,
        }
    }

    /// Traverse the function and analyze its endpoints.
    fn run(&mut self, py: Python<'_>) -> PyResult<()> {
        self.analyze_startpoint(py)?;
        self.analyze_endpoints_for_retval_size(py)?;
        self.analyze_endpoints_for_restored_regs(py)
    }

    /// The callee-saved registers that the function restores before its endpoints.
    fn restored_regs(&mut self, py: Python<'_>) -> PyResult<Vec<i64>> {
        if self.restored_regs.is_none() {
            self.analyze_endpoints_for_restored_regs(py)?;
        }
        let mut regs: Vec<i64> = self.restored_regs.iter().flatten().copied().collect();
        regs.sort_unstable();
        Ok(regs)
    }

    /// The sizes of the writes to the return register. Returns the maximum size at endpoints, the maximum size
    /// of the return values of callees, and the maximum size of the writes to the overflow return register.
    #[getter]
    fn retval_sizes(&self) -> (Option<u32>, Option<u32>, u32) {
        (
            self.retval.retval_size,
            self.retval.propagated_retval_size,
            self.retval.overflow_retval_size,
        )
    }

    #[getter]
    fn retval_incidental(&self) -> bool {
        self.retval.incidental
    }

    /// A list of (call site, callee address, argument values).
    #[getter]
    fn callsites(&self) -> Vec<PyCallsite<'_>> {
        self.callsites
            .iter()
            .map(|(ins, (callee, vals))| (*ins, *callee, vals.as_slice()))
            .collect()
    }

    /// A list of (call site, callee address, values on the outgoing stack).
    #[getter]
    fn pushed_arg_callsites(&self) -> Vec<PyCallsite<'_>> {
        self.pushed_arg_callsites
            .iter()
            .map(|(ins, (callee, vals))| (*ins, *callee, vals.as_slice()))
            .collect()
    }

    /// A list of (stack pointer offset at the jump, target address) of tail calls.
    #[getter]
    fn tail_calls(&self) -> Vec<(i128, u64)> {
        self.tail_calls.clone()
    }

    /// The value of the return register at each return site.
    #[getter]
    fn ret_values(&self) -> &[Fact] {
        &self.ret_values
    }

    /// Returns a dict of pointer arguments -> dereference kinds, and a dict of pointer arguments -> the widest
    /// access in bytes.
    #[getter]
    fn pointer_arg_derefs<'py>(
        &self,
        py: Python<'py>,
    ) -> PyResult<(Bound<'py, PyDict>, Bound<'py, PyDict>)> {
        let mut derefs: IndexMap<Value, u8> = IndexMap::new();
        let mut sizes: IndexMap<Value, u32> = IndexMap::new();
        for state in &self.end_states {
            for (k, v) in &state.pointer_arg_derefs {
                *derefs.entry(*k).or_insert(0) |= *v;
            }
            for (k, v) in &state.pointer_arg_deref_sizes {
                let size = sizes.entry(*k).or_insert(0);
                *size = (*size).max(*v);
            }
        }
        let py_derefs = PyDict::new(py);
        for (k, v) in derefs {
            py_derefs.set_item(k, v)?;
        }
        let py_sizes = PyDict::new(py);
        for (k, v) in sizes {
            py_sizes.set_item(k, v)?;
        }
        Ok((py_derefs, py_sizes))
    }

    /// Returns the callee-saved registers, the stack offsets where the function saves them, and the registers
    /// that the function only pushes.
    fn callee_saved_regs(&mut self, py: Python<'_>) -> PyResult<(Vec<i64>, Vec<i128>, Vec<i64>)> {
        if self.restored_regs.is_none() {
            self.analyze_endpoints_for_restored_regs(py)?;
        }
        let restored = self.restored_regs.as_ref().expect("computed above");
        let mut saved = IndexSet::new();
        let mut saved_stack_offsets = IndexSet::new();
        let mut unused_hints = IndexSet::new();
        for state in &self.end_states {
            for (reg_offset, stack_offset) in &state.callee_stored_regs {
                if restored.contains(reg_offset) {
                    saved.insert(*reg_offset);
                    saved_stack_offsets.insert(*stack_offset);
                } else if self.seen_reg_uses.get(reg_offset).copied().unwrap_or(0)
                    - self.seen_reg_pushes.get(reg_offset).copied().unwrap_or(0)
                    < 1
                {
                    // the register is only ever pushed
                    unused_hints.insert(*reg_offset);
                }
            }
        }
        Ok((
            saved.into_iter().collect(),
            saved_stack_offsets.into_iter().collect(),
            unused_hints.into_iter().collect(),
        ))
    }

    /// The distinct (register offset, size) of register reads in all end states.
    #[getter]
    fn reg_reads(&self) -> Vec<(i64, u32)> {
        let mut reads = IndexSet::new();
        for state in &self.end_states {
            for (offset, size) in &state.reg_reads {
                reads.insert((*offset, *size));
            }
        }
        reads.into_iter().collect()
    }

    /// Returns a dict of register offsets -> the widest scalar lane read in bytes.
    #[getter]
    fn reg_lane_reads(&self) -> IndexMap<i64, u32> {
        let mut lanes: IndexMap<i64, u32> = IndexMap::new();
        for state in &self.end_states {
            for (offset, size) in &state.reg_lane_reads {
                let lane = lanes.entry(*offset).or_insert(0);
                *lane = (*lane).max(*size);
            }
        }
        lanes
    }

    /// The first (stack offset, size, is floating-point) of each stack read offset in all end states.
    #[getter]
    fn stack_reads(&self) -> Vec<(i128, u32, bool)> {
        let mut seen = FxHashSet::default();
        let mut reads = Vec::new();
        for state in &self.end_states {
            for (offset, size) in &state.stack_reads {
                if seen.insert(*offset) {
                    reads.push((*offset, *size, state.stack_reads_fp.contains(offset)));
                }
            }
        }
        reads
    }

    /// Whether every path from the entry to every return site fully writes the register.
    fn reg_defined_at_all_rets(&mut self, py: Python<'_>, reg_offset: i64) -> PyResult<bool> {
        let graph = Arc::clone(&self.graph);
        let config = self.config.clone_ref(py);
        let config = config.get();
        let is_block = |idx: u32| -> PyResult<bool> { Ok(graph.node(idx)?.0 == NodeKind::Block) };

        let mut ret_sites = Vec::new();
        for idx in graph.sites(SiteKind::Ret) {
            if is_block(idx)? {
                ret_sites.push(idx);
            }
        }
        let Some(startpoint) = graph.get_startpoint() else {
            return Ok(false);
        };
        if ret_sites.is_empty() {
            return Ok(false);
        }
        let start_addr = graph.node(startpoint)?.1;

        // the local graph
        let mut nodes: IndexSet<u32> = IndexSet::new();
        nodes.insert(startpoint);
        nodes.extend(graph.local_items().into_iter().map(|(_, idx)| idx));
        let mut preds: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        let mut succs: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (src, dst) in graph.local_edges() {
            nodes.insert(src);
            nodes.insert(dst);
            preds.entry(dst).or_default().push(src);
            succs.entry(src).or_default().push(dst);
        }

        let mut writes: FxHashMap<u32, bool> = FxHashMap::default();
        for &idx in &nodes {
            let (kind, addr, size, _) = graph.node(idx)?;
            if kind != NodeKind::Block || size == 0 {
                continue;
            }
            let block = self.lift(py, addr, size, false)?;
            let written = block.stmts.iter().any(|stmt| {
                matches!(stmt, Stmt::Put { offset, data }
                    if *offset == reg_offset && block.bits_of(*data) == config.bytes * 8)
            });
            writes.insert(idx, written);
        }
        let mut out: FxHashMap<u32, bool> = writes.keys().map(|idx| (*idx, true)).collect();

        // We start with every node defining the register, and flip nodes until nothing changes
        let mut worklist: Vec<u32> = out.keys().copied().collect();
        while let Some(node) = worklist.pop() {
            if !out[&node] || writes[&node] {
                continue;
            }
            let mut defined_at_entry = graph.node(node)?.1 != start_addr;
            let node_preds = preds.get(&node).map(Vec::as_slice).unwrap_or(&[]);
            defined_at_entry &= !node_preds.is_empty();
            if defined_at_entry {
                for &pred in node_preds {
                    let Some(pred_out) = out.get(&pred).copied() else {
                        defined_at_entry = false;
                        break;
                    };
                    let ok = if graph.edge_kind(pred, node) == Some(EdgeKind::FakeReturn) {
                        self.ret64_callee(py, &graph, graph.node(pred)?.1, config.bits)?
                    } else {
                        pred_out
                    };
                    if !ok {
                        defined_at_entry = false;
                        break;
                    }
                }
            }
            if defined_at_entry {
                continue;
            }
            out.insert(node, false);
            for succ in succs.get(&node).map(Vec::as_slice).unwrap_or(&[]) {
                if out.get(succ).copied().unwrap_or(false) {
                    worklist.push(*succ);
                }
            }
        }
        Ok(ret_sites
            .iter()
            .all(|idx| out.get(idx).copied().unwrap_or(false)))
    }

    /// What `CallingConventionAnalysis` reads to tell a floating-point return value without lifting blocks in
    /// Python: the local blocks that write a register in `[reg_lo, reg_hi)` or the x87 register stack, the constant
    /// targets of the calls that end a predecessor of a return site, and whether a local block narrows a 64-bit
    /// float to a 32-bit float. Returns None if a local node is not a block with a known size.
    fn fp_return_hints(
        &mut self,
        py: Python<'_>,
        reg_lo: i64,
        reg_hi: i64,
    ) -> PyResult<Option<FpReturnHints>> {
        let graph = Arc::clone(&self.graph);
        // the nodes and the edges of `Function.graph`
        let mut nodes: IndexSet<u32> = IndexSet::new();
        nodes.extend(graph.get_startpoint());
        nodes.extend(graph.local_items().into_iter().map(|(_, idx)| idx));
        let mut preds: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
        for (src, dst) in graph.local_edges() {
            nodes.insert(src);
            nodes.insert(dst);
            preds.entry(dst).or_default().push(src);
        }

        let mut writers = Vec::new();
        let mut narrows = false;
        for &idx in &nodes {
            let (kind, addr, size, _) = graph.node(idx)?;
            if kind != NodeKind::Block || size == 0 {
                return Ok(None);
            }
            let block = self.lift(py, addr, size, false)?;
            let writes = block.stmts.iter().any(|stmt| match stmt {
                Stmt::Put { offset, .. } => (reg_lo..reg_hi).contains(offset),
                Stmt::PutI { .. } => true,
                _ => false,
            });
            if writes {
                writers.push(addr);
            }
            narrows |= block.stmts.iter().any(|stmt| match stmt {
                Stmt::WrTmp { data, .. } => match block.expr(*data) {
                    Expr::Unop { op, .. } | Expr::Binop { op, .. } => op.f64_to_f32,
                    _ => false,
                },
                _ => false,
            });
        }

        let mut callees = Vec::new();
        for ret_site in graph.sites(SiteKind::Ret) {
            if !nodes.contains(&ret_site) {
                return Ok(None);
            }
            for &pred in preds.get(&ret_site).map(Vec::as_slice).unwrap_or(&[]) {
                let (_, addr, size, _) = graph.node(pred)?;
                let block = self.lift(py, addr, size, false)?;
                if block.jumpkind == JumpKind::Call {
                    callees.extend(block.next_const);
                }
            }
        }
        Ok(Some((writers, callees, narrows)))
    }

    /// Returns the numbers of bytes that the ret instructions of a function pop after the return address, and the
    /// (address, size) of the ret instructions that we cannot analyze.
    fn ret_pops(&mut self, py: Python<'_>, graph: &Bound<'_, FunctionGraph>) -> PyResult<RetPops> {
        // We read the return sites before lifting blocks so that we do not keep the graph borrowed while we call
        // into Python
        let endpoints: Vec<(u64, u32)> = {
            let graph = graph.borrow();
            let mut endpoints = Vec::new();
            for endpoint in graph.endpoints(EndpointKind::Return) {
                let (_, addr, size, _) = graph.node(endpoint)?;
                endpoints.push((addr, size));
            }
            endpoints
        };
        let config = self.config.clone_ref(py);
        let config = config.get();
        let mut pops = IndexSet::new();
        let mut unresolved = Vec::new();
        for (addr, size) in endpoints {
            if size == 0 {
                continue;
            }
            let block = self.lift(py, addr, size, false)?;
            if block.jumpkind != JumpKind::Ret {
                continue;
            }
            let Some(last_ins_addr) = block.last_instruction_addr() else {
                continue;
            };
            // ret must be the last instruction of the block, so we only lift the last instruction
            let last_size = (addr + block.size as u64).saturating_sub(last_ins_addr) as u32;
            let last_block = self.lift(py, last_ins_addr, last_size, false)?;
            match Self::simple_sp_delta(config, &last_block) {
                Some(delta) => {
                    pops.insert(delta - config.bytes as i128);
                }
                None => unresolved.push((last_ins_addr, last_size)),
            }
        }
        Ok((pops.into_iter().collect(), unresolved))
    }
}

impl FactCollectorCore {
    /// Whether the call at the end of the block at `block_addr` returns a value wider than a word.
    fn ret64_callee(
        &mut self,
        py: Python<'_>,
        graph: &FunctionGraph,
        block_addr: u64,
        bits: u32,
    ) -> PyResult<bool> {
        let Some((Some(target), _)) = graph.call_site(block_addr) else {
            return Ok(false);
        };
        let Some(callee) = self.callee(py, target)? else {
            return Ok(false);
        };
        if callee.ret_kind != RetKind::Other {
            return Ok(false);
        }
        Ok(self
            .callee_ret_bits(py, target, false)?
            .is_some_and(|size| size > bits))
    }
}

pub fn fact_collector(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<FactCollectorConfig>()?;
    m.add_class::<FactCollectorCore>()?;
    Ok(())
}
