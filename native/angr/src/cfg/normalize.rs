//! `CFGBase.normalize` in Rust, for CFGFast's integer-keyed graphs.
//!
//! The Python algorithm works on CFGNode objects: views of graph records, or detached objects (removed nodes and
//! the new nodes it creates before they are added). Here every such object is a handle with its key, its fields
//! and the record id it is attached to. Graph operations follow `SpillingCFG`: an object is found by its record
//! id while attached and by its key otherwise, adding a detached object writes its fields into the record of its
//! key, and a record that is removed or overwritten first detaches its view (the `detach(id)` callback does the
//! same for the Python view of that id). The block IDs are updated in the graph. The side tables the Python code
//! updates (`_block_addrs_with_return`, jump tables, indirect jumps) are returned as event lists for Python to apply.

use pyo3::exceptions::{PyIndexError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::cfg::graph::{
    BYTES_NONE, CfgGraph, EdgeRec, NodeFields, PRESENT_INS_ADDR, PRESENT_JUMPKIND,
};
use crate::cfg::scan::signed_distance;
use crate::gil_yield::GilYield;
use crate::ordered_map::OrderedMap;

type Key = (u64, i64);

/// The record id of a handle that is not attached.
const DETACHED: u64 = u64::MAX;

/// A handle without its fields. The fields of a handle are read from its record when the algorithm first needs
/// them or right before the handle is detached, so only the nodes that take part in a split have a copy.
#[derive(Clone, Copy)]
struct Obj {
    addr: u64,
    size: i64,
    attached: u64,
}

impl Obj {
    fn key(&self) -> Key {
        (self.addr, self.size)
    }

    fn end(&self) -> u64 {
        self.addr.wrapping_add(self.size as u64)
    }
}

/// A handle with its fields.
struct Full<'a> {
    obj: Obj,
    fields: &'a NodeFields,
}

impl Full<'_> {
    fn ins_len(&self) -> usize {
        self.fields.ins_sizes.len()
    }

    /// `instruction_addrs[-1]`
    fn ins_last(&self) -> u64 {
        let s = &self.fields.ins_sizes;
        self.fields.ins_base + s[..s.len() - 1].iter().map(|&x| x as u64).sum::<u64>()
    }

    /// `CFGBase._last_decoded_ins_addr`: the last instruction address, skipping the IMark VEX emits at the end of a
    /// NoDecode block for the undecodable instruction.
    fn ins_last_decoded(&self) -> Option<u64> {
        let n = self.ins_len();
        if n == 0 {
            return None;
        }
        let last = self.ins_last();
        if last < self.obj.end() {
            return Some(last);
        }
        if n == 1 {
            return None;
        }
        let s = &self.fields.ins_sizes;
        Some(last.wrapping_sub(s[n - 2] as u64))
    }

    /// `addr in instruction_addrs`
    fn ins_contains(&self, addr: u64) -> bool {
        let base = self.fields.ins_base;
        if self.fields.ins_sizes.is_empty() || addr < base {
            return false;
        }
        let mut cur = base;
        for &s in &self.fields.ins_sizes {
            if cur == addr {
                return true;
            }
            cur = cur.wrapping_add(s as u64);
        }
        false
    }

    fn ins_addrs(&self) -> Vec<u64> {
        let mut cur = self.fields.ins_base;
        self.fields
            .ins_sizes
            .iter()
            .map(|&s| {
                let a = cur;
                cur = cur.wrapping_add(s as u64);
                a
            })
            .collect()
    }
}

/// End address -> the only node with that end (`smallest_nodes`), with the iteration order of a dict. The entries
/// of the initial graph are a sorted array; changes are kept beside it.
#[derive(Default)]
struct Smallest {
    /// `(end, handle)` sorted by end; the handle is also the insertion position
    base: Vec<(u64, u32)>,
    /// replaced values of `base` entries; the position stays
    replaced: FxHashMap<u64, usize>,
    removed: FxHashSet<u64>,
    /// entries inserted later, or again after their removal
    tail: OrderedMap<u64, usize>,
}

impl Smallest {
    fn base_get(&self, k: u64) -> Option<usize> {
        if self.removed.contains(&k) {
            return None;
        }
        let i = self.base.binary_search_by_key(&k, |e| e.0).ok()?;
        Some(
            self.replaced
                .get(&k)
                .copied()
                .unwrap_or(self.base[i].1 as usize),
        )
    }

    fn get(&self, k: u64) -> Option<usize> {
        self.tail.get(&k).copied().or_else(|| self.base_get(k))
    }

    fn contains_key(&self, k: u64) -> bool {
        self.get(k).is_some()
    }

    fn insert(&mut self, k: u64, v: usize) {
        if !self.tail.contains_key(&k) && self.base_get(k).is_some() {
            self.replaced.insert(k, v);
        } else {
            self.tail.insert(k, v);
        }
    }

    fn remove(&mut self, k: u64) {
        if self.tail.shift_remove(&k).is_none() && self.base_get(k).is_some() {
            self.replaced.remove(&k);
            self.removed.insert(k);
        }
    }

    /// `(position, handle)` of every entry; sorting by position gives the iteration order.
    fn entries(&self) -> impl Iterator<Item = (u64, usize)> + '_ {
        let base = self
            .base
            .iter()
            .filter(|e| !self.removed.contains(&e.0))
            .map(|e| {
                let v = self.replaced.get(&e.0).copied().unwrap_or(e.1 as usize);
                (e.1 as u64, v)
            });
        let tail = self
            .tail
            .values()
            .enumerate()
            .map(|(i, &v)| ((1u64 << 32) + i as u64, v));
        base.chain(tail)
    }
}

/// `InsAddrList.from_addr_list`
fn ins_from_addrs(addrs: &[u64]) -> PyResult<(u64, Vec<u8>)> {
    if addrs.is_empty() {
        return Ok((0, Vec::new()));
    }
    let mut sizes = Vec::with_capacity(addrs.len());
    for w in addrs.windows(2) {
        let d = w[1].wrapping_sub(w[0]);
        sizes.push(
            u8::try_from(d).map_err(|_| PyValueError::new_err("byte must be in range(0, 256)"))?,
        );
    }
    sizes.push(0);
    Ok((addrs[0], sizes))
}

struct Normalizer<'py> {
    py: Python<'py>,
    graph: &'py CfgGraph,
    detach_cb: Bound<'py, PyAny>,
    is_arm: bool,
    /// None when the architecture does not have delay slots
    delay_slot_cb: Option<Bound<'py, PyAny>>,
    objs: Vec<Obj>,
    /// insertion numbers of the records of the first `seqs.len()` handles, ascending
    seqs: Vec<u32>,
    /// record id -> the later handle attached to it
    by_id: FxHashMap<u64, usize>,
    fields: FxHashMap<usize, NodeFields>,
    /// handles that got their fields while the current group is processed
    group_fields: Vec<usize>,
    end_to_nodes: OrderedMap<u64, Vec<usize>>,
    smallest: Smallest,
    // results
    block_keys: Vec<(u64, Key)>,
    no_return: Vec<u64>,
    groups: Vec<(u64, Vec<u64>)>,
    warnings: Vec<(u8, u64, u64)>,
}

/// The number of nodes after which `corner_case` may release the GIL.
const CORNER_CASE_CHUNK: usize = 1024;

/// warning kinds
const WARN_NO_INS_ADDR: u8 = 0;
const WARN_OVERLAP: u8 = 1;

impl<'py> Normalizer<'py> {
    fn id_of(&self, h: usize) -> PyResult<Option<u64>> {
        if self.objs[h].attached != DETACHED {
            return Ok(Some(self.objs[h].attached));
        }
        let (a, s) = self.objs[h].key();
        self.graph.with_store(|st| st.find_node(a, s))
    }

    /// Reads the fields of an attached handle from its record, once.
    fn load(&mut self, h: usize) -> PyResult<()> {
        if !self.fields.contains_key(&h) {
            let id = self.objs[h].attached;
            let fields = self.graph.with_store(|st| st.node_fields(id))?;
            self.fields.insert(h, fields);
            self.group_fields.push(h);
        }
        Ok(())
    }

    /// Drops the fields that the finished group read or created for handles that are attached now. The record of
    /// an attached handle holds the same fields.
    fn drop_group_fields(&mut self) {
        for h in self.group_fields.drain(..) {
            if self.objs[h].attached != DETACHED {
                self.fields.remove(&h);
            }
        }
    }

    /// A loaded handle.
    fn full(&self, h: usize) -> Full<'_> {
        Full {
            obj: self.objs[h],
            fields: &self.fields[&h],
        }
    }

    /// The handle attached to a record.
    fn handle_of(&self, id: u64) -> PyResult<Option<usize>> {
        if let Some(&h) = self.by_id.get(&id) {
            return Ok(Some(h));
        }
        let seq = self.graph.with_store(|st| st.node_seq(id))?;
        Ok(self
            .seqs
            .binary_search(&seq)
            .ok()
            .filter(|&h| self.objs[h].attached == id))
    }

    /// Detach the views of a record that is about to be removed or overwritten.
    fn detach_id(&mut self, id: u64) -> PyResult<()> {
        self.detach_cb.call1((id,))?;
        if let Some(h) = self.handle_of(id)? {
            self.load(h)?;
            self.by_id.remove(&id);
            self.objs[h].attached = DETACHED;
        }
        Ok(())
    }

    /// `_IntKeys.add_node`
    fn add_node(&mut self, h: usize) -> PyResult<u64> {
        if self.objs[h].attached != DETACHED {
            return Ok(self.objs[h].attached);
        }
        let (a, s) = self.objs[h].key();
        if let Some(existing) = self.graph.with_store(|st| st.find_node(a, s))? {
            self.detach_id(existing)?;
        }
        let fields = &self.fields[&h];
        let id = self
            .graph
            .with_store(|st| Ok(st.add_node_rec(a, s, fields)?.0))?;
        self.objs[h].attached = id;
        self.by_id.insert(id, h);
        Ok(id)
    }

    /// `SpillingCFG.remove_node`
    fn remove_node(&mut self, h: usize) -> PyResult<()> {
        if let Some(id) = self.id_of(h)? {
            self.detach_id(id)?;
            self.graph.with_store(|st| st.remove_node(id))?;
        }
        Ok(())
    }

    fn in_graph(&self, h: usize) -> PyResult<bool> {
        Ok(self.id_of(h)?.is_some())
    }

    fn edges(&self, h: usize, incoming: bool) -> PyResult<Vec<(u64, EdgeRec)>> {
        match self.id_of(h)? {
            None => Ok(Vec::new()),
            Some(id) => self.graph.with_store(|st| {
                if incoming {
                    st.in_edges_rec(id)
                } else {
                    st.out_edges_rec(id)
                }
            }),
        }
    }

    fn add_edge_ids(&self, src: u64, dst: u64, rec: &EdgeRec) -> PyResult<()> {
        self.graph
            .with_store(|st| st.add_edge_like(src, dst, rec))?;
        Ok(())
    }

    fn real_addr(&self, a: u64) -> u64 {
        if self.is_arm { a & !1 } else { a }
    }

    fn contains_key(list: &[usize], objs: &[Obj], k: Key) -> bool {
        list.iter().any(|&x| objs[x].key() == k)
    }

    /// `CFGBase._ends_with_delay_slot`
    fn ends_with_delay_slot(&self, h: usize) -> PyResult<bool> {
        let Some(cb) = &self.delay_slot_cb else {
            return Ok(false);
        };
        let obj = self.objs[h];
        cb.call1((obj.addr, obj.size))?.extract()
    }

    fn run(&mut self) -> PyResult<()> {
        // bucket the nodes by end address
        let graph = self.graph;
        let briefs = self.py.detach(|| graph.with_store(|st| st.node_briefs()))?;
        self.objs.reserve_exact(briefs.len());
        self.seqs.reserve_exact(briefs.len());
        for &(seq, id, addr, size) in &briefs {
            self.seqs.push(seq);
            self.objs.push(Obj {
                addr,
                size: size as i64,
                attached: id,
            });
        }
        drop(briefs);
        let objs = &self.objs;
        let mut by_end: Vec<(u64, u32)> = self.py.detach(|| {
            let mut by_end: Vec<(u64, u32)> = objs
                .iter()
                .enumerate()
                // An empty node does not cover any byte, so we do not treat it as an overlapping block
                .filter(|(_, o)| o.size != 0)
                .map(|(h, o)| (o.end(), h as u32))
                .collect();
            by_end.sort_unstable();
            by_end
        });
        // ends with several nodes, in the order in which their second node was inserted
        let mut groups: Vec<&[(u64, u32)]> = by_end
            .chunk_by(|a, b| a.0 == b.0)
            .filter(|g| g.len() > 1)
            .collect();
        groups.sort_unstable_by_key(|g| g[1].1);
        for g in groups {
            self.end_to_nodes
                .insert(g[0].0, g.iter().map(|e| e.1 as usize).collect());
        }
        let end_to_nodes = &self.end_to_nodes;
        by_end = self.py.detach(|| {
            by_end.retain(|e| !end_to_nodes.contains_key(&e.0));
            by_end.shrink_to_fit();
            by_end
        });
        self.smallest.base = by_end;

        let mut gil = GilYield::new(self.py)?;
        while !self.end_to_nodes.is_empty() {
            let snapshot: Vec<u64> = self.end_to_nodes.keys().copied().collect();
            let mut progressed = false;
            for key in snapshot {
                gil.poll(self.py);
                let list = self.end_to_nodes.get_or_insert_default(key).clone();
                if list.len() <= 1 {
                    continue;
                }
                progressed = true;
                let mut all = list;
                for &h in &all {
                    self.load(h)?;
                }
                all.sort_by(|&a, &b| self.objs[b].addr.cmp(&self.objs[a].addr));
                let smallest = all[0];
                let mut others: Vec<usize> = all[1..].to_vec();
                // We do not break these nodes between a branch and its delay slot
                let mut delay_slot_nodes = Vec::new();
                if self.full(smallest).ins_len() > 0 {
                    let mut kept = Vec::with_capacity(others.len());
                    for n in others {
                        let Some(last) = self.full(n).ins_last_decoded() else {
                            continue;
                        };
                        if !self.full(smallest).ins_contains(last) {
                            continue;
                        }
                        if last == self.objs[smallest].addr && self.ends_with_delay_slot(n)? {
                            delay_slot_nodes.push(n);
                        } else {
                            kept.push(n);
                        }
                    }
                    others = kept;
                }
                if others.is_empty() {
                    self.finish_group(key, delay_slot_nodes);
                    self.drop_group_fields();
                    continue;
                }
                self.normalize_core(smallest, &others)?;
                self.finish_group(key, delay_slot_nodes);
                let late = self.smallest.get(key);
                self.smallest.insert(key, smallest);
                if let Some(late) = late
                    && !Self::contains_key(&all, &self.objs, self.objs[late].key())
                {
                    // We made another node with the same end address before we normalized this group, and it can
                    // overlap the smallest node
                    self.load(late)?;
                    if self.full(late).ins_len() > 0 {
                        self.end_to_nodes
                            .get_or_insert_default(key)
                            .extend([late, smallest]);
                    }
                }
                self.drop_group_fields();
                if self.end_to_nodes.is_empty() {
                    self.corner_case(&mut gil);
                }
            }
            if !progressed {
                return Err(PyRuntimeError::new_err("normalize() does not terminate"));
            }
        }
        self.graph.sync_jumpkinds(self.py)
    }

    /// Remove a group, or continue with the nodes that end with a delay slot, which can still overlap each other.
    fn finish_group(&mut self, key: u64, delay_slot_nodes: Vec<usize>) {
        if delay_slot_nodes.len() > 1 {
            *self.end_to_nodes.get_or_insert_default(key) = delay_slot_nodes;
        } else {
            self.end_to_nodes.shift_remove(&key);
        }
    }

    fn normalize_core(&mut self, smallest: usize, others: &[usize]) -> PyResult<()> {
        for &n in others {
            let n_addr = self.objs[n].addr;
            let new_size = signed_distance(
                self.real_addr(self.objs[smallest].addr),
                self.real_addr(n_addr),
            );
            if new_size == 0 {
                continue;
            }
            let key = n_addr.wrapping_add(new_size as u64);

            let mut new_node = self
                .end_to_nodes
                .get(&key)
                .and_then(|l| l.iter().copied().find(|&i| self.objs[i].addr == n_addr));
            if new_node.is_none()
                && let Some(s) = self.smallest.get(key)
                && self.objs[s].addr == n_addr
            {
                new_node = Some(s);
            }
            let new_node = match new_node {
                Some(h) => {
                    self.load(h)?;
                    h
                }
                None => {
                    let end = n_addr.wrapping_add(new_size as u64);
                    let mut ins: Vec<u64> = Vec::new();
                    for a in self.full(n).ins_addrs() {
                        if n_addr <= a && a < end {
                            ins.push(a);
                        } else if a == end {
                            break;
                        } else if a > end {
                            if ins.pop().is_none() {
                                return Err(PyIndexError::new_err("pop from empty list"));
                            }
                            break;
                        } else {
                            break;
                        }
                    }
                    let (ins_base, ins_sizes) = ins_from_addrs(&ins)?;
                    let n_fields = &self.fields[&n];
                    let fields = NodeFields {
                        func: n_fields.func,
                        ins_base,
                        ins_sizes,
                        thumb: n_fields.thumb,
                        is_syscall: false,
                        no_ret: Some(false),
                        bytes_mode: BYTES_NONE,
                        manual_bytes: None,
                        name: None,
                        simprocedure_name: None,
                        // the new node takes the flag of the node that is split, as in the Python normalizer
                        uses_x87_stack: n_fields.uses_x87_stack,
                    };
                    let h = self.objs.len();
                    self.objs.push(Obj {
                        addr: n_addr,
                        size: new_size,
                        attached: DETACHED,
                    });
                    self.fields.insert(h, fields);
                    self.group_fields.push(h);
                    if let Some(s) = self.smallest.get(key) {
                        let (sk, hk) = (self.objs[s].key(), self.objs[h].key());
                        let list = self.end_to_nodes.get_or_insert_default(key);
                        if !Self::contains_key(list, &self.objs, sk) {
                            list.push(s);
                        }
                        if !Self::contains_key(list, &self.objs, hk) {
                            list.push(h);
                        }
                    } else {
                        self.smallest.insert(key, h);
                    }
                    h
                }
            };

            let preds = self.edges(n, true)?;
            let pred_keys: Vec<Key> = self
                .graph
                .with_store(|st| preds.iter().map(|(p, _)| st.node_key(*p)).collect())?;
            let succs = self.edges(n, false)?;
            // `d is n`: the view of n's record is n itself while n is attached
            let n_id_then = Some(self.objs[n].attached).filter(|&id| id != DETACHED);
            if !self.in_graph(smallest)? {
                continue;
            }
            let smallest_addr = self.objs[smallest].addr;
            for (d, rec) in &succs {
                let ins_addr = rec.ins_addr_opt();
                if ins_addr.is_none() {
                    let jk = rec.jumpkind_code();
                    let is_fakeret = self.graph.with_store(|st| {
                        Ok(jk.and_then(|c| st.jumpkind_str(c)) == Some("Ijk_FakeRet"))
                    })?;
                    if !is_fakeret {
                        self.warnings.push((WARN_NO_INS_ADDR, n_addr, *d));
                    }
                }
                if let Some(a) = ins_addr
                    && a < smallest_addr
                {
                    continue;
                }
                let s_id = self
                    .id_of(smallest)?
                    .expect("smallest node is in the graph");
                if !self.graph.with_store(|st| st.has_edge(s_id, *d))? {
                    if n_id_then == Some(*d) {
                        let s = self.add_node(smallest)?;
                        let t = self.add_node(new_node)?;
                        self.add_edge_ids(s, t, rec)?;
                    } else {
                        let s = self.add_node(smallest)?;
                        self.add_edge_ids(s, *d, rec)?;
                    }
                }
            }
            for (p, _) in &preds {
                let n_id = self.id_of(n)?;
                let removed = match n_id {
                    Some(n_id) => self.graph.with_store(|st| st.remove_edge(*p, n_id))?,
                    None => false,
                };
                if !removed {
                    return Err(PyRuntimeError::new_err(
                        "normalize(): the edge to remove is not in the graph",
                    ));
                }
            }
            if self.in_graph(n)? {
                self.remove_node(n)?;
            }
            // model.remove_node() and model.add_node()
            self.remove_node(n)?;
            self.block_keys.push((n_addr, self.objs[new_node].key()));
            self.add_node(new_node)?;
            self.no_return.push(self.objs[new_node].addr);

            for ((p, rec), p_key) in preds.iter().zip(&pred_keys) {
                if !others.iter().any(|&o| self.objs[o].key() == *p_key) {
                    let t = self.add_node(new_node)?;
                    self.add_edge_ids(*p, t, rec)?;
                }
            }

            let nn = self.full(new_node);
            let ins_addr = if nn.ins_len() > 0 {
                nn.ins_last()
            } else {
                nn.obj.addr
            };
            let src = self.add_node(new_node)?;
            let dst = self.add_node(smallest)?;
            self.graph.with_store(|st| {
                st.add_edge(
                    src,
                    dst,
                    PRESENT_JUMPKIND | PRESENT_INS_ADDR,
                    Some("Ijk_Boring"),
                    Some(ins_addr),
                    None,
                )
            })?;
        }
        self.groups.push((
            self.objs[smallest].addr,
            others.iter().map(|&o| self.objs[o].addr).collect(),
        ));
        Ok(())
    }

    /// Overlapping smallest nodes with different end addresses (blocks cut short by the VEX limits).
    fn corner_case(&mut self, gil: &mut GilYield) {
        // sorted(smallest_nodes.values(), key=addr): nodes at one address stay in dict order
        let (objs, smallest) = (&self.objs, &self.smallest);
        let lst: Vec<(u64, u64, usize)> = self.py.detach(|| {
            let mut lst: Vec<(u64, u64, usize)> = smallest
                .entries()
                .map(|(pos, h)| (objs[h].addr, pos, h))
                .collect();
            lst.sort_unstable();
            lst
        });
        for i in 0..lst.len().saturating_sub(1) {
            if i % CORNER_CASE_CHUNK == 0 {
                gil.poll(self.py);
            }
            let (node, next) = (lst[i].2, lst[i + 1].2);
            let (na, ns) = self.objs[node].key();
            let nxa = self.objs[next].addr;
            if node != next && na <= nxa && (nxa as i128) < na as i128 + ns as i128 {
                let a = self.objs[node].end();
                let b = self.objs[next].end();
                if a == b {
                    self.warnings.push((WARN_OVERLAP, na, nxa));
                    continue;
                }
                if self.smallest.contains_key(a) && self.smallest.contains_key(b) {
                    let (nk, xk) = (self.objs[node].key(), self.objs[next].key());
                    let list = self.end_to_nodes.get_or_insert_default(a);
                    if !Self::contains_key(list, &self.objs, nk) {
                        list.push(node);
                    }
                    if !Self::contains_key(list, &self.objs, xk) {
                        list.push(next);
                    }
                }
                self.smallest.remove(a);
                self.smallest.remove(b);
            }
        }
    }
}

type NormalizeResult = (Vec<u64>, Vec<(u64, Vec<u64>)>, Vec<(u8, u64, u64)>);

/// `CFGBase.normalize()` on a CfgGraph. `detach(id)` must detach the Python view of a record before Rust removes or
/// overwrites it. Returns the side-table updates, in order: addresses to drop from `_block_addrs_with_return`,
/// `(smallest node address, other node addresses)` of every group for the jump-table and indirect-jump updates,
/// and warnings `(kind, addr_a, addr_b)`.
#[pyfunction]
pub fn normalize_cfg_graph(
    py: Python<'_>,
    graph: &Bound<'_, CfgGraph>,
    detach: &Bound<'_, PyAny>,
    is_arm: bool,
    ends_with_delay_slot: Option<&Bound<'_, PyAny>>,
) -> PyResult<NormalizeResult> {
    let mut n = Normalizer {
        py,
        graph: graph.get(),
        detach_cb: detach.clone(),
        is_arm,
        delay_slot_cb: ends_with_delay_slot.cloned(),
        objs: Vec::new(),
        seqs: Vec::new(),
        by_id: FxHashMap::default(),
        fields: FxHashMap::default(),
        group_fields: Vec::new(),
        end_to_nodes: OrderedMap::new(),
        smallest: Smallest::default(),
        block_keys: Vec::new(),
        no_return: Vec::new(),
        groups: Vec::new(),
        warnings: Vec::new(),
    };
    n.run()?;
    // model.remove_node(block_id, ...) and model.add_node(block_id, node) of every split
    n.graph.with_store(|st| {
        for &(block_id, (addr, size)) in &n.block_keys {
            st.clear_block_id(block_id)?;
            if let Some(id) = st.find_node(addr, size)? {
                st.set_block_id_node(id)?;
            }
        }
        Ok(())
    })?;
    Ok((n.no_return, n.groups, n.warnings))
}

pub fn import(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(normalize_cfg_graph, m)?)?;
    Ok(())
}
