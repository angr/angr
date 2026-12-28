//! The graph of one segment: nodes and edges in index-stable slots with intrusive adjacency lists.
//!
//! It allocates indices and orders its lists the way `petgraph::stable_graph::StableGraph` does, so node ids,
//! list orders and edge indices are the ones the segments had with petgraph. A new edge goes to the head of the
//! out-list of its source and of the in-list of its target. Freed slots are reused last in, first out.
//!
//! An edge also links back to the previous edge of its in-list. Removing an edge therefore does not walk the
//! in-list of its target, which has one entry per caller when the target is a popular function. The out-list of
//! the source is still walked.
//!
//! An edge slot takes 32 bytes, as with petgraph. The instruction address keeps its low half in the slot. The high
//! half is shared by the graph, and the few addresses with another high half go to a side table.

use rustc_hash::FxHashMap;

use super::{EdgeRec, NIL, NO_INS_ADDR, Present};

pub(super) const OUT: usize = 0;
pub(super) const IN: usize = 1;

/// The instruction address is `ins_hi << 32 | ins_lo`.
const INS_NARROW: u8 = 0;
/// The instruction address is `NO_INS_ADDR`.
const INS_NONE: u8 = 1;
/// The instruction address is in `SegGraph::wide`.
const INS_WIDE: u8 = 2;

#[derive(Clone)]
struct NodeSlot<N> {
    weight: Option<N>,
    /// The heads of the out-list and the in-list. A vacant slot keeps the next vacant slot in `next[OUT]`.
    next: [u32; 2],
}

#[derive(Clone, Copy)]
struct EdgeSlot {
    /// The next edge in the out-list of the source and in the in-list of the target. A vacant slot keeps the next
    /// vacant slot in `next[OUT]`.
    next: [u32; 2],
    /// Source and target. Both are NIL in a vacant slot.
    node: [u32; 2],
    /// The previous edge in the in-list of the target.
    prev_in: u32,
    ins_lo: u32,
    stmt_idx: i32,
    jk: u16,
    present: Present,
    ins_kind: u8,
}

/// An edge as the list iterators yield it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EdgeRef {
    pub id: u32,
    pub src: u32,
    pub dst: u32,
}

#[derive(Clone)]
pub(super) struct SegGraph<N> {
    nodes: Vec<NodeSlot<N>>,
    edges: Vec<EdgeSlot>,
    free_node: u32,
    free_edge: u32,
    node_count: usize,
    edge_count: usize,
    /// The high half of the instruction addresses that are kept in the slots.
    ins_hi: Option<u32>,
    /// Edge index to instruction address, for the edges of kind INS_WIDE.
    wide: FxHashMap<u32, u64>,
}

impl<N> Default for SegGraph<N> {
    fn default() -> Self {
        Self::with_capacity(0, 0)
    }
}

impl<N> SegGraph<N> {
    pub fn with_capacity(nodes: usize, edges: usize) -> Self {
        SegGraph {
            nodes: Vec::with_capacity(nodes),
            edges: Vec::with_capacity(edges),
            free_node: NIL,
            free_edge: NIL,
            node_count: 0,
            edge_count: 0,
            ins_hi: None,
            wide: FxHashMap::default(),
        }
    }

    /// The capacities of the node slots and of the edge slots.
    pub fn capacity(&self) -> (usize, usize) {
        (self.nodes.capacity(), self.edges.capacity())
    }

    /// The capacity of the side table of instruction addresses.
    pub fn wide_capacity(&self) -> usize {
        self.wide.capacity()
    }

    pub fn edge_count(&self) -> usize {
        self.edge_count
    }

    /// One more than the highest index of a node, or 0.
    pub fn node_bound(&self) -> usize {
        self.nodes
            .iter()
            .rposition(|n| n.weight.is_some())
            .map_or(0, |i| i + 1)
    }

    /// One more than the highest index of an edge, or 0.
    pub fn edge_bound(&self) -> usize {
        self.edges
            .iter()
            .rposition(|e| e.node[OUT] != NIL)
            .map_or(0, |i| i + 1)
    }

    pub fn node(&self, a: u32) -> Option<&N> {
        self.nodes.get(a as usize)?.weight.as_ref()
    }

    pub fn node_mut(&mut self, a: u32) -> Option<&mut N> {
        self.nodes.get_mut(a as usize)?.weight.as_mut()
    }

    /// The indices of the nodes, ascending.
    pub fn node_indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.weight.is_some())
            .map(|(i, _)| i as u32)
    }

    pub fn add_node(&mut self, weight: N) -> u32 {
        self.node_count += 1;
        if self.free_node != NIL {
            let a = self.free_node;
            let slot = &mut self.nodes[a as usize];
            slot.weight = Some(weight);
            self.free_node = slot.next[OUT];
            slot.next = [NIL; 2];
            return a;
        }
        let a = self.nodes.len() as u32;
        assert!(a != NIL, "too many nodes in a segment");
        self.nodes.push(NodeSlot {
            weight: Some(weight),
            next: [NIL; 2],
        });
        a
    }

    /// Remove a node and its edges: the out-edges first, each list from its head.
    pub fn remove_node(&mut self, a: u32) -> Option<N> {
        let weight = self.nodes.get_mut(a as usize)?.weight.take()?;
        for k in [OUT, IN] {
            loop {
                let e = self.nodes[a as usize].next[k];
                if e == NIL {
                    break;
                }
                self.remove_edge(e);
            }
        }
        self.nodes[a as usize].next = [self.free_node, NIL];
        self.free_node = a;
        self.node_count -= 1;
        Some(weight)
    }

    /// Add an edge. Both nodes must exist.
    pub fn add_edge(&mut self, a: u32, b: u32, rec: EdgeRec) -> u32 {
        assert!(
            self.node(a).is_some() && self.node(b).is_some(),
            "edge endpoint is not a node"
        );
        let next = [
            self.nodes[a as usize].next[OUT],
            self.nodes[b as usize].next[IN],
        ];
        let slot = EdgeSlot {
            next,
            node: [a, b],
            prev_in: NIL,
            ins_lo: 0,
            stmt_idx: 0,
            jk: 0,
            present: Present::P0,
            ins_kind: INS_NONE,
        };
        let e = if self.free_edge != NIL {
            let e = self.free_edge;
            self.free_edge = self.edges[e as usize].next[OUT];
            self.edges[e as usize] = slot;
            e
        } else {
            let e = self.edges.len() as u32;
            assert!(e != NIL, "too many edges in a segment");
            self.edges.push(slot);
            e
        };
        self.nodes[a as usize].next[OUT] = e;
        self.nodes[b as usize].next[IN] = e;
        if next[IN] != NIL {
            self.edges[next[IN] as usize].prev_in = e;
        }
        self.edge_count += 1;
        self.write_rec(e, rec);
        e
    }

    pub fn remove_edge(&mut self, e: u32) -> Option<EdgeRec> {
        let rec = self.rec(e)?;
        let slot = self.edges[e as usize];
        let [a, b] = slot.node;
        // the out-list has no back links
        if self.nodes[a as usize].next[OUT] == e {
            self.nodes[a as usize].next[OUT] = slot.next[OUT];
        } else {
            let mut cur = self.nodes[a as usize].next[OUT];
            while self.edges[cur as usize].next[OUT] != e {
                cur = self.edges[cur as usize].next[OUT];
            }
            self.edges[cur as usize].next[OUT] = slot.next[OUT];
        }
        if slot.prev_in == NIL {
            self.nodes[b as usize].next[IN] = slot.next[IN];
        } else {
            self.edges[slot.prev_in as usize].next[IN] = slot.next[IN];
        }
        if slot.next[IN] != NIL {
            self.edges[slot.next[IN] as usize].prev_in = slot.prev_in;
        }
        if slot.ins_kind == INS_WIDE {
            self.wide.remove(&e);
        }
        let slot = &mut self.edges[e as usize];
        slot.next = [self.free_edge, NIL];
        slot.node = [NIL; 2];
        self.free_edge = e;
        self.edge_count -= 1;
        Some(rec)
    }

    /// Source and target of an edge.
    pub fn endpoints(&self, e: u32) -> Option<(u32, u32)> {
        let slot = self.edges.get(e as usize)?;
        (slot.node[OUT] != NIL).then_some((slot.node[OUT], slot.node[IN]))
    }

    pub fn rec(&self, e: u32) -> Option<EdgeRec> {
        let slot = self.edges.get(e as usize)?;
        if slot.node[OUT] == NIL {
            return None;
        }
        let ins_addr = match slot.ins_kind {
            INS_NARROW => {
                let hi = self.ins_hi.expect("a narrow address has a high half");
                (hi as u64) << 32 | slot.ins_lo as u64
            }
            INS_NONE => NO_INS_ADDR,
            _ => self.wide[&e],
        };
        Some(EdgeRec {
            ins_addr,
            stmt_idx: slot.stmt_idx,
            jk: slot.jk,
            present: slot.present,
        })
    }

    /// Replace the record of an edge.
    pub fn set_rec(&mut self, e: u32, rec: EdgeRec) {
        assert!(self.endpoints(e).is_some(), "not an edge");
        if self.edges[e as usize].ins_kind == INS_WIDE {
            self.wide.remove(&e);
        }
        self.write_rec(e, rec);
    }

    fn write_rec(&mut self, e: u32, rec: EdgeRec) {
        let hi = (rec.ins_addr >> 32) as u32;
        let ins_kind = if rec.ins_addr == NO_INS_ADDR {
            INS_NONE
        } else if *self.ins_hi.get_or_insert(hi) == hi {
            INS_NARROW
        } else {
            self.wide.insert(e, rec.ins_addr);
            INS_WIDE
        };
        let slot = &mut self.edges[e as usize];
        slot.ins_lo = rec.ins_addr as u32;
        slot.stmt_idx = rec.stmt_idx;
        slot.jk = rec.jk;
        slot.present = rec.present;
        slot.ins_kind = ins_kind;
    }

    /// The out-edges (`OUT`) or in-edges (`IN`) of a node, newest first.
    pub fn edges(&self, a: u32, dir: usize) -> Edges<'_> {
        let cur = match self.nodes.get(a as usize) {
            Some(n) if n.weight.is_some() => n.next[dir],
            _ => NIL,
        };
        Edges {
            edges: &self.edges,
            cur,
            dir,
        }
    }

    /// Whether a node has an edge in either direction.
    pub fn has_edges(&self, a: u32) -> bool {
        self.edges(a, OUT).next().is_some() || self.edges(a, IN).next().is_some()
    }
}

pub(super) struct Edges<'a> {
    edges: &'a [EdgeSlot],
    cur: u32,
    dir: usize,
}

impl Iterator for Edges<'_> {
    type Item = EdgeRef;

    fn next(&mut self) -> Option<EdgeRef> {
        if self.cur == NIL {
            return None;
        }
        let id = self.cur;
        let slot = &self.edges[id as usize];
        self.cur = slot.next[self.dir];
        Some(EdgeRef {
            id,
            src: slot.node[OUT],
            dst: slot.node[IN],
        })
    }
}

#[cfg(test)]
mod tests {
    use petgraph::Direction::{Incoming, Outgoing};
    use petgraph::graph::{EdgeIndex, NodeIndex};
    use petgraph::stable_graph::StableDiGraph;
    use petgraph::visit::{EdgeIndexable, EdgeRef as _, NodeIndexable};

    use super::*;
    use crate::cfg::graph::NO_STMT_IDX;

    type Reference = StableDiGraph<u64, EdgeRec, u32>;

    #[test]
    fn edge_slot_takes_32_bytes() {
        assert_eq!(std::mem::size_of::<EdgeSlot>(), 32);
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn rec(&mut self) -> EdgeRec {
            let ins_addr = match self.below(16) {
                0 => NO_INS_ADDR,
                1 => 0x7FFF_0000_0000 | self.next() & 0xFFFF,
                2 => self.next(),
                _ => 0x1_4000_0000 | self.next() & 0xFF_FFFF,
            };
            EdgeRec {
                ins_addr,
                stmt_idx: if self.below(4) == 0 {
                    NO_STMT_IDX
                } else {
                    self.next() as i32
                },
                jk: self.next() as u16,
                present: Present::from_bits(self.next() as u8),
            }
        }
    }

    fn lists(r: &Reference, a: u32) -> [Vec<(u32, u32, u32, EdgeRec)>; 2] {
        [Outgoing, Incoming].map(|dir| {
            r.edges_directed(NodeIndex::new(a as usize), dir)
                .map(|e| {
                    (
                        e.id().index() as u32,
                        e.source().index() as u32,
                        e.target().index() as u32,
                        *e.weight(),
                    )
                })
                .collect()
        })
    }

    fn assert_same(g: &SegGraph<u64>, r: &Reference) {
        assert_eq!(g.node_count, r.node_count());
        assert_eq!(g.edge_count(), r.edge_count());
        assert_eq!(g.node_bound(), r.node_bound());
        assert_eq!(g.edge_bound(), r.edge_bound());
        assert_eq!(g.capacity(), r.capacity());
        let nodes: Vec<u32> = r.node_indices().map(|n| n.index() as u32).collect();
        assert_eq!(g.node_indices().collect::<Vec<_>>(), nodes);
        for a in 0..g.nodes.len() as u32 + 2 {
            assert_eq!(g.node(a), r.node_weight(NodeIndex::new(a as usize)));
            let expected = lists(r, a);
            for dir in [OUT, IN] {
                let got: Vec<_> = g
                    .edges(a, dir)
                    .map(|e| (e.id, e.src, e.dst, g.rec(e.id).unwrap()))
                    .collect();
                assert_eq!(got, expected[dir]);
            }
            let any = r
                .neighbors_undirected(NodeIndex::new(a as usize))
                .next()
                .is_some();
            assert_eq!(g.has_edges(a), any);
        }
        for e in 0..g.edges.len() as u32 + 2 {
            let ei = EdgeIndex::new(e as usize);
            assert_eq!(g.rec(e), r.edge_weight(ei).copied());
            assert_eq!(
                g.endpoints(e),
                r.edge_endpoints(ei)
                    .map(|(s, d)| (s.index() as u32, d.index() as u32))
            );
        }
    }

    /// Drive a SegGraph and a petgraph StableGraph with the same operations and compare all they return and hold.
    fn differential(seed: u64, steps: usize, node_bias: usize) {
        let mut rng = Rng(seed);
        let mut g: SegGraph<u64> = SegGraph::default();
        let mut r = Reference::default();
        for step in 0..steps {
            let bound = g.nodes.len().max(1);
            let pick_node = |rng: &mut Rng| rng.below(bound + 1) as u32;
            match rng.below(100) {
                0..20 => {
                    let w = rng.next();
                    assert_eq!(g.add_node(w), r.add_node(w).index() as u32);
                }
                20..65 => {
                    let (a, b) = if rng.below(8) == 0 {
                        let a = pick_node(&mut rng);
                        (a, a)
                    } else if rng.below(3) == 0 {
                        // a hub
                        (pick_node(&mut rng), 0)
                    } else {
                        (pick_node(&mut rng), pick_node(&mut rng))
                    };
                    if g.node(a).is_some() && g.node(b).is_some() {
                        let rec = rng.rec();
                        let e =
                            r.add_edge(NodeIndex::new(a as usize), NodeIndex::new(b as usize), rec);
                        assert_eq!(g.add_edge(a, b, rec), e.index() as u32);
                    }
                }
                65..80 => {
                    let e = rng.below(g.edges.len() + 2) as u32;
                    assert_eq!(g.remove_edge(e), r.remove_edge(EdgeIndex::new(e as usize)));
                }
                80..88 => {
                    let e = rng.below(g.edges.len() + 2) as u32;
                    if g.endpoints(e).is_some() {
                        let rec = rng.rec();
                        g.set_rec(e, rec);
                        r[EdgeIndex::new(e as usize)] = rec;
                    }
                }
                88..90 => {
                    if let Some(w) = g.node_mut(pick_node(&mut rng)) {
                        *w ^= 1;
                    }
                    for a in 0..g.nodes.len() as u32 {
                        if let Some(w) = g.node(a) {
                            r[NodeIndex::new(a as usize)] = *w;
                        }
                    }
                }
                90..91 => {
                    // a clone has no spare capacity in either implementation
                    g = g.clone();
                    r = r.clone();
                }
                _ => {
                    if rng.below(node_bias) == 0 {
                        let a = pick_node(&mut rng);
                        assert_eq!(g.remove_node(a), r.remove_node(NodeIndex::new(a as usize)));
                    }
                }
            }
            if step % 16 == 0 {
                assert_same(&g, &r);
            }
        }
        assert_same(&g, &r);
        assert!(g.wide.len() <= g.wide_capacity());
        let wide = g
            .edges
            .iter()
            .filter(|e| e.node[OUT] != NIL && e.ins_kind == INS_WIDE);
        assert_eq!(wide.count(), g.wide.len());
    }

    #[test]
    fn matches_petgraph_on_random_operations() {
        for seed in 1..=12u64 {
            differential(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 3000, 1);
        }
        // few removals of nodes, so that lists grow long
        for seed in 100..104u64 {
            differential(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15), 6000, 6);
        }
    }

    #[test]
    fn removal_next_to_a_hub_keeps_the_in_list_order() {
        let mut g: SegGraph<u64> = SegGraph::default();
        let mut r = Reference::default();
        let hub = g.add_node(0);
        r.add_node(0);
        let rec = EdgeRec {
            ins_addr: 0x40_1000,
            stmt_idx: 3,
            jk: 1,
            present: Present::P3,
        };
        for i in 1..=2000u64 {
            let a = g.add_node(i);
            r.add_node(i);
            g.add_edge(a, hub, rec);
            r.add_edge(
                NodeIndex::new(a as usize),
                NodeIndex::new(hub as usize),
                rec,
            );
        }
        for a in (1..=2000u32).filter(|a| a % 3 != 0) {
            assert_eq!(g.remove_node(a), r.remove_node(NodeIndex::new(a as usize)));
        }
        assert_same(&g, &r);
        let a = g.add_node(7);
        r.add_node(7);
        assert_eq!(
            g.add_edge(a, hub, rec),
            r.add_edge(
                NodeIndex::new(a as usize),
                NodeIndex::new(hub as usize),
                rec
            )
            .index() as u32
        );
        assert_same(&g, &r);
    }
}
