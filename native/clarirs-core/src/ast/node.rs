use std::{
    collections::BTreeSet,
    fmt::Debug,
    hash::{Hash, Hasher},
    sync::{Arc, atomic::AtomicU64},
};

use crate::{
    ast::op::{AstOp, AstOpChildIter, AstType},
    context::structural_hash,
    prelude::*,
};

/// Rarely used metadata lives out of line so indexing wide Concats does not
/// increase the size of every AST node. Plain nodes allocate neither field.
struct NodeExtras {
    annotations: BTreeSet<Arc<Annotation>>,
    /// Exclusive upper bit of each operand, in descending order.
    concat_ends: Option<Arc<[u32]>>,
}

impl NodeExtras {
    fn new(
        annotations: BTreeSet<Arc<Annotation>>,
        concat_ends: Option<Arc<[u32]>>,
    ) -> Option<Box<Self>> {
        (!annotations.is_empty() || concat_ends.is_some()).then(|| {
            Box::new(Self {
                annotations,
                concat_ends,
            })
        })
    }
}

/// A node in an AST. A single node type serves every sort; the node caches its
/// [`AstType`] so its sort can be queried in O(1) without inspecting the operation.
pub struct AstNode<'c> {
    op: AstOp<'c>,
    extras: Option<Box<NodeExtras>>,
    ast_type: AstType,
    ctx: &'c Context<'c>,
    hash: u64,
    pub(crate) variables: Option<Arc<BTreeSet<InternedString>>>,
    depth: u32,
    /// Common operand width for a uniform Concat, or zero for other nodes.
    concat_stride: u32,
    symbolic: bool,
    simplifiable: bool,
    pub(crate) has_blocking_annotations: bool,
    /// Hash of this node's simplified form (`0` = none), resolved via the AST cache.
    pub(crate) simplified: AtomicU64,
}

impl Debug for AstNode<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AstNode").field("op", &self.op).finish()
    }
}

impl Hash for AstNode<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

impl PartialEq for AstNode<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.op == other.op && self.annotations() == other.annotations()
    }
}

impl Eq for AstNode<'_> {}

impl<'c> HasContext<'c> for AstNode<'c> {
    fn context(&self) -> &'c Context<'c> {
        self.ctx
    }
}

impl<'c> AstNode<'c> {
    /// Build a node on an intern-table miss. Reuse the type and structural
    /// hash already computed for the lookup, which both visit every Concat operand.
    pub(crate) fn new(
        ctx: &'c Context<'c>,
        op: AstOp<'c>,
        annotations: BTreeSet<Arc<Annotation>>,
        ast_type: AstType,
        hash: u64,
    ) -> Self {
        let mut concat_stride = 0;
        let mut concat_ends = None;
        if let AstOp::Concat(args) = &op
            && let Some(first) = args.first()
        {
            if args.iter().all(|a| a.size() == first.size()) {
                concat_stride = first.size();
            } else if args.len() > 8 {
                // Small Concats cost less to scan than to allocate an index for.
                let mut end = 0;
                let mut ends = Vec::with_capacity(args.len());
                for arg in args.iter().rev() {
                    end += arg.size();
                    ends.push(end);
                }
                ends.reverse();
                concat_ends = Some(Arc::from(ends));
            }
        }
        let variables = op.variables();
        let blocking_here = annotations.iter().any(|a| a.blocks_simplification());
        let mut depth = 1;
        let mut symbolic = variables.is_some() || op.is_inherently_symbolic();
        let mut simplifiable = true;
        let mut has_blocking_annotations = blocking_here;
        for child in op.child_refs() {
            depth = depth.max(1 + child.depth());
            symbolic |= child.symbolic();
            simplifiable &= child.simplifiable();
            has_blocking_annotations |= child.has_blocking_annotations;
        }
        simplifiable &= symbolic || !blocking_here;

        Self {
            op,
            ctx,
            hash,
            ast_type,
            variables,
            depth,
            concat_stride,
            extras: NodeExtras::new(annotations, concat_ends),
            symbolic,
            simplifiable,
            has_blocking_annotations,
            simplified: AtomicU64::new(0),
        }
    }

    pub fn simplifiable(&self) -> bool {
        self.simplifiable
    }

    pub fn op(&self) -> &AstOp<'c> {
        &self.op
    }

    pub fn ast_type(&self) -> AstType {
        self.ast_type
    }

    pub fn annotations(&self) -> &BTreeSet<Arc<Annotation>> {
        self.extras
            .as_ref()
            .map_or(const { &BTreeSet::new() }, |extra| &extra.annotations)
    }

    pub fn annotate(
        self: Arc<Self>,
        annotations: impl IntoIterator<Item = Arc<Annotation>>,
    ) -> Result<Arc<Self>, ClarirsError> {
        let combined: BTreeSet<_> = self
            .annotations()
            .iter()
            .cloned()
            .chain(annotations)
            .collect();
        let blocking_here = combined.iter().any(|a| a.blocks_simplification());
        let simplifiable = self.simplifiable() && !blocking_here;
        let has_blocking_annotations = self.has_blocking_annotations || blocking_here;

        let hash = structural_hash(self.ast_type, &self.op, &combined);
        // Fast path: skip variable collection/allocation in new
        self.context().intern_ast(hash, || Self {
            op: self.op.clone(),
            ctx: self.ctx,
            hash,
            ast_type: self.ast_type,
            variables: self.variables.clone(),
            depth: self.depth,
            concat_stride: self.concat_stride,
            extras: NodeExtras::new(combined, self.concat_ends().cloned()),
            symbolic: self.symbolic,
            simplifiable,
            has_blocking_annotations,
            simplified: AtomicU64::new(0),
        })
    }

    pub fn hash(&self) -> u64 {
        self.hash
    }

    pub fn symbolic(&self) -> bool {
        self.symbolic
    }

    pub fn concrete(&self) -> bool {
        !self.symbolic
    }

    pub fn variables(&self) -> &BTreeSet<InternedString> {
        self.variables
            .as_deref()
            .unwrap_or(const { &BTreeSet::new() })
    }

    pub fn size(&self) -> u32 {
        match self.ast_type {
            AstType::BitVec(width) => width,
            AstType::Float(sort) => sort.size(),
            AstType::Bool | AstType::String => 0,
        }
    }

    /// The float sort of this node. For non-float nodes this falls back to a
    /// default and should not be relied upon; check [`AstType::is_float`] first.
    pub fn sort(&self) -> FSort {
        if let AstType::Float(sort) = self.ast_type {
            sort
        } else {
            FSort::f64()
        }
    }

    /// Chop a bitvector into `bits`-sized pieces, returned in little-endian order.
    pub fn chop(self: &Arc<Self>, bits: u32) -> Result<Vec<AstRef<'c>>, ClarirsError> {
        if !self.size().is_multiple_of(bits) {
            return Err(ClarirsError::InvalidChopSize {
                size: self.size(),
                bits,
            });
        }
        let mut res = vec![];
        for i in 0..self.size() / bits {
            res.push(
                self.context()
                    .extract(self, ((i + 1) * bits) - 1, i * bits)?,
            );
        }
        res.reverse();
        Ok(res)
    }

    fn concat_ends(&self) -> Option<&Arc<[u32]>> {
        self.extras.as_ref()?.concat_ends.as_ref()
    }

    /// First Concat operand to examine for an Extract ending at `high`, and
    /// its exclusive upper bit. Concat operands are stored most significant first.
    pub(crate) fn concat_start(&self, high: u32) -> (usize, u32) {
        if let Some(i) = (self.size() - 1 - high).checked_div(self.concat_stride) {
            (i as usize, self.size() - i * self.concat_stride)
        } else if let Some(ends) = self.concat_ends() {
            let i = ends.partition_point(|&end| end > high) - 1;
            (i, ends[i])
        } else {
            (0, self.size())
        }
    }

    pub fn depth(&self) -> u32 {
        self.depth
    }

    pub fn child_iter(&self) -> AstOpChildIter<'_, 'c> {
        self.op.child_iter()
    }

    pub fn get_child(&self, index: usize) -> Option<AstRef<'c>> {
        self.op.get_child(index)
    }

    pub fn is_leaf(&self) -> bool {
        self.op.num_children() == 0
    }

    pub fn is_true(&self) -> bool {
        self.op.is_true()
    }

    pub fn is_false(&self) -> bool {
        self.op.is_false()
    }

    /// Returns true if both nodes have the same sort (type and size).
    pub fn check_same_sort(&self, other: &Self) -> bool {
        self.ast_type == other.ast_type
    }

    // Runtime-checked accessors: each returns the node back only if its cached
    // type tag matches, for validating ASTs that cross an API boundary.

    pub fn into_bool(self: Arc<Self>) -> Option<Arc<Self>> {
        self.ast_type.is_bool().then_some(self)
    }

    pub fn into_bitvec(self: Arc<Self>) -> Option<Arc<Self>> {
        self.ast_type.is_bitvec().then_some(self)
    }

    pub fn into_float(self: Arc<Self>) -> Option<Arc<Self>> {
        self.ast_type.is_float().then_some(self)
    }

    pub fn into_string(self: Arc<Self>) -> Option<Arc<Self>> {
        self.ast_type.is_string().then_some(self)
    }
}

impl Drop for AstNode<'_> {
    fn drop(&mut self) {
        // Evict this node's (now expired) interning entry so the cache doesn't
        // accumulate dead hashes and pinned allocations. `remove_if_expired`
        // verifies liveness, so a throwaway duplicate built by a racing
        // thread leaves the live entry untouched. This body runs
        // before `op`'s child references drop, so the cache lock is never held
        // across the recursive child drops.
        self.ctx.ast_cache.remove_if_expired(self.hash);
    }
}

/// A reference-counted handle to an [`AstNode`]. This is the single, universal
/// AST type for every sort; the node's cached [`AstType`] distinguishes sorts
/// at runtime.
pub type AstRef<'c> = Arc<AstNode<'c>>;

pub trait IntoOwned<T> {
    fn into_owned(self) -> T;
}

impl<T> IntoOwned<T> for T {
    fn into_owned(self) -> T {
        self
    }
}

impl<T: Clone> IntoOwned<T> for &T {
    fn into_owned(self) -> T {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use crate::prelude::*;

    #[test]
    fn test_metadata_from_distinct_children() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let zero = ctx.bvv(BitVec::from((0, 8)))?;
        let one = ctx.bvv(BitVec::from((1, 8)))?;
        // The union contributes symbolic status without a variable. Only the
        // other branch blocks simplification and determines the maximum depth.
        let union = ctx.union2(&zero, &one)?;
        let marker = Annotation::new(AnnotationType::SimplificationAvoidance, false, false);
        let blocked = ctx.annotate(&zero, [marker])?;
        let expr = ctx.ite(ctx.true_()?, union, ctx.not(ctx.not(blocked)?)?)?;
        assert!(expr.variables().is_empty());
        assert!(expr.symbolic());
        assert!(expr.has_blocking_annotations);
        assert!(!expr.simplifiable());
        assert_eq!(expr.depth(), 4);
        Ok(())
    }

    #[test]
    fn test_variables_shared_with_covering_child() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let bytes = (0..64)
            .map(|i| ctx.bvs(format!("b{i}"), 8))
            .collect::<Result<Vec<_>, _>>()?;
        let wide = ctx.concat(bytes.iter().cloned())?;
        assert_eq!(wide.variables().len(), 64);

        let low = ctx.extract(wide.clone(), 7, 0)?;
        let ext = ctx.zero_ext(low.clone(), 504)?;
        let sum = ctx.add(wide.clone(), ctx.xor2(wide.clone(), ext.clone())?)?;
        for node in [&low, &ext, &sum] {
            assert!(std::ptr::eq(node.variables(), wide.variables()));
        }
        Ok(())
    }

    #[test]
    fn test_variables_union_when_no_child_covers() -> Result<(), ClarirsError> {
        let ctx = Context::new();
        let (x, y) = (ctx.bvs("x", 8)?, ctx.bvs("y", 8)?);
        let xy = ctx.add(x.clone(), y.clone())?;
        let names: Vec<_> = xy
            .variables()
            .iter()
            .map(|v| v.as_str().to_owned())
            .collect();
        assert_eq!(names, ["x", "y"]);
        assert!(!std::ptr::eq(xy.variables(), x.variables()));

        let k = ctx.add(
            ctx.bvv(BitVec::from((1, 8)))?,
            ctx.bvv(BitVec::from((2, 8)))?,
        )?;
        assert!(k.variables().is_empty());
        Ok(())
    }
}
