use ahash::{AHasher, RandomState};
use std::{
    collections::{BTreeSet, HashSet},
    fmt::Debug,
    hash::{BuildHasher, Hash, Hasher},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

use crate::{
    ast::op::AstOp,
    cache::{AstCache, Cache},
    prelude::*,
};

/// Hashes must be identical across processes: they are exposed to Python and end up in variable names and
/// caches, so the per-process random keys ahash picks by default are not acceptable.
pub(crate) fn deterministic_hasher() -> AHasher {
    RandomState::with_seeds(
        0x243f_6a88_85a3_08d3,
        0x1319_8a2e_0370_7344,
        0xa409_3822_299f_31d0,
        0x082e_fa98_ec4e_6c89,
    )
    .build_hasher()
}

/// The hash a node is interned under: type, op (which folds in child hashes),
/// then annotations. Shared so every path that builds a node agrees on its key.
pub(crate) fn structural_hash(
    ast_type: AstType,
    op: &AstOp<'_>,
    annotations: &BTreeSet<Arc<Annotation>>,
) -> u64 {
    let mut hasher = deterministic_hasher();
    ast_type.hash(&mut hasher);
    op.hash(&mut hasher);
    for a in annotations {
        a.hash(&mut hasher);
    }
    hasher.finish()
}

/// An interned string that can be cloned cheaply and compared by pointer equality.
/// This is backed by an `Arc<str>` so cloning only increments a reference count.
#[derive(Clone, Debug, Eq)]
pub struct InternedString(Arc<str>);

impl InternedString {
    /// Get the string contents
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for InternedString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for InternedString {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl PartialEq for InternedString {
    fn eq(&self, other: &Self) -> bool {
        // Fast pointer comparison first, fall back to content comparison
        // to satisfy the contract that Eq and Ord must agree
        Arc::ptr_eq(&self.0, &other.0) || *self.0 == *other.0
    }
}

impl Hash for InternedString {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Hash the contents so that Hash is consistent with Eq and Ord:
        // two InternedStrings with the same content must have the same hash
        self.0.hash(state);
    }
}

impl std::fmt::Display for InternedString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Ord for InternedString {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0)
    }
}

impl PartialOrd for InternedString {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug)]
pub struct Context<'c> {
    pub(crate) ast_cache: AstCache<'c>,
    string_interner: RwLock<HashSet<Arc<str>>>,
    /// See [`Context::set_linear_simplification`].
    linear_simplification: AtomicBool,
}

impl Default for Context<'_> {
    fn default() -> Self {
        Self {
            ast_cache: AstCache::default(),
            string_interner: RwLock::default(),
            linear_simplification: AtomicBool::new(true),
        }
    }
}

impl PartialEq for Context<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Context<'_> {}

unsafe impl Send for Context<'_> {}
unsafe impl Sync for Context<'_> {}

impl Context<'_> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether linear simplification is enabled.
    pub fn linear_simplification(&self) -> bool {
        self.linear_simplification.load(Ordering::Relaxed)
    }

    /// Enable or disable linear simplification, and return the previous setting.
    ///
    /// Linear simplification changes two rewrites of the simplifier.
    /// - Linear term cancellation. The simplifier flattens a chain of Add, Sub, Neg and Mul by a constant
    ///   into a sum of terms with coefficients and merges equal terms, so `x + x` becomes `x * 2` and
    ///   `(k - (c + y)) + y + c` becomes `k`.
    /// - Wide arithmetic under an extract. Without linear simplification, `extract(n, 0, a + b)` always
    ///   becomes `extract(n, 0, a) + extract(n, 0, b)`. With linear simplification, the simplifier keeps
    ///   the wide sum unless every operand is a leaf or a zero or sign extension.
    ///
    /// Each AST node caches one simplified form with the setting that produced the form. A call of
    /// `simplify()` under the other setting computes the form again.
    pub fn set_linear_simplification(&self, enabled: bool) -> bool {
        self.linear_simplification.swap(enabled, Ordering::Relaxed)
    }

    /// Intern a string for use as a variable name.
    /// This ensures that identical strings share the same allocation and can be compared by pointer.
    pub fn intern_string(&self, s: impl AsRef<str>) -> InternedString {
        let s = s.as_ref();

        // Fast path: check if already interned with read lock
        {
            let interner = self.string_interner.read().unwrap();
            if let Some(existing) = interner.get(s) {
                return InternedString(Arc::clone(existing));
            }
        }

        // Slow path: intern the string with write lock
        let mut interner = self.string_interner.write().unwrap();
        // Double-check after acquiring write lock (another thread might have inserted it)
        if let Some(existing) = interner.get(s) {
            return InternedString(Arc::clone(existing));
        }

        let arc: Arc<str> = Arc::from(s);
        interner.insert(Arc::clone(&arc));
        InternedString(arc)
    }
}

impl<'c> AstFactory<'c> for Context<'c> {
    fn intern_string(&self, s: impl AsRef<str>) -> InternedString {
        self.intern_string(s)
    }

    fn context(&'c self) -> &'c Context<'c> {
        self
    }

    fn intern_ast(
        &'c self,
        hash: u64,
        build: impl FnOnce() -> AstNode<'c>,
    ) -> Result<AstRef<'c>, ClarirsError> {
        self.ast_cache
            .get_or_insert::<ClarirsError>(hash, || Ok(Arc::new(build())))
    }
}

pub trait HasContext<'c> {
    fn context(&self) -> &'c Context<'c>;
}

impl<'c, T> HasContext<'c> for Arc<T>
where
    T: HasContext<'c>,
{
    fn context(&self) -> &'c Context<'c> {
        self.as_ref().context()
    }
}
