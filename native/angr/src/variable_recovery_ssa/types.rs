//! Type variables, type constants and type constraints of the variable recovery engine.

use rustc_hash::FxHashMap;

/// A label of a derived type variable.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Label {
    AddN(i128),
    SubN(i128),
    ConvertTo(u32),
    ReinterpretAs(String, u32),
    HasField(i64, i64),
    Load,
    Store,
    IsArray,
}

/// A type constant. `Py` is an index into the table of type constants that Python created.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ConstKey {
    Int(u32),
    SInt(u32),
    UInt(u32),
    Float(u32),
    Top,
    Py(u32),
}

impl ConstKey {
    pub fn int(bits: u32) -> Self {
        ConstKey::Int(bits)
    }

    pub fn signed(bits: u32) -> Self {
        if matches!(bits, 8 | 16 | 32 | 64) {
            ConstKey::SInt(bits)
        } else {
            ConstKey::Int(bits)
        }
    }

    pub fn unsigned(bits: u32) -> Self {
        if matches!(bits, 8 | 16 | 32 | 64) {
            ConstKey::UInt(bits)
        } else {
            ConstKey::Int(bits)
        }
    }
}

/// The structure of a type. Two types with equal keys are equal in Python.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum TyKey {
    Var(u32),
    Derived(u32),
    Const(ConstKey),
}

/// A type variable or a type constant. `inst` tells apart two Python objects that are equal.
#[derive(Clone, Copy, Debug)]
pub struct Ty {
    pub key: TyKey,
    pub inst: u32,
}

impl Ty {
    pub fn constant(c: ConstKey) -> Self {
        Ty {
            key: TyKey::Const(c),
            inst: 0,
        }
    }

    pub fn is_const(&self) -> bool {
        matches!(self.key, TyKey::Const(_))
    }

    /// True for both type variables and derived type variables.
    pub fn is_typevar(&self) -> bool {
        !self.is_const()
    }

    pub fn is_derived(&self) -> bool {
        matches!(self.key, TyKey::Derived(_))
    }

    pub fn is(&self, other: &Ty) -> bool {
        self.key == other.key && self.inst == other.inst
    }
}

#[derive(Clone, Debug)]
pub enum Constraint {
    Sub(Ty, Ty),
    Equiv(Ty, Ty),
    Add(Ty, Ty, Ty),
    SubN(Ty, Ty, Ty),
    Exist(Ty),
}

impl Constraint {
    pub fn key(&self) -> (u8, TyKey, TyKey, TyKey) {
        let none = TyKey::Const(ConstKey::Top);
        match self {
            Constraint::Sub(a, b) => (0, a.key, b.key, none),
            Constraint::Equiv(a, b) => (1, a.key, b.key, none),
            Constraint::Add(a, b, c) => (2, a.key, b.key, c.key),
            Constraint::SubN(a, b, c) => (3, a.key, b.key, c.key),
            Constraint::Exist(a) => (4, a.key, none, none),
        }
    }

    pub fn types(&self) -> Vec<Ty> {
        match self {
            Constraint::Sub(a, b) | Constraint::Equiv(a, b) => vec![*a, *b],
            Constraint::Add(a, b, c) | Constraint::SubN(a, b, c) => vec![*a, *b, *c],
            Constraint::Exist(a) => vec![*a],
        }
    }
}

/// A derived type variable.
pub struct Derived {
    pub base: TyKey,
    pub labels: Vec<Label>,
}

/// The type variables and the derived type variables of a function.
pub struct TypeVars {
    pub counter: u32,
    pub derived: Vec<Derived>,
    derived_index: FxHashMap<(TyKey, Vec<Label>), u32>,
    /// The identifier that `TypeVariableManager` gave to each instance of a derived type variable. Instances start
    /// at 1.
    pub inst_managed_ids: Vec<Option<u32>>,
}

impl TypeVars {
    pub fn new(counter: u32) -> Self {
        TypeVars {
            counter,
            derived: Vec::new(),
            derived_index: FxHashMap::default(),
            inst_managed_ids: vec![None],
        }
    }

    pub fn new_tv(&mut self) -> Ty {
        let id = self.counter;
        self.counter += 1;
        Ty {
            key: TyKey::Var(id),
            inst: id,
        }
    }

    fn intern(&mut self, base: TyKey, labels: Vec<Label>, managed_id: Option<u32>) -> Ty {
        let (base, labels) = match base {
            TyKey::Derived(d) => {
                let existing = &self.derived[d as usize];
                let mut all = existing.labels.clone();
                all.extend(labels);
                (existing.base, all)
            }
            _ => (base, labels),
        };
        let idx = match self.derived_index.get(&(base, labels.clone())) {
            Some(idx) => *idx,
            None => {
                let idx = self.derived.len() as u32;
                self.derived_index.insert((base, labels.clone()), idx);
                self.derived.push(Derived { base, labels });
                idx
            }
        };
        let inst = self.inst_managed_ids.len() as u32;
        self.inst_managed_ids.push(managed_id);
        Ty {
            key: TyKey::Derived(idx),
            inst,
        }
    }

    /// Create a derived type variable from a base type and its labels.
    pub fn new_dtv(&mut self, base: Ty, labels: Vec<Label>) -> Ty {
        let id = self.counter;
        self.counter += 1;
        self.intern(base.key, labels, Some(id))
    }

    /// Create a derived type variable by adding a label to a base type. We merge the last AddN and SubN labels when
    /// possible.
    pub fn new_dtv_merged(&mut self, base: Ty, label: Label) -> Ty {
        let (base_key, mut labels) = match base.key {
            TyKey::Derived(d) => {
                let existing = &self.derived[d as usize];
                (existing.base, existing.labels.clone())
            }
            key => (key, Vec::new()),
        };
        labels.push(label);

        let is_offset = |l: &Label| matches!(l, Label::AddN(_) | Label::SubN(_));
        let mut off = 1;
        while off <= labels.len() && is_offset(&labels[labels.len() - off]) {
            off += 1;
        }
        if off <= labels.len() && !is_offset(&labels[labels.len() - off]) {
            off -= 1;
        }
        if off >= 2 {
            let start = labels.len().saturating_sub(off);
            let mut n: i128 = 0;
            for l in &labels[start..] {
                match l {
                    Label::AddN(v) => n += v,
                    Label::SubN(v) => n -= v,
                    _ => {}
                }
            }
            labels.truncate(start);
            if n > 0 {
                labels.push(Label::AddN(n));
            } else if n < 0 {
                labels.push(Label::SubN(-n));
            }
        }
        if labels.is_empty() {
            return Ty {
                key: base_key,
                inst: match base_key {
                    TyKey::Var(id) => id,
                    _ => 0,
                },
            };
        }
        self.intern(base_key, labels, None)
    }

    pub fn base_of(&self, ty: &Ty) -> TyKey {
        match ty.key {
            TyKey::Derived(d) => self.derived[d as usize].base,
            key => key,
        }
    }

    pub fn labels_of(&self, ty: &Ty) -> &[Label] {
        match ty.key {
            TyKey::Derived(d) => &self.derived[d as usize].labels,
            _ => &[],
        }
    }

    /// The label of a derived type variable with exactly one label.
    pub fn one_label(&self, ty: &Ty) -> Option<&Label> {
        let labels = self.labels_of(ty);
        if labels.len() == 1 {
            labels.first()
        } else {
            None
        }
    }

    /// The type that a type key refers to when the Python object is not needed.
    pub fn ty_of_key(key: TyKey) -> Ty {
        Ty {
            key,
            inst: match key {
                TyKey::Var(id) => id,
                _ => 0,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_dtv_consumes_an_id() {
        let mut tvs = TypeVars::new(5);
        let tv = tvs.new_tv();
        assert_eq!(tv.key, TyKey::Var(5));
        let dtv = tvs.new_dtv(tv, vec![Label::Load, Label::HasField(64, 0)]);
        assert_eq!(tvs.inst_managed_ids[dtv.inst as usize], Some(6));
        assert_eq!(tvs.counter, 7);
        assert_eq!(tvs.base_of(&dtv), TyKey::Var(5));
    }

    #[test]
    fn merged_labels_condense_offsets() {
        let mut tvs = TypeVars::new(0);
        let tv = tvs.new_tv();
        let a = tvs.new_dtv_merged(tv, Label::AddN(8));
        let b = tvs.new_dtv_merged(a, Label::SubN(3));
        assert_eq!(tvs.labels_of(&b), &[Label::AddN(5)]);
        let c = tvs.new_dtv_merged(b, Label::SubN(5));
        assert_eq!(c.key, TyKey::Var(0));
        assert_eq!(tvs.counter, 1);
    }

    #[test]
    fn merged_labels_keep_non_offset_prefix() {
        let mut tvs = TypeVars::new(0);
        let tv = tvs.new_tv();
        let a = tvs.new_dtv_merged(tv, Label::ConvertTo(32));
        let b = tvs.new_dtv_merged(a, Label::AddN(4));
        let c = tvs.new_dtv_merged(b, Label::AddN(4));
        assert_eq!(tvs.labels_of(&c), &[Label::ConvertTo(32), Label::AddN(8)]);
    }

    #[test]
    fn equal_derived_type_variables_share_a_key() {
        let mut tvs = TypeVars::new(0);
        let tv = tvs.new_tv();
        let a = tvs.new_dtv_merged(tv, Label::AddN(8));
        let b = tvs.new_dtv_merged(tv, Label::AddN(8));
        assert_eq!(a.key, b.key);
        assert!(!a.is(&b));
        assert_eq!(Constraint::Sub(a, tv).key(), Constraint::Sub(b, tv).key());
    }

    #[test]
    fn sized_integer_constants() {
        assert_eq!(ConstKey::signed(32), ConstKey::SInt(32));
        assert_eq!(ConstKey::unsigned(128), ConstKey::Int(128));
    }
}
