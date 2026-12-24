//! The declaration tree and its text form.
//! The formatters reproduce the `format()` methods and `tokfmt` of cxxheaderparser.

use std::borrow::Cow;

use super::lexer::{TT, Tok};

pub type Toks<'a> = Vec<Tok<'a>>;

#[derive(Clone, Debug)]
pub enum Seg<'a> {
    Name {
        name: Cow<'a, str>,
        spec: Option<Vec<TArg<'a>>>,
        ext: Option<Box<SegExt<'a>>>,
    },
    Fund(Cow<'a, str>),
    Auto,
    Decltype(Toks<'a>),
    Anon(u32),
}

impl<'a> Seg<'a> {
    /// The name of a segment. None for a decltype or an anonymous segment.
    pub fn name_attr(&self) -> Option<&str> {
        match self {
            Seg::Name { name, .. } => Some(name),
            Seg::Fund(n) => Some(n),
            Seg::Auto => Some("auto"),
            _ => None,
        }
    }

    pub fn is_name(&self) -> bool {
        matches!(self, Seg::Name { .. })
    }

    pub fn fmt(&self, out: &mut String) {
        match self {
            Seg::Name { name, spec, ext } => {
                out.push_str(name);
                let spec2 = ext.as_ref().and_then(|e| e.spec2.as_ref());
                for args in [spec.as_ref(), spec2].into_iter().flatten() {
                    out.push('<');
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        a.fmt(out);
                    }
                    out.push('>');
                }
                if let Some(scope) = ext.as_ref().and_then(|e| e.scope.as_ref()) {
                    out.push_str(scope);
                }
            }
            Seg::Fund(n) => out.push_str(n),
            Seg::Auto => out.push_str("auto"),
            Seg::Decltype(t) => {
                out.push_str("decltype(");
                tokfmt(t, out);
                out.push(')');
            }
            Seg::Anon(id) => {
                out.push_str("<<id=");
                out.push_str(&id.to_string());
                out.push_str(">>");
            }
        }
    }
}

/// Parts of a name segment that only the extended grammar produces.
#[derive(Clone, Debug)]
pub struct SegExt<'a> {
    /// Template arguments of a constructor template, which follow the template arguments of the class.
    pub spec2: Option<Vec<TArg<'a>>>,
    /// The parameter list and qualifiers of an enclosing function or a lambda as they are written.
    pub scope: Option<Cow<'a, str>>,
}

#[derive(Clone, Debug)]
pub struct PQName<'a> {
    pub segs: Vec<Seg<'a>>,
    pub classkey: Option<Cow<'static, str>>,
    pub has_typename: bool,
    /// The name as it is written in the declaration.
    pub text: Option<&'a str>,
}

impl<'a> PQName<'a> {
    pub fn auto() -> Self {
        PQName {
            segs: vec![Seg::Auto],
            classkey: None,
            has_typename: false,
            text: None,
        }
    }

    pub fn is_plain_auto(&self) -> bool {
        self.segs.len() == 1
            && matches!(self.segs[0], Seg::Auto)
            && self.classkey.is_none()
            && !self.has_typename
    }

    pub fn fmt(&self, out: &mut String) {
        if self.has_typename {
            out.push_str("typename ");
        }
        if let Some(k) = &self.classkey
            && !k.is_empty()
        {
            out.push_str(k);
            out.push(' ');
        }
        for (i, s) in self.segs.iter().enumerate() {
            if i > 0 {
                out.push_str("::");
            }
            s.fmt(out);
        }
    }

    pub fn format(&self) -> String {
        let mut s = String::new();
        self.fmt(&mut s);
        s
    }

    /// The name as it is written in the declaration. We format the name if we do not have its text.
    pub fn written(&self) -> Cow<'a, str> {
        match self.text {
            Some(t) => Cow::Borrowed(t),
            None => Cow::Owned(self.format()),
        }
    }
}

#[derive(Clone, Debug)]
pub enum TArgV<'a> {
    Type(Ty<'a>),
    Value(Toks<'a>),
}

#[derive(Clone, Debug)]
pub struct TArg<'a> {
    pub arg: TArgV<'a>,
    pub pack: bool,
}

impl<'a> TArg<'a> {
    fn fmt(&self, out: &mut String) {
        match &self.arg {
            TArgV::Type(t) => out.push_str(&t.format()),
            TArgV::Value(v) => tokfmt(v, out),
        }
        if self.pack {
            out.push_str("...");
        }
    }
}

#[derive(Clone, Debug)]
pub enum Ty<'a> {
    Type {
        name: PQName<'a>,
        c: bool,
        v: bool,
    },
    Ptr {
        to: Box<Ty<'a>>,
        c: bool,
        v: bool,
        r: bool,
    },
    MPtr {
        to: Box<Ty<'a>>,
        cls: PQName<'a>,
        c: bool,
        v: bool,
        r: bool,
    },
    Ref {
        to: Box<Ty<'a>>,
        r: bool,
    },
    MoveRef {
        to: Box<Ty<'a>>,
    },
    Array {
        of: Box<Ty<'a>>,
        size: Option<Toks<'a>>,
    },
    Fn(Box<FnType<'a>>),
}

#[derive(Clone, Debug)]
pub struct FnType<'a> {
    pub ret: Ty<'a>,
    pub params: Vec<Param<'a>>,
    pub vararg: bool,
    pub trailing: bool,
    pub noexcept: Option<Toks<'a>>,
    pub conv: Option<&'a str>,
    pub c: bool,
    pub v: bool,
    pub refq: Option<&'static str>,
}

#[derive(Clone, Debug)]
pub struct Param<'a> {
    pub ty: Ty<'a>,
    pub name: Option<&'a str>,
    pub default: Option<Toks<'a>>,
    pub pack: bool,
}

impl<'a> Param<'a> {
    fn format(&self) -> String {
        let pp = if self.pack { "... " } else { "" };
        let mut s = match self.name {
            Some(n) if !n.is_empty() => self.ty.format_decl(&format!("{pp}{n}")),
            _ => {
                let mut s = self.ty.format();
                s.push_str(pp);
                s
            }
        };
        if let Some(d) = &self.default {
            // cxxheaderparser treats an empty value as a present value
            s.push_str(" = ");
            tokfmt(d, &mut s);
        }
        s
    }
}

fn no_sep(name: &str) -> bool {
    match name.as_bytes().first() {
        None => true,
        Some(b) => matches!(b, b'*' | b'&' | b'['),
    }
}

fn join_prefix(prefix: &str, declarator: &str) -> String {
    let mut s = String::with_capacity(prefix.len() + declarator.len() + 3);
    s.push_str(prefix);
    if !no_sep(declarator) {
        s.push(' ');
    }
    s.push_str(declarator);
    s
}

fn format_prefixed(target: &Ty, prefix: &str, name: &str) -> String {
    let mut d = join_prefix(prefix, name);
    if matches!(target, Ty::Array { .. } | Ty::Fn(_)) {
        d = format!("({d})");
    }
    target.format_decl(&d)
}

fn cvr(prefix: &mut String, r: bool, c: bool, v: bool) {
    if r {
        prefix.push_str(" __restrict__");
    }
    if c {
        prefix.push_str(" const");
    }
    if v {
        prefix.push_str(" volatile");
    }
}

impl<'a> Ty<'a> {
    pub fn format(&self) -> String {
        match self {
            Ty::Type { name, c, v } => {
                let mut s = String::new();
                if *c {
                    s.push_str("const ");
                }
                if *v {
                    s.push_str("volatile ");
                }
                name.fmt(&mut s);
                s
            }
            _ => self.format_decl(""),
        }
    }

    pub fn format_decl(&self, name: &str) -> String {
        match self {
            Ty::Type { name: tn, c, v } => {
                let mut s = String::new();
                if *c {
                    s.push_str("const ");
                }
                if *v {
                    s.push_str("volatile ");
                }
                tn.fmt(&mut s);
                if !no_sep(name) {
                    s.push(' ');
                }
                s.push_str(name);
                s
            }
            Ty::Ptr { to, c, v, r } => {
                let mut p = String::from("*");
                cvr(&mut p, *r, *c, *v);
                format_prefixed(to, &p, name)
            }
            Ty::MPtr { to, cls, c, v, r } => {
                let mut p = cls.format();
                p.push_str("::*");
                cvr(&mut p, *r, *c, *v);
                format_prefixed(to, &p, name)
            }
            Ty::Ref { to, r } => {
                let p = if *r { "& __restrict__" } else { "&" };
                format_prefixed(to, p, name)
            }
            Ty::MoveRef { to } => format_prefixed(to, "&&", name),
            Ty::Array { of, size } => {
                let mut d = String::from(name);
                d.push('[');
                if let Some(sz) = size {
                    tokfmt(sz, &mut d);
                }
                d.push(']');
                of.format_decl(&d)
            }
            Ty::Fn(f) => f.format_decl(name),
        }
    }

    /// The innermost named type that a declarator chain was built on.
    pub fn base_flags(&self) -> Option<(bool, bool)> {
        match self {
            Ty::Type { c, v, .. } => Some((*c, *v)),
            Ty::Ptr { to, .. } | Ty::MPtr { to, .. } | Ty::Ref { to, .. } | Ty::MoveRef { to } => {
                to.base_flags()
            }
            Ty::Array { of, .. } => of.base_flags(),
            Ty::Fn(f) => f.ret.base_flags(),
        }
    }
}

impl<'a> FnType<'a> {
    pub fn format_decl(&self, name: &str) -> String {
        let mut d = String::from(name);
        d.push('(');
        for (i, p) in self.params.iter().enumerate() {
            if i > 0 {
                d.push_str(", ");
            }
            d.push_str(&p.format());
        }
        if self.vararg {
            if !self.params.is_empty() {
                d.push_str(", ");
            }
            d.push_str("...");
        }
        d.push(')');
        let mut quals: Vec<&str> = Vec::new();
        if self.c {
            quals.push("const");
        }
        if self.v {
            quals.push("volatile");
        }
        if let Some(r) = self.refq {
            quals.push(r);
        }
        if !quals.is_empty() {
            d.push(' ');
            d.push_str(&quals.join(" "));
        }
        if let Some(n) = &self.noexcept {
            d.push_str(" noexcept");
            if !n.is_empty() {
                d.push('(');
                tokfmt(n, &mut d);
                d.push(')');
            }
        }
        if self.trailing {
            let mut s = String::from("auto ");
            s.push_str(&d);
            s.push_str(" -> ");
            s.push_str(&self.ret.format());
            s
        } else {
            self.ret.format_decl(&d)
        }
    }
}

pub fn tokfmt(toks: &[Tok], out: &mut String) {
    let mut last = 0u8;
    for t in toks {
        let (l, r) = if t.ty == TT::KwOperator {
            (2, 0)
        } else {
            t.ty.spacing()
        };
        if l + last >= 3 {
            out.push(' ');
        }
        last = r;
        out.push_str(t.val);
    }
}

/// One parsed function or method declaration.
#[derive(Clone, Debug)]
pub struct Func<'a> {
    pub ret: Option<Ty<'a>>,
    pub name: PQName<'a>,
    pub params: Vec<Param<'a>>,
    pub vararg: bool,
    pub conv: Option<&'a str>,
    pub is_method: bool,
    pub has_body: bool,
    pub trailing: bool,
    pub is_const: bool,
}
