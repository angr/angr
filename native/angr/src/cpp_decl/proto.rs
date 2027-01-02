//! The entry point of the parser and the prototypes that it returns.

use super::ast::{Func, Seg, Ty, tokfmt};
use super::lexer::{LexErr, TT, Tok, lex};
use super::parser::{PErr, Parser};

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Replace whole-word `__int64`, `__int32` and `__int16`.
fn replace_ints(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 8);
    let mut rest = name;
    let mut prev: Option<char> = None;
    while let Some(pos) = rest.find("__int") {
        let before = rest[..pos].chars().next_back().or(prev);
        let tail = &rest[pos + 5..];
        let rep = if tail.starts_with("64") {
            Some("long long")
        } else if tail.starts_with("32") {
            Some("int")
        } else if tail.starts_with("16") {
            Some("short")
        } else {
            None
        };
        // `rep` implies two ASCII digits, so `tail[2..]` is on a char boundary
        let bounded = rep.is_some()
            && !before.is_some_and(is_word)
            && !tail[2..].chars().next().is_some_and(is_word);
        match rep {
            Some(r) if bounded => {
                out.push_str(&rest[..pos]);
                out.push_str(r);
                rest = &tail[2..];
                prev = Some('4');
            }
            _ => {
                out.push_str(&rest[..pos + 5]);
                rest = tail;
                prev = Some('t');
            }
        }
    }
    out.push_str(rest);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TyOut {
    /// A named type. `label` is the name as it is written, without `const` and `volatile`.
    Named {
        label: String,
        is_struct: bool,
    },
    Ptr(Box<TyOut>),
    Ref(Box<TyOut>),
    /// An array type with the text of its length.
    Array(Box<TyOut>, Option<String>),
    Fn {
        ret: Box<TyOut>,
        params: Vec<TyOut>,
        names: Option<Vec<String>>,
        conv: Option<String>,
        variadic: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proto {
    pub is_method: bool,
    pub name: String,
    pub args: Vec<TyOut>,
    pub arg_names: Vec<String>,
    /// None if the declaration does not have a return type, or the function is a constructor or a destructor.
    pub ret: Option<TyOut>,
    pub conv: Option<String>,
    pub ctor: bool,
    pub dtor: bool,
    pub variadic: bool,
    pub is_const: bool,
    pub is_static: bool,
    pub is_virtual: bool,
    /// An adjustor, vcall, vtordisp or Itanium thunk.
    pub is_thunk: bool,
    /// The suffix of a compiler-generated clone such as `(.cold)` or `(.isra.0)`. The signature of a clone may differ
    /// from the declaration.
    pub suffix: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    /// None if the text cannot be parsed as a declaration.
    pub protos: Option<Vec<Proto>>,
    /// The declaration states its return type, or the function is a constructor or a destructor.
    pub ret_specified: bool,
    /// The declaration uses a C++ construct that this parser does not support.
    pub unsupported: bool,
    /// The declaration only parses with the extended grammar.
    pub extended: bool,
}

fn ty_out(t: &Ty) -> TyOut {
    match t {
        Ty::Type { name, .. } => {
            let label = match name.segs.as_slice() {
                // angr does not know the sized integer types of MSVC
                [Seg::Fund(n)] if n.contains("__int") => replace_ints(n),
                [Seg::Fund(n)] => n.to_string(),
                _ => name.written().into_owned(),
            };
            TyOut::Named {
                label,
                is_struct: name.classkey.as_deref() == Some("struct"),
            }
        }
        Ty::Ptr { to, .. } | Ty::MPtr { to, .. } => TyOut::Ptr(Box::new(ty_out(to))),
        Ty::Ref { to, .. } | Ty::MoveRef { to } => TyOut::Ref(Box::new(ty_out(to))),
        Ty::Array { of, size } => {
            let size = size.as_ref().map(|s| {
                let mut o = String::new();
                tokfmt(s, &mut o);
                o
            });
            TyOut::Array(Box::new(ty_out(of)), size)
        }
        Ty::Fn(f) => TyOut::Fn {
            ret: Box::new(ty_out(&f.ret)),
            params: f.params.iter().map(|p| ty_out(&p.ty)).collect(),
            names: if f.params.iter().all(|p| p.name.is_some()) {
                Some(
                    f.params
                        .iter()
                        .map(|p| p.name.unwrap().to_string())
                        .collect(),
                )
            } else {
                None
            },
            conv: f.conv.map(String::from),
            variadic: f.vararg,
        },
    }
}

/// The calling convention that `t` names. The parser reads the calling convention of a declaration without a return
/// type as the return type.
fn convention_of<'a>(t: &'a Ty) -> Option<&'a str> {
    if let Ty::Type {
        name,
        c: false,
        v: false,
    } = t
        && name.segs.len() == 1
        && name.classkey.is_none()
        && let Seg::Name {
            name: n,
            spec: None,
            ext: None,
        } = &name.segs[0]
        && matches!(
            n.as_ref(),
            "__cdecl" | "__clrcall" | "__stdcall" | "__fastcall" | "__thiscall" | "__vectorcall"
        )
    {
        return Some(n);
    }
    None
}

pub fn func_out(f: &Func, placeholder_ret: bool) -> Proto {
    let name = f.name.written().into_owned();
    let args: Vec<TyOut> = f.params.iter().map(|p| ty_out(&p.ty)).collect();
    let arg_names: Vec<String> = f
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| {
            p.name
                .map(String::from)
                .unwrap_or_else(|| format!("arg_{i}"))
        })
        .collect();
    let mut conv = f.conv;
    let mut ret = if placeholder_ret {
        None
    } else {
        f.ret.as_ref()
    };
    if let Some(c) = ret.and_then(convention_of) {
        conv = Some(c);
        ret = None;
    }
    let mut ctor = false;
    let mut dtor = false;
    let n = f.name.segs.len();
    // A constructor or a destructor does not have a return type. Its name is the name of its class, and each name
    // may have its own template arguments.
    if ret.is_none()
        && n >= 2
        && let (Seg::Name { name: cls, .. }, Seg::Name { name: last, .. }) =
            (&f.name.segs[n - 2], &f.name.segs[n - 1])
    {
        // the class name of an Itanium name may have an ABI tag
        let cls = cls.split("[abi:").next().unwrap_or(cls);
        if last == cls {
            ctor = true;
        } else if last.strip_prefix('~') == Some(cls) {
            dtor = true;
        }
    }
    Proto {
        is_method: f.is_method,
        name,
        args,
        arg_names,
        ret: ret.map(ty_out),
        conv: conv.map(String::from),
        ctor,
        dtor,
        variadic: f.vararg,
        is_const: f.is_const,
        is_static: false,
        is_virtual: false,
        is_thunk: false,
        suffix: None,
    }
}

/// The keywords that a demangler prints before a declaration.
#[derive(Clone, Copy, Default)]
pub(crate) struct Prefix {
    /// The declaration has an access specifier, which MSVC names have for member functions only.
    pub access: bool,
    pub is_static: bool,
    pub is_virtual: bool,
    /// The declaration starts with `[thunk]:`.
    pub msvc_thunk: bool,
}

impl Prefix {
    /// Returns the keywords before `decl` and the rest of `decl`.
    pub fn of(decl: &str) -> (Prefix, &str) {
        let mut prefix = Prefix::default();
        let mut rest = decl.trim();
        loop {
            let before = rest.len();
            for access in ["public:", "protected:", "private:"] {
                if let Some(r) = rest.strip_prefix(access) {
                    rest = r;
                    prefix.access = true;
                }
            }
            for other in ["inline ", "friend "] {
                rest = rest.strip_prefix(other).unwrap_or(rest);
            }
            if let Some(r) = rest.strip_prefix("[thunk]:") {
                rest = r;
                prefix.msvc_thunk = true;
            }
            if let Some(r) = rest.strip_prefix("static ") {
                rest = r;
                prefix.is_static = true;
            }
            if !rest.starts_with("virtual thunk to ")
                && let Some(r) = rest.strip_prefix("virtual ")
            {
                rest = r;
                prefix.is_virtual = true;
            }
            rest = rest.trim();
            if rest.len() == before {
                return (prefix, rest);
            }
        }
    }

    pub fn apply(&self, p: &mut Proto) {
        p.is_static = self.is_static;
        p.is_virtual = self.is_virtual;
        p.is_thunk |= self.msvc_thunk;
        // An MSVC name tells whether the function is a member. Other names do not, so each function with a
        // qualified name stays a possible member.
        if self.access || self.msvc_thunk || p.conv.is_some() {
            p.is_method = (self.access && !self.is_static) || self.msvc_thunk;
        }
    }
}

pub(crate) enum Attempt<'a> {
    Ok(Vec<Func<'a>>, Vec<Func<'a>>),
    Fail,
    Unsupported,
}

fn attempt<'a>(toks: Vec<Tok<'a>>, ext: bool, src: &'a str) -> Attempt<'a> {
    let mut p = Parser::new(toks, ext, src);
    match p.parse_unit() {
        Ok(()) => Attempt::Ok(std::mem::take(&mut p.funcs), std::mem::take(&mut p.methods)),
        Err(PErr::Unsupported) => Attempt::Unsupported,
        Err(_) => Attempt::Fail,
    }
}

/// Lex and parse `text`, first as written and then with a placeholder `void` return type.
pub(crate) fn two_attempts<'a>(text: &'a str, ext: bool) -> (Attempt<'a>, bool) {
    let toks = match lex(text, ext) {
        Ok(t) => t,
        Err(LexErr::Unsupported) => return (Attempt::Unsupported, false),
        Err(LexErr::Illegal) => return (Attempt::Fail, false),
    };
    let mut with_void = Vec::with_capacity(toks.len() + 1);
    with_void.push(Tok {
        ty: TT::KwVoid,
        val: "void",
    });
    with_void.extend_from_slice(&toks);
    match attempt(toks, ext, text) {
        Attempt::Fail => {}
        other => return (other, false),
    }
    match attempt(with_void, ext, text) {
        Attempt::Fail => (Attempt::Fail, false),
        other => (other, true),
    }
}

/// Parse a declaration. With `ext`, we retry a declaration that the strict grammar rejects with the extended grammar.
pub fn parse(decl: &str, ext: bool) -> Parsed {
    let (prefix, rest) = Prefix::of(decl);
    let mut s = String::from(rest.strip_suffix(';').unwrap_or(rest));
    s.push_str("\n\n{}");
    let (res, retried) = two_attempts(&s, false);
    let mut out = Parsed {
        protos: None,
        ret_specified: false,
        unsupported: false,
        extended: false,
    };
    match res {
        Attempt::Ok(funcs, methods) => {
            // The strict grammar reads the enclosing function of `f()::A::g()` as a return type, and the function
            // name starts with the global scope
            let global = |f: &Func| matches!(f.name.segs.first(), Some(Seg::Name { name, .. }) if name.is_empty());
            if ext
                && funcs.iter().chain(methods.iter()).any(global)
                && let Some(p) = super::ext::parse_ext(decl)
            {
                return p;
            }
            // a later declaration replaces an earlier declaration with the same name
            let mut protos: Vec<Proto> = Vec::with_capacity(funcs.len() + methods.len());
            for f in funcs.iter().chain(methods.iter()) {
                let mut p = func_out(f, retried);
                prefix.apply(&mut p);
                match protos.iter_mut().find(|q| q.name == p.name) {
                    Some(q) => *q = p,
                    None => protos.push(p),
                }
            }
            out.ret_specified = protos
                .first()
                .is_some_and(|p| p.ctor || p.dtor || p.ret.is_some());
            out.protos = Some(protos);
        }
        Attempt::Unsupported => out.unsupported = true,
        Attempt::Fail => {
            if ext && let Some(p) = super::ext::parse_ext(decl) {
                return p;
            }
        }
    }
    out
}
