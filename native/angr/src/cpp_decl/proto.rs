//! The entry point of the parser and the prototypes that it returns.

use super::ast::{Func, Ty, tokfmt};
use super::lexer::{LexErr, TT, Tok, lex};
use super::normalize::normalize;
use super::parser::{PErr, Parser};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TyOut {
    /// A named type. `label` does not include a leading `const`.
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
    pub ret_specified: bool,
    /// The declaration uses a C++ construct that this parser does not support.
    pub unsupported: bool,
    /// The declaration only parses with the extended grammar.
    pub extended: bool,
}

fn ty_out(t: &Ty) -> TyOut {
    match t {
        Ty::Type { name, .. } => {
            let full = t.format();
            let label = match full.strip_prefix("const ") {
                Some(l) => l.to_string(),
                None => full,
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
        },
    }
}

pub fn func_out(f: &Func, placeholder_ret: bool) -> Proto {
    let name = f.name.format();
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
    let mut ctor = false;
    let mut dtor = false;
    let mut conv = f.conv.map(String::from);
    if f.is_method {
        let n = f.name.segs.len();
        if n >= 2 {
            let mut s1 = String::new();
            let mut s0 = String::new();
            f.name.segs[n - 2].fmt(&mut s1);
            f.name.segs[n - 1].fmt(&mut s0);
            if s0 == s1 {
                ctor = true;
            } else if s0.len() == s1.len() + 1 && s0.starts_with('~') && s0[1..] == s1 {
                dtor = true;
            }
            if ctor || dtor {
                // the parser reads a leading calling convention as the return type
                if let Some(r) = &f.ret {
                    conv = Some(r.format());
                }
            }
        }
    }
    let ret = if ctor || dtor || placeholder_ret {
        None
    } else {
        f.ret.as_ref().map(ty_out)
    };
    Proto {
        is_method: f.is_method,
        name,
        args,
        arg_names,
        ret,
        conv,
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
    let mut s = normalize(decl);
    let op_hack = s.starts_with("int operator") && !decl.contains("int operator");
    s.push_str("\n\n{}");
    let (res, retried) = two_attempts(&s, false);
    let found = matches!(res, Attempt::Ok(..));
    let mut out = Parsed {
        protos: None,
        ret_specified: !op_hack && !(retried && found),
        unsupported: false,
        extended: false,
    };
    // normalization removes these keywords, so we read them from the original text
    let head = decl.split('(').next().unwrap_or("");
    let is_static = head.starts_with("static ") || head.contains(": static ");
    let is_virtual = head.starts_with("virtual ") || head.contains(": virtual ");
    let is_thunk = head.starts_with("[thunk]:");
    match res {
        Attempt::Ok(funcs, methods) => {
            // a later declaration replaces an earlier declaration with the same name
            let mut protos: Vec<Proto> = Vec::with_capacity(funcs.len() + methods.len());
            for f in funcs.iter().chain(methods.iter()) {
                let mut p = func_out(f, false);
                p.is_static = is_static;
                p.is_virtual = is_virtual;
                p.is_thunk = is_thunk;
                match protos.iter_mut().find(|q| q.name == p.name) {
                    Some(q) => *q = p,
                    None => protos.push(p),
                }
            }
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
