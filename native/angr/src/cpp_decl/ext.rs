//! The extended grammar for names that only demanglers print, such as thunks, deleting destructors, and lambdas.
//!
//! We only use the extended grammar for a declaration that the strict grammar rejects.

use super::ast::{Func, Seg, Ty};
use super::normalize::replace_ints;
use super::proto::{Attempt, Parsed, Proto, func_out, two_attempts};

const DATA_PREFIXES: [&str; 8] = [
    "vtable for ",
    "VTT for ",
    "typeinfo for ",
    "typeinfo name for ",
    "construction vtable for ",
    "guard variable for ",
    "reference temporary for ",
    "template parameter object for ",
];

const THUNK_PREFIXES: [&str; 4] = [
    "non-virtual thunk to ",
    "virtual thunk to ",
    "covariant return thunk to ",
    "transaction clone for ",
];

const NOARG_PREFIXES: [&str; 4] = [
    "thread-local initialization routine for ",
    "thread-local wrapper routine for ",
    "TLS init function for ",
    "TLS wrapper function for ",
];

/// Remove the suffixes of compiler-generated clones, such as `[clone .cold]` and ` (.isra.0)`.
fn strip_clone_suffix(mut s: &str) -> (&str, Option<&str>) {
    let full = s;
    loop {
        let t = s.trim_end();
        if t.ends_with(']')
            && let Some(p) = t.rfind(" [clone ")
            && !t[p + 1..t.len() - 1].contains(']')
        {
            s = &t[..p];
            continue;
        }
        if t.ends_with(')')
            && let Some(p) = t.rfind(" (.")
            && !t[p + 2..t.len() - 1].contains(['(', ')'])
        {
            s = &t[..p];
            continue;
        }
        break;
    }
    if s.len() == full.len() {
        (s, None)
    } else {
        (s, Some(full[s.len()..].trim()))
    }
}

/// Remove a trailing requires-clause, which demanglers print after the parameter list.
fn strip_requires(s: &str) -> &str {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut cut = None;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b' ' if depth == 0
                && s[i..].starts_with(" requires ")
                && s[..i].ends_with([')', 't', '&']) =>
            {
                cut = Some(i)
            }
            _ => {}
        }
    }
    match cut {
        Some(i) => &s[..i],
        None => s,
    }
}

fn is_convention_type(t: &Ty) -> Option<String> {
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
        return Some(n.to_string());
    }
    None
}

fn func_out_ext(f: &Func, placeholder_ret: bool) -> Proto {
    let mut p = func_out(f, placeholder_ret);
    // the parser reads the calling convention of a declaration without a return type as the return type
    if let Some(conv) = f.ret.as_ref().and_then(is_convention_type) {
        p.conv = Some(conv);
        p.ret = None;
    }
    let n = f.name.segs.len();
    let scoped = |s: &Seg| matches!(s, Seg::Name { ext: Some(e), .. } if e.scope.is_some());
    if n >= 2
        && f.name.segs[..n - 1].iter().any(scoped)
        && matches!(&f.name.segs[n - 1], Seg::Name { spec: None, .. })
    {
        // the leading type is the return type of the enclosing function template
        p.ret = None;
    }
    if n >= 2
        && let (Seg::Name { name: cls, .. }, Seg::Name { name: last, .. }) =
            (&f.name.segs[n - 2], &f.name.segs[n - 1])
    {
        if cls.starts_with('\'') && last.is_empty() {
            p.ctor = true;
            p.ret = None;
        } else if cls.starts_with('\'') && last == "~" {
            p.dtor = true;
            p.ret = None;
        }
    }
    if n >= 2
        && !p.ctor
        && !p.dtor
        && let (
            Seg::Name {
                name: cls,
                spec: cspec,
                ..
            },
            Seg::Name {
                name: last,
                spec,
                ext,
            },
        ) = (&f.name.segs[n - 2], &f.name.segs[n - 1])
    {
        // A constructor template repeats the template arguments of the class before its own template arguments
        let fmt = |name: &str, spec: &Option<Vec<_>>| {
            let mut s = String::new();
            Seg::Name {
                name: name.into(),
                spec: spec.clone(),
                ext: None,
            }
            .fmt(&mut s);
            s
        };
        if ext
            .as_ref()
            .is_some_and(|e| e.spec2.is_some() && e.scope.is_none())
        {
            let (a, b) = (fmt(cls, cspec), fmt(last, spec));
            if a == b {
                p.ctor = true;
                p.ret = None;
            } else if b.strip_prefix('~') == Some(a.as_str()) {
                p.dtor = true;
                p.ret = None;
            }
        }
        if last.contains("deleting dtor'") || last.contains("deleting destructor'") {
            p.dtor = true;
        }
    }
    p
}

pub fn parse_ext(decl: &str) -> Option<Parsed> {
    let mut name = decl.trim();
    let mut is_thunk = false;
    let mut is_static = false;
    let mut is_virtual = false;
    if DATA_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return None;
    }
    if NOARG_PREFIXES.iter().any(|p| name.starts_with(p)) {
        let proto = Proto {
            is_method: false,
            name: name.to_string(),
            args: Vec::new(),
            arg_names: Vec::new(),
            ret: None,
            conv: None,
            ctor: false,
            dtor: false,
            variadic: false,
            is_const: false,
            is_static: false,
            is_virtual: false,
            is_thunk: false,
            suffix: None,
        };
        return Some(Parsed {
            protos: Some(vec![proto]),
            ret_specified: false,
            unsupported: false,
            extended: true,
        });
    }
    loop {
        let before = name.len();
        for pre in THUNK_PREFIXES {
            if let Some(r) = name.strip_prefix(pre) {
                name = r;
                is_thunk = true;
            }
        }
        for pre in ["public:", "protected:", "private:", "inline ", "friend "] {
            name = name.strip_prefix(pre).unwrap_or(name);
        }
        if let Some(r) = name.strip_prefix("[thunk]:") {
            name = r;
            is_thunk = true;
        }
        if let Some(r) = name.strip_prefix("static ") {
            name = r;
            is_static = true;
        }
        if let Some(r) = name.strip_prefix("virtual ") {
            name = r;
            is_virtual = true;
        }
        name = name.trim();
        if name.len() == before {
            break;
        }
    }
    let (name, suffix) = strip_clone_suffix(name);
    let name = strip_requires(name);
    let mut s = if name.contains("__int") {
        replace_ints(name)
    } else {
        String::from(name)
    };
    if s.ends_with(';') {
        s.pop();
    }
    s.push_str("\n\n{}");
    let (res, retried) = two_attempts(&s, true);
    let Attempt::Ok(funcs, methods) = res else {
        return None;
    };
    if funcs.len() + methods.len() != 1 {
        return None;
    }
    let mut protos: Vec<Proto> = funcs
        .iter()
        .chain(methods.iter())
        .map(|f| func_out_ext(f, retried))
        .collect();
    for p in &mut protos {
        p.is_static = is_static;
        p.is_virtual = is_virtual;
        p.is_thunk = is_thunk;
        p.suffix = suffix.map(String::from);
    }
    let ret_specified = protos[0].ctor || protos[0].dtor || (!retried && protos[0].ret.is_some());
    Some(Parsed {
        protos: Some(protos),
        ret_specified,
        unsupported: false,
        extended: true,
    })
}
