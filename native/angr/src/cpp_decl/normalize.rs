//! Normalization of a declaration before parsing. Keep `normalize` in step with
//! `angr.sim_type.normalize_cpp_function_name`.

fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Replace whole-word `__int64`, `__int32` and `__int16`.
pub(crate) fn replace_ints(name: &str) -> String {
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

pub fn normalize(decl: &str) -> String {
    let mut name = decl;
    loop {
        let before = name.len();
        for pre in [
            "virtual ",
            "static ",
            "inline ",
            "friend ",
            "public:",
            "protected:",
            "private:",
            "[thunk]:",
        ] {
            name = name.strip_prefix(pre).unwrap_or(name);
        }
        name = name.trim_matches(py_isspace);
        if name.len() == before {
            break;
        }
    }
    let mut s = if name.contains("void (__cdecl *)") {
        name.replace("void (__cdecl *)", "void ")
    } else {
        String::from(name)
    };
    if s.starts_with("operator") {
        s.insert_str(0, "int ");
    }
    if s.contains("__int") {
        s = replace_ints(&s);
    }
    if s.ends_with(';') {
        s.pop();
    }
    s
}
