//! A parser of C++ function declarations, for demangled function names and for prototypes that users write.
//!
//! Exposed Python-side as `angr.rustylib.cpp_decl`.

mod ast;
mod ext;
mod lexer;
mod parser;
mod proto;

use pyo3::prelude::*;
use pyo3::types::{PyList, PyTuple};

pub use proto::{Parsed, Proto, TyOut, parse};

fn ty_to_py<'py>(py: Python<'py>, t: &TyOut) -> PyResult<Bound<'py, PyAny>> {
    Ok(match t {
        TyOut::Named { label, is_struct } => (0u8, label.as_str(), *is_struct)
            .into_pyobject(py)?
            .into_any(),
        TyOut::Ptr(to) => (1u8, ty_to_py(py, to)?).into_pyobject(py)?.into_any(),
        TyOut::Ref(to) => (2u8, ty_to_py(py, to)?).into_pyobject(py)?.into_any(),
        TyOut::Array(of, size) => (3u8, ty_to_py(py, of)?, size.as_deref())
            .into_pyobject(py)?
            .into_any(),
        TyOut::Fn {
            ret,
            params,
            names,
            conv,
            variadic,
        } => {
            let params = params
                .iter()
                .map(|p| ty_to_py(py, p))
                .collect::<PyResult<Vec<_>>>()?;
            let names = match names {
                Some(n) => Some(PyTuple::new(py, n.iter().map(String::as_str))?),
                None => None,
            };
            (
                4u8,
                ty_to_py(py, ret)?,
                PyTuple::new(py, params)?,
                names,
                conv.as_deref(),
                *variadic,
            )
                .into_pyobject(py)?
                .into_any()
        }
    })
}

fn proto_to_py<'py>(py: Python<'py>, p: &Proto) -> PyResult<Bound<'py, PyAny>> {
    let args = p
        .args
        .iter()
        .map(|a| ty_to_py(py, a))
        .collect::<PyResult<Vec<_>>>()?;
    let ret = match &p.ret {
        Some(r) => Some(ty_to_py(py, r)?),
        None => None,
    };
    Ok((
        p.is_method,
        p.name.as_str(),
        PyTuple::new(py, args)?,
        PyTuple::new(py, p.arg_names.iter().map(String::as_str))?,
        ret,
        p.conv.as_deref(),
        p.ctor,
        p.dtor,
        p.variadic,
        (
            p.is_static,
            p.is_virtual,
            p.is_thunk,
            p.is_const,
            p.suffix.as_deref(),
        ),
    )
        .into_pyobject(py)?
        .into_any())
}

fn parsed_to_py<'py>(py: Python<'py>, r: &Parsed) -> PyResult<Bound<'py, PyAny>> {
    let protos = match &r.protos {
        Some(ps) => Some(PyTuple::new(
            py,
            ps.iter()
                .map(|p| proto_to_py(py, p))
                .collect::<PyResult<Vec<_>>>()?,
        )?),
        None => None,
    };
    Ok((r.ret_specified, protos, r.unsupported, r.extended)
        .into_pyobject(py)?
        .into_any())
}

#[pyfunction]
#[pyo3(signature = (decl, extended=false))]
fn parse_decl<'py>(py: Python<'py>, decl: &str, extended: bool) -> PyResult<Bound<'py, PyAny>> {
    parsed_to_py(py, &parse(decl, extended))
}

#[pyfunction]
#[pyo3(signature = (decls, extended=false))]
fn parse_decls<'py>(
    py: Python<'py>,
    decls: Vec<String>,
    extended: bool,
) -> PyResult<Bound<'py, PyList>> {
    let parsed: Vec<Parsed> = py.detach(|| decls.iter().map(|d| parse(d, extended)).collect());
    let out = PyList::empty(py);
    for r in &parsed {
        out.append(parsed_to_py(py, r)?)?;
    }
    Ok(out)
}

pub fn cpp_decl(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_decl, m)?)?;
    m.add_function(wrap_pyfunction!(parse_decls, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(decl: &str, extended: bool) -> (Parsed, Proto) {
        let parsed = parse(decl, extended);
        let protos = parsed.protos.clone().expect("the declaration should parse");
        assert_eq!(protos.len(), 1);
        (parsed, protos[0].clone())
    }

    fn named(label: &str) -> TyOut {
        TyOut::Named {
            label: label.into(),
            is_struct: false,
        }
    }

    #[test]
    fn msvc_member_function() {
        let (parsed, p) = one(
            "public: virtual long __cdecl A::B<class C>::f(struct X const &, void (__cdecl *)(int)) const",
            false,
        );
        assert!(parsed.ret_specified && !parsed.extended);
        assert!(p.is_method && p.is_virtual && p.is_const && !p.is_static);
        assert_eq!(p.name, "A::B<class C>::f");
        assert_eq!(p.conv.as_deref(), Some("__cdecl"));
        assert_eq!(p.ret, Some(named("long")));
        assert_eq!(
            p.args[0],
            TyOut::Ref(Box::new(TyOut::Named {
                label: "struct X".into(),
                is_struct: true
            }))
        );
        assert!(matches!(&p.args[1], TyOut::Ptr(f) if matches!(**f, TyOut::Fn { .. })));
    }

    #[test]
    fn itanium_name_without_return_type() {
        let (parsed, p) = one("ns::C<int>::f(char const*, unsigned long) const", false);
        assert!(!parsed.ret_specified);
        assert_eq!(p.name, "ns::C<int>::f");
        assert_eq!(
            p.args,
            vec![TyOut::Ptr(Box::new(named("char"))), named("unsigned long")]
        );
    }

    #[test]
    fn destructor_and_user_declaration() {
        let (_, p) = one("public: __cdecl A::~A(void)", false);
        assert!(p.dtor && !p.ctor && p.ret.is_none() && p.args.is_empty());

        let (_, p) = one("void f(int a, char *b[4], ...);", false);
        assert!(!p.is_method && p.variadic);
        assert_eq!(p.arg_names, vec!["a", "b"]);
        assert_eq!(
            p.args[1],
            TyOut::Array(
                Box::new(TyOut::Ptr(Box::new(named("char")))),
                Some("4".into())
            )
        );
    }

    #[test]
    fn msvc_names_tell_member_functions() {
        let (_, p) = one("public: static void __cdecl A::f(int)", false);
        assert!(!p.is_method && p.is_static);
        let (_, p) = one("void __cdecl ns::f(int)", false);
        assert!(!p.is_method);
        let (_, p) = one("protected: void __cdecl A::f(int)", false);
        assert!(p.is_method);
        let (_, p) = one("[thunk]: __cdecl A::`vcall'{216, {flat}}", true);
        assert!(p.is_method && p.is_thunk);
        let (_, p) = one("virtual thunk to A::f(int)", true);
        assert!(p.is_method && p.is_thunk && !p.is_virtual);
        let (_, p) = one("ns::f(int)", false);
        assert!(p.is_method);
    }

    #[test]
    fn names_and_labels_are_written_text() {
        let (_, p) = one(
            "public: static void * __cdecl A<int const &>::operator new(unsigned __int64)",
            false,
        );
        assert_eq!(p.name, "A<int const &>::operator new");
        assert_eq!(p.args, vec![named("unsigned long long")]);

        let (parsed, p) = one("ns::A::operator bool() const", false);
        assert_eq!(p.name, "ns::A::operator bool");
        assert!(parsed.ret_specified && p.ret == Some(named("bool")));

        let (_, p) = one(
            "void f(class std::vector<unsigned __int64, class std::allocator<unsigned __int64>> const &, int volatile *)",
            false,
        );
        assert_eq!(
            p.args,
            vec![
                TyOut::Ref(Box::new(named(
                    "class std::vector<unsigned __int64, class std::allocator<unsigned __int64>>"
                ))),
                TyOut::Ptr(Box::new(named("int"))),
            ]
        );
    }

    #[test]
    fn constructors_and_conventions() {
        let (parsed, p) = one(
            "public: __cdecl ns::path::path<wchar_t[260], 0>(int)",
            false,
        );
        assert!(p.ctor && p.ret.is_none() && parsed.ret_specified);
        assert_eq!(p.conv.as_deref(), Some("__cdecl"));

        let (_, p) = one("std::vector<int>::~vector()", false);
        assert!(p.dtor && p.conv.is_none());

        // a function with a return type is not a constructor
        let (_, p) = one("void __cdecl ns::ns(int)", false);
        assert!(!p.ctor && p.ret == Some(named("void")));

        let (parsed, p) = one("public: __cdecl A::f(int) const", false);
        assert!(!p.ctor && p.ret.is_none() && !parsed.ret_specified);
        assert_eq!(p.conv.as_deref(), Some("__cdecl"));

        // the strict grammar reads the enclosing function as a return type
        let (parsed, p) = one("ns::f()::A::~A()", true);
        assert!(parsed.extended && p.dtor);
        assert_eq!(p.name, "ns::f()::A::~A");
    }

    #[test]
    fn demangler_only_names_need_the_extended_grammar() {
        let dtor = "public: virtual void * __cdecl A::`scalar deleting dtor'(unsigned int)";
        assert!(parse(dtor, false).protos.is_none());
        let (parsed, p) = one(dtor, true);
        assert!(parsed.extended && p.dtor);
        assert_eq!(p.ret, Some(TyOut::Ptr(Box::new(named("void")))));

        let (_, p) = one("[thunk]: __cdecl A::`vcall'{216, {flat}}", true);
        assert!(p.is_thunk && p.args.is_empty() && p.ret.is_none());

        let (_, p) = one("ns::f(int) (.cold)", true);
        assert_eq!(p.suffix.as_deref(), Some("(.cold)"));
        assert_eq!(p.name, "ns::f");
    }

    #[test]
    fn non_functions_and_unsupported_constructs() {
        for extended in [false, true] {
            assert!(parse("vtable for A", extended).protos.is_none());
            assert!(
                parse("public: static int A::count", extended)
                    .protos
                    .is_none()
            );
            let parsed = parse("this is not c++ ((", extended);
            assert!(parsed.protos.is_none() && !parsed.ret_specified);
        }
        let parsed = parse("namespace a { void f(); }", false);
        assert!(parsed.protos.is_none() && parsed.unsupported);
    }

    #[test]
    fn hostile_input_does_not_panic() {
        let deep = 20_000;
        let inputs = [
            "A<".repeat(deep),
            "(".repeat(deep),
            format!("void f({}int{})", "A<".repeat(deep), ">".repeat(deep)),
            format!("void f(int{})", "*".repeat(deep)),
            "`".repeat(deep),
            "void f(__int64\u{e9}, \u{4e2d}\u{6587} __int\u{e9})".to_string(),
            "\0\u{1c}void\tf ( )".to_string(),
            String::new(),
        ];
        for input in &inputs {
            for extended in [false, true] {
                parse(input, extended);
            }
        }
    }
}
