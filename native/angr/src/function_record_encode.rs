//! Writer of serialized `angr.protos.Function` messages for plain functions.
//!
//! A plain function is not a SimProcedure or a syscall, has no prototype, calling convention, tags or previous names,
//! and its `info` only has bool, int and str values.
//! The bytes equal what `FunctionParser.serialize` and protobuf write for the same function.
//!
//! Remember to update `PlainFunction` and `encode` when `FunctionParser.serialize` stores a new field.

use crate::function_record::write_varint;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString};

use crate::function_graph::FunctionGraph;
use crate::recovery_functions::InfoValue;

const WIRE_VARINT: u64 = 0;
const WIRE_LEN: u64 = 2;

const FIELD_EA: u64 = 1;
const FIELD_NAME: u64 = 4;
const FIELD_IS_PLT: u64 = 7;
const FIELD_RETURNING: u64 = 10;
const FIELD_BINARY_NAME: u64 = 11;
const FIELD_NORMALIZED: u64 = 15;
const FIELD_INFO: u64 = 21;
const FIELD_IS_DEFAULT_NAME: u64 = 25;
const FIELD_GRAPH_BLOB: u64 = 30;

/// The stored fields of a plain function. Every other field of the message has its default value.
pub struct PlainFunction<'a> {
    pub ea: u64,
    pub name: &'a str,
    pub is_default_name: bool,
    pub is_plt: bool,
    pub returning: Option<bool>,
    pub binary_name: Option<&'a str>,
    pub normalized: bool,
    /// `json.dumps(info)`, or empty for an empty `info`
    pub info_json: &'a [u8],
    /// `FunctionGraph.to_bytes()`
    pub graph_blob: &'a [u8],
}

/// proto3 does not store a zero.
fn put_uint(out: &mut Vec<u8>, field: u64, v: u64) {
    if v != 0 {
        write_varint(out, field << 3 | WIRE_VARINT);
        write_varint(out, v);
    }
}

/// proto3 does not store an empty string.
fn put_len(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    if !data.is_empty() {
        write_varint(out, field << 3 | WIRE_LEN);
        write_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }
}

/// Appends the message of a plain function to `out`.
pub fn encode(f: &PlainFunction<'_>, out: &mut Vec<u8>) {
    put_uint(out, FIELD_EA, f.ea);
    put_len(out, FIELD_NAME, f.name.as_bytes());
    put_uint(out, FIELD_IS_PLT, f.is_plt as u64);
    if let Some(returning) = f.returning {
        // an optional field is stored even when it is false
        write_varint(out, FIELD_RETURNING << 3 | WIRE_VARINT);
        write_varint(out, returning as u64);
    }
    put_len(
        out,
        FIELD_BINARY_NAME,
        f.binary_name.unwrap_or("").as_bytes(),
    );
    put_uint(out, FIELD_NORMALIZED, f.normalized as u64);
    put_len(out, FIELD_INFO, f.info_json);
    put_uint(out, FIELD_IS_DEFAULT_NAME, f.is_default_name as u64);
    put_len(out, FIELD_GRAPH_BLOB, f.graph_blob);
}

/// Appends `json.dumps(s)` to `out`.
fn put_json_str(out: &mut Vec<u8>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let mut units = [0u16; 2];
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            ' '..='~' => out.push(c as u8),
            _ => {
                for &u in c.encode_utf16(&mut units).iter() {
                    out.extend_from_slice(b"\\u");
                    for shift in [12, 8, 4, 0] {
                        out.push(HEX[(u >> shift) as usize & 0xf]);
                    }
                }
            }
        }
    }
    out.push(b'"');
}

/// Appends `json.dumps(info)` to `out`, or nothing for an empty `info`. Returns false, with `out` unchanged, if a
/// value is not a bool, an int or a str.
pub fn put_info_json<'a>(
    out: &mut Vec<u8>,
    info: impl IntoIterator<Item = (&'a str, &'a InfoValue)>,
) -> bool {
    let start = out.len();
    for (key, value) in info {
        out.extend_from_slice(if out.len() == start { b"{" } else { b", " });
        put_json_str(out, key);
        out.extend_from_slice(b": ");
        match value {
            InfoValue::Bool(true) => out.extend_from_slice(b"true"),
            InfoValue::Bool(false) => out.extend_from_slice(b"false"),
            InfoValue::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
            InfoValue::Str(s) => put_json_str(out, s),
            InfoValue::Other(_) => {
                out.truncate(start);
                return false;
            }
        }
    }
    if out.len() != start {
        out.push(b'}');
    }
    true
}

/// The serialized `angr.protos.Function` message of a plain function, or None if `info` has a key that is not a str
/// or a value that is not a bool, an int or a str.
#[pyfunction]
#[pyo3(signature = (ea, name, is_default_name, is_plt, returning, binary_name, normalized, info, graph))]
#[expect(clippy::too_many_arguments)]
pub fn encode_function_record<'py>(
    py: Python<'py>,
    ea: u64,
    name: &str,
    is_default_name: bool,
    is_plt: bool,
    returning: Option<bool>,
    binary_name: Option<&str>,
    normalized: bool,
    info: &Bound<'py, PyDict>,
    graph: &FunctionGraph,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let mut items: Vec<(String, InfoValue)> = Vec::with_capacity(info.len());
    for (k, v) in info.iter() {
        let Ok(key) = k.cast::<PyString>() else {
            return Ok(None);
        };
        items.push((key.to_str()?.to_owned(), InfoValue::from_py(&v)));
    }
    let mut info_json = Vec::new();
    if !put_info_json(&mut info_json, items.iter().map(|(k, v)| (k.as_str(), v))) {
        return Ok(None);
    }
    let graph_blob = graph.encode()?;
    let mut out = Vec::with_capacity(graph_blob.len() + info_json.len() + name.len() + 48);
    encode(
        &PlainFunction {
            ea,
            name,
            is_default_name,
            is_plt,
            returning,
            binary_name,
            normalized,
            info_json: &info_json,
            graph_blob: &graph_blob,
        },
        &mut out,
    );
    Ok(Some(PyBytes::new(py, &out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_values_are_not_stored() {
        let mut out = Vec::new();
        encode(
            &PlainFunction {
                ea: 0x401000,
                name: "sub_401000",
                is_default_name: true,
                is_plt: false,
                returning: Some(false),
                binary_name: None,
                normalized: false,
                info_json: b"",
                graph_blob: &[2, 0],
            },
            &mut out,
        );
        let mut expected = vec![0x08, 0x80, 0xa0, 0x80, 0x02, 0x22, 10];
        expected.extend_from_slice(b"sub_401000");
        // returning = false, is_default_name = true, graph_blob
        expected.extend_from_slice(&[0x50, 0x00, 0xc8, 0x01, 0x01, 0xf2, 0x01, 2, 2, 0]);
        assert_eq!(out, expected);
    }

    #[test]
    fn info_is_written_like_json_dumps() {
        let info = [
            ("bp_as_gpr", InfoValue::Bool(true)),
            ("n", InfoValue::Int(-3)),
            (
                "s",
                InfoValue::Str("a\"\\\n\u{7f}\u{e9}\u{1f600}".to_owned()),
            ),
        ];
        let mut out = Vec::new();
        assert!(put_info_json(&mut out, info.iter().map(|(k, v)| (*k, v))));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"bp_as_gpr": true, "n": -3, "s": "a\"\\\n\u007f\u00e9\ud83d\ude00"}"#
        );
        let mut out = Vec::new();
        assert!(put_info_json(&mut out, std::iter::empty()));
        assert!(out.is_empty());
    }
}
