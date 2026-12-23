//! Edits of serialized `function_pb2.Function` records (`angr/protos/function.proto`) without parsing them into
//! messages.
//!
//! `scan` lists the top-level fields of a record. `set_bool` rewrites one bool field and keeps the record
//! canonical: the fields stay in ascending number, and a field appears at most once.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const WIRE_I32: u8 = 5;

/// A top-level field of a record: the bytes `start..end` hold its tag and its value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FieldSpan {
    pub number: u32,
    pub wire_type: u8,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordError {
    Truncated,
    BadVarint,
    BadFieldNumber,
    UnsupportedWireType(u8),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Truncated => write!(f, "the record ends inside a field"),
            RecordError::BadVarint => write!(f, "a varint is longer than 10 bytes"),
            RecordError::BadFieldNumber => write!(f, "a field number is out of range"),
            RecordError::UnsupportedWireType(w) => write!(f, "unsupported wire type {w}"),
        }
    }
}

impl From<RecordError> for PyErr {
    fn from(e: RecordError) -> PyErr {
        PyValueError::new_err(format!("malformed function record: {e}"))
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64, RecordError> {
    let mut value = 0u64;
    for i in 0..10 {
        let &b = data.get(*pos).ok_or(RecordError::Truncated)?;
        *pos += 1;
        value |= ((b & 0x7F) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(RecordError::BadVarint)
}

pub(crate) fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// The top-level fields of a record in the order they are stored.
pub fn scan(data: &[u8]) -> Result<Vec<FieldSpan>, RecordError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let start = pos;
        let tag = read_varint(data, &mut pos)?;
        let number = u32::try_from(tag >> 3).map_err(|_| RecordError::BadFieldNumber)?;
        if number == 0 {
            return Err(RecordError::BadFieldNumber);
        }
        let wire_type = (tag & 7) as u8;
        let len = match wire_type {
            WIRE_VARINT => {
                read_varint(data, &mut pos)?;
                0
            }
            WIRE_I64 => 8,
            WIRE_LEN => {
                usize::try_from(read_varint(data, &mut pos)?).map_err(|_| RecordError::Truncated)?
            }
            WIRE_I32 => 4,
            other => return Err(RecordError::UnsupportedWireType(other)),
        };
        pos = pos
            .checked_add(len)
            .filter(|&end| end <= data.len())
            .ok_or(RecordError::Truncated)?;
        out.push(FieldSpan {
            number,
            wire_type,
            start,
            end: pos,
        });
    }
    Ok(out)
}

/// The record with the bool field `number` set to `value`. A false field is left out, as proto3 serializes a
/// bool without explicit presence. A true field goes before the first field with a larger number.
pub fn set_bool(data: &[u8], number: u32, value: bool) -> Result<Vec<u8>, RecordError> {
    let spans = scan(data)?;
    let mut out = Vec::with_capacity(data.len() + 3);
    let mut written = !value;
    for span in &spans {
        if span.number == number {
            continue;
        }
        if !written && span.number > number {
            write_varint(&mut out, (number as u64) << 3);
            out.push(1);
            written = true;
        }
        out.extend_from_slice(&data[span.start..span.end]);
    }
    if !written {
        write_varint(&mut out, (number as u64) << 3);
        out.push(1);
    }
    Ok(out)
}

/// `(field number, wire type, start, end)` of each top-level field of a serialized Function, in stored order.
#[pyfunction(name = "scan")]
fn py_scan(data: &[u8]) -> PyResult<Vec<(u32, u8, usize, usize)>> {
    Ok(scan(data)?
        .into_iter()
        .map(|s| (s.number, s.wire_type, s.start, s.end))
        .collect())
}

/// The serialized Function with the bool field `number` set to `value`.
#[pyfunction(name = "set_bool")]
fn py_set_bool<'py>(
    py: Python<'py>,
    data: &[u8],
    number: u32,
    value: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(py, &set_bool(data, number, value)?))
}

pub fn function_record(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(py_scan, m)?)?;
    m.add_function(wrap_pyfunction!(py_set_bool, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_bool_keeps_the_record_canonical() {
        // ea = 0x401000, name = "f", normalized = true
        let rec = b"\x08\x80\x20\x22\x01f\x78\x01";
        let spans = scan(rec).unwrap();
        assert_eq!(
            spans.iter().map(|s| s.number).collect::<Vec<_>>(),
            vec![1, 4, 15]
        );
        let set = set_bool(rec, 14, true).unwrap();
        assert_eq!(set, b"\x08\x80\x20\x22\x01f\x70\x01\x78\x01");
        assert_eq!(set_bool(&set, 14, true).unwrap(), set);
        assert_eq!(set_bool(&set, 14, false).unwrap(), rec);
        // a field number above 15 has a two-byte tag, and it goes to the end
        assert_eq!(
            set_bool(rec, 25, true).unwrap(),
            b"\x08\x80\x20\x22\x01f\x78\x01\xc8\x01\x01"
        );
        assert_eq!(scan(b"\x22\x05f"), Err(RecordError::Truncated));
    }
}
