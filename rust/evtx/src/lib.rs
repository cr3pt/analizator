use pyo3::prelude::*;
mod classify;
mod formats;
mod detectors;
mod core_scan;
mod engine;
mod field_refs;
mod template;
mod schedule;
mod scan;
mod source;
mod flat_fields;
mod timestamp;
mod system_fields;
mod predicates;
mod results;
mod layout;
mod logic;
mod records;
mod relations;
mod image;
use std::fmt::Write;

#[pyfunction]
fn sid(data: &[u8]) -> String {
    if data.len() < 8 {
        return data.iter().map(|b| format!("{b:02x}")).collect();
    }
    let authority = data[2..8]
        .iter()
        .fold(0u64, |v, &b| (v << 8) | u64::from(b));
    let mut result = format!("S-{}-{authority}", data[0]);
    for part in data[8..].chunks_exact(4).take(usize::from(data[1])) {
        let value = u32::from_le_bytes([part[0], part[1], part[2], part[3]]);
        let _ = write!(result, "-{value}");
    }
    result
}

#[pyfunction]
fn guid(data: &[u8]) -> PyResult<String> {
    let Some(b) = data.first_chunk::<16>() else {
        return Err(pyo3::exceptions::PyValueError::new_err("short GUID"));
    };
    Ok(format!(
        "{{{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

/// Scalar BinXML strings use UTF-16LE with replacement and trailing NUL removal.
#[pyfunction]
fn utf16(data: &[u8]) -> String {
    let mut pairs = data.chunks_exact(2);
    let units = pairs.by_ref().map(|b| u16::from_le_bytes([b[0], b[1]]));
    let mut text = String::with_capacity(data.len());
    text.extend(char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    // CPython consumes an incomplete pair after a high surrogate as one error.
    if !pairs.remainder().is_empty()
        && !(data.len() >= 3 && (0xd8..=0xdb).contains(&data[data.len() - 2]))
    {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text.truncate(text.trim_end_matches('\0').len());
    text
}

#[pymodule]
fn analizator_evtx(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("API_VERSION", 1)?;
    m.add("ENGINE_ABI", env!("RESULTS_ABI"))?;
    m.add("ENGINE_VERSION", env!("CARGO_PKG_VERSION"))?;
    core_scan::register(m)?;
    engine::register(m)?;
    field_refs::register(m)?;
    template::register(m)?;
    scan::register(m)?;
    schedule::register(m)?;
    source::register(m)?;
    flat_fields::register(m)?;
    m.add_function(wrap_pyfunction!(timestamp::format_filetime, m)?)?;
    m.add_function(wrap_pyfunction!(system_fields::system_values, m)?)?;
    m.add_function(wrap_pyfunction!(system_fields::tau_system, m)?)?;
    predicates::register(m)?;
    results::register(m)?;
    layout::register(m)?;
    logic::register(m)?;
    records::register(m)?;
    relations::register(m)?;
    classify::register(m)?;
    formats::register(m)?;
    detectors::register(m)?;
    m.add_class::<image::ReadQueue>()?;
    m.add_function(wrap_pyfunction!(image::crc32c, m)?)?;
    #[cfg(unix)]
    m.add_function(wrap_pyfunction!(image::read_raw, m)?)?;
    m.add_function(wrap_pyfunction!(utf16, m)?)?;
    m.add_function(wrap_pyfunction!(sid, m)?)?;
    m.add_function(wrap_pyfunction!(guid, m)?)?;
    Ok(())
}
