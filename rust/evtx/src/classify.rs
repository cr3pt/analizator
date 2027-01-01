//! Streaming evidence identifiers. The worker keeps ownership of the reader.
use md5::{Digest, Md5};
use pyo3::{prelude::*, types::PyBytes};
use sha1::Sha1;
use sha2::Sha256;

#[pyfunction]
fn file_hashes(
    py: Python<'_>,
    chunks: &Bound<'_, PyAny>,
) -> PyResult<(u64, String, String, String)> {
    stream(py, chunks, None, 0)
}

#[pyfunction]
fn hash_prefix(
    py: Python<'_>,
    chunks: &Bound<'_, PyAny>,
    header: &Bound<'_, pyo3::types::PyByteArray>,
    length: usize,
) -> PyResult<(u64, String, String, String)> {
    stream(py, chunks, Some(header), length)
}

fn stream(
    py: Python<'_>,
    chunks: &Bound<'_, PyAny>,
    header: Option<&Bound<'_, pyo3::types::PyByteArray>>,
    mut remaining: usize,
) -> PyResult<(u64, String, String, String)> {
    let mut size = 0u64;
    let (mut md, mut one, mut two) = (Md5::new(), Sha1::new(), Sha256::new());
    for block in chunks.try_iter()? {
        let block = block?;
        let bytes = if header.is_some() && !block.is_instance_of::<PyBytes>() {
            py.get_type::<PyBytes>().call1((block,))?
        } else {
            block
        };
        let data = bytes.cast::<PyBytes>()?.as_bytes();
        if let Some(prefix) = header.filter(|_| remaining != 0) {
            let count = remaining.min(data.len());
            prefix.call_method1("extend", (PyBytes::new(py, &data[..count]),))?;
            remaining -= count;
        }
        size = size
            .checked_add(data.len() as u64)
            .ok_or_else(|| pyo3::exceptions::PyOverflowError::new_err("file size"))?;

        let mut update = || {
            md.update(data);
            one.update(data);
            two.update(data);
        };
        if data.len() >= 2048 {
            py.detach(update);
        } else {
            update();
        }
    }
    Ok((
        size,
        format!("{:x}", md.finalize()),
        format!("{:x}", one.finalize()),
        format!("{:x}", two.finalize()),
    ))
}

#[pyfunction]
fn reference_keys<'py>(
    py: Python<'py>,
    sha256: &str,
    sha1: &str,
    md5: &str,
) -> Option<Bound<'py, pyo3::types::PyTuple>> {
    let mut keys = Vec::with_capacity(3);
    for (hex, size) in [(sha256, 64), (sha1, 40), (md5, 32)] {
        if hex.len() != size {
            return None;
        }
        let mut buf = [0u8; 32];
        for (i, pair) in hex.as_bytes().chunks_exact(2).enumerate() {
            let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            buf[i] = digit(pair[0])? * 16 + digit(pair[1])?;
        }
        keys.push(PyBytes::new(py, &buf[..size / 2]));
    }
    pyo3::types::PyTuple::new(py, keys).ok()
}

#[pyfunction]
fn path_key<'py>(py: Python<'py>, path: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &Sha256::digest(path))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(hash_prefix, m)?)?;
    m.add_function(wrap_pyfunction!(path_key, m)?)?;
    m.add_function(wrap_pyfunction!(file_hashes, m)?)?;
    m.add_function(wrap_pyfunction!(reference_keys, m)?)?;
    Ok(())
}
