//! Binary record boundaries. An offset supplied by an image never indexes
//! outside a checked slice. Decompression grows only with actual output.
use pyo3::{exceptions::PyValueError, prelude::*, types::PyBytes};
fn word(b: &[u8], p: usize) -> usize {
    u16::from_le_bytes(b[p..p + 2].try_into().unwrap()) as usize
}
fn dword(b: &[u8], p: usize) -> usize {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize
}
fn quad(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}

fn extend_match(out: &mut Vec<u8>, distance: usize, n: usize) {
    let start = out.len() - distance;
    let mut left = n;
    while left > 0 {
        let take = left.min(out.len() - start);
        out.extend_from_within(start..start + take);
        left -= take;
    }
}
fn lz_len(b: &[u8], pos: &mut usize, base: u8) -> Result<usize, String> {
    let mut n = base as usize;
    if n == 15 {
        loop {
            let v = *b.get(*pos).ok_or("truncated length")?;
            *pos += 1;
            n = n.checked_add(v as usize).ok_or("length overflow")?;
            if v != 255 {
                break;
            }
        }
    }
    Ok(n)
}
fn unpack_lz(b: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<(), String> {
    let mut p = 0;
    while p < b.len() {
        let token = b[p];
        p += 1;
        let n = lz_len(b, &mut p, token >> 4)?;
        if n > b.len() - p || n > limit - out.len() {
            return Err("literal run out of bounds".into());
        }
        out.extend_from_slice(&b[p..p + n]);
        p += n;
        if p == b.len() {
            break;
        }
        if b.len() - p < 2 {
            return Err("truncated match offset".into());
        }
        let distance = word(b, p);
        p += 2;
        let length = lz_len(b, &mut p, token & 15)?
            .checked_add(4)
            .ok_or("length overflow")?;
        if distance == 0 || distance > out.len() || length > limit - out.len() {
            return Err("match out of bounds".into());
        }
        extend_match(out, distance, length);
    }
    if out.len() != limit {
        return Err("decoded size mismatch".into());
    }
    Ok(())
}
fn apple_stream(data: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut p = 0;
    while data.len() - p >= 4 {
        let tag = &data[p..p + 4];
        p += 4;
        if tag == b"bv4$" {
            return Ok(out);
        }
        if tag != b"bv41" && tag != b"bv4-" {
            return Err("unknown block marker".into());
        }
        let compressed = tag == b"bv41";
        if data.len() - p < if compressed { 8 } else { 4 } {
            return Err("truncated block header".into());
        }
        let raw = dword(data, p);
        p += 4;
        let size = if compressed {
            let n = dword(data, p);
            p += 4;
            n
        } else {
            raw
        };
        if raw > max_output - out.len() || size > data.len() - p {
            return Err("block exceeds limits".into());
        }
        let limit = out.len() + raw;
        if compressed {
            unpack_lz(&data[p..p + size], &mut out, limit)?;
        } else {
            out.extend_from_slice(&data[p..p + size]);
        }
        p += size;
    }
    Err("missing end marker".into())
}
fn varint(b: &[u8], p: &mut usize) -> Result<u128, String> {
    let mut value = 0u128;
    for shift in (0..=63).step_by(7) {
        let byte = *b.get(*p).ok_or("truncated varint")?;
        *p += 1;
        value |= u128::from(byte & 127) << shift;
        if byte < 128 {
            return Ok(value);
        }
    }
    Err("truncated varint".into())
}
fn snappy(b: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut p = 0;
    let n = varint(b, &mut p)?;
    if n > limit as u128 {
        return Err(format!("snappy block of {n} bytes"));
    }
    let n = n as usize;
    let mut out = Vec::new();
    while p < b.len() {
        let tag = b[p] as usize;
        p += 1;
        let kind = tag & 3;
        let mut length = (tag >> 2) + 1;
        if kind == 0 {
            if length >= 61 {
                let k = length - 60;
                if k > b.len() - p {
                    return Err("snappy literal past the block".into());
                }
                let mut bytes = [0; 4];
                bytes[..k].copy_from_slice(&b[p..p + k]);
                p += k;
                length = (u32::from_le_bytes(bytes) as usize)
                    .checked_add(1)
                    .ok_or("snappy length overflow")?;
            }
            if length > b.len() - p {
                return Err("snappy literal past the block".into());
            }
            if length > n - out.len() {
                return Err("snappy length exceeds declared size".into());
            }
            out.extend_from_slice(&b[p..p + length]);
            p += length;
        } else {
            let width = 1 << (kind - 1);
            if width > b.len() - p {
                return Err("snappy copy before the start".into());
            }
            let distance = match kind {
                1 => {
                    length = 4 + ((tag >> 2) & 7);
                    ((tag >> 5) << 8) | b[p] as usize
                }
                2 => word(b, p),
                _ => dword(b, p),
            };
            p += width;
            if distance == 0 || distance > out.len() {
                return Err("snappy copy before the start".into());
            }
            if length > n - out.len() {
                return Err("snappy length exceeds declared size".into());
            }
            extend_match(&mut out, distance, length);
        }
    }
    if out.len() != n {
        return Err(format!("snappy length {} != {n}", out.len()));
    }
    Ok(out)
}

#[pyfunction]
fn decode_block_stream<'py>(
    py: Python<'py>,
    data: &[u8],
    limit: usize,
    apple: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let output = py
        .detach(|| {
            if apple {
                apple_stream(data, limit)
            } else {
                snappy(data, limit)
            }
        })
        .map_err(PyValueError::new_err)?;
    Ok(PyBytes::new(py, &output))
}

#[pyfunction]
fn level_varint(b: &[u8], mut p: usize) -> PyResult<Vec<u64>> {
    let n = varint(b, &mut p).map_err(PyValueError::new_err)?;
    let n = u64::try_from(n).map_err(|_| PyValueError::new_err("varint exceeds u64"))?;
    Ok(vec![n, p as u64])
}

#[pyfunction]
fn reg_index(b: &[u8]) -> PyResult<(bool, Vec<usize>, bool)> {
    let stride = match b.get(..2) {
        Some(b"lh" | b"lf") => 8,
        Some(b"li" | b"ri") => 4,
        _ => return Err(PyValueError::new_err("invalid registry index")),
    };
    if b.len() < 4 {
        return Err(PyValueError::new_err("truncated registry field"));
    }
    let n = word(b, 2);
    let offsets: Vec<_> = (4..b.len().saturating_sub(3))
        .step_by(stride)
        .take(n)
        .map(|p| dword(b, p))
        .collect();
    let short = offsets.len() != n;
    Ok((&b[..2] == b"ri", offsets, short))
}

type LogRow = (usize, u64, u64, usize, usize, bool);
#[pyfunction]
fn ntfs_page(b: &[u8], mut pos: usize) -> PyResult<Vec<LogRow>> {
    if b.len() < 26 {
        return Err(PyValueError::new_err("short RCRD page"));
    }
    let next = word(b, 24);
    let end = if next == 0 {
        b.len()
    } else {
        b.len().min(next.max(pos).saturating_add(48))
    };
    let mut rows = Vec::new();
    while end.saturating_sub(pos) >= 48 {
        let lsn = quad(b, pos);
        if lsn == 0 {
            break;
        }
        let len = dword(b, pos + 24);
        let size = (len + 55) & !7;
        let incomplete = word(b, pos + 40) & 1 != 0 || size > b.len() - pos;
        if incomplete || dword(b, pos + 32) == 1 {
            rows.push((
                pos,
                lsn,
                quad(b, pos + 8),
                dword(b, pos + 36),
                len,
                incomplete,
            ));
        }
        if incomplete {
            break;
        }
        pos += size;
    }
    Ok(rows)
}

#[pyfunction]
fn slack_records(data: &[u8], mut pos: usize) -> Vec<(usize, usize, u64, u64)> {
    let mut rows = Vec::new();
    while data.len().saturating_sub(pos) > 28 {
        if &data[pos..pos + 4] != b"**\0\0" {
            pos += 1;
            continue;
        }
        let n = dword(data, pos + 4);
        if n >= 28 && n <= data.len() - pos && dword(data, pos + n - 4) == n {
            rows.push((pos, n, quad(data, pos + 8), quad(data, pos + 16)));
        }
        // A malformed payload must not mask a later candidate inside its declared span.
        pos += 4;
    }
    rows
}

#[pyfunction]
fn journal_offsets(data: &[u8], compact: bool) -> Vec<u64> {
    data.chunks_exact(if compact { 4 } else { 16 })
        .map(|s| {
            if compact {
                dword(s, 0) as u64
            } else {
                quad(s, 0)
            }
        })
        .collect()
}

#[pyfunction]
fn deep_route(prefix: &[u8], size: u64) -> &'static str {
    if prefix == b"SQLite format 3\0" {
        "sqlite"
    } else if size >= 4096 && prefix.starts_with(b"ElfFile\0") {
        "evtx"
    } else if prefix.starts_with(b"LPKSHHRH") {
        "journal"
    } else if prefix.get(4..8) == Some(b"\xef\xcd\xab\x89") {
        "ese"
    } else if size >= 8192 && prefix.starts_with(b"regf") {
        "regf"
    } else {
        ""
    }
}

#[pyfunction]
fn carve_end(py: Python<'_>, data: &[u8], png: bool) -> Option<usize> {
    py.detach(|| {
        if !png {
            let i = data.windows(4).position(|w| w == b"PK\x05\x06")?;
            if data.len() - i < 22 {
                return None;
            }
            let end = i + 22 + word(data, i + 20);
            return (end <= data.len()).then_some(end);
        }
        let mut pos = 8;
        while data.len().saturating_sub(pos) >= 12 {
            let n = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            let name = &data[pos + 4..pos + 8];
            if !name.iter().all(u8::is_ascii_alphabetic) || n > data.len() - pos - 12 {
                return None;
            }
            pos += 12 + n;
            if name == b"IEND" {
                return Some(pos);
            }
        }
        None
    })
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(decode_block_stream, m)?)?;
    m.add_function(wrap_pyfunction!(level_varint, m)?)?;
    m.add_function(wrap_pyfunction!(reg_index, m)?)?;
    m.add_function(wrap_pyfunction!(ntfs_page, m)?)?;
    m.add_function(wrap_pyfunction!(slack_records, m)?)?;
    m.add_function(wrap_pyfunction!(journal_offsets, m)?)?;
    m.add_function(wrap_pyfunction!(carve_end, m)?)?;
    m.add_function(wrap_pyfunction!(deep_route, m)?)?;
    Ok(())
}
