//! Decoders for untrusted record buffers. A failed probe returns to the
//! reference parser before any state is published.
use pyo3::{prelude::*, types::PyBytes};

fn word(buf: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(*buf.get(at..)?.first_chunk()?) as usize)
}

fn dword(buf: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(*buf.get(at..)?.first_chunk()?) as usize)
}

fn quad(buf: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*buf.get(at..)?.first_chunk()?))
}

fn wide(buf: &[u8], at: usize, units: usize) -> Option<String> {
    let raw = buf.get(at..)?.get(..units.checked_mul(2)?)?;
    let input = raw.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]]));
    Some(char::decode_utf16(input).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)).collect())
}

type Mapping<'py> = (u64, u64, u64, Bound<'py, PyBytes>);
type Attribute<'py> = (usize, String, Bound<'py, PyAny>, Option<Mapping<'py>>);

#[pyfunction]
fn stream_attributes<'py>(
    py: Python<'py>,
    data: &[u8],
    target: Option<&str>,
) -> Option<Vec<Attribute<'py>>> {
    let mut rest = data;
    let mut result = Vec::new();
    loop {
        let kind = dword(rest, 0)?;
        if kind == 0xffff_ffff {
            return Some(result);
        }
        let length = dword(rest, 4)?;
        let attr = rest.get(..length)?;
        if length < 24 {
            return None;
        }
        let n = usize::from(attr[9]);
        let offset = word(attr, 10)?;
        let name_end = if n == 0 { 0 } else { offset + 2 * n };
        let name = if n == 0 {
            String::new()
        } else {
            if offset < 16 {
                return None;
            }
            wide(attr, offset, n)?
        };
        let mut mapping = None;
        let value = match attr[8] {
            0 => {
                let start = word(attr, 20)?;
                let size = dword(attr, 16)?;
                let raw = attr.get(start..)?.get(..size)?;
                PyBytes::new(py, raw).into_any()
            }
            1 if kind == 0x80 && length >= 64 => {
                if target == Some(name.as_str()) {
                    let pairs = word(attr, 32)?;
                    if word(attr, 12)? & 0x4001 != 0
                        || (n != 0 && offset < 64)
                        || pairs < name_end.max(64)
                        || pairs >= length
                    {
                        return None;
                    }
                    mapping = Some((
                        quad(attr, 16)?,
                        quad(attr, 24)?,
                        quad(attr, 40)?,
                        PyBytes::new(py, &attr[pairs..]),
                    ));
                }
                quad(attr, 48)?.into_pyobject(py).ok()?.into_any()
            }
            _ => return None,
        };
        result.push((kind, name, value, mapping));
        rest = &rest[length..];
    }
}

#[pyfunction]
fn bad_clusters(data: &[u8], clusters: u64, coverage: u64) -> Option<u64> {
    let mut rest = data;
    let mut vcn = 0u64;
    let mut lcn = 0i128;
    let mut marked = 0u64;
    while let Some((&header, tail)) = rest.split_first() {
        if header == 0 {
            return (vcn == coverage).then_some(marked);
        }
        let n = usize::from(header & 15);
        let d = usize::from(header >> 4);
        if !(1..=8).contains(&n) || d > 8 || tail.len() < n + d {
            return None;
        }
        let mut raw = [0; 8];
        raw[..n].copy_from_slice(&tail[..n]);
        let count = u64::from_le_bytes(raw);
        if count == 0 || count > coverage - vcn {
            return None;
        }
        if d > 0 {
            let sign = if tail[n + d - 1] & 128 == 0 { 0 } else { 255 };
            let mut delta = [sign; 8];
            delta[..d].copy_from_slice(&tail[n..n + d]);
            lcn += i128::from(i64::from_le_bytes(delta));
            if lcn != i128::from(vcn) || vcn + count > clusters {
                return None;
            }
            marked += count;
        }
        vcn += count;
        rest = &tail[n + d..];
    }
    None
}

// Keep one extent per block so the broker can report the precise failed read.
// Use u128 for physical positions: even a corrupt BAT must never wrap to zero.
#[pyfunction]
fn vhdx_ranges(
    bat: &[u8],
    block: u64,
    ratio: u64,
    mut pos: u64,
    end: u64,
) -> Option<Vec<(Option<u128>, u64)>> {
    if !(1 << 20..=256 << 20).contains(&block) || ratio == 0 {
        return None;
    }
    let mut ranges = Vec::new();
    while pos < end {
        let index = pos / block;
        let rel = pos % block;
        let size = (block - rel).min(end - pos);
        let at = usize::try_from(index + index / ratio).ok()?.checked_mul(8)?;
        let entry = quad(bat, at)?;
        let start = (entry & 7 == 6).then(|| u128::from(entry >> 20) * (1 << 20) + u128::from(rel));
        ranges.push((start, size));
        pos += size;
    }
    Some(ranges)
}

// Each operation identifies its parent by index. Names remain chunk-relative
// references so repeated strings only get decoded once by the chunk cache.
type Slot = (usize, u8, bool);
type Op = (usize, u8, usize, Option<String>, Option<Slot>);

fn name_ref(chunk: &[u8], pos: &mut usize) -> Option<usize> {
    let at = dword(chunk, *pos)?;
    *pos += 4;
    let name = chunk.get(at..)?;
    let len = word(name, 6)?;
    name.get(8..8 + 2 * len)?;
    if at == *pos {
        // Match the reference cursor even for a surrogate pair in a name.
        *pos += 10 + 2 * wide(name, 8, len)?.chars().count();
    }
    Some(at)
}

fn literal(chunk: &[u8], pos: &mut usize) -> Option<String> {
    if *chunk.get(*pos + 1)? != 1 {
        return None;
    }
    let len = word(chunk, *pos + 2)?;
    let s = wide(chunk, *pos + 4, len)?;
    *pos += 4 + len * 2;
    Some(s)
}

fn slot(chunk: &[u8], pos: &mut usize) -> Option<Slot> {
    let index = word(chunk, *pos + 1)?;
    let vt = *chunk.get(*pos + 3)?;
    let optional = chunk[*pos] & 15 == 14;
    *pos += 4;
    Some((index, vt, optional))
}

#[pyfunction]
fn template_ops(
    py: Python<'_>,
    chunk: &[u8],
    start: usize,
    end: usize,
    budget: usize,
    depth: usize,
) -> Option<(Vec<Op>, usize)> {
    if end > chunk.len() || chunk.len() > 65536 || start > end {
        return None;
    }
    py.detach(|| {
        let mut pos = start;
        let mut stack = Vec::new();
        let mut nodes = 0;
        let mut tokens = 0;
        let mut ops = Vec::new();
        while pos < end {
            let tok = chunk[pos];
            let t = tok & 15;
            if t == 0 {
                break;
            }
            tokens += 1;
            if tokens > budget {
                return None;
            }
            let parent = stack.last().copied().unwrap_or(0);
            match t {
                15 => pos += 4,
                1 => {
                    if stack.len() > depth || (stack.is_empty() && nodes != 0) {
                        return None;
                    }
                    pos += 7;
                    let name = name_ref(chunk, &mut pos)?;
                    if tok & 0x40 != 0 {
                        pos += 4;
                    }
                    ops.push((parent, 1, name, None, None));
                    nodes += 1;
                    stack.push(nodes);
                }
                2 => pos += 1,
                3 | 4 => {
                    stack.pop()?;
                    pos += 1;
                }
                6 if parent != 0 => {
                    pos += 1;
                    let name = name_ref(chunk, &mut pos)?;
                    match *chunk.get(pos)? {
                        13 | 14 => ops.push((parent, 6, name, None, Some(slot(chunk, &mut pos)?))),
                        v if v & 15 == 5 => ops.push((parent, 6, name, Some(literal(chunk, &mut pos)?), None)),
                        _ => return None,
                    }
                }
                5 if parent != 0 => ops.push((parent, 5, 0, Some(literal(chunk, &mut pos)?), None)),
                13 | 14 if parent != 0 => ops.push((parent, t, 0, None, Some(slot(chunk, &mut pos)?))),
                // Nested templates, character references and damaged fragments
                // use the recursive parser with its original diagnostics.
                _ => return None,
            }
            if pos > end {
                return None;
            }
        }
        (nodes > 0 && stack.is_empty()).then_some((ops, tokens))
    })
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(template_ops, m)?)?;
    m.add_function(wrap_pyfunction!(stream_attributes, m)?)?;
    m.add_function(wrap_pyfunction!(bad_clusters, m)?)?;
    m.add_function(wrap_pyfunction!(vhdx_ranges, m)?)?;
    Ok(())
}
