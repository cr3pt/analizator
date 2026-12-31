//! Optional hot paths. No filesystem access, global state or parser policy.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyByteArray, PyBytes, PyInt, PyList, PySlice, PyTuple},
};
use std::collections::HashMap;

type Substitutions<'py> = (Bound<'py, PyList>, Vec<(usize, usize, usize, u8)>, usize);
type UsnFields = (usize, usize, i64, i64, u32, String, u128, u128, u32, u32);

#[pyfunction]
fn merge_evidence(parts: &Bound<'_, PyAny>) -> PyResult<(Vec<Py<PyInt>>, bool)> {
    // Match dict.popitem(): only the first 127 distinct IDs are permanent.
    // Store their one-based positions, never the replaceable tail. At least
    // half the slots are empty and the odd stride visits every slot.
    let mut slots = [0u8; 256];
    let mut ids = [0i64; 128];
    let mut output = Vec::new();
    let py = parts.py();
    let mut truncated = false;
    let mut insert = |id: i64, source: Option<&Bound<'_, PyAny>>| {
        let hash = (id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut slot = (hash >> 56) as usize;
        let stride = ((hash >> 48) as usize & 255) | 1;
        while slots[slot] != 0 {
            if ids[slots[slot] as usize - 1] == id {
                return;
            }
            slot = (slot + stride) & 255;
        }
        let index = output.len().min(127);
        if output.len() == 128 && ids[index] == id {
            return;
        }
        // Overlapping reports can share the original immutable Python int.
        // Convert subclasses and non-tuple inputs just as the old API did.
        let number = match source.and_then(|v| v.cast_exact::<PyInt>().ok()) {
            Some(original) => original.clone().unbind(),
            None => id.into_pyobject(py).unwrap().unbind(),
        };
        ids[index] = id;
        if output.len() == 128 {
            output[index] = number;
            truncated = true;
        } else {
            output.push(number);
            if index < 127 {
                slots[slot] = output.len() as u8;
            }
        }
    };
    // Evidence.merge supplies immutable tuples. Borrow each ID rather than
    // materialising a matrix for every overlapping window. Keep accepting
    // other sequences through the original PyO3 conversion.
    if let Ok(rows) = parts.cast_exact::<PyTuple>() {
        for row in rows.iter_borrowed() {
            if let Ok(values) = row.cast_exact::<PyTuple>() {
                for value in values.iter_borrowed() {
                    insert(value.extract::<i64>()?, Some(&value));
                }
            } else {
                for value in row.extract::<Vec<i64>>()? {
                    insert(value, None);
                }
            }
        }
    } else {
        for value in parts.extract::<Vec<Vec<i64>>>()?.into_iter().flatten() {
            insert(value, None);
        }
    }
    Ok((output, truncated))
}

#[pyclass]
pub struct RuleIndex {
    rules: Vec<(Option<String>, Option<String>, Option<String>)>,
}

#[pymethods]
impl RuleIndex {
    #[new]
    fn new(rules: Vec<(Option<String>, Option<String>, Option<String>)>) -> Self {
        Self { rules }
    }

    fn candidates(
        &self,
        product: &str,
        categories: Vec<String>,
        services: Vec<String>,
    ) -> Vec<usize> {
        self.rules
            .iter()
            .enumerate()
            .filter_map(|(i, (p, c, s))| {
                if p.as_deref().is_some_and(|v| v != product)
                    || c.as_deref()
                        .is_some_and(|v| !categories.iter().any(|x| x == v))
                    || s.as_deref()
                        .is_some_and(|v| !services.iter().any(|x| x == v))
                {
                    None
                } else {
                    Some(i)
                }
            })
            .collect()
    }
}

// Find a lower bound for regex search. Ambiguous or invalid prefixes
// disable pruning so a new signature cannot shadow an existing one.
#[pyfunction]
fn carve_start(py: Python<'_>, data: &[u8], prefixes: &[u8]) -> usize {
    carve_start_at(py, data, prefixes, 0)
}

#[pyfunction]
fn carve_start_at(py: Python<'_>, data: &[u8], prefixes: &[u8], offset: usize) -> usize {
    let offset = offset.min(data.len());
    let mut suffix = [None; 256];
    if prefixes.is_empty() || prefixes.len() % 3 != 0 {
        return offset;
    }
    for p in prefixes.chunks_exact(3) {
        if suffix[p[0] as usize].replace([p[1], p[2]]).is_some() {
            return offset;
        }
    }
    py.detach(|| {
        data[offset..]
            .windows(3)
            .position(|w| suffix[w[0] as usize] == Some([w[1], w[2]]))
            .map_or(data.len(), |i| offset + i)
    })
}

fn word(b: &[u8], p: usize) -> usize {
    u16::from_le_bytes([b[p], b[p + 1]]) as usize
}

// Common BinXML substitutions in one crossing. Preserve Python wrapper types,
// nested XML, malformed fields and special arrays through the existing value decoder.
#[pyfunction]
fn substitutions<'py>(
    py: Python<'py>,
    chunk: &[u8],
    offset: usize,
    count: usize,
) -> PyResult<Option<Substitutions<'py>>> {
    decode_substitutions(py, chunk, offset, count, None)
}

type Wrappers<'py> = (Bound<'py, PyAny>, Bound<'py, PyAny>, Bound<'py, PyAny>);

#[pyfunction]
fn typed_substitutions<'py>(
    py: Python<'py>,
    chunk: &[u8],
    offset: usize,
    count: usize,
    wrappers: Wrappers<'py>,
) -> PyResult<Option<Substitutions<'py>>> {
    decode_substitutions(py, chunk, offset, count, Some(wrappers))
}

fn decode_substitutions<'py>(
    py: Python<'py>,
    chunk: &[u8],
    offset: usize,
    count: usize,
    wrappers: Option<Wrappers<'py>>,
) -> PyResult<Option<Substitutions<'py>>> {
    if count > chunk.len().saturating_sub(offset) / 4 || offset > chunk.len() {
        return Ok(None);
    }
    let mut pos = offset + count * 4;
    let values = PyList::empty(py);
    let mut pending = Vec::new();
    for (i, d) in chunk[offset..pos].chunks_exact(4).enumerate() {
        let n = word(d, 0);
        if n > chunk.len() - pos {
            return Ok(None);
        }
        let b = &chunk[pos..pos + n];
        macro_rules! number {
            ($ty:ty) => {{
                let Some(v) = b.first_chunk() else {
                    return Ok(None);
                };
                values.append(<$ty>::from_le_bytes(*v))?
            }};
        }
        macro_rules! array {
            ($ty:ty) => {{
                let items = b
                    .chunks_exact(std::mem::size_of::<$ty>())
                    .map(|part| <$ty>::from_le_bytes(part.try_into().expect("exact width")));
                values.append(PyList::new(py, items)?)?
            }};
        }
        // Preserve the Python types used by Tau. A short field still goes
        // through the parser's existing recovery path, including raw hex.
        if let Some((hex, guid, time)) = &wrappers {
            let wrapped = match d[2] {
                0x14 => b
                    .first_chunk::<4>()
                    .map(|v| hex.call1((format!("0x{:08x}", u32::from_le_bytes(*v)),))),
                0x15 => b
                    .first_chunk::<8>()
                    .map(|v| hex.call1((format!("0x{:016x}", u64::from_le_bytes(*v)),))),
                0x0f if n >= 16 => Some(guid.call1((super::guid(b)?,))),
                0x11 if n >= 8 => Some(match filetime(b) {
                    Some(ns) => time.call1((ns,)),
                    None => Ok(py.None().into_bound(py)),
                }),
                _ => None,
            };
            if let Some(value) = wrapped {
                values.append(value?)?;
                pos += n;
                continue;
            }
        }
        match d[2] {
            0 => values.append(py.None())?,
            1 => values.append(super::utf16(b))?,
            2 => values.append(
                b.iter()
                    .map(|&v| char::from(v))
                    .collect::<String>()
                    .trim_end_matches('\0'),
            )?,
            3 => number!(i8),
            4 => number!(u8),
            5 => number!(i16),
            6 => number!(u16),
            7 => number!(i32),
            8 => number!(u32),
            9 => number!(i64),
            10 => number!(u64),
            11 => number!(f32),
            12 => number!(f64),
            0x83 => array!(i8),
            0x84 => array!(u8),
            0x85 => array!(i16),
            0x86 => array!(u16),
            0x87 => array!(i32),
            0x88 => array!(u32),
            0x89 => array!(i64),
            0x8a => array!(u64),
            0x8b => array!(f32),
            0x8c => array!(f64),
            0x12 if n >= 16 => values.append(format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                word(b, 0),
                word(b, 2),
                word(b, 6),
                word(b, 8),
                word(b, 10),
                word(b, 12),
                word(b, 14)
            ))?,
            13 if n > 0 => values.append(b.iter().take(4).any(|x| *x != 0))?,
            19 => values.append(super::sid(b))?,
            vt => {
                pending.push((i, pos, n, vt));
                values.append(py.None())?;
            }
        }
        pos += n;
    }
    Ok(Some((values, pending, pos)))
}

type Macb = (Option<i128>, Option<i128>, Option<i128>, Option<i128>);
type FileName = (u64, String, u8, Macb, u64, u32);

fn filetime(data: &[u8]) -> Option<i128> {
    let ticks = u64::from_le_bytes(*data.first_chunk()?);
    (ticks != 0).then(|| i128::from(ticks) * 100 - 11_644_473_600_000_000_000)
}

// $STANDARD_INFORMATION starts with the four clocks. $FILE_NAME places
// them after the parent reference. Preserve 100 ns precision, including pre-1970.
#[pyfunction]
fn ntfs_times(data: &[u8]) -> Option<Macb> {
    let clocks = data.get(..32)?;
    Some((
        filetime(clocks),
        filetime(&clocks[8..]),
        filetime(&clocks[16..]),
        filetime(&clocks[24..]),
    ))
}

#[pyfunction]
fn ntfs_filename(data: &[u8]) -> Option<FileName> {
    let units = usize::from(*data.get(64)?);
    let name = data.get(66..66 + units * 2)?;
    let text = char::decode_utf16(
        name.chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]])),
    )
    .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
    .collect();
    Some((
        u64::from_le_bytes(*data.first_chunk()?),
        text,
        data[65],
        ntfs_times(&data[8..])?,
        u64::from_le_bytes(*data[48..].first_chunk()?),
        u32::from_le_bytes(*data[56..].first_chunk()?),
    ))
}

// Return bytes for resident values and a size for nonresident DATA. A failed probe never
// mutates the record. The reference parser owns all diagnostics and mappings.
#[pyfunction]
fn file_attributes<'py>(
    py: Python<'py>,
    buf: &Bound<'py, PyByteArray>,
    start: usize,
    end: usize,
) -> Option<Vec<(u32, Bound<'py, PyAny>)>> {
    let data = buf.to_vec();
    let mut rest = data.get(start..end)?;
    let mut attrs = Vec::new();
    loop {
        let kind = u32::from_le_bytes(*rest.first_chunk()?);
        if kind == u32::MAX {
            return Some(attrs);
        }
        let length = u32::from_le_bytes(*rest[4..].first_chunk()?) as usize;
        let attr = rest.get(..length)?;
        if length < 24 || attr[9] != 0 {
            return None;
        }
        if attr[8] != 0 {
            if attr[8] != 1 || kind != 0x80 || length < 64 {
                return None;
            }
            let size = u64::from_le_bytes(*attr[48..].first_chunk()?);
            attrs.push((kind, size.into_pyobject(py).ok()?.into_any()));
            rest = &rest[length..];
            continue;
        }
        let size = u32::from_le_bytes(*attr[16..].first_chunk()?) as usize;
        let offset = word(attr, 20);
        if offset < 24 {
            return None;
        }
        let value = attr.get(offset..)?.get(..size)?;
        attrs.push((kind, PyBytes::new(py, value).into_any()));
        rest = &rest[length..];
    }
}

#[pyfunction]
fn fixup<'py>(py: Python<'py>, data: &[u8]) -> PyResult<Bound<'py, PyByteArray>> {
    if data.len() < 8 {
        return Err(PyValueError::new_err("short header"));
    }
    let offset = word(data, 4);
    let count = word(data, 6);
    if count == 0 || offset + count * 2 > data.len() || (count - 1) * 512 > data.len() {
        return Err(PyValueError::new_err("bad update sequence array"));
    }
    PyByteArray::new_with(py, data.len(), |out| {
        out.copy_from_slice(data);
        for i in 1..count {
            let end = i * 512;
            if data[end - 2..end] != data[offset..offset + 2] {
                return Err(PyValueError::new_err(format!(
                    "fixup mismatch in sector {} (torn write)",
                    i - 1
                )));
            }
            let p = offset + i * 2;
            out[end - 2..end].copy_from_slice(&data[p..p + 2]);
        }
        Ok(())
    })
}

#[pyfunction]
fn usn(data: &[u8], offset: usize) -> Option<UsnFields> {
    let b = data.get(offset..)?;
    let len = u32::from_le_bytes(*b.first_chunk()?) as usize;
    if !(8..=65536).contains(&len) || len % 8 != 0 {
        return None;
    }
    let b = b.get(..len)?;
    let version = word(b, 4);
    let p = match version {
        2 if len >= 60 => 24,
        3 if len >= 76 => 40,
        _ => return None,
    };
    let n = word(b, p + 32);
    let start = word(b, p + 34);
    let name = b.get(start..start + n)?;
    macro_rules! field {
        ($ty:ty,$pos:expr) => {
            <$ty>::from_le_bytes(*b.get($pos..)?.first_chunk()?)
        };
    }
    let (file, parent) = if version == 2 {
        (field!(u64, 8) as u128, field!(u64, 16) as u128)
    } else {
        (field!(u128, 8), field!(u128, 24))
    };
    // An odd length or an embedded trailing NUL needs Python's exact decoder semantics.
    if n % 2 != 0 || name.ends_with(&[0, 0]) {
        return None;
    }
    Some((
        len,
        version,
        field!(i64, p),
        field!(i64, p + 8),
        field!(u32, p + 16),
        super::utf16(name),
        file,
        parent,
        field!(u32, p + 28),
        field!(u32, p + 20),
    ))
}

#[pyclass(frozen)]
struct Signatures {
    rules: Vec<Vec<(usize, Vec<u8>)>>,
    buckets: Vec<Vec<usize>>,
}

#[pymethods]
impl Signatures {
    #[new]
    fn new(rules: Vec<Vec<(usize, Vec<u8>)>>) -> PyResult<Self> {
        let mut buckets = vec![vec![]; 256];
        for (i, rule) in rules.iter().enumerate() {
            let Some((offset, magic)) = rule.first() else {
                return Err(PyValueError::new_err("empty rule"));
            };
            if *offset == 0 && !magic.is_empty() {
                buckets[magic[0] as usize].push(i);
            } else {
                for bucket in &mut buckets {
                    bucket.push(i);
                }
            }
        }
        Ok(Self { rules, buckets })
    }
    fn matches(&self, header: &[u8]) -> Vec<usize> {
        let Some(&first) = header.first() else {
            return vec![];
        };
        self.buckets[first as usize]
            .iter()
            .copied()
            .filter(|&i| {
                self.rules[i].iter().all(|(offset, prefix)| {
                    header.get(*offset..).is_some_and(|s| s.starts_with(prefix))
                })
            })
            .collect()
    }
}

// Read only the probed 32-byte ranges for mmap; never duplicate the mapped index.
#[pyfunction]
fn contains_key(data: &Bound<'_, PyAny>, key: &[u8]) -> PyResult<bool> {
    if key.len() != 32 {
        return Ok(false);
    }
    let bytes = data.cast::<PyBytes>().ok().map(|b| b.as_bytes());
    let mut lo = 0;
    let mut hi = match bytes {
        Some(b) => b.len(),
        None => data.len()?,
    } / 32;
    while lo < hi {
        // Finish a mapped search with one bounded slice instead of crossing
        // the Python boundary for each of the last six comparisons.
        if bytes.is_none() && hi - lo <= 64 {
            let window = data.get_item(PySlice::new(
                data.py(),
                (lo * 32) as isize,
                (hi * 32) as isize,
                1,
            ))?;
            let tail = window.cast::<PyBytes>()?.as_bytes();
            if tail.len() != (hi - lo) * 32 {
                return Err(PyValueError::new_err("short scan priority index"));
            }
            return contains_key(&window, key);
        }
        let mid = (lo + hi) / 2;
        let p = mid * 32;
        let part;
        let item = if let Some(b) = bytes {
            &b[p..p + 32]
        } else {
            part = data.get_item(PySlice::new(data.py(), p as isize, (p + 32) as isize, 1))?;
            part.cast::<PyBytes>()?.as_bytes()
        };
        match item.cmp(key) {
            std::cmp::Ordering::Equal => return Ok(true),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Ok(false)
}

#[pyfunction]
fn join_blocks<'py>(
    py: Python<'py>,
    blocks: Vec<(Bound<'py, PyBytes>, usize, usize)>,
) -> PyResult<Bound<'py, PyBytes>> {
    let mut length = 0usize;
    for (block, lo, hi) in &blocks {
        if hi < lo || *hi > block.as_bytes().len() {
            return Err(PyValueError::new_err("invalid image range"));
        }
        length = length
            .checked_add(hi - lo)
            .ok_or_else(|| PyValueError::new_err("oversize image range"))?;
    }
    PyBytes::new_with_writer(py, length, |writer| {
        for (block, lo, hi) in blocks {
            writer.write_bytes(&block.as_bytes()[lo..hi])?;
        }
        Ok(())
    })
}

#[pyfunction]
fn file_links(py: Python<'_>, mut rows: Vec<(i64, u64, u64, u8)>) -> Vec<(u64, u64)> {
    py.detach(move || {
        rows.sort_unstable();
        let mut writes = HashMap::new();
        let mut edges = Vec::new();
        for (stamp, id, key, code) in rows {
            match code {
                11 => {
                    writes.insert(key, (stamp, id));
                }
                23 | 26 => {
                    writes.remove(&key);
                }
                1 => {
                    if let Some(&(time, source)) = writes.get(&key) {
                        if time < stamp {
                            edges.push((source, id));
                        }
                    }
                }
                _ => {}
            }
        }
        edges
    })
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(merge_evidence, m)?)?;
    m.add("merge_evidence_v2", m.getattr("merge_evidence")?)?;
    m.add_class::<RuleIndex>()?;
    m.add_function(wrap_pyfunction!(carve_start, m)?)?;
    m.add_function(wrap_pyfunction!(carve_start_at, m)?)?;
    m.add_class::<Signatures>()?;
    m.add_function(wrap_pyfunction!(substitutions, m)?)?;
    m.add_function(wrap_pyfunction!(typed_substitutions, m)?)?;
    m.add_function(wrap_pyfunction!(ntfs_times, m)?)?;
    m.add_function(wrap_pyfunction!(ntfs_filename, m)?)?;
    m.add_function(wrap_pyfunction!(file_attributes, m)?)?;
    m.add_function(wrap_pyfunction!(fixup, m)?)?;
    m.add_function(wrap_pyfunction!(usn, m)?)?;
    m.add_function(wrap_pyfunction!(contains_key, m)?)?;
    m.add_function(wrap_pyfunction!(join_blocks, m)?)?;
    m.add_function(wrap_pyfunction!(file_links, m)?)?;
    Ok(())
}
