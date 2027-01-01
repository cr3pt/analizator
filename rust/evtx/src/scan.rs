//! Scan policy and streaming state. File handles belong to the isolated adapter.
use pyo3::{exceptions::PyOSError, prelude::*, types::PyIterator};
use std::collections::HashSet;

#[pyfunction]
fn lane_plan(
    cpus: u64,
    available: u64,
    limit: u64,
    minimum: u64,
    reserve: u64,
    host: u64,
    required: u64,
) -> Option<(u64, u64)> {
    let budget = (available / 5 * 4 + available % 5 * 4 / 5).saturating_sub(host);
    let cost = minimum.checked_add(reserve)?;
    let count = cpus.saturating_sub(1).max(1).min(budget.checked_div(cost)?);
    if limit < minimum || count < required.max(2) {
        return None;
    }
    Some((count, limit.min(budget / count - reserve)))
}

#[pyfunction]
fn image_plan(
    size: u64,
    available: u64,
    cpus: u64,
    engine: u64,
    block: u64,
    structural: u64,
) -> (u64, u64, bool) {
    const GIB: u64 = 1 << 30;
    if size == 0 || block == 0 {
        return (0, 0, false);
    }
    let budget = available / 5 * 4 + available % 5 * 4 / 5;
    let mixed = engine.saturating_add(structural);
    let engine = if engine > 0 && mixed.saturating_add(block.saturating_mul(8)) <= budget {
        mixed
    } else {
        engine
    };
    let usable = budget.saturating_sub((2 * GIB).max(budget / 3).max(engine));
    let headroom = (4 * GIB).max(engine.saturating_add(GIB / 2));
    let blocks = size.div_ceil(block);
    if available <= size.saturating_mul(3) && size.saturating_add(headroom) <= budget {
        return (size, blocks.min(2), true);
    }
    if size > usable && usable < block.saturating_mul(8) {
        return (0, 0, false);
    }
    let capacity = if size <= usable {
        size
    } else {
        usable / block * block
    };
    (
        capacity,
        blocks.min(cpus.saturating_sub(1).clamp(2, 4)),
        false,
    )
}

// One live directory and one ADS iterator. Do not retain open handles for siblings.
#[pyclass]
struct TskWalk {
    fs: Py<PyAny>,
    stack: Vec<(String, usize)>,
    pending: Vec<(String, usize)>,
    seen: HashSet<u64>,
    current: Option<Py<PyIterator>>,
    streams: Option<Py<PyIterator>>,
    path: String,
    depth: usize,
    recursive: bool,
    max_depth: usize,
}

#[pymethods]
impl TskWalk {
    #[new]
    fn new(fs: Py<PyAny>, root: String, recursive: bool, max_depth: usize) -> Self {
        Self {
            fs,
            stack: vec![(root, 0)],
            pending: vec![],
            seen: HashSet::new(),
            current: None,
            streams: None,
            path: String::new(),
            depth: 0,
            recursive,
            max_depth,
        }
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        let fs = self.fs.bind(py);
        loop {
            if let Some(streams) = &self.streams {
                if let Some(item) = streams.bind(py).clone().next() {
                    return item.map(Some);
                }
                self.streams = None;
            }
            if self.current.is_none() {
                let Some((path, depth)) = self.stack.pop() else {
                    return Ok(None);
                };
                let kwargs = pyo3::types::PyDict::new(py);
                kwargs.set_item("path", &path)?;
                match fs
                    .getattr("_fs")?
                    .call_method("open_dir", (), Some(&kwargs))
                {
                    Ok(dir) => self.current = Some(dir.try_iter()?.unbind()),
                    Err(e) if e.is_instance_of::<PyOSError>(py) => {
                        let msg = e.value(py).str()?;
                        fs.getattr("errors")?.call_method1(
                            "append",
                            (format!("cannot open directory {path}: {msg}"),),
                        )?;
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                self.path = path;
                self.depth = depth;
            }
            let Some(item) = self.current.as_ref().unwrap().bind(py).clone().next() else {
                self.current = None;
                self.stack.extend(self.pending.drain(..).rev());
                continue;
            };
            let file = item?;
            let info = file.getattr("info")?;
            let name = info.getattr("name")?;
            if name.is_none() {
                continue;
            }
            let text: String = name
                .getattr("name")?
                .call_method1("decode", ("utf-8", "backslashreplace"))?
                .extract()?;
            if text == "." || text == ".." {
                continue;
            }
            let allocated = name
                .getattr("flags")?
                .ne(fs.getattr("_tsk")?.getattr("TSK_FS_NAME_FLAG_UNALLOC")?)?;
            let path = format!("{}/{text}", self.path.trim_end_matches('/'));
            let entry = fs.call_method1("_entry", (&path, info.getattr("meta")?, allocated))?;
            if allocated {
                let kind = entry.getattr("kind")?;
                if kind.eq("file")? && fs.getattr("fs_type")?.eq("ntfs")? {
                    self.streams = Some(
                        fs.call_method1("_streams", (file, &entry))?
                            .try_iter()?
                            .unbind(),
                    );
                } else if self.recursive
                    && kind.eq("dir")?
                    && self.seen.insert(entry.getattr("inode")?.extract()?)
                {
                    if self.depth < self.max_depth {
                        self.pending.push((path, self.depth + 1));
                    } else {
                        fs.getattr("errors")?
                            .call_method1("append", (format!("max depth reached at {path}"),))?;
                    }
                }
            }
            return Ok(Some(entry));
        }
    }
}

#[pyclass]
struct FileBlocks {
    reader: Py<PyAny>,
    path: Py<PyAny>,
    stream: Option<Py<PyIterator>>,
    size: u64,
    offset: u64,
    chunk: u64,
}

#[pymethods]
impl FileBlocks {
    #[new]
    fn new(fs: &Bound<'_, PyAny>, path: Py<PyAny>, size: u64, chunk: u64) -> PyResult<Self> {
        let stream = if size > 0 && fs.hasattr("stream_chunks")? {
            let read = fs.getattr("stream_chunks")?;
            if read.is_none() {
                None
            } else {
                Some(read.call1((&path, size, chunk))?.try_iter()?.unbind())
            }
        } else {
            None
        };
        Ok(Self {
            reader: fs.clone().unbind(),
            path,
            stream,
            size,
            offset: 0,
            chunk,
        })
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        let pos = self.offset;
        let size = self.size;
        let n = self.chunk.min(size - pos);
        let data = if let Some(stream) = &self.stream {
            match stream.bind(py).clone().next() {
                Some(item) => item?,
                None if pos == size => return Ok(None),
                None => {
                    return Err(PyOSError::new_err(format!(
                        "short read at {pos}, expected {size} bytes"
                    )))
                }
            }
        } else if pos == size {
            return Ok(None);
        } else {
            self.reader
                .bind(py)
                .call_method1("read", (&self.path, pos, n))?
        };
        let got = data.len()? as u64;
        if got == 0 || got > n {
            let msg = if self.stream.is_some() {
                format!("invalid stream length at {pos}, expected {size} bytes")
            } else if got == 0 {
                format!("short read at {pos}")
            } else {
                format!("overlong read at {pos}")
            };
            return Err(PyOSError::new_err(msg));
        }
        self.offset += got;
        Ok(Some(data))
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(known_only, m)?)?;
    m.add_class::<HeaderRules>()?;
    m.add_function(wrap_pyfunction!(reference_hits, m)?)?;
    m.add_function(wrap_pyfunction!(group_hits, m)?)?;
    m.add_class::<DirectoryWalk>()?;
    m.add_function(wrap_pyfunction!(shared_lanes, m)?)?;
    m.add_class::<TskWalk>()?;
    m.add_class::<FileBlocks>()?;
    m.add_function(wrap_pyfunction!(lane_plan, m)?)?;
    m.add_function(wrap_pyfunction!(image_plan, m)?)?;
    Ok(())
}

fn valid(h: &[u8], name: &str) -> bool {
    let be = |i: usize| {
        h.get(i..i + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
            .unwrap_or(0)
    };
    match name {
        "" => true,
        "_is_pe" => h
            .get(60..64)
            .is_some_and(|b| (64..=1 << 20).contains(&u32::from_le_bytes(b.try_into().unwrap()))),
        "_java" => be(4) >= 45,
        "_fat_macho" => {
            let count = be(4) as u64;
            count > 0
                && (count < 45
                    || (h.len() >= 28
                        && matches!(
                            be(8),
                            7 | 0x1000007 | 12 | 0x100000c | 0x200000c | 18 | 0x1000012
                        )
                        && u64::from(be(16)) >= 8 + 20 * count))
        }
        "_empty_zip" => h.len() >= 22 && h[4..20] == [0; 16],
        "_tar_header" if h.len() >= 512 => {
            let raw = &h[148..156];
            let Some(start) = raw.iter().position(|b| !matches!(b, 0 | 32)) else {
                return false;
            };
            let end = raw.iter().rposition(|b| !matches!(b, 0 | 32)).unwrap() + 1;
            let digits = &raw[start..end];
            digits.iter().all(|b| matches!(b, b'0'..=b'7'))
                && digits.iter().fold(0u32, |v, b| v * 8 + u32::from(b - b'0'))
                    == 256
                        + h[..148]
                            .iter()
                            .chain(&h[156..512])
                            .map(|b| u32::from(*b))
                            .sum::<u32>()
        }
        "_arj_header" if h.len() >= 4 => {
            let n = u16::from_le_bytes([h[2], h[3]]) as usize;
            if !(30..=2600).contains(&n) || h.len() < n + 8 {
                return false;
            }
            let mut crc = !0u32;
            for &b in &h[4..n + 4] {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
                }
            }
            h[n + 4..n + 8] == (!crc).to_le_bytes()
        }
        _ => false,
    }
}

#[pyclass(frozen)]
struct HeaderRules {
    validators: Vec<String>,
}

#[pymethods]
impl HeaderRules {
    #[new]
    fn new(validators: Vec<String>) -> PyResult<Self> {
        if validators.iter().any(|v| {
            !matches!(
                v.as_str(),
                "" | "_java"
                    | "_is_pe"
                    | "_fat_macho"
                    | "_arj_header"
                    | "_tar_header"
                    | "_empty_zip"
            )
        }) {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "unknown signature validator",
            ));
        }
        Ok(Self { validators })
    }
    fn identify(&self, header: &[u8], indices: Vec<usize>) -> Option<usize> {
        indices
            .into_iter()
            .find(|&i| self.validators.get(i).is_some_and(|v| valid(header, v)))
    }
}

#[pyfunction]
fn reference_hits<'py>(
    db: &Bound<'py, PyAny>,
    query: &str,
    keys: &Bound<'py, PyAny>,
    factory: &Bound<'py, PyAny>,
) -> PyResult<Vec<Bound<'py, PyAny>>> {
    let mut hits = Vec::new();
    for row in db.call_method1("execute", (query, keys))?.try_iter()? {
        let row = row?;
        let algorithm = match row.get_item(0)?.len()? {
            32 => "sha256",
            20 => "sha1",
            16 => "md5",
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "invalid reference hash",
                ))
            }
        };
        hits.push(factory.call1((
            row.get_item(1)?,
            row.get_item(2)?,
            algorithm,
            row.get_item(3)?,
        ))?);
    }
    Ok(hits)
}

#[pyfunction]
fn group_hits(
    matches: &Bound<'_, PyAny>,
    include_good: bool,
) -> PyResult<Vec<(&'static str, Vec<usize>)>> {
    let mut groups = [("bad", vec![]), ("info", vec![]), ("good", vec![])];
    for (i, item) in matches.try_iter()?.enumerate() {
        let disposition = item?.getattr("disposition")?;
        for (name, rows) in &mut groups {
            if disposition.eq(*name)? {
                rows.push(i);
                break;
            }
        }
    }
    Ok(groups
        .into_iter()
        .filter(|(k, rows)| !rows.is_empty() && (include_good || *k != "good"))
        .collect())
}

type Directory = (Py<PyAny>, String, usize);
#[pyclass]
struct DirectoryWalk {
    children: Py<PyAny>,
    errors: Py<PyAny>,
    max_depth: usize,
    stack: Vec<Directory>,
    pending: Vec<Directory>,
    depth: usize,
    seen: HashSet<(u64, u64)>,
    current: Option<Py<PyIterator>>,
}
#[pymethods]
impl DirectoryWalk {
    #[new]
    fn new(
        root: Py<PyAny>,
        path: String,
        children: Py<PyAny>,
        errors: Py<PyAny>,
        max_depth: usize,
        seen: Vec<(u64, u64)>,
    ) -> Self {
        Self {
            children,
            errors,
            max_depth,
            stack: vec![(root, path, 0)],
            pending: vec![],
            depth: 0,
            seen: seen.into_iter().collect(),
            current: None,
        }
    }
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }
    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        loop {
            if self.current.is_none() {
                let Some((dir, path, depth)) = self.stack.pop() else {
                    return Ok(None);
                };
                self.depth = depth;
                self.current = Some(
                    self.children
                        .bind(py)
                        .call1((dir, path))?
                        .try_iter()?
                        .unbind(),
                );
            }
            let Some(item) = self.current.as_ref().unwrap().bind(py).clone().next() else {
                self.current = None;
                self.stack.extend(self.pending.drain(..).rev());
                continue;
            };
            let row = item?;
            let entry = row.get_item(0)?;
            if let Some(key) = row.get_item(2)?.extract::<Option<(u64, u64)>>()? {
                if self.seen.insert(key) {
                    let path: String = entry.getattr("path")?.extract()?;
                    if self.depth < self.max_depth {
                        self.pending
                            .push((row.get_item(1)?.unbind(), path, self.depth + 1));
                    } else {
                        self.errors
                            .bind(py)
                            .call_method1("append", (format!("max depth reached at {path}"),))?;
                    }
                }
            }
            return Ok(Some(entry));
        }
    }
}

#[pyfunction]
fn shared_lanes(cores: u64, budget: u64, pools: Vec<(u64, u64, u64, u64)>) -> Vec<(u64, u64)> {
    if pools.len() < 2 || pools.iter().any(|p| p.3 < 2) {
        return vec![];
    }
    let mut counts = vec![2u64; pools.len()];
    let mut slots = 2 * pools.len() as u64;
    let mut used: u128 = pools
        .iter()
        .map(|p| 2 * (u128::from(p.0) + u128::from(p.2)))
        .sum();
    let budget = u128::from(budget);
    if slots > cores || used > budget {
        return vec![];
    }
    while slots < cores {
        let start = slots;
        for (n, p) in counts.iter_mut().zip(&pools) {
            let cost = u128::from(p.0) + u128::from(p.2);
            if *n < p.3 && used + cost <= budget {
                *n += 1;
                slots += 1;
                used += cost;
                if slots == cores {
                    break;
                }
            }
        }
        if slots == start {
            break;
        }
    }
    let share = (budget - used) as u64 / slots;
    counts
        .into_iter()
        .zip(pools)
        .map(|(n, p)| (n, p.1.min(p.0.saturating_add(share))))
        .collect()
}

#[pyfunction]
fn known_only(hits: &Bound<'_, PyAny>, good: &str) -> PyResult<bool> {
    Ok(hits.len()? == 1 && hits.get_item(0)?.getattr("kind")?.eq(good)?)
}
