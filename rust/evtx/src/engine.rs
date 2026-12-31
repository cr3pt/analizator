//! Per-scan state. No paths, database handles or cache entries cross worker scopes.
use pyo3::{exceptions::PyValueError, prelude::*, types::PyBytes};
use std::collections::{BTreeMap, HashMap};

type Batch = (Vec<Py<PyAny>>, Option<Py<PyAny>>);

#[pyclass]
struct ScanQueue {
    limits: (usize, u64, usize),
    header: Option<u64>,
    entries: Vec<Py<PyAny>>,
    mark: Option<Py<PyAny>>,
    size: u64,
    wire: usize,
}

#[pymethods]
impl ScanQueue {
    #[new]
    fn new(limits: (usize, u64, usize), header: Option<u64>) -> Self {
        Self {
            limits,
            header,
            entries: Vec::new(),
            mark: None,
            size: 0,
            wire: 0,
        }
    }

    fn push(
        &mut self,
        entry: Py<PyAny>,
        size: u64,
        path_chars: usize,
        prefix_only: bool,
        mark: Option<Py<PyAny>>,
    ) -> Vec<Batch> {
        let wire = path_chars.saturating_mul(12).saturating_add(512);
        let mut cost = size.min(self.header.unwrap_or(size));
        if prefix_only {
            cost = cost.min(512);
        }
        let mut ready = Vec::new();
        if self.size.saturating_add(cost) > self.limits.1
            || self.wire.saturating_add(wire) > self.limits.2
        {
            ready.extend(self.finish());
        }
        self.entries.push(entry);
        self.mark = mark;
        self.size = self.size.saturating_add(cost);
        self.wire = self.wire.saturating_add(wire);
        if self.entries.len() >= self.limits.0 {
            ready.extend(self.finish());
        }
        ready
    }

    fn finish(&mut self) -> Option<Batch> {
        if self.entries.is_empty() {
            return None;
        }
        self.size = 0;
        self.wire = 0;
        Some((std::mem::take(&mut self.entries), self.mark.take()))
    }
}

type Key = (u64, u64);
struct Span {
    start: u64,
    data: Py<PyBytes>,
    len: usize,
    age: u128,
}

#[pyclass]
struct SharedRanges {
    spans: HashMap<Key, Span>,
    order: BTreeMap<u128, Key>,
    clock: u128,
    budget: usize,
    page: u64,
    overhead: usize,
    used: usize,
}

impl SharedRanges {
    fn remove(&mut self, key: Key) -> Option<Span> {
        let old = self.spans.remove(&key)?;
        self.order.remove(&old.age);
        self.used -= old.len + self.overhead;
        Some(old)
    }

    fn end(&self, start: u64, len: usize) -> PyResult<u64> {
        if len > 1 << 20 {
            return Err(PyValueError::new_err("oversize cache range"));
        }
        start
            .checked_add(len as u64)
            .ok_or_else(|| PyValueError::new_err("invalid cache range"))
    }
}

#[pymethods]
impl SharedRanges {
    #[new]
    fn new(budget: usize, page: u64, overhead: usize) -> PyResult<Self> {
        if page == 0 || page > 1 << 20 || overhead > usize::MAX - page as usize {
            return Err(PyValueError::new_err("invalid page settings"));
        }
        Ok(Self {
            spans: HashMap::new(),
            order: BTreeMap::new(),
            clock: 0,
            budget,
            page,
            overhead,
            used: 0,
        })
    }

    fn freeze_budget(&mut self) {
        self.budget = self.used;
    }

    fn store(&mut self, file: u64, start: u64, source: &Bound<'_, PyBytes>) -> PyResult<usize> {
        let py = source.py();
        let data = source.as_bytes();
        let end = self.end(start, data.len())?;
        let mut pos = start;
        while pos < end {
            let key = (file, pos / self.page);
            let stop = end.min(pos.saturating_add(self.page - pos % self.page));
            let chunk = &data[(pos - start) as usize..(stop - start) as usize];
            let mut left = pos;
            let bytes = match self.remove(key) {
                Some(old) if old.start <= stop && old.start + old.len as u64 >= pos => {
                    left = old.start.min(pos);
                    let prefix = pos.saturating_sub(old.start) as usize;
                    let suffix = (stop - old.start).min(old.len as u64) as usize;
                    let previous = old.data.bind(py).as_bytes();
                    PyBytes::new(
                        py,
                        &[&previous[..prefix], chunk, &previous[suffix..]].concat(),
                    )
                }
                _ if chunk.len() == data.len() => source.clone(),
                _ => PyBytes::new(py, chunk),
            };
            let len = bytes.as_bytes().len();
            let charge = len + self.overhead;
            if charge <= self.budget {
                while self.used > self.budget - charge {
                    let Some((_, &victim)) = self.order.first_key_value() else {
                        break;
                    };
                    self.remove(victim);
                }
                self.clock += 1;
                self.order.insert(self.clock, key);
                self.spans.insert(
                    key,
                    Span {
                        start: left,
                        data: bytes.unbind(),
                        len,
                        age: self.clock,
                    },
                );
                self.used += charge;
            }
            pos = stop;
        }
        Ok(self.used)
    }

    fn lookup<'py>(
        &mut self,
        py: Python<'py>,
        file: u64,
        start: u64,
        length: usize,
    ) -> PyResult<Vec<(u64, Bound<'py, PyBytes>)>> {
        let end = self.end(start, length)?;
        let mut out = Vec::new();
        if length == 0 {
            return Ok(out);
        }
        for page in start / self.page..=(end - 1) / self.page {
            let key = (file, page);
            if let Some(span) = self.spans.get_mut(&key) {
                let lo = span.start.max(start);
                let hi = end.min(span.start + span.len as u64);
                if lo < hi {
                    self.order.remove(&span.age);
                    self.clock += 1;
                    span.age = self.clock;
                    self.order.insert(span.age, key);
                    let block = span.data.bind(py);
                    let slice = if lo == span.start && hi - lo == span.len as u64 {
                        block.clone()
                    } else {
                        PyBytes::new(
                            py,
                            &block.as_bytes()
                                [(lo - span.start) as usize..(hi - span.start) as usize],
                        )
                    };
                    out.push((lo, slice));
                }
            }
        }
        Ok(out)
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ScanQueue>()?;
    m.add_class::<SharedRanges>()?;
    Ok(())
}
