//! Process lifetime and Windows event correlation. Keys are local to one
//! scan and source. Python keeps nested evidence and display labels.
use pyo3::{
    prelude::*,
    types::{PyInt, PyList},
};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

type ProcessEvent = (i128, usize, u32, u32, usize, usize, bool);

#[pyfunction]
fn security_parents(py: Python<'_>, rows: Vec<ProcessEvent>) -> Vec<(usize, Option<usize>)> {
    py.detach(move || {
        let mut order: Vec<_> = (0..rows.len()).collect();
        order.sort_unstable_by_key(|&i| (rows[i].0, i));
        let mut active: HashMap<(usize, u32), usize> = HashMap::new();
        let mut starts = Vec::new();
        for i in order {
            let (time, host, pid, child, _, parent_image, exit) = rows[i];
            if exit {
                active.remove(&(host, pid));
                continue;
            }
            let parent = active.get(&(host, pid)).copied().filter(|&j| {
                pid != child && rows[j].0 < time && rows[j].4 != 0 && rows[j].4 == parent_image
            });
            starts.push((i, parent));
            if child != 0 {
                active.insert((host, child), i);
            }
        }
        starts
    })
}

#[pyfunction]
fn process_cycles(py: Python<'_>, parents: Vec<Option<usize>>) -> Option<Vec<usize>> {
    py.detach(move || {
        let mut state = vec![0u8; parents.len()];
        let mut chain = Vec::new();
        let mut conflicts = Vec::new();
        for mut i in 0..parents.len() {
            while let Some(next) = *parents.get(i)? {
                if state[i] != 0 {
                    break;
                }
                state[i] = 1;
                chain.push(i);
                if *state.get(next)? == 1 {
                    conflicts.extend_from_slice(&chain);
                    break;
                }
                i = next;
            }
            for j in chain.drain(..) {
                state[j] = 2;
            }
        }
        Some(conflicts)
    })
}

type Clock = (i128, i128);
type Occurrence = (i128, Option<Py<PyInt>>, Option<Arc<str>>);

#[pyclass]
#[derive(Default)]
struct Correlation {
    current: HashMap<usize, Clock>,
    previous: HashMap<usize, Clock>,
    recent: VecDeque<Occurrence>,
    counts: HashMap<Arc<str>, usize>,
}

#[pymethods]
impl Correlation {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    // One transition per accepted selector. Descending order prevents a single
    // input row from advancing two consecutive positions of a sequence.
    fn ordered(
        &mut self,
        time: i128,
        span: i128,
        mut hits: Vec<usize>,
    ) -> Vec<(usize, bool, bool)> {
        hits.sort_unstable_by(|a, b| b.cmp(a));
        let mut updates = Vec::new();
        for i in hits {
            let mut older = false;
            let mut start = time;
            if i != 0 {
                let mut prev = self.current.get(&(i - 1));
                if prev.is_some_and(|p| p.1 == time) {
                    older = true;
                    prev = self.previous.get(&(i - 1));
                }
                let Some(&(stamp, _)) = prev else { continue };
                if time.saturating_sub(stamp) > span {
                    continue;
                }
                start = stamp;
            }
            let old = self.current.insert(i, (start, time));
            let save = old.is_some_and(|p| p.1 < time);
            if let Some(clock) = old.filter(|_| save) {
                self.previous.insert(i, clock);
            }
            updates.push((i, older, save));
        }
        updates
    }

    fn temporal(&mut self, time: i128, span: i128, hits: Vec<usize>, required: usize) -> bool {
        for i in hits {
            self.current.insert(i, (time, time));
        }
        self.current.len() >= required
            && self
                .current
                .values()
                .all(|p| time.saturating_sub(p.0) <= span)
    }

    fn count(&mut self, time: i128, span: i128, value: Option<&str>) -> (usize, usize) {
        self.advance(time, span, None, value)
    }

    fn count_id(
        &mut self,
        time: i128,
        span: i128,
        id: &Bound<'_, PyAny>,
        value: Option<&str>,
    ) -> PyResult<(usize, usize)> {
        let id = id.cast_exact::<PyInt>()?.clone().unbind();
        let (_, count) = self.advance(time, span, Some(id), value);
        Ok((self.recent.len(), count))
    }

    // Preserve occurrences, including duplicate IDs. Reuse immutable Python
    // integers so overlapping alerts do not allocate another 128 integers each.
    fn sample_ids<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let n = self.recent.len();
        PyList::new(
            py,
            (0..n.min(128)).map(|i| {
                let index = if i == 127 { n - 1 } else { i };
                self.recent[index].1.as_ref()
            }),
        )
    }

    // Drain in order if the next timestamp or string requires Python.
    fn pop_count(&mut self) -> Option<(i128, Option<Py<PyInt>>, String)> {
        let (time, id, key) = self.pop_front()?;
        Some((time, id, key.as_deref().unwrap_or_default().to_owned()))
    }
}

impl Correlation {
    fn pop_front(&mut self) -> Option<Occurrence> {
        let row = self.recent.pop_front()?;
        if let Some(key) = &row.2 {
            if let Some(n) = self.counts.get_mut(key) {
                *n -= 1;
                if *n == 0 {
                    self.counts.remove(key);
                }
            }
        }
        Some(row)
    }

    fn advance(
        &mut self,
        time: i128,
        span: i128,
        id: Option<Py<PyInt>>,
        value: Option<&str>,
    ) -> (usize, usize) {
        let key = value.map(|s| {
            let key = self
                .counts
                .get_key_value(s)
                .map(|(k, _)| Arc::clone(k))
                .unwrap_or_else(|| Arc::from(s));
            *self.counts.entry(Arc::clone(&key)).or_default() += 1;
            key
        });
        self.recent.push_back((time, id, key));
        let mut expired = 0;
        while self
            .recent
            .front()
            .is_some_and(|v| v.0 < time.saturating_sub(span))
        {
            self.pop_front();
            expired += 1;
        }
        (
            expired,
            if value.is_some() {
                self.counts.len()
            } else {
                self.recent.len()
            },
        )
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(security_parents, m)?)?;
    m.add_function(wrap_pyfunction!(process_cycles, m)?)?;
    m.add_class::<Correlation>()?;
    Ok(())
}
