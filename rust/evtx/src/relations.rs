//! Process lifetime and Windows event correlation. Python keeps the evidence
//! objects and display labels. Keys below are local to one scan and source.
use pyo3::prelude::*;
use std::collections::{HashMap, VecDeque};

type ProcessEvent = (i128, usize, u32, u32, usize, usize, bool);

#[pyfunction]
fn security_parents(
    py: Python<'_>,
    rows: Vec<ProcessEvent>,
) -> Vec<(usize, Option<usize>)> {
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

#[pyclass]
#[derive(Default)]
struct Correlation {
    current: HashMap<usize, Clock>,
    previous: HashMap<usize, Clock>,
    recent: VecDeque<(i128, Option<String>)>,
    counts: HashMap<String, usize>,
}

#[pymethods]
impl Correlation {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    // One transition per accepted selector. Descending order prevents a single
    // input row from advancing two consecutive positions of a sequence.
    fn ordered(&mut self, time: i128, span: i128, mut hits: Vec<usize>) -> Vec<(usize, bool, bool)> {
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
            && self.current.values().all(|p| time.saturating_sub(p.0) <= span)
    }

    fn count(&mut self, time: i128, span: i128, value: Option<String>) -> (usize, usize) {
        let distinct = value.is_some();
        if let Some(key) = &value {
            *self.counts.entry(key.clone()).or_default() += 1;
        }
        self.recent.push_back((time, value));
        let mut expired = 0;
        while self.recent.front().is_some_and(|v| v.0 < time.saturating_sub(span)) {
            if let Some((_, Some(key))) = self.recent.pop_front() {
                if let Some(n) = self.counts.get_mut(&key) {
                    *n -= 1;
                    if *n == 0 {
                        self.counts.remove(&key);
                    }
                }
            }
            expired += 1;
        }
        (expired, if distinct { self.counts.len() } else { self.recent.len() })
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(security_parents, m)?)?;
    m.add_function(wrap_pyfunction!(process_cycles, m)?)?;
    m.add_class::<Correlation>()?;
    Ok(())
}
