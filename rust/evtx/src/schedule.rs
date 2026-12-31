//! Derive phase boundaries and validate durable progress against the live
//! plugin registry. Detector walks may emit the same stage more than once.
use pyo3::{exceptions::PyValueError, prelude::*};
use std::collections::HashSet;

type Phase = (Option<String>, Vec<String>);
type Schedule = (
    Vec<String>,
    Vec<String>,
    Vec<Phase>,
    Vec<String>,
    HashSet<String>,
);

#[pyclass(frozen)]
struct ScanPlan {
    files: HashSet<String>,
    phases: (String, String),
}

#[pymethods]
impl ScanPlan {
    #[new]
    fn new(files: Vec<String>, phases: (String, String)) -> Self {
        Self {
            files: files.into_iter().collect(),
            phases,
        }
    }

    fn schedule(
        &self,
        requested: Vec<String>,
        preliminary: bool,
        done: Vec<String>,
        steps: &Bound<'_, PyAny>,
    ) -> PyResult<Schedule> {
        let (headers, rest): (Vec<_>, Vec<_>) = requested
            .into_iter()
            .partition(|s| preliminary && s == "signatures");
        let phases = if preliminary {
            vec![
                (Some(self.phases.0.clone()), rest.clone()),
                (
                    Some(self.phases.1.clone()),
                    rest.iter()
                        .filter(|s| self.files.contains(*s))
                        .cloned()
                        .collect(),
                ),
            ]
        } else {
            vec![(None, rest.clone())]
        };
        let mut order = Vec::new();
        let mut seen = HashSet::new();
        let mut first = HashSet::new();
        for name in &headers {
            if seen.insert(name.clone()) {
                order.push(name.clone());
            }
        }
        if preliminary {
            first.extend(steps.call1((&headers,))?.extract::<Vec<String>>()?);
        }
        for (i, (phase, detectors)) in phases.iter().enumerate() {
            let walks = steps.call1((detectors, phase))?.extract::<Vec<String>>()?;
            for name in walks {
                if preliminary && i == 0 {
                    first.insert(name.clone());
                }
                if seen.insert(name.clone()) {
                    order.push(name);
                }
            }
        }
        let completed: HashSet<_> = done.iter().collect();
        if order
            .iter()
            .filter(|s| completed.contains(s))
            .ne(done.iter())
        {
            return Err(PyValueError::new_err("invalid disk checkpoint"));
        }
        if preliminary
            && done.iter().any(|s| s.ends_with("_recognized"))
            && first.iter().any(|s| !completed.contains(s))
        {
            return Err(PyValueError::new_err("invalid preliminary checkpoint"));
        }
        Ok((headers, rest, phases, order, first))
    }

    fn remaining(
        &self,
        requested: Vec<String>,
        phase: Option<&str>,
        completed: Vec<String>,
    ) -> Vec<String> {
        let done: HashSet<_> = completed.into_iter().collect();
        let finished = |name: &str| match phase {
            Some(p) if self.files.contains(name) => done.contains(&format!("{name}_{p}")),
            _ => done.contains(name),
        };
        requested
            .into_iter()
            .filter(|s| !finished(s) && !(s == "cron" && finished("shellhistory")))
            .collect()
    }
}
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ScanPlan>()?;
    Ok(())
}
