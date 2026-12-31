//! Windows Sigma/Hayabusa field references. Return None whenever Python
//! string conversion or Unicode lower/casefold semantics are needed.
use pyo3::{
    prelude::*,
    types::{PyDict, PyList, PyString},
};
use std::borrow::Cow;

#[pyclass(frozen)]
struct FieldRefs {
    field: Py<PyString>,
    refs: Vec<Py<PyString>>,
    mode: u8,
    exact_case: bool,
    all: bool,
}

impl FieldRefs {
    fn compare(&self, x: &str, y: &str) -> bool {
        match self.mode {
            1 => x.contains(y),
            2 => x.starts_with(y),
            3 => x.ends_with(y),
            _ => x == y,
        }
    }

    fn text<'a>(&self, item: &'a Bound<'_, PyAny>) -> Option<Cow<'a, str>> {
        let s = item.cast_exact::<PyString>().ok()?.to_str().ok()?;
        if self.exact_case {
            Some(Cow::Borrowed(s))
        } else if !s.is_ascii() {
            None
        } else if s.bytes().any(|b| b.is_ascii_uppercase()) {
            Some(Cow::Owned(s.to_ascii_lowercase()))
        } else {
            Some(Cow::Borrowed(s))
        }
    }

    fn items<'py>(value: &Bound<'py, PyAny>) -> Option<Vec<Bound<'py, PyAny>>> {
        if let Ok(items) = value.cast_exact::<PyList>() {
            // Avoid amplifying a large event. The reference path still evaluates it.
            if items.len() > 256 {
                return None;
            }
            Some(items.iter().filter(|v| !v.is_none()).collect())
        } else {
            Some(vec![value.clone()])
        }
    }

    fn pair(&self, left: &Bound<'_, PyAny>, right: &Bound<'_, PyAny>) -> Option<bool> {
        if left.is_none() || right.is_none() {
            return Some(false);
        }
        if left.is_exact_instance_of::<PyString>() && right.is_exact_instance_of::<PyString>() {
            let x = left.cast_exact::<PyString>().ok()?.to_str().ok()?;
            let y = right.cast_exact::<PyString>().ok()?.to_str().ok()?;
            if self.exact_case {
                return Some(self.compare(x, y));
            }
            if !x.is_ascii() || !y.is_ascii() {
                return None;
            }
            let (x, y) = (x.as_bytes(), y.as_bytes());
            return Some(match self.mode {
                1 => self.compare(&self.text(left)?, &self.text(right)?),
                2 => x.get(..y.len()).is_some_and(|s| s.eq_ignore_ascii_case(y)),
                3 => x[x.len().saturating_sub(y.len())..].eq_ignore_ascii_case(y),
                _ => x.eq_ignore_ascii_case(y),
            });
        }
        let xs = Self::items(left)?;
        let ys = Self::items(right)?;
        let needles = ys
            .iter()
            .map(|y| self.text(y))
            .collect::<Option<Vec<_>>>()?;
        for item in &xs {
            let text = self.text(item)?;
            if needles.iter().any(|s| self.compare(&text, s)) {
                return Some(true);
            }
        }
        Some(false)
    }
}

#[pymethods]
impl FieldRefs {
    #[new]
    fn new(
        field: Py<PyString>,
        refs: Vec<Py<PyString>>,
        mode: u8,
        exact_case: bool,
        all: bool,
    ) -> PyResult<Self> {
        if mode > 3 || refs.is_empty() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "invalid field comparison",
            ));
        }
        Ok(Self {
            field,
            refs,
            mode,
            exact_case,
            all,
        })
    }

    fn __call__(&self, event: &Bound<'_, PyAny>) -> PyResult<Option<bool>> {
        let Ok(row) = event.cast_exact::<PyDict>() else {
            return Ok(None);
        };
        let Some(left) = row.get_item(&self.field)? else {
            return Ok(Some(false));
        };
        for name in &self.refs {
            let hit = match row.get_item(name)? {
                None => false,
                Some(right) => match self.pair(&left, &right) {
                    Some(v) => v,
                    None => return Ok(None),
                },
            };
            // all applies to reference fields, not every pair of values.
            if hit != self.all {
                return Ok(Some(hit));
            }
        }
        Ok(Some(self.all))
    }
}
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<FieldRefs>()?;
    Ok(())
}
