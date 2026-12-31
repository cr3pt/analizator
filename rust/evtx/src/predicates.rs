//! Literal Sigma field comparisons. Non-ASCII case folding belongs to
//! Python re.I. Never treat unsupported input as a negative detection.
use pyo3::{
    prelude::*,
    types::{PyList, PyString},
};

#[pyclass(frozen)]
struct Literals {
    needles: Vec<String>,
    mode: u8,
    cased: bool,
    all: bool,
}

#[pymethods]
impl Literals {
    #[new]
    fn new(mut needles: Vec<String>, mode: u8, cased: bool, all: bool) -> PyResult<Self> {
        if mode > 3 || needles.iter().any(|s| !s.is_ascii()) {
            return Err(pyo3::exceptions::PyValueError::new_err("invalid literal"));
        }
        if !cased {
            for s in &mut needles {
                s.make_ascii_lowercase();
            }
        }
        Ok(Self {
            needles,
            mode,
            cased,
            all,
        })
    }

    // Sigma keyword lists are OR across both strings and patterns. Do not
    // concatenate fields (false cross-field hits) or retain normalized events.
    fn keywords(&self, values: &Bound<'_, PyList>) -> Option<bool> {
        if self.mode != 1 || self.all || self.cased {
            return None;
        }
        let mut scratch = String::new();
        for value in values.iter() {
            let text = value.cast_exact::<PyString>().ok()?.to_str().ok()?;
            if !text.is_ascii() {
                return None;
            }
            let haystack = if text.bytes().any(|b| b.is_ascii_uppercase()) {
                scratch.clear();
                scratch.push_str(text);
                scratch.make_ascii_lowercase();
                scratch.as_str()
            } else {
                text
            };
            if self.needles.iter().any(|s| haystack.contains(s.as_str())) {
                return Some(true);
            }
        }
        Some(false)
    }

    fn __call__(&self, value: &Bound<'_, PyAny>) -> Option<bool> {
        if value.is_none() {
            return Some(false);
        }
        let values = if let Ok(items) = value.cast_exact::<PyList>() {
            if items.len() > 256 {
                return None;
            }
            items.iter().collect::<Vec<_>>()
        } else {
            vec![value.clone()]
        };
        let mut texts = Vec::with_capacity(values.len());
        for v in &values {
            let text = v.cast_exact::<PyString>().ok()?.to_str().ok()?;
            if !self.cased && !text.is_ascii() {
                return None;
            }
            texts.push(if self.cased {
                std::borrow::Cow::Borrowed(text)
            } else {
                std::borrow::Cow::Owned(text.to_ascii_lowercase())
            });
        }
        for needle in &self.needles {
            let hit = texts.iter().any(|s| match self.mode {
                1 => s.contains(needle.as_str()),
                2 => s.starts_with(needle.as_str()),
                3 => s.ends_with(needle.as_str()),
                _ => s.as_ref() == needle,
            });
            if hit != self.all {
                return Some(hit);
            }
        }
        Some(self.all)
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Literals>()?;
    Ok(())
}
