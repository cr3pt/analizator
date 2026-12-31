//! Resolve scalar BinXML template instances bottom-up, without recursing
//! through the Python interpreter. Nested fragments keep the reference path.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PyString},
};

type Token = (
    usize,
    u8,
    Option<Py<PyString>>,
    Option<Py<PyString>>,
    Option<(usize, u8, bool)>,
);

enum Part {
    Literal(Py<PyString>),
    Slot(usize, bool),
    Node(usize),
}
struct Element {
    name: Py<PyString>,
    attrs: Vec<(Py<PyString>, Part)>,
    children: Vec<Part>,
}
#[pyclass(frozen)]
struct TemplatePlan {
    elements: Vec<Element>,
}

#[pymethods]
impl TemplatePlan {
    #[new]
    fn new(tokens: Vec<Token>) -> PyResult<Self> {
        let invalid = || PyValueError::new_err("invalid BinXML template");
        let mut elements: Vec<Element> = Vec::new();
        for (parent, kind, name, text, slot) in tokens {
            let count = elements.len();
            if parent > count || (parent == 0 && (count != 0 || kind != 1)) {
                return Err(invalid());
            }
            if kind == 1 {
                if parent != 0 {
                    elements[parent - 1].children.push(Part::Node(count));
                }
                elements.push(Element {
                    name: name.ok_or_else(invalid)?,
                    attrs: vec![],
                    children: vec![],
                });
            } else {
                let part = match slot {
                    Some((id, _, optional)) => Part::Slot(id, optional),
                    None => Part::Literal(text.ok_or_else(invalid)?),
                };
                if kind == 6 {
                    elements[parent - 1]
                        .attrs
                        .push((name.ok_or_else(invalid)?, part));
                } else {
                    elements[parent - 1].children.push(part);
                }
            }
        }
        if elements.is_empty() {
            return Err(invalid());
        }
        Ok(Self { elements })
    }

    fn render<'py>(
        &self,
        values: &Bound<'py, PyList>,
        node: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyList>>> {
        let py = values.py();
        let vals = values.iter().collect::<Vec<_>>();
        if vals.iter().any(|v| v.is_instance_of::<PyList>()) {
            return Ok(None);
        }
        let mut built: Vec<Option<Bound<'py, PyAny>>> =
            (0..self.elements.len()).map(|_| None).collect();
        for (i, el) in self.elements.iter().enumerate().rev() {
            let attrs = PyDict::new(py);
            for (key, part) in &el.attrs {
                match part {
                    Part::Literal(v) => attrs.set_item(key, v)?,
                    Part::Slot(id, optional) => match vals.get(*id).filter(|v| !v.is_none()) {
                        Some(v) => attrs.set_item(key, v)?,
                        None if !optional => attrs.set_item(key, "")?,
                        _ => {
                            if attrs.contains(key)? {
                                attrs.del_item(key)?;
                            }
                        }
                    },
                    Part::Node(_) => return Ok(None),
                }
            }
            let children = PyList::empty(py);
            for part in &el.children {
                match part {
                    Part::Literal(v) => children.append(v)?,
                    Part::Slot(id, _) => {
                        if let Some(v) = vals.get(*id) {
                            if !v.is_none() && !v.eq("")? {
                                children.append(v)?;
                            }
                        }
                    }
                    Part::Node(id) => {
                        if let Some(v) = built[*id].take() {
                            children.append(v)?;
                        }
                    }
                }
            }
            if children.is_empty() && matches!(el.children.as_slice(), [Part::Slot(_, true)]) {
                continue;
            }
            built[i] = Some(node.call1((&el.name, attrs, children))?);
        }
        let roots = PyList::empty(py);
        if let Some(root) = built[0].take() {
            roots.append(root)?;
        }
        Ok(Some(roots))
    }
}
pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<TemplatePlan>()?;
    Ok(())
}
