//! Resolve scalar BinXML template instances bottom-up, without recursing
//! through the Python interpreter. Nested fragments reuse the decoder for each child.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList, PyString, PyTuple},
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
        self.build(values, node, None)
    }

    fn render_fragments<'py>(
        &self,
        values: &Bound<'py, PyList>,
        node: &Bound<'py, PyAny>,
        instantiate: &Bound<'py, PyAny>,
    ) -> PyResult<Option<Bound<'py, PyList>>> {
        self.build(values, node, Some(instantiate))
    }
}

impl TemplatePlan {
    fn build<'py>(
        &self,
        values: &Bound<'py, PyList>,
        node: &Bound<'py, PyAny>,
        instantiate: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Option<Bound<'py, PyList>>> {
        let py = values.py();
        let vals = values.iter().collect::<Vec<_>>();
        // Empty and scalar arrays use Python's element replication rules.
        // Validate before building anything or invoking the nested decoder.
        for value in &vals {
            if let Ok(parts) = value.cast::<PyList>() {
                if instantiate.is_none() || parts.is_empty() {
                    return Ok(None);
                }
                for part in parts.iter() {
                    if !part.is_instance_of::<PyTuple>() && !part.is_instance(node)? {
                        return Ok(None);
                    }
                }
            }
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
            let mut has_fragment = false;
            for part in &el.children {
                match part {
                    Part::Literal(v) => children.append(v)?,
                    Part::Slot(id, _) => {
                        if let Some(v) = vals.get(*id) {
                            if let (Some(decode), Ok(parts)) = (instantiate, v.cast::<PyList>()) {
                                // A nonempty fragment is present even when all its
                                // optional children disappear during expansion.
                                has_fragment = true;
                                for part in parts.iter() {
                                    for child in decode.call1((part,))?.cast::<PyList>()?.iter() {
                                        children.append(child)?;
                                    }
                                }
                            } else if !v.is_none() && !v.eq("")? {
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
            if !has_fragment
                && children.is_empty()
                && matches!(el.children.as_slice(), [Part::Slot(_, true)])
            {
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
