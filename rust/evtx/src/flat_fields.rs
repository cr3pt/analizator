//! Common EventData and UserData shapes. Build both maps privately so a fallback never
//! publishes partial Tau overrides or changes duplicate-name handling.
use pyo3::{
    intern,
    prelude::*,
    types::{PyDict, PyList, PyString},
};

type Maps<'py> = (Bound<'py, PyDict>, Bound<'py, PyDict>);

#[pyfunction]
fn flat_fields<'py>(
    nodes: &Bound<'py, PyList>,
    node_type: &Bound<'py, PyAny>,
    format: &Bound<'py, PyAny>,
    tau: &Bound<'py, PyAny>,
) -> PyResult<Option<Maps<'py>>> {
    let py = nodes.py();
    let fields = PyDict::new(py);
    let overrides = PyDict::new(py);
    let attrs = intern!(py, "attrs");
    let children = intern!(py, "children");
    let label = intern!(py, "Name");
    let strip = intern!(py, "strip");
    for node in nodes.iter() {
        if !node.is_instance(node_type)? {
            continue;
        }
        let Some(key) = node.getattr(attrs)?.cast::<PyDict>()?.get_item(label)? else {
            return Ok(None);
        };
        if !key.is_exact_instance_of::<PyString>() || !key.is_truthy()? || fields.contains(&key)? {
            return Ok(None);
        }
        let items = node.getattr(children)?.cast_into::<PyList>()?;
        match items.len() {
            0 => fields.set_item(key, intern!(py, ""))?,
            1 => {
                let raw = items.get_item(0)?;
                if raw.is_instance(node_type)? {
                    return Ok(None);
                }
                // Python strip preserves Unicode whitespace semantics. Tau
                // retains the untrimmed scalar, including typed BinXML values.
                let (text, scalar) = if raw.is_exact_instance_of::<PyString>() {
                    (raw.call_method0(strip)?, raw)
                } else {
                    let text = format.call1((&raw,))?.call_method0(strip)?;
                    (text, tau.call1((raw,))?)
                };
                if scalar.ne(&text)? {
                    overrides.set_item(&key, scalar)?;
                }
                fields.set_item(key, text)?;
            }
            _ => return Ok(None),
        }
    }
    Ok(Some((fields, overrides)))
}

/// Unnamed UserData leaves. Keep only the pending siblings and one path
/// buffer. A repeated tag gets a global index even across different parents.
#[pyfunction]
fn user_fields<'py>(
    nodes: &Bound<'py, PyList>,
    node_type: &Bound<'py, PyAny>,
    format: &Bound<'py, PyAny>,
) -> PyResult<Option<Maps<'py>>> {
    let py = nodes.py();
    let fields = PyDict::new(py);
    let paths = PyDict::new(py);
    let mut path = String::new();
    let mut stack = Vec::new();
    for child in nodes.iter().rev() {
        if child.is_instance(node_type)? {
            stack.push((child, None));
        }
    }
    while let Some((node, prefix)) = stack.pop() {
        let tag = node.getattr(intern!(py, "name"))?.cast_into::<PyString>()?;
        let Ok(name) = tag.to_str() else {
            return Ok(None);
        };
        path.truncate(prefix.unwrap_or(0));
        if prefix.is_some() {
            path.push('.');
        }
        path.push_str(name);
        let items = node
            .getattr(intern!(py, "children"))?
            .cast_into::<PyList>()?;
        let before = stack.len();
        for child in items.iter().rev() {
            if child.is_instance(node_type)? {
                stack.push((child, Some(path.len())));
            }
        }
        if stack.len() != before {
            continue;
        }
        // Named leaves can change suffixes and Tau overrides. Delegate the
        // entire section, also for text assembled from multiple fragments.
        if items.len() > 1
            || node
                .getattr(intern!(py, "attrs"))?
                .cast::<PyDict>()?
                .contains(intern!(py, "Name"))?
        {
            return Ok(None);
        }
        let text = if items.is_empty() {
            intern!(py, "").clone().into_any()
        } else {
            let raw = items.get_item(0)?;
            let value = if raw.is_exact_instance_of::<PyString>() {
                raw
            } else {
                format.call1((raw,))?
            };
            value.call_method0(intern!(py, "strip"))?
        };
        let index = match fields.get_item(&tag)? {
            None => {
                fields.set_item(&tag, text)?;
                0
            }
            Some(prev) => {
                if let Ok(list) = prev.cast::<PyList>() {
                    let i = list.len();
                    list.append(text)?;
                    i
                } else {
                    fields.set_item(&tag, PyList::new(py, [prev, text])?)?;
                    1
                }
            }
        };
        let key = PyString::new(py, &path);
        if let Some(entries) = paths.get_item(&key)? {
            entries.cast::<PyList>()?.append((tag, index))?;
        } else {
            paths.set_item(key, PyList::new(py, [(tag, index)])?)?;
        }
    }
    Ok(Some((fields, paths)))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(user_fields, m)?)?;
    m.add_function(wrap_pyfunction!(flat_fields, m)?)?;
    Ok(())
}
