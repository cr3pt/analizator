//! Assemble source_values_v1 for full-text detection, before enrichment.
//! Keep Python strings intact, including empty strings and embedded NULs.
use pyo3::{
    intern,
    prelude::*,
    types::{PyBool, PyDict, PyList, PyString},
};

fn append(
    values: &Bound<'_, PyList>,
    value: &Bound<'_, PyAny>,
    format: &Bound<'_, PyAny>,
) -> PyResult<()> {
    if value.is_none() {
        return Ok(());
    }
    if value.is_exact_instance_of::<PyString>() {
        return values.append(value);
    }
    if value.is_instance_of::<PyBool>() || value.is_instance_of::<PyList>() {
        return values.append(format.call1((value,))?);
    }
    values.append(value.str()?)
}

#[pyfunction]
fn source_values<'py>(
    root: &Bound<'py, PyAny>,
    node_type: &Bound<'py, PyAny>,
    format: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyAny>> {
    let py = root.py();
    let name = intern!(py, "name");
    let attrs = intern!(py, "attrs");
    let children = intern!(py, "children");
    let label = intern!(py, "Name");
    let values = PyList::empty(py);
    let mut stack = vec![(
        root.clone(),
        root.getattr(attrs)?.cast_into::<PyDict>()?,
        root.getattr(name)?.eq("Data")?,
    )];
    // Keep sort keys in one event-local buffer. Ranges remain valid when
    // the buffer grows, including labels created by Python str().
    let mut keys = String::new();
    let mut branches = Vec::new();
    let mut attributes = Vec::new();
    while let Some((node, attributes_dict, data)) = stack.pop() {
        // Sort attribute keys, but never include Data's label in searchable text.
        if !attributes_dict.is_empty()
            && !(data && attributes_dict.len() == 1 && attributes_dict.contains(label)?)
        {
            for (key, value) in attributes_dict.iter() {
                let key = key.cast::<PyString>()?.to_str()?;
                if !data || key != "Name" {
                    let start = keys.len();
                    keys.push_str(key);
                    attributes.push((start..keys.len(), value));
                }
            }
            attributes.sort_by(|a, b| keys[a.0.clone()].cmp(&keys[b.0.clone()]));
            for (_, v) in attributes.drain(..) {
                append(&values, &v, format)?;
            }
            keys.clear();
        }
        for child in node.getattr(children)?.cast::<PyList>()?.iter() {
            if !child.is_instance(node_type)? {
                append(&values, &child, format)?;
                continue;
            }
            let tag = child.getattr(name)?.cast_into::<PyString>()?;
            let is_data = tag.eq("Data");
            let dict = child.getattr(attrs)?.cast_into::<PyDict>()?;
            let key = if is_data {
                match dict.get_item(label)? {
                    Some(v) => v.str()?,
                    None => tag,
                }
            } else {
                tag
            };
            let start = keys.len();
            keys.push_str(key.to_str()?);
            branches.push((start..keys.len(), (child, dict, is_data)));
        }
        // Stable ordering is significant for repeated Data elements.
        branches.sort_by(|a, b| keys[a.0.clone()].cmp(&keys[b.0.clone()]));
        keys.clear();
        stack.extend(branches.drain(..).rev().map(|(_, entry)| entry));
    }
    intern!(py, "\n").call_method1(intern!(py, "join"), (values,))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(source_values, m)?)?;
    Ok(())
}
