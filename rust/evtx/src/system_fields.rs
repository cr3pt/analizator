//! Collect the common scalar System layout in one call. Return None for
//! unusual shapes so Python keeps its text, digit and missing-field rules.
use pyo3::{
    intern,
    prelude::*,
    types::{PyDict, PyInt, PyList, PyString},
};

type Values<'py> = (
    u64,
    u64,
    u64,
    Bound<'py, PyAny>,
    Bound<'py, PyAny>,
    Bound<'py, PyDict>,
);

#[pyfunction]
pub fn system_values<'py>(fields: &Bound<'py, PyDict>) -> PyResult<Option<Values<'py>>> {
    let py = fields.py();
    let children = intern!(py, "children");
    let single = |key: &Bound<'py, PyString>| -> PyResult<Option<Bound<'py, PyAny>>> {
        let Some(node) = fields.get_item(key)? else {
            return Ok(None);
        };
        let items = node.getattr(children)?.cast_into::<PyList>()?;
        if items.len() != 1 {
            return Ok(None);
        }
        Ok(Some(items.get_item(0)?))
    };
    let mut ids = [0u64; 3];
    for (out, key) in ids.iter_mut().zip([
        intern!(py, "EventID"),
        intern!(py, "EventRecordID"),
        intern!(py, "Level"),
    ]) {
        let Some(value) = single(key)? else {
            return Ok(None);
        };
        if !value.is_exact_instance_of::<PyInt>() {
            return Ok(None);
        }
        let Ok(number) = value.extract::<u64>() else {
            return Ok(None);
        };
        *out = number;
    }
    let Some(channel) = single(intern!(py, "Channel"))? else {
        return Ok(None);
    };
    let Some(computer) = single(intern!(py, "Computer"))? else {
        return Ok(None);
    };
    if !channel.is_exact_instance_of::<PyString>() || !computer.is_exact_instance_of::<PyString>() {
        return Ok(None);
    }
    let strip = intern!(py, "strip");
    let metadata = PyDict::new(py);
    for key in [
        intern!(py, "Version"),
        intern!(py, "Task"),
        intern!(py, "Opcode"),
        intern!(py, "Keywords"),
    ] {
        let Some(value) = single(key)? else {
            return Ok(None);
        };
        if value.is_exact_instance_of::<PyInt>() {
            metadata.set_item(key, value.str()?)?;
        } else if value.is_instance_of::<PyString>() {
            metadata.set_item(key, value.str()?.call_method0(strip)?)?;
        } else {
            return Ok(None);
        }
    }
    Ok(Some((
        ids[0],
        ids[1],
        ids[2],
        channel.call_method0(strip)?,
        computer.call_method0(strip)?,
        metadata,
    )))
}

/// Select only the fixed Tau attributes. Reuse output keys from the shared
/// schema and preserve both schema order and each node's attribute order.
#[pyfunction]
pub fn tau_system<'py>(
    fields: &Bound<'py, PyDict>,
    schema: &Bound<'py, PyDict>,
    scalar: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyDict>> {
    let py = fields.py();
    let attrs = intern!(py, "attrs");
    let mut selected = Vec::with_capacity(4);
    for (name, keys) in schema.iter() {
        let Some(node) = fields.get_item(name)? else {
            continue;
        };
        let keys = keys.cast::<PyDict>()?;
        for (attr, value) in node.getattr(attrs)?.cast::<PyDict>()?.iter() {
            if let Some(key) = keys.get_item(attr)? {
                selected.push((key, value));
            }
        }
    }
    // Call Python only after leaving the dictionary iterators. In particular
    // GUID and hex strings are subclasses with distinct normalization rules.
    let result = PyDict::new(py);
    for (key, value) in selected {
        if value.is_exact_instance_of::<PyString>() || value.is_instance_of::<PyInt>() {
            result.set_item(key, value)?;
        } else {
            result.set_item(key, scalar.call1((value,))?)?;
        }
    }
    Ok(result)
}
