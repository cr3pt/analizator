//! Common EventData shape. Build both maps privately so a fallback never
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

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(flat_fields, m)?)?;
    Ok(())
}
