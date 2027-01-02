//! Run inside the coordinator's existing SQLite transaction. Never open
//! another connection, commit a partial checkpoint or retain case handles.
use pyo3::prelude::*;

#[pyfunction]
fn publish_lane(
    db: &Bound<'_, PyAny>,
    lane: i64,
    scope: Option<&str>,
    project: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    publish(db, lane, scope, project, false)
}

// The coordinator enforces unique non-null identities in the TEMP table.
// Preserve the original entry point for callers with unindexed pending rows.
#[pyfunction]
fn publish_unique_lane(
    db: &Bound<'_, PyAny>,
    lane: i64,
    scope: Option<&str>,
    project: Option<&Bound<'_, PyAny>>,
) -> PyResult<()> {
    publish(db, lane, scope, project, true)
}

fn publish(
    db: &Bound<'_, PyAny>,
    lane: i64,
    scope: Option<&str>,
    project: Option<&Bound<'_, PyAny>>,
    unique_pending: bool,
) -> PyResult<()> {
    const INSERT:&str="INSERT INTO artifacts SELECT id,module,kind,source_path,timestamp_ns,data,attack,review_key FROM pending WHERE lane=? ";
    if let Some(scope) = scope {
        let project = project.ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("missing timeline projection")
        })?;
        let last = db
            .call_method1("execute", ("SELECT coalesce(max(id),0) FROM artifacts",))?
            .call_method0("fetchone")?
            .get_item(0)?;
        if unique_pending {
            let sql = format!(
                "{INSERT}AND (finding_key IS NULL OR NOT EXISTS (SELECT 1 FROM scan_finding_keys k \
                WHERE k.scope=? AND k.key=pending.finding_key)) ORDER BY rowid"
            );
            db.call_method1("execute", (sql, (lane, scope)))?;
        } else {
            let sql = format!(
                "{INSERT}AND (finding_key IS NULL OR rowid IN (\
            SELECT min(p.rowid) FROM pending p WHERE p.lane=? AND p.finding_key IS NOT NULL \
            AND NOT EXISTS (SELECT 1 FROM scan_finding_keys k WHERE k.scope=? \
            AND k.key=p.finding_key) GROUP BY p.finding_key)) ORDER BY rowid"
            );
            db.call_method1("execute", (sql, (lane, lane, scope)))?;
        }
        project.call1((db, scope, last))?;
        db.call_method1(
            "execute",
            (
                "INSERT OR IGNORE INTO scan_finding_keys SELECT ?,finding_key \
            FROM pending WHERE lane=? AND finding_key IS NOT NULL",
                (scope, lane),
            ),
        )?;
    } else {
        db.call_method1("execute", (format!("{INSERT}ORDER BY rowid"), (lane,)))?;
    }
    db.call_method1("execute", ("DELETE FROM pending WHERE lane=?", (lane,)))?;
    Ok(())
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("RESULTS_ABI", env!("RESULTS_ABI"))?;
    m.add_function(wrap_pyfunction!(macb_rows, m)?)?;
    m.add_function(wrap_pyfunction!(publish_unique_lane, m)?)?;
    m.add_function(wrap_pyfunction!(publish_lane, m)?)?;
    Ok(())
}

type FileTimes = (i64, [Py<PyAny>; 4]);
type MacbRow = (i64, i64, String);

/// One event per distinct signed nanosecond, in first-observed MACB order.
/// Reject bool, int subclasses and out-of-range values just like the case writer.
#[pyfunction]
fn macb_rows(py: Python<'_>, files: Vec<FileTimes>) -> Vec<MacbRow> {
    let mut rows = Vec::with_capacity(files.len());
    for (fid, times) in files {
        let mut events = [(0i64, *b"...."); 4];
        let mut used = 0;
        for (i, value) in times.iter().enumerate() {
            let Ok(number) = value.bind(py).cast_exact::<pyo3::types::PyInt>() else {
                continue;
            };
            let Ok(ns) = number.extract::<i64>() else {
                continue;
            };
            let pos = events[..used]
                .iter()
                .position(|e| e.0 == ns)
                .unwrap_or(used);
            if pos == used {
                events[pos].0 = ns;
                used += 1;
            }
            events[pos].1[i] = b"MACB"[i];
        }
        for (ns, flags) in &events[..used] {
            rows.push((fid, *ns, String::from_utf8_lossy(flags).into_owned()));
        }
    }
    rows
}
