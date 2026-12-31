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
    const INSERT:&str="INSERT INTO artifacts SELECT id,module,kind,source_path,timestamp_ns,data,attack,review_key FROM pending WHERE lane=? ";
    if let Some(scope) = scope {
        let project = project.ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err("missing timeline projection")
        })?;
        let last = db
            .call_method1("execute", ("SELECT coalesce(max(id),0) FROM artifacts",))?
            .call_method0("fetchone")?
            .get_item(0)?;
        let sql = format!(
            "{INSERT}AND (finding_key IS NULL OR rowid IN (\
            SELECT min(p.rowid) FROM pending p WHERE p.lane=? AND p.finding_key IS NOT NULL \
            AND NOT EXISTS (SELECT 1 FROM scan_finding_keys k WHERE k.scope=? \
            AND k.key=p.finding_key) GROUP BY p.finding_key)) ORDER BY rowid"
        );
        db.call_method1("execute", (sql, (lane, lane, scope)))?;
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
    m.add_function(wrap_pyfunction!(publish_lane, m)?)?;
    Ok(())
}
