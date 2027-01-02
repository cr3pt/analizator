//! Built-in detection rules. No path is opened by this module.
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyBytes, PyDict},
};
use regex::{Regex, RegexBuilder};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

#[pyclass(frozen)]
struct RansomSignals {
    rules: Vec<(String, Regex)>,
}
#[pymethods]
impl RansomSignals {
    #[new]
    fn new(patterns: Vec<(String, String)>) -> PyResult<Self> {
        let mut rules = vec![];
        for (key, pat) in patterns {
            rules.push((
                key,
                Regex::new(&pat).map_err(|e| PyValueError::new_err(e.to_string()))?,
            ));
        }
        Ok(Self { rules })
    }
    fn scan(&self, py: Python<'_>, text: &str, complete: bool) -> Vec<String> {
        py.detach(|| {
            self.rules
                .iter()
                .filter(|(_, r)| {
                    r.find(text)
                        .is_some_and(|m| complete || m.end() < text.len())
                })
                .map(|(k, _)| k.clone())
                .collect()
        })
    }
    fn classify(&self, s: HashSet<String>, nearby: bool) -> Option<&'static str> {
        let has = |k: &str| s.contains(k);
        let id = has("decryption_id");
        let identifiable = id || has("victim_id");
        let pressure = has("payment") || has("threat") || has("contact");
        if (has("encrypted") && (pressure || identifiable || nearby))
            || (has("recovery") && pressure)
            || ((has("decryption") || id) && pressure && (identifiable || nearby))
            || (id && nearby)
        {
            Some(if nearby {
                "possible_ransomware_impact"
            } else {
                "possible_ransom_note"
            })
        } else if id {
            Some("ransomware_decryption_id")
        } else if has("decryption") {
            Some("decryption_keyword")
        } else {
            None
        }
    }
}

#[pyclass(frozen)]
struct AuthRules {
    rules: Vec<(String, Regex, String, Vec<String>)>,
}
type AuthResult = (String, HashMap<String, String>, Vec<String>, &'static str);
#[pymethods]
impl AuthRules {
    #[new]
    fn new(patterns: Vec<(String, String, String, Vec<String>)>) -> PyResult<Self> {
        let mut rules = Vec::new();
        for (prog, pattern, kind, ids) in patterns {
            let rx = Regex::new(&pattern).map_err(|e| PyValueError::new_err(e.to_string()))?;
            rules.push((prog, rx, kind, ids));
        }
        Ok(Self { rules })
    }
    fn classify(&self, py: Python<'_>, prog: &str, msg: &str) -> Option<AuthResult> {
        py.detach(|| {
            for (p, rx, k, ids) in &self.rules {
                if p != prog {
                    continue;
                }
                let Some(hit) = rx.captures(msg) else {
                    continue;
                };
                let mut fields = HashMap::new();
                for name in rx.capture_names().flatten() {
                    if let Some(value) = hit.name(name) {
                        fields.insert(
                            name.trim_end_matches('2').to_owned(),
                            value.as_str().to_owned(),
                        );
                    }
                }
                let level = if k == "user_created"
                    || (k == "ssh_login" && fields.get("user").is_some_and(|s| s == "root"))
                {
                    "medium"
                } else {
                    "info"
                };
                return Some((k.clone(), fields, ids.clone(), level));
            }
            None
        })
    }
}

/// Compile Sigma's glob grammar, never interpret the literal portion as regex.
#[pyclass(frozen)]
struct SigmaGlob {
    rx: Regex,
}
#[pymethods]
impl SigmaGlob {
    #[new]
    fn new(pattern: &str, cased: bool) -> PyResult<Self> {
        let mut chars = pattern.chars().peekable();
        let mut expression = String::from(r"\A");
        while let Some(c) = chars.next() {
            match c {
                '*' => {
                    while chars.peek() == Some(&'*') {
                        chars.next();
                    }
                    expression.push_str(".*");
                }
                '?' => expression.push('.'),
                '\\' if matches!(chars.peek(), Some('*' | '?' | '\\')) => {
                    expression.push_str(&regex::escape(&chars.next().unwrap().to_string()))
                }
                _ => expression.push_str(&regex::escape(&c.to_string())),
            }
        }
        expression.push_str(r"\z");
        let rx = RegexBuilder::new(&expression)
            .case_insensitive(!cased)
            .dot_matches_new_line(true)
            .build()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { rx })
    }
    fn matches(&self, py: Python<'_>, text: &str) -> bool {
        if text.len() > 4096 {
            py.detach(|| self.rx.is_match(text))
        } else {
            self.rx.is_match(text)
        }
    }
}

#[pyfunction]
fn web_request(request: &str) -> HashMap<&'static str, String> {
    static REQUEST: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\A([A-Z]{1,24}) ([^ \t\r\n\x0b\x0c]+)(?: (HTTP/[0-9](?:\.[0-9])?))?\z")
            .unwrap()
    });
    static QUERY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)[?#;]|%(?:3f|23|3b)|\\").unwrap());
    let mut fields = HashMap::new();
    if let Some(hit) = REQUEST.captures(request) {
        fields.insert("method", hit[1].to_owned());
        if let Some(protocol) = hit.get(3) {
            fields.insert("protocol", protocol.as_str().to_owned());
        }
        let target = QUERY.splitn(&hit[2], 2).next().unwrap_or("");
        if target.len() <= 1024
            && target.starts_with('/')
            && !target.starts_with("//")
            && target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~%!$&'()*+,=:@-".contains(&b))
        {
            fields.insert("request_path", target.to_owned());
        }
    }
    fields
}

#[pyfunction]
fn mail_store(head: &[u8], name: &str) -> Option<&'static str> {
    static HEADER: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(r"(?im-u)^(Received|From|Return-Path|Delivered-To|MIME-Version|Message-ID|Date|Subject|To|X-[\w-]+|DKIM-Signature|Authentication-Results|ARC-[\w-]+):").unwrap()
    });
    static EMLX: LazyLock<regex::bytes::Regex> =
        LazyLock::new(|| regex::bytes::Regex::new(r"(?-u)^\d{1,12}\s*\n").unwrap());
    if head.starts_with(b"!BDN") {
        return Some(match head.get(8..10) {
            Some(b"SO") => "ost",
            Some(b"AB") => "pab",
            _ => "pst",
        });
    }
    if head.starts_with(b"From ") && head[..head.len().min(1000)].contains(&10) {
        return Some("mbox");
    }
    if name.ends_with(".olm") && head.starts_with(b"PK\x03\x04") {
        return Some("olm");
    }
    if name.ends_with(".msg") && head.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return Some("msg");
    }
    if name.ends_with(".emlx") && EMLX.is_match(head) {
        return Some("emlx");
    }
    if name.ends_with(".eml") && HEADER.is_match(&head[..head.len().min(4096)]) {
        return Some("eml");
    }
    None
}

#[pyfunction]
fn history_schema(
    tables: &Bound<'_, PyDict>,
    columns: &Bound<'_, PyAny>,
) -> PyResult<Option<&'static str>> {
    let has = |name: &str, first: &str, second: &str| -> PyResult<bool> {
        if !tables
            .get_item(name)?
            .is_some_and(|t| t.eq("table").unwrap_or(false))
        {
            return Ok(false);
        }
        let cols = columns.call1((name,))?;
        Ok(cols.contains(first)? && cols.contains(second)?)
    };
    if has("moz_places", "id", "url")? && has("moz_historyvisits", "place_id", "visit_date")? {
        return Ok(Some("firefox"));
    }
    if has("history_items", "id", "url")? && has("history_visits", "history_item", "visit_time")? {
        return Ok(Some("safari"));
    }
    if has("urls", "id", "url")? && has("visits", "url", "visit_time")? {
        for name in ["downloads", "downloads_url_chains"] {
            if let Some(value) = tables.get_item(name)? {
                if value.ne("table")? {
                    return Ok(None);
                }
            }
        }
        return Ok(Some("chromium"));
    }
    Ok(None)
}

#[pyfunction]
fn tcc_decision(
    value: &Bound<'_, PyAny>,
    modern: bool,
    sensitive: bool,
    apple: bool,
) -> PyResult<Vec<String>> {
    let decision = if !modern {
        if value.eq(1)? {
            "allowed".to_string()
        } else {
            "denied".to_string()
        }
    } else if value.is_instance_of::<pyo3::types::PyInt>() {
        match value.extract::<i64>() {
            Ok(0) => "denied".into(),
            Ok(1) => "unknown".into(),
            Ok(2) => "allowed".into(),
            Ok(3) => "limited".into(),
            _ => format!("other:{}", value.str()?),
        }
    } else {
        "unknown".into()
    };
    let medium = sensitive && !apple && matches!(decision.as_str(), "allowed" | "limited");
    Ok(vec![decision, (if medium { "medium" } else { "info" }).to_owned()])
}

#[pyfunction]
fn utmp_record<'py>(
    py: Python<'py>,
    b: &[u8],
    offset: u64,
    types: &Bound<'py, PyDict>,
    ip: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyDict>>> {
    if b.len() < 364 {
        return Err(PyValueError::new_err("short utmp record"));
    }
    let signed = |p: usize| i32::from_le_bytes(b[p..p + 4].try_into().unwrap());
    let short = |p: usize| i16::from_le_bytes(b[p..p + 2].try_into().unwrap());
    let Some(kind) = types.get_item(short(0))? else {
        return Ok(None);
    };
    let row = PyDict::new(py);
    row.set_item("type", kind)?;
    row.set_item("pid", signed(4))?;
    for (name, start, end) in [
        ("line", 8, 40),
        ("id", 40, 44),
        ("user", 44, 76),
        ("host", 76, 332),
    ] {
        let text = b[start..end].split(|v| *v == 0).next().unwrap_or_default();
        row.set_item(
            name,
            PyBytes::new(py, text).call_method1("decode", ("utf-8", "backslashreplace"))?,
        )?;
    }
    row.set_item("ip", ip.call1((PyBytes::new(py, &b[348..364]),))?)?;
    row.set_item("session", signed(336))?;
    row.set_item("exit", vec![short(332), short(334)])?;
    let sec = i64::from(signed(340));
    let us = u32::from_le_bytes(b[344..348].try_into().unwrap());
    row.set_item(
        "time_ns",
        (sec > 0).then_some(sec * 1_000_000_000 + i64::from(us.min(999999)) * 1000),
    )?;
    row.set_item("offset", offset)?;
    Ok(Some(row))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<AuthRules>()?;
    m.add_class::<RansomSignals>()?;
    m.add_class::<SigmaGlob>()?;
    m.add_function(wrap_pyfunction!(web_request, m)?)?;
    m.add_function(wrap_pyfunction!(mail_store, m)?)?;
    m.add_function(wrap_pyfunction!(history_schema, m)?)?;
    m.add_function(wrap_pyfunction!(tcc_decision, m)?)?;
    m.add_function(wrap_pyfunction!(utmp_record, m)?)?;
    Ok(())
}
