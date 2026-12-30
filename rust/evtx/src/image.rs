//! Schedule immutable blocks. The caller serializes queue changes with its cache condition.
use pyo3::prelude::*;
use std::collections::VecDeque;

// Reflected Castagnoli polynomial used by VHDX headers and region tables.
const CRC32C: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = (c >> 1) ^ if c & 1 != 0 { 0x82f63b78 } else { 0 };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

#[pyfunction]
pub fn crc32c(py: Python<'_>, data: &[u8]) -> u32 {
    py.detach(|| {
        let mut crc = u32::MAX;
        for &byte in data {
            crc = (crc >> 8) ^ CRC32C[usize::from(crc as u8 ^ byte)];
        }
        !crc
    })
}

#[pyclass]
pub struct ReadQueue {
    count: usize,
    ahead: usize,
    cursor: usize,
    left: usize,
    urgent: VecDeque<usize>,
}

#[pymethods]
impl ReadQueue {
    #[new]
    fn new(count: usize, ahead: usize, first: usize) -> Self {
        let cursor = if ahead > 0 {
            first.min(count)
        } else {
            first.checked_rem(count).unwrap_or(0)
        };
        let left = if ahead > 0 {
            ahead.min(count - cursor)
        } else {
            count
        };
        Self {
            count,
            ahead,
            cursor,
            left,
            urgent: VecDeque::new(),
        }
    }

    fn follow(&mut self, index: usize) -> bool {
        if self.ahead == 0 {
            return false;
        }
        let end = self.cursor + self.left;
        if index.saturating_add(1) >= end
            || index.saturating_add(1).saturating_add(self.ahead) < end
        {
            self.cursor = index.saturating_add(1).min(self.count);
            self.left = self.ahead.min(self.count - self.cursor);
            return true;
        }
        false
    }

    fn push(&mut self, index: usize) {
        if !self.urgent.contains(&index) {
            self.urgent.push_back(index);
        }
    }

    fn take(&mut self) -> (Option<usize>, bool) {
        if let Some(i) = self.urgent.pop_front() {
            return (Some(i), true);
        }
        if self.left == 0 {
            return (None, false);
        }
        let index = self.cursor;
        self.left -= 1;
        self.cursor += 1;
        if self.cursor == self.count && self.ahead == 0 {
            self.cursor = 0;
        }
        (Some(index), false)
    }

    fn drain(&mut self) -> Vec<usize> {
        self.left = 0;
        self.urgent.drain(..).collect()
    }
}

// Read only regular RAW image files. No native file access is used for EWF or
// for parser requests; those retain their isolated decoder and broker.
#[cfg(unix)]
type Identity = (u64, u64, u64, i128, i128);

#[cfg(unix)]
fn identity(file: &std::fs::File) -> std::io::Result<Identity> {
    use std::os::unix::fs::MetadataExt;
    let st = file.metadata()?;
    if !st.is_file() {
        return Err(std::io::Error::other("not a regular RAW image"));
    }
    Ok((
        st.dev(),
        st.ino(),
        st.size(),
        i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec()),
        i128::from(st.ctime()) * 1_000_000_000 + i128::from(st.ctime_nsec()),
    ))
}

#[cfg(unix)]
#[pyfunction]
pub fn read_raw(
    py: Python<'_>,
    path: std::path::PathBuf,
    expected: Identity,
    start: u64,
    length: usize,
) -> PyResult<Bound<'_, pyo3::types::PyBytes>> {
    use std::io::{Error, Result};
    use std::os::unix::fs::FileExt;
    if start > expected.2 || length as u64 > expected.2 - start {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "outside logical image",
        ));
    }
    pyo3::types::PyBytes::new_with(py, length, |dst| {
        py.detach(move || -> Result<()> {
            let file = std::fs::File::open(path)?;
            if identity(&file)? != expected {
                return Err(Error::other("RAW source changed before block read"));
            }
            file.read_exact_at(dst, start)?;
            if identity(&file)? != expected {
                return Err(Error::other("RAW source changed during block read"));
            }
            Ok(())
        })?;
        Ok(())
    })
}
