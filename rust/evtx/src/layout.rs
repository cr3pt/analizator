//! Frame only structurally valid events. BinXML errors and slack recovery
//! remain separate: a broken payload must not hide a later event.
use pyo3::prelude::*;

fn word(data: &[u8], off: usize) -> usize {
    u16::from_le_bytes([data[off], data[off + 1]]) as usize
}
fn number(data: &[u8], off: usize) -> usize {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize
}

#[pyfunction]
fn event_frames(chunk: &[u8]) -> Option<(usize, Vec<(usize, usize, u64, u64)>)> {
    if chunk.len() != 65536 {
        return None;
    }
    let free = number(chunk, 48).clamp(512, 65536);
    let mut pos = 512;
    let mut frames = Vec::new();
    while pos + 24 <= free && &chunk[pos..pos + 4] == b"**\0\0" {
        let size = number(chunk, pos + 4);
        if size < 28 || size > free - pos || number(chunk, pos + size - 4) != size {
            break;
        }
        let id = u64::from_le_bytes(chunk[pos + 8..pos + 16].try_into().ok()?);
        let time = u64::from_le_bytes(chunk[pos + 16..pos + 24].try_into().ok()?);
        frames.push((pos, size, id, time));
        pos += (size + 7) & !7;
    }
    Some((free, frames))
}

type IndexRange = (usize, usize, usize, usize, bool);

// Emit offsets, never allocate according to untrusted on-disk lengths.
// On invalid live entries let the reference iterator emit its valid prefix
// and original diagnostic. Invalid slack candidates advance by eight bytes.
#[pyfunction]
fn index_ranges(
    py: Python<'_>,
    buf: &[u8],
    hdr: usize,
    used: bool,
    slack: bool,
) -> Option<Vec<IndexRange>> {
    if buf.len() > 65536 || hdr > buf.len().saturating_sub(12) || buf.len() < 12 {
        return None;
    }
    py.detach(|| {
        let mut off = hdr.checked_add(number(buf, hdr))?;
        let mut ranges = Vec::new();
        for carved in [false, true] {
            if (!carved && !used) || (carved && !slack) {
                continue;
            }
            if used && carved {
                off = off.checked_add(7)? & !7;
            }
            let end = if !used {
                buf.len()
            } else {
                hdr.saturating_add(number(buf, hdr + if carved { 8 } else { 4 }))
                    .min(buf.len())
            };
            while off < end {
                if end - off < 16 {
                    if carved {
                        break;
                    }
                    return None;
                }
                let len = word(buf, off + 8);
                let flags = word(buf, off + 12);
                let key = word(buf, off + 10);
                let start = word(buf, off);
                let size = word(buf, off + 2);
                let bounds = len >= 16 && len % 8 == 0 && len <= end - off;
                if !carved && bounds && flags & 2 != 0 {
                    off += len;
                    break;
                }
                if !bounds
                    || key + 16 > len
                    || (size != 0 && (start < 16 || start + size > len))
                    || (carved && (flags & !1 != 0 || key == 0))
                {
                    if !carved {
                        return None;
                    }
                    off += 8;
                    continue;
                }
                ranges.push((
                    off + 16,
                    off + 16 + key,
                    off + start,
                    off + start + size,
                    carved,
                ));
                off += len;
            }
        }
        Some(ranges)
    })
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(event_frames, m)?)?;
    m.add_function(wrap_pyfunction!(index_ranges, m)?)?;
    Ok(())
}
