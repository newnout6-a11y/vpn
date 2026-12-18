//! `events.jsonl` + `events.1.jsonl` in the data folder: one JSON record per line, a new
//! generation once the current one passes the cap (so the journal stays under twice the cap).
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use super::MAX_RECORDS;
use super::record::Record;

/// The current generation.
pub const FILE: &str = "events.jsonl";
/// The previous generation.
pub const PREVIOUS: &str = "events.1.jsonl";
/// Size at which a new generation starts.
pub const CAP_BYTES: u64 = 512 * 1024;

/// The two generations in one folder.
pub struct EventFile {
    current: PathBuf,
    previous: PathBuf,
    cap: u64,
}

impl EventFile {
    pub fn new(dir: &Path, cap: u64) -> Self {
        Self {
            current: dir.join(FILE),
            previous: dir.join(PREVIOUS),
            cap,
        }
    }

    /// Either generation exists (a cleared journal still does: it is not seeded again).
    pub fn exists(&self) -> bool {
        self.current.exists() || self.previous.exists()
    }

    /// Every readable record, oldest first; a damaged line (a write cut by a crash) is skipped.
    pub fn read(&self) -> Vec<Record> {
        let mut records = VecDeque::new();
        for path in [&self.previous, &self.current] {
            let bytes = match generation_tail(path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    tracing::warn!(error = %e, "event generation could not be read");
                    continue;
                }
            };
            for raw in bytes.split(|&b| b == b'\n') {
                if let Ok(row) = serde_json::from_slice::<Record>(raw) {
                    if records.len() == MAX_RECORDS {
                        records.pop_front();
                    }
                    records.push_back(row);
                }
            }
        }
        let mut records: Vec<Record> = records.into();
        // Damaged generations may contain repeated or exhausted row keys.
        // Keep the readable records, not the broken counter. Do not repair
        // historical files on disk just because the journal was opened.
        if records.first().is_some_and(|r| r.seq == 0)
            || records.last().is_some_and(|r| r.seq > u64::MAX / 2)
            || records.windows(2).any(|w| w[0].seq >= w[1].seq)
        {
            for (i, row) in records.iter_mut().enumerate() {
                row.seq = i as u64 + 1;
            }
        }
        records
    }

    /// Appends `record`; `true` when the current generation passed the cap and became the
    /// previous one.
    pub fn append(&self, record: &Record) -> io::Result<bool> {
        let mut line = serde_json::to_vec(record).map_err(io::Error::other)?;
        line.push(b'\n');
        if line.len() as u64 >= CAP_BYTES {
            return Err(io::Error::other("event exceeds the generation budget"));
        }
        if let Some(parent) = self.current.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&self.current)?;
        // A line cut by a crash must not swallow the next one.
        if !ends_with_newline(&mut file)? {
            line.insert(0, b'\n');
        }
        file.write_all(&line)?;
        let size = file.metadata()?.len();
        drop(file);
        if size < self.cap {
            return Ok(false);
        }
        fs::rename(&self.current, &self.previous)?;
        Ok(true)
    }

    /// Empties the journal: the previous generation deleted, the current one truncated.
    pub fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.previous) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        File::create(&self.current).map(drop)
    }
}

/// Rotation happens after a complete line, so allow one full cap of
/// overshoot. For an older oversized generation, load only recent complete
/// records; neither an oversized line nor a concurrently growing log can
/// turn startup into an unbounded allocation.
fn generation_tail(path: &Path) -> io::Result<Vec<u8>> {
    const LIMIT: u64 = 2 * CAP_BYTES;
    let mut file = vpnte_core::paths::open_plain_input(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(LIMIT + 1);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(len - start).read_to_end(&mut bytes)?;
    if start > 0 {
        let first = bytes
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| i + 1);
        bytes.drain(..first);
    }
    Ok(bytes)
}

fn ends_with_newline(file: &mut File) -> io::Result<bool> {
    if file.metadata()?.len() == 0 {
        return Ok(true);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}
