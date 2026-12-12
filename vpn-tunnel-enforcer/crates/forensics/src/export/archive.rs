//! The streamed ZIP: a partial file in the destination directory, every entry redacted as it is
//! written, renamed over the destination only when complete (no staging directory, B-16). Any
//! error, cancellation or drop removes the partial file; the previous destination stays.
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::Value;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use vpnte_base::{AppError, AppResult};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use super::redaction::{Policy, Redactor};
use super::{ExportProgress, ExportStage, NoticeSink, cleanup_notice};

/// Do not downgrade an oversized structured document to free-text redaction.
const JSON_PARSE_MAX: u64 = 16 * 1024 * 1024;
/// Larger text records cannot be redacted piecemeal. Exclude the whole file
/// before starting its archive entry rather than leaking an unredacted suffix.
const LINE_MAX: u64 = 1024 * 1024;
/// Target for each synchronous text-redaction pass. A credential continued on the
/// next line stays in the same pass, even across a batch boundary.
const LOG_BATCH: usize = 4096;
/// Rename attempts when a scanner briefly holds the new file (sharing violation / access denied).
const RENAME_ATTEMPTS: u32 = 10;

/// A file left out of the archive, with a machine-readable reason.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(super) struct Excluded {
    pub name: String,
    pub reason: &'static str,
}

/// The archive file while it is written; removed on drop unless committed.
pub(super) struct Partial {
    path: PathBuf,
    committed: bool,
    notices: Option<NoticeSink>,
}

impl Partial {
    /// Creates `.<dest name>.<random>.partial` next to `dest` (same volume, so the commit is a
    /// rename).
    pub(super) fn create(dest: &Path, notices: Option<NoticeSink>) -> AppResult<(Self, File)> {
        let dir = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "diagnostics.zip".into());
        let mut hasher = std::hash::RandomState::new().build_hasher();
        hasher.write_u128(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
        );
        let path = dir.join(format!(".{name}.{:016x}.partial", hasher.finish()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let partial = Self {
            path,
            committed: false,
            notices,
        };
        Ok((partial, file))
    }

    /// Replaces `dest` with the finished archive.
    pub(super) fn commit(mut self, dest: &Path) -> AppResult<()> {
        let mut attempt = 0;
        loop {
            match std::fs::rename(&self.path, dest) {
                Ok(()) => {
                    self.committed = true;
                    return Ok(());
                }
                Err(e)
                    if attempt + 1 < RENAME_ATTEMPTS
                        && matches!(e.raw_os_error(), Some(5 | 32)) =>
                {
                    attempt += 1;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                // F-178 / owner §10.6 «A»: never silent. No result reaches the UI on this path,
                // so the user gets one notification.
                tracing::warn!("diagnostics export: partial archive not removed: {e}");
                if let Some(sink) = &self.notices {
                    sink(cleanup_notice());
                }
            }
        }
    }
}

/// The ZIP being written: entries, exclusions, progress and the archive's redactor.
pub(super) struct Archive {
    zip: ZipWriter<BufWriter<File>>,
    options: SimpleFileOptions,
    cancel: CancellationToken,
    progress: watch::Sender<ExportProgress>,
    pub(super) redactor: Redactor,
    pub(super) entries: Vec<String>,
    pub(super) excluded: Vec<Excluded>,
}

impl Archive {
    pub(super) fn new(
        file: File,
        redactor: Redactor,
        cancel: CancellationToken,
        progress: watch::Sender<ExportProgress>,
        modified: zip::DateTime,
    ) -> Self {
        let options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .last_modified_time(modified);
        Self {
            zip: ZipWriter::new(BufWriter::new(file)),
            options,
            cancel,
            progress,
            redactor,
            entries: Vec::new(),
            excluded: Vec::new(),
        }
    }

    /// Checked before every entry, log batch and streamed record.
    pub(super) fn check(&self) -> AppResult<()> {
        if self.cancel.is_cancelled() {
            Err(AppError::cancelled())
        } else {
            Ok(())
        }
    }

    /// Announces the next section.
    pub(super) fn stage(&self, stage: ExportStage) -> AppResult<()> {
        self.check()?;
        self.progress.send_modify(|p| p.stage = stage);
        Ok(())
    }

    fn start(&mut self, name: &str) -> AppResult<()> {
        self.check()?;
        self.zip.start_file(name, self.options).map_err(zip_err)?;
        self.entries.push(name.to_string());
        self.progress.send_modify(|p| p.entries += 1);
        Ok(())
    }

    fn write(&mut self, data: &[u8]) -> AppResult<()> {
        for chunk in data.chunks(64 * 1024) {
            self.check()?;
            self.zip.write_all(chunk)?;
            self.progress.send_modify(|p| p.bytes += chunk.len() as u64);
        }
        Ok(())
    }

    /// An entry from memory, written as is (our own documents).
    pub(super) fn bytes(&mut self, name: &str, data: &[u8]) -> AppResult<()> {
        self.start(name)?;
        self.write(data)
    }

    /// The app journal is JSONL, not arbitrary log text. Never include a torn last
    /// record or a malformed line as free text: it can contain a partial credential.
    pub(super) fn events(&mut self, name: &str, text: &str) -> AppResult<()> {
        self.start(name)?;
        for line in text.lines() {
            self.check()?;
            let Ok(mut event @ Value::Object(_)) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            // Msg.args uses an array of name/value pairs in current builds.
            // Older map-shaped fields are already covered by the JSON walker.
            for field in ["title", "body"] {
                if let Some(pairs) = event
                    .get_mut(field)
                    .and_then(|v| v.get_mut("args"))
                    .and_then(Value::as_array_mut)
                {
                    for pair in pairs {
                        if let Some(pair) = pair.as_array_mut()
                            && pair
                                .first()
                                .and_then(Value::as_str)
                                .is_some_and(vpnte_core::redact::is_secret_field)
                        {
                            for value in pair.iter_mut().skip(1) {
                                *value = Value::String(vpnte_core::redact::REDACTED.into());
                            }
                        }
                    }
                }
            }
            self.redactor.json(&mut event, Policy::Log);
            let mut record = serde_json::to_vec(&event).map_err(AppError::internal)?;
            record.push(b'\n');
            self.write(&record)?;
        }
        Ok(())
    }

    /// The app log tail can hold a MiB of records. Redact bounded batches instead of
    /// pinning the export resource for an entire set of log tails after cancellation.
    pub(super) fn log_text(&mut self, text: &str) -> AppResult<String> {
        scrub_log(text, |batch| {
            self.check()?;
            Ok(self.redactor.text(batch, Policy::Log))
        })
    }

    /// A JSON document, redacted with `policy`, pretty-printed.
    pub(super) fn json(&mut self, name: &str, mut v: Value, policy: Policy) -> AppResult<()> {
        self.check()?;
        self.redactor.json(&mut v, policy);
        self.check()?;
        let data = crate::pretty_json(&v).map_err(AppError::internal)?;
        self.bytes(name, &data)
    }

    /// Leaves `name` out and says so in a `<name>.excluded.txt` entry (fail closed, AT-08-010).
    pub(super) fn exclude(&mut self, name: &str, reason: &'static str) -> AppResult<()> {
        self.excluded.push(Excluded {
            name: name.to_string(),
            reason,
        });
        let note = format!(
            "Артефакт {name} не включён в архив: не удалось прочитать и отредактировать как текст.\nПричина: {reason}\n"
        );
        self.bytes(&format!("{name}.excluded.txt"), note.as_bytes())
    }

    /// Lists a raw capture as excluded (no note: it is never exported, by policy).
    pub(super) fn skip(&mut self, name: &str, reason: &'static str) {
        self.excluded.push(Excluded {
            name: name.to_string(),
            reason,
        });
    }

    /// A file from disk: `.json` parsed and walked, `.ndjson` / `.jsonl` line by line as JSON,
    /// anything else line by line as text. A file that is not UTF-8 is excluded whole; nothing
    /// of it enters the archive. Returns whether it was included.
    pub(super) fn file(&mut self, name: &str, path: &Path, policy: Policy) -> AppResult<bool> {
        self.check()?;
        let mut file = match vpnte_core::paths::open_plain_input(path) {
            Ok(f) => f,
            Err(_) => {
                self.exclude(name, "unreadable")?;
                return Ok(false);
            }
        };
        // A log may keep growing or rotate between inspection and export. Use
        // the exact same handle, and only the prefix present when we opened it.
        let size = file.metadata()?.len();
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".json") {
            if size > JSON_PARSE_MAX {
                self.exclude(name, "json-too-large")?;
                return Ok(false);
            }
            let mut bytes = Vec::new();
            (&mut file).take(size).read_to_end(&mut bytes)?;
            self.check()?;
            let snapshot = policy == Policy::Data && name.starts_with("snapshots/");
            if let Ok(v) = serde_json::from_slice::<Value>(crate::strip_bom(&bytes))
                && (!snapshot || v.is_object())
            {
                self.json(name, v, policy)?;
                return Ok(true);
            }
            // A torn snapshot cannot be walked by field. A fallback to plain
            // text could expose the old WinHTTP/WinINet proxy or PAC contents.
            if snapshot {
                self.exclude(name, "invalid-snapshot")?;
                return Ok(false);
            }
            // Preserve the damaged-text diagnostics contract for malformed JSON.
            file.rewind()?;
        }
        let exclusion = match inspect(&mut file, size, &self.cancel) {
            Ok(reason) => reason,
            Err(_) if self.cancel.is_cancelled() => return Err(AppError::cancelled()),
            Err(_) => Some("unreadable"),
        };
        if let Some(reason) = exclusion {
            self.exclude(name, reason)?;
            return Ok(false);
        }
        file.rewind()?;
        let json_lines = lower.ends_with(".ndjson") || lower.ends_with(".jsonl");
        self.lines(name, file.take(size), json_lines, policy)?;
        Ok(true)
    }

    /// Streams a file line by line (`\r\n` becomes `\n`, blank lines are kept).
    fn lines(
        &mut self,
        name: &str,
        input: impl Read,
        json_lines: bool,
        policy: Policy,
    ) -> AppResult<()> {
        let mut reader = BufReader::new(input);
        self.start(name)?;
        let mut buf = Vec::new();
        let mut n = 0u64;
        loop {
            if !read_record(&mut reader, &mut buf)? {
                break;
            }
            // A writer changed an already inspected record in place. Drop the
            // entire partial archive instead of publishing unchecked content.
            if unacceptable(&buf).is_some() {
                return Err(io::Error::other("diagnostic input changed during export").into());
            }
            n += 1;
            self.check()?;
            let mut line = buf.as_slice();
            if n == 1 {
                line = crate::strip_bom(line);
            }
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            // Validated above; a writer still appending may leave a torn last character.
            let text = String::from_utf8_lossy(line);
            let mut out = if text.trim().is_empty() {
                String::new()
            } else if json_lines {
                self.redactor.ndjson_line(&text, policy)
            } else {
                self.redactor.text(&text, policy)
            };
            out.push('\n');
            self.write(out.as_bytes())?;
        }
        Ok(())
    }

    /// Finishes the ZIP and flushes it to disk; the file is closed before the commit rename.
    pub(super) fn finish(self) -> AppResult<()> {
        let mut writer = self.zip.finish().map_err(zip_err)?;
        writer.flush()?;
        let file = writer
            .into_inner()
            .map_err(|e| AppError::from(e.into_error()))?;
        file.sync_all()?;
        Ok(())
    }
}

fn read_record(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> io::Result<bool> {
    buf.clear();
    Ok(reader.take(LINE_MAX + 1).read_until(b'\n', buf)? != 0)
}

/// A writer can legitimately leave one partial UTF-8 character at the end.
fn unacceptable(buf: &[u8]) -> Option<&'static str> {
    if buf.len() as u64 > LINE_MAX {
        return Some("line-too-long");
    }
    match std::str::from_utf8(buf) {
        Ok(_) => None,
        Err(e) if e.error_len().is_none() && !buf.ends_with(b"\n") => None,
        Err(_) => Some("not-utf8"),
    }
}

fn inspect(
    file: &mut File,
    size: u64,
    cancel: &CancellationToken,
) -> io::Result<Option<&'static str>> {
    let mut reader = BufReader::new(file.take(size));
    let mut buf = Vec::new();
    while read_record(&mut reader, &mut buf)? {
        if cancel.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(reason) = unacceptable(&buf) {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

/// Text in logs is normally already scrubbed per record. Keep the extra pass over
/// loaded logs equivalent for assignments with whitespace around ':' / '=', HTTP
/// authentication and resolver errors. In particular never split "Bearer\\nVALUE".
pub(super) fn scrub_log(
    text: &str,
    mut redact: impl FnMut(&str) -> AppResult<String>,
) -> AppResult<String> {
    let mut out = String::with_capacity(text.len());
    let mut start = 0;
    let mut end = 0;
    let mut previous: &str = "";
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            if end - start >= LOG_BATCH
                && !trimmed.starts_with([':', '='])
                && !previous.ends_with([':', '='])
                && !["basic", "bearer", "digest", "negotiate"]
                    .iter()
                    .any(|scheme| {
                        previous
                            .get(previous.len().saturating_sub(scheme.len())..)
                            .is_some_and(|tail| tail.eq_ignore_ascii_case(scheme))
                    })
            {
                out.push_str(&redact(&text[start..end])?);
                start = end;
            }
            previous = trimmed;
        }
        end += line.len();
    }
    out.push_str(&redact(&text[start..])?);
    Ok(out)
}

fn zip_err(e: zip::result::ZipError) -> AppError {
    match e {
        zip::result::ZipError::Io(io) => io.into(),
        other => AppError::internal(other),
    }
}
