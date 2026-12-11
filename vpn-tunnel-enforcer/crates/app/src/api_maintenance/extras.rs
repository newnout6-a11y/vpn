//! Only collect the two rotating event files and the current user's helper lines.
//! Forensics applies its shared Log redactor and owns the archive's single commit.
use std::io::{self, Read as _};
use std::path::Path;

use vpnte_forensics::export::SupportLogs;

use crate::api_logs::ServiceAnswer;
use crate::svc_journal;

/// A generation rotates after the last complete line, so allow one cap of headroom.
/// Skip a malformed or unbounded file rather than loading it or exporting a prefix.
fn read_events(path: &Path) -> io::Result<String> {
    const LIMIT: u64 = 2 * svc_journal::CAP_BYTES;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut raw = String::new();
    std::fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut raw)?;
    if raw.len() as u64 > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(raw)
}

pub(crate) fn gather(root: &Path, service: Option<ServiceAnswer>) -> SupportLogs {
    let events = |name| match read_events(&root.join(name)) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!(file = name, error = %e, "support archive: journal unreadable");
            None
        }
    };
    let service = match service {
        Some(ServiceAnswer::Lines(log)) => {
            let mut body = String::new();
            if log.truncated {
                body.push_str("[older lines not included]\n");
            }
            for line in log.lines {
                body.push_str(&line.text);
                body.push('\n');
            }
            Some(body)
        }
        _ => None,
    };
    SupportLogs {
        previous_events: events(svc_journal::PREVIOUS),
        events: events(svc_journal::FILE),
        service,
    }
}
