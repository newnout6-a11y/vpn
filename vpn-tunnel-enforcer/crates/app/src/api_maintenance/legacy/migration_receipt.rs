//! Defensive admission for an explicit old-folder cleanup. The writer is app::import::run::Marker.
use serde::Deserialize;
use std::{collections::BTreeMap, fs::File, io::Read, path::Path};
const MAX: u64 = 64 * 1024;
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Source {
    Electron,
    None,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Receipt {
    schema_version: u32,
    #[serde(rename = "importedAt")]
    _at: u64,
    pub(super) source: Source,
    #[serde(rename = "imported")]
    _imported: BTreeMap<String, u64>,
    pub(super) locked: u64,
    #[serde(rename = "dropped")]
    _dropped: u64,
}
impl Receipt {
    pub(super) fn read(path: &Path) -> Option<Self> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX {
            return None;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return None;
            }
        }
        let mut bytes = Vec::new();
        File::open(path)
            .ok()?
            .take(MAX + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX {
            return None;
        }
        let parsed: Self = serde_json::from_slice(&bytes).ok()?;
        (parsed.schema_version == 1).then_some(parsed)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[test]
    fn only_a_current_complete_receipt_can_describe_remaining_values() {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vpnte-import-receipt-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("migration.json");
        assert!(Receipt::read(&path).is_none());
        assert!(Receipt::read(&dir).is_none());
        let valid = serde_json::json!({"schemaVersion":1,"importedAt":123,"source":"electron","imported":{"settings.json":1},"locked":0,"dropped":0});
        for (key, bad) in [
            ("schemaVersion", serde_json::json!(2)),
            ("source", serde_json::json!("unknown")),
            ("locked", serde_json::json!("zero")),
            ("locked", serde_json::json!(-1)),
            ("dropped", serde_json::Value::Null),
        ] {
            let mut v = valid.clone();
            v[key] = bad;
            std::fs::write(&path, v.to_string()).unwrap();
            assert!(Receipt::read(&path).is_none());
        }
        for raw in [b"{".as_slice(), br#"{"locked":0}"#, b"{}"] {
            std::fs::write(&path, raw).unwrap();
            assert!(Receipt::read(&path).is_none());
        }
        std::fs::write(&path, vec![b' '; MAX as usize + 1]).unwrap();
        assert!(Receipt::read(&path).is_none());
        std::fs::write(&path, valid.to_string()).unwrap();
        let r = Receipt::read(&path).unwrap();
        assert_eq!(r.source, Source::Electron);
        assert_eq!(r.locked, 0);
        let mut pending = valid;
        pending["locked"] = 2.into();
        std::fs::write(&path, pending.to_string()).unwrap();
        assert_eq!(Receipt::read(&path).unwrap().locked, 2);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
