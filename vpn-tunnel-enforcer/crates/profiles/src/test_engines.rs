//! Test-only, explicitly supplied native tools for config checks. No discovery
//! on PATH, no download, and no effect on application engine selection.
use std::path::PathBuf;

pub(crate) fn bundled(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../resources")
        .join(name);
    (cfg!(windows) && path.is_file()).then_some(path)
}

pub(crate) fn checker(variable: &str, windows_name: &str) -> Option<PathBuf> {
    let Some(path) = std::env::var_os(variable) else {
        return bundled(windows_name);
    };
    let path = PathBuf::from(path);
    assert!(
        path.is_absolute() && path.is_file(),
        "{variable} must be an absolute path to a verified executable"
    );
    Some(path)
}
