//! Installer smoke test. Use a private child under the resolved data root
//! to test its writability, not the owner's live documents. Never start an
//! engine or run an Electron import. Validating signed binaries and launching
//! installed engines are separate installer checks, not claimed here.
use std::fs;
use std::path::{Path, PathBuf};

use vpnte_core::paths::{DataDirs, open_plain_input};

use super::system::app_err;
use crate::args::Args;
use crate::svc_core;

const ENGINE_FILES: [&str; 4] = ["sing-box.exe", "libcronet.dll", "xray.exe", "wintun.dll"];

/// A new smoke run never reuses a lock, a pending transaction, an Electron
/// directory or the normal update cache, including for an elevated CI process
/// where Windows correctly ignores the path overrides.
fn isolated<T>(
    parent: &Path,
    resources: PathBuf,
    run: impl FnOnce(DataDirs) -> Result<T, String>,
) -> Result<T, String> {
    let scratch = parent.join(format!(".smoke-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(parent)
        .and_then(|()| fs::create_dir(&scratch))
        .map_err(|_| "Smoke test failed: cannot create a private data folder.".to_owned())?;
    let result = run(DataDirs::new(
        scratch.join("data"),
        scratch.join("empty-legacy"),
        resources,
    ));
    // Only our newly created directory, after all locks and writers have gone.
    fs::remove_dir_all(scratch)
        .map_err(|_| "Smoke test failed: could not clean up its private folder.".to_owned())?;
    result
}

fn missing(resources: &Path) -> Vec<&'static str> {
    ENGINE_FILES
        .into_iter()
        .filter(|name| {
            !open_plain_input(&resources.join(name))
                .and_then(|file| file.metadata())
                .is_ok_and(|meta| meta.len() != 0)
        })
        .collect()
}

/// Check the installed layout, not files from a developer's resource override.
pub fn smoke(args: &Args) -> Result<String, String> {
    let root = DataDirs::resolve()
        .map_err(|err| {
            format!(
                "Smoke test failed: data root unavailable ({}).",
                app_err(&err)
            )
        })?
        .root;
    let resources = std::env::current_exe()
        .map_err(|_| "Smoke test failed: cannot locate installed resources.".to_owned())?
        .with_file_name("resources");
    isolated(&root, resources, |dirs| {
        let backend = svc_core::build_in(args, dirs)
            .map_err(|err| format!("Smoke test failed: backend not ready ({}).", app_err(&err)))?;
        let absent = missing(&backend.dirs.resources);
        tracing::info!(ok = absent.is_empty(), "smoke test finished");
        drop(backend.log.lock().take());
        if !absent.is_empty() {
            return Err(format!(
                "Smoke test failed: engine files missing or invalid ({}).",
                absent.join(", ")
            ));
        }
        Ok(format!(
            "VPN Tunnel Enforcer {} smoke ok",
            env!("CARGO_PKG_VERSION")
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_keeps_real_data_and_legacy_separate() {
        isolated(&std::env::temp_dir(), PathBuf::new(), |fixture| {
            fixture.ensure().unwrap();
            fs::write(fixture.root.join("settings.json"), b"user").unwrap();
            fs::write(fixture.root.join("config-import.pending"), b"pending").unwrap();
            fs::create_dir(&fixture.legacy_electron).unwrap();
            let live = fixture.lock().unwrap();
            for fails in [false, true] {
                let mut scratch = PathBuf::new();
                let result = isolated(&fixture.root, PathBuf::from("resources"), |dirs| {
                    scratch = dirs.root.parent().unwrap().to_owned();
                    assert_ne!(fixture.root, dirs.root);
                    assert_ne!(fixture.legacy_electron, dirs.legacy_electron);
                    assert!(!dirs.legacy_electron.exists());
                    assert_eq!(dirs.resources, Path::new("resources"));
                    dirs.ensure().unwrap();
                    let _lock = dirs.lock().unwrap();
                    fs::write(dirs.root.join("settings.json"), b"smoke").unwrap();
                    if fails {
                        Err("fixture".to_owned())
                    } else {
                        Ok(())
                    }
                });
                assert_eq!(result.is_err(), fails);
                assert!(!scratch.exists());
                assert_eq!(
                    fs::read(fixture.root.join("settings.json")).unwrap(),
                    b"user"
                );
                assert_eq!(
                    fs::read(fixture.root.join("config-import.pending")).unwrap(),
                    b"pending"
                );
            }
            drop(live);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn smoke_rejects_empty_or_missing_resources() {
        isolated(&std::env::temp_dir(), PathBuf::new(), |fixture| {
            fixture.ensure().unwrap();
            let root = fixture.root;
            assert_eq!(missing(&root), ENGINE_FILES);
            for file in ENGINE_FILES {
                fs::write(root.join(file), b"fixture-not-executed").unwrap();
            }
            assert!(missing(&root).is_empty());
            fs::write(root.join("xray.exe"), b"").unwrap();
            fs::remove_file(root.join("wintun.dll")).unwrap();
            assert_eq!(missing(&root), ["xray.exe", "wintun.dll"]);
            Ok(())
        })
        .unwrap();
    }
}
