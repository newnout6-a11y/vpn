//! Release pins of the engine files and the bundled Smart RU rule sets, enforced while the
//! process is elevated. The per-user install folder is writable by the user, so any program
//! running as the user could swap an engine (or a DLL it loads from its own folder, or a rule set
//! it parses) and have it used with administrator rights. Diagnostics and rule-set validation
//! also verify their inputs unelevated, with a fresh, scoped inspection.
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use parking_lot::Mutex;
use regex::Regex;
use vpnte_base::types::Engine;
use vpnte_update::download::{parse_sha, sha256_of};
use vpnte_update::feed::{PublicKey, read_local, verify};
use vpnte_update::policy;
use vpnte_update::version::Version;
use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

use crate::routing::smart_ru::RULE_SETS;

/// The release's pin manifest (`cargo xtask engines` checks every download against it).
const MANIFEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../resources/engines.toml"
));

/// `(file name, SHA-256)` of every file the manifest installs under `resources/`: archive
/// members (`install = …, sha256 = …` on one line) and `[[local]]` files such as the Smart RU
/// rule sets (the two keys on consecutive lines).
static PINS: LazyLock<Vec<(String, [u8; 32])>> = LazyLock::new(|| {
    let member =
        Regex::new(r#"install = "resources/([^"/]+)"(?:, |\r?\n)sha256 = "([0-9a-f]{64})""#)
            .expect("static regex");
    member
        .captures_iter(MANIFEST)
        .filter_map(|c| Some((c[1].to_owned(), hex::decode(&c[2]).ok()?.try_into().ok()?)))
        .collect()
});

/// Verified files, open without write or delete sharing until the process ends: nobody can
/// change them between the check and a start, and later starts need no second hash.
static HELD: Mutex<Vec<(PathBuf, Verified)>> = Mutex::new(Vec::new());

struct Verified {
    _handle: File,
    digest: [u8; 32],
}

/// Keep the checked files read-only for a diagnostic invocation only. Unlike the
/// elevated startup cache, a new check needs a new read of the current files.
pub struct Inspection {
    _files: Vec<Verified>,
}

/// Check the actual executable and its sidecars before running `version`, even
/// in a non-elevated client. On refusal expose only the affected file name.
pub fn inspect(engine: Engine, exe: &Path) -> Result<Inspection, String> {
    inspect_files(expected(engine, exe, policy::trusted_keys()))
}

/// Verify a fresh copy of the release pins without locking the install until exit.
pub(crate) fn inspect_rule_sets(dir: &Path) -> Result<Inspection, String> {
    inspect_files(expected_rule_sets(dir))
}

fn inspect_files(expected: Vec<Expected>) -> Result<Inspection, String> {
    let files = expected
        .into_iter()
        .map(|(path, pins)| open_verified(&path, &pins).map_err(|err| err.file))
        .collect::<Result<_, _>>()?;
    Ok(Inspection { _files: files })
}

/// One hashing pass at a time (speed3 S3-06, feasibility review): a start that meets the
/// service's warm-up waits for it and then finds the files held, instead of hashing the same
/// ~90 MB beside it.
static HASHING: Mutex<()> = Mutex::new(());
/// Every file hashed, in order (tests: a held file is never hashed twice).
#[cfg(test)]
static HASHED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// An engine file that is missing, unreadable or different from its release pin.
#[derive(Debug, thiserror::Error)]
#[error("{file} is missing or does not match the engine file shipped with the app")]
pub(crate) struct NotPinned {
    /// File name only: the full path would carry the user's profile name.
    pub file: String,
    /// The file does not exist: an incomplete install, not a changed file.
    pub missing: bool,
}

/// Elevated: refuses to run `exe` unless it and the DLLs `engine` loads from its folder match
/// their pins (`InvalidData` carrying [`NotPinned`]): the release pins compiled in, plus — for a
/// version the update channel downloaded — the pins of the signed feed stored next to it,
/// re-verified here with the compiled keys at every elevated start. Wintun is never updated: it
/// always has to match the release pin. A relative `exe` is refused too: Windows would search
/// several folders for it, not only the one checked here. The first start hashes the files once
/// (sing-box with its DLLs is about 90 MB: a fraction of a second in a release build).
pub(crate) fn check(engine: Engine, exe: &Path) -> io::Result<()> {
    warm(engine, exe, vpnte_winnet::elevation::is_elevated())
}

/// speed3 S3-06 (a): [`check`] done ahead, off the start path (the helper service runs it on
/// its blocking pool after «service running»), so the first connect finds the files held (lab
/// live-9: the first Xray start waited 654 ms for its hash and Windows' first scan). `elevated`:
/// whether the engines will run elevated; otherwise nothing is checked. A refusal is returned
/// and logged, never remembered: the start checks again.
pub fn warm(engine: Engine, exe: &Path, elevated: bool) -> io::Result<()> {
    if !elevated {
        return Ok(());
    }
    hold(expected(engine, exe, policy::trusted_keys())).map_err(|err| {
        // A missing DLL is refused too: Windows would search PATH for it.
        let kind = if err.missing {
            io::ErrorKind::NotFound
        } else {
            io::ErrorKind::InvalidData
        };
        io::Error::new(kind, err)
    })
}

/// Lab live-11 L11-5: runs `engine`'s `version` command once (no config, no network), so the
/// first start of a binary new to this Windows does not pay its first execution: the image
/// load and Defender's first scan cost ~0.8 s of the first Tunnel connect after an install, with
/// the pins already warm. Elevated, the files are pinned first (the command's own [`check`]); a
/// relative path is never run (Windows would search for it). Logs «engine first run» with its ms;
/// `true` = the engine answered.
pub async fn first_run(engine: Engine, exe: &Path) -> bool {
    if !exe.is_absolute() {
        return false;
    }
    let started = std::time::Instant::now();
    let ok = match engine {
        Engine::SingBox => crate::singbox_process::engine_version(exe).await.is_ok(),
        Engine::Xray => crate::xray_process::engine_version(exe).await.is_ok(),
        // The lab engine runs in the lab only: nothing to warm for the field.
        #[cfg(feature = "lab")]
        Engine::Mihomo => return false,
    };
    let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(?engine, ms, ok, "engine first run");
    ok
}

/// [`warm`] for the bundled Smart RU rule sets in `dir` (the helper service's own folder);
/// `false` = a file was refused (not remembered).
pub fn warm_rule_sets(dir: &Path, elevated: bool) -> bool {
    !elevated || rule_sets_pinned(dir)
}

/// `true` when the bundled Smart RU rule sets in `dir` match their release pins; they are held
/// like the engines afterwards. Call it only while elevated (an elevated sing-box parses them
/// from a user-writable folder); a refused file means Smart RU off for the run.
pub(crate) fn rule_sets_pinned(dir: &Path) -> bool {
    hold(expected_rule_sets(dir)).is_ok()
}

fn expected_rule_sets(dir: &Path) -> Vec<Expected> {
    rule_set_files(dir)
        .into_iter()
        .map(|(path, name)| (path, release_pins(name, dir.is_absolute())))
        .collect()
}

/// A file to check and every hash it may have (none = refused).
type Expected = (PathBuf, Vec<[u8; 32]>);

/// Verifies and holds every file not held yet; the first refusal stops (and is logged).
fn hold(files: Vec<Expected>) -> Result<(), NotPinned> {
    let _one_pass = HASHING.lock();
    for (path, pins) in files {
        // The handle prevents writes. It does not prove that the *current*
        // set of accepted hashes (e.g. after reading the feed again) matches.
        if let Some((_, verified)) = HELD.lock().iter().find(|(held, _)| *held == path) {
            if !pins.contains(&verified.digest) {
                let err = refused_path(&path, false);
                tracing::warn!(file = %err.file, "held file refused by current pins");
                return Err(err);
            }
            continue;
        }
        let file = open_verified(&path, &pins).inspect_err(|err| {
            tracing::warn!(file = %err.file, missing = err.missing, "file refused by its pin");
        })?;
        HELD.lock().push((path, file));
    }
    Ok(())
}

/// The files `engine` runs or loads with their pins: release pins, plus the signed feed's for
/// a downloaded version (never for Wintun).
fn expected(engine: Engine, exe: &Path, keys: &[PublicKey]) -> Vec<Expected> {
    let absolute = exe.is_absolute();
    let feed = feed_pins(engine, exe, keys);
    engine_files(engine, exe)
        .into_iter()
        .map(|(path, name)| {
            let from_feed = feed
                .iter()
                .filter(|(n, _)| n == name && name != "wintun.dll")
                .map(|(_, sha)| *sha)
                .filter(|_| absolute);
            (
                path,
                release_pins(name, absolute)
                    .into_iter()
                    .chain(from_feed)
                    .collect(),
            )
        })
        .collect()
}

fn release_pins(name: &str, absolute: bool) -> Vec<[u8; 32]> {
    pin(name).filter(|_| absolute).into_iter().collect()
}

/// The pins the signed feed stored with a downloaded engine gives its files: only when the
/// feed verifies with `keys`, lists this engine at exactly the version its folder is named
/// after, and that version lies inside this build's range. The range's floor is what stops an
/// old signed feed from bringing back an older engine: the remembered feed `seq` lives where
/// the user can write it, so the elevated path does not rely on it.
fn feed_pins(engine: Engine, exe: &Path, keys: &[PublicKey]) -> Vec<(String, [u8; 32])> {
    let id = match engine {
        Engine::SingBox => policy::SINGBOX,
        Engine::Xray => policy::XRAY,
        #[cfg(feature = "lab")]
        Engine::Mihomo => return Vec::new(),
    };
    let Some(dir) = exe.parent() else {
        return Vec::new();
    };
    let version = dir
        .file_name()
        .and_then(|n| n.to_str()?.parse::<Version>().ok());
    let Some(version) = version.filter(|v| policy::engine_allowed(id, *v)) else {
        return Vec::new();
    };
    let Ok((bytes, sig)) = read_local(dir) else {
        return Vec::new();
    };
    let Ok(sig) = std::str::from_utf8(&sig) else {
        return Vec::new();
    };
    let feed = match verify(&bytes, sig, keys) {
        Ok(feed) => feed,
        Err(err) => {
            tracing::warn!(%err, engine = id, "feed next to a downloaded engine refused");
            return Vec::new();
        }
    };
    let Some(entry) = feed.engine(id).filter(|e| e.version == version) else {
        return Vec::new();
    };
    entry
        .files
        .iter()
        .filter_map(|m| Some((m.name.clone(), parse_sha(&m.sha256)?)))
        .collect()
}

/// The bundled rule-set files in `dir`, with the manifest name of each.
fn rule_set_files(dir: &Path) -> Vec<(PathBuf, &'static str)> {
    RULE_SETS
        .iter()
        .map(|(_, file, _)| (dir.join(file), *file))
        .collect()
}

/// What `engine` runs or loads from its own folder (wintun.dll and libcronet.dll are loaded from
/// the application directory), with the manifest name of each.
fn engine_files(engine: Engine, exe: &Path) -> Vec<(PathBuf, &'static str)> {
    let dir = exe.parent().unwrap_or(Path::new(""));
    match engine {
        Engine::SingBox => vec![
            (exe.to_owned(), "sing-box.exe"),
            (dir.join("libcronet.dll"), "libcronet.dll"),
            (dir.join("wintun.dll"), "wintun.dll"),
        ],
        Engine::Xray => vec![(exe.to_owned(), "xray.exe")],
        #[cfg(feature = "lab")]
        Engine::Mihomo => vec![(exe.to_owned(), "mihomo.exe")],
    }
}

fn pin(name: &str) -> Option<[u8; 32]> {
    PINS.iter().find(|(n, _)| n == name).map(|(_, sha)| *sha)
}

/// Opens `path` sharing only reads (no writer, no rename or delete while it is open) and checks
/// the SHA-256 of that very handle against `pins` (any of them; none = refused).
fn open_verified(path: &Path, pins: &[[u8; 32]]) -> Result<Verified, NotPinned> {
    let refused = |missing| refused_path(path, missing);
    let not_pinned = || refused(false);
    if pins.is_empty() {
        return Err(not_pinned());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(path)
        .map_err(|err| refused(err.kind() == io::ErrorKind::NotFound))?;
    #[cfg(test)]
    HASHED.lock().push(path.to_owned());
    let digest = sha256_of(&mut file).map_err(|_| not_pinned())?;
    if pins.contains(&digest) {
        Ok(Verified {
            _handle: file,
            digest,
        })
    } else {
        Err(not_pinned())
    }
}

fn refused_path(path: &Path, missing: bool) -> NotPinned {
    NotPinned {
        file: path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy()
            .into_owned(),
        missing,
    }
}

#[cfg(test)]
mod tests;
