//! `cargo xtask feed`: the signed update feed (research/updates.md §4.2-4.3). `update.json` lists
//! the app's installer of a release (`target/dist` + its `checksums.txt`), the engines of a pin
//! manifest (`resources/engines.toml`: the same `[[archive]]` entries in JSON) and, when the
//! release ships it, the helper service's executable; `update.json.minisig` is a prehashed
//! minisign signature made with the key in `UPDATE_SIGNING_KEY` (+ `UPDATE_SIGNING_PASSWORD`).
//! `--base <update.json>` keeps the app and service parts of a published feed and lists the
//! engines of `--engines` (an engine update between app releases). `--verify` checks a feed
//! against the keys compiled into the app (`crates/update/src/policy.rs`) or `--pubkey`.
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::dist::{installer_name, service_name, version_parts, workspace_version};
use crate::fetch;
use crate::manifest::{Manifest, Sha256Hex};

const REPO: &str = "https://github.com/newnout6-a11y/vpn";
/// The feed layout the app reads (`vpnte_update::feed::SCHEMA`).
const SCHEMA: u64 = 1;
/// Engines the app can update; others in the manifest (Wintun, lab engines) never are.
const ENGINE_IDS: [&str; 2] = ["sing-box", "xray"];
const FEED: &str = "update.json";
const SIG: &str = "update.json.minisig";
// Also used for the in-memory publication: never ship a file the app cannot read.
// Keep in sync with crates/update/src/feed.rs. xtask has an independent workspace.
const FEED_CAP: usize = 1 << 20;
const SIG_CAP: usize = 4096;

/// `cargo xtask feed [...]`; `args` are the words after `feed`.
pub fn run(root: &Path, args: &[String]) -> Result<()> {
    let value = |name: &str| -> Option<&str> {
        let at = args.iter().position(|a| a == name)?;
        args.get(at + 1).map(String::as_str)
    };
    let path =
        |name: &str, default: &str| value(name).map_or_else(|| root.join(default), PathBuf::from);
    for (i, flag) in args.iter().enumerate() {
        if flag.starts_with("--") && flag != "--verify" {
            ensure!(
                args.get(i + 1).is_some_and(|v| !v.starts_with("--")),
                "{flag} needs a value"
            );
        }
    }
    let out = path("--out", "target/feed");
    if args.iter().any(|a| a == "--verify") {
        return verify(root, &out, value("--pubkey"));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let seq = match value("--seq") {
        Some(text) => text.parse().context("--seq must be a whole number")?,
        // Seconds since 1970 only grow: every publication gets a higher seq than the last.
        None => now,
    };
    let (app, service, app_version) = match value("--base") {
        Some(base) => {
            ensure!(
                value("--dist").is_none(),
                "--base and --dist are mutually exclusive"
            );
            from_base(root, Path::new(base), value("--pubkey"), seq)?
        }
        None => from_dist(root, &path("--dist", "target/dist"), args)?,
    };
    let engines = engine_entries(
        root,
        &path("--engines", "resources/engines.toml"),
        &app_version,
        now,
    )?;
    let mut feed = json!({
        "schema": SCHEMA,
        "seq": seq,
        "issued": rfc3339(now),
        "app": app,
        "engines": engines,
    });
    if let Some(service) = service {
        feed["service"] = service;
    }
    let mut bytes = serde_json::to_vec_pretty(&feed)?;
    bytes.push(b'\n');
    ensure!(
        bytes.len() <= FEED_CAP,
        "feed exceeds the updater's size limit"
    );
    let sig = sign(&bytes, seq)?;
    publish(root, &out, value("--pubkey"), &bytes, &sig)?;
    println!("  feed     {} (seq {seq})", out.join(FEED).display());
    verify(root, &out, value("--pubkey"))
}

/// App and service parts of an already published feed, and the app version it offers.
fn from_base(
    root: &Path,
    base: &Path,
    pubkey: Option<&str>,
    seq: u64,
) -> Result<(Value, Option<Value>, String)> {
    // Use this same authenticated snapshot; never reopen the JSON after verifying.
    let feed = read_verified(root, base, pubkey)?;
    let previous = feed["seq"].as_u64().context("missing base seq")?;
    ensure!(seq > previous, "new seq must be higher than {previous}");
    let version = feed["app"]["stable"]["version"]
        .as_str()
        .context("the base feed has no stable app version")?
        .to_owned();
    let service = feed.get("service").filter(|s| !s.is_null()).cloned();
    Ok((feed["app"].clone(), service, version))
}

/// The app part from a release's artifacts: the installer named in `checksums.txt`, its size and
/// a hash that matches the file; optional notes, severity, `warn_below` and rollback target.
fn from_dist(root: &Path, dist: &Path, args: &[String]) -> Result<(Value, Option<Value>, String)> {
    let value = |name: &str| -> Option<&str> {
        let at = args.iter().position(|a| a == name)?;
        args.get(at + 1).map(String::as_str)
    };
    let version = workspace_version(root)?;
    let sums = checksums(&dist.join("checksums.txt"))?;
    let file = release_file(dist, &sums, &installer_name(&version), &version)?;
    let mut notes = serde_json::Map::new();
    for (lang, flag) in [("ru", "--notes-ru"), ("en", "--notes-en")] {
        if let Some(path) = value(flag) {
            notes.insert(lang.into(), fs::read_to_string(path)?.trim().into());
        }
    }
    let severity = value("--severity").unwrap_or("normal");
    ensure!(
        ["normal", "security", "critical"].contains(&severity),
        "--severity must be normal, security or critical"
    );
    let mut stable =
        json!({ "version": version, "severity": severity, "notes": notes, "file": file });
    if let Some(version) = value("--warn-below") {
        version_parts(version).context("invalid --warn-below")?;
    }
    let rollback = ["--rollback-to", "--rollback-checksums", "--rollback-size"];
    let supplied = rollback.iter().filter(|name| value(name).is_some()).count();
    ensure!(
        supplied == 0 || supplied == rollback.len(),
        "rollback requires --rollback-to, --rollback-checksums and --rollback-size together"
    );
    if let (Some(to), Some(sums_path)) = (value("--rollback-to"), value("--rollback-checksums")) {
        version_parts(to).context("invalid --rollback-to")?;
        let size: u64 = value("--rollback-size")
            .context("--rollback-to needs --rollback-size (bytes of that installer)")?
            .parse()?;
        ensure!(size > 0, "rollback installer cannot be empty");
        let old = checksums(Path::new(sums_path))?;
        let name = installer_name(to);
        let sha = old
            .get(&name)
            .with_context(|| format!("{sums_path} does not list {name}"))?;
        stable["rollback_to"] = to.into();
        stable["rollback_file"] = json!({ "name": name, "size": size, "sha256": sha,
            "urls": [format!("{REPO}/releases/download/v{to}/{name}")] });
    }
    let app = json!({ "stable": stable, "beta": null, "warn_below": value("--warn-below") });
    let service_file = service_name(&version);
    let service = match sums.contains_key(&service_file) {
        true => {
            let file = release_file(dist, &sums, &service_file, &version)?;
            Some(
                json!({ "version": version, "size": file["size"], "sha256": file["sha256"], "urls": file["urls"] }),
            )
        }
        false => None,
    };
    Ok((app, service, version))
}

/// `{name, size, sha256, urls}` of a release artifact whose bytes match `checksums.txt`.
fn release_file(
    dist: &Path,
    sums: &BTreeMap<String, String>,
    name: &str,
    version: &str,
) -> Result<Value> {
    let sha = sums
        .get(name)
        .with_context(|| format!("checksums.txt does not list {name}"))?;
    let bytes = fs::read(dist.join(name)).with_context(|| format!("read {name}"))?;
    ensure!(
        Sha256Hex::of(&bytes).to_string() == *sha,
        "{name} does not match checksums.txt"
    );
    Ok(json!({ "name": name, "size": bytes.len(), "sha256": sha,
        "urls": [format!("{REPO}/releases/download/v{version}/{name}")] }))
}

/// `<sha256>  <name>` lines (the format `cargo xtask dist` writes).
fn checksums(path: &Path) -> Result<BTreeMap<String, String>> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let (sha, name) = line
                .split_once("  ")
                .with_context(|| format!("bad line `{line}`"))?;
            Sha256Hex::try_from(sha.to_owned()).map_err(anyhow::Error::msg)?;
            Ok((name.trim().to_owned(), sha.to_owned()))
        })
        .collect()
}

/// The manifest's sing-box and Xray archives as feed entries, meant for the app's minor series.
/// The archive sizes come from the verified download cache (`cargo xtask engines` fills it).
fn engine_entries(root: &Path, manifest: &Path, app_version: &str, now: u64) -> Result<Vec<Value>> {
    let text =
        fs::read_to_string(manifest).with_context(|| format!("read {}", manifest.display()))?;
    let manifest = Manifest::parse(&text)?;
    let app_range = minor_range(app_version)?;
    let tested = std::env::var("GITHUB_RUN_ID").ok().map(|run| {
        let repo =
            std::env::var("GITHUB_REPOSITORY").unwrap_or_else(|_| "newnout6-a11y/vpn".into());
        format!("https://github.com/{repo}/actions/runs/{run}")
    });
    let mut out = Vec::new();
    let engines = manifest
        .archive
        .iter()
        .filter(|a| !a.lab && ENGINE_IDS.contains(&a.id.as_str()));
    for archive in engines {
        version_parts(&archive.version)
            .with_context(|| format!("{}: invalid engine version", archive.id))?;
        let bytes = fetch::cached(root, &archive.id, &archive.url, &archive.sha256, false)?;
        let files: Vec<Value> = archive
            .files
            .iter()
            .filter_map(|f| {
                let name = f.install.as_str().strip_prefix("resources/")?;
                Some(json!({ "path": f.path.as_str(), "name": name, "sha256": f.sha256.to_string() }))
            })
            .collect();
        out.push(json!({
            "id": archive.id, "version": archive.version, "app": app_range, "severity": "normal",
            "tested_on": &rfc3339(now)[..10], "tested": tested,
            "archive": { "url": archive.url, "size": bytes.len(), "sha256": archive.sha256.to_string() },
            "files": files,
        }));
    }
    ensure!(
        out.len() == ENGINE_IDS.len(),
        "the manifest must pin both sing-box and xray"
    );
    Ok(out)
}

/// `2.0.3` -> `>=2.0.0 <2.1.0`: engine entries are meant for the app's minor series.
fn minor_range(version: &str) -> Result<String> {
    let [major, minor, _] = version_parts(version)?;
    let upper = if let Some(next) = minor.checked_add(1) {
        format!("<{major}.{next}.0")
    } else {
        format!("<={major}.{minor}.{}", u16::MAX)
    };
    Ok(format!(">={major}.{minor}.0 {upper}"))
}

/// A prehashed minisign signature with the key from the environment (never a prompt: a key with
/// a password needs `UPDATE_SIGNING_PASSWORD`).
fn sign(bytes: &[u8], seq: u64) -> Result<String> {
    let key = std::env::var("UPDATE_SIGNING_KEY")
        .context("UPDATE_SIGNING_KEY is not set (the content of the minisign secret key file)")?;
    let boxed = minisign::SecretKeyBox::from_string(key.trim())?;
    let secret = match std::env::var("UPDATE_SIGNING_PASSWORD") {
        Ok(password) => boxed.into_secret_key(Some(password))?,
        Err(_) => boxed.into_unencrypted_secret_key()?,
    };
    let comment = format!("vpnte update feed seq {seq}");
    let signature = minisign::sign(None, &secret, Cursor::new(bytes), Some(&comment), None)?;
    Ok(signature.into_string())
}

/// Check before touching an older published pair. Stage on the destination
/// filesystem, serializing concurrent writers. The two renames are NOT a
/// single transaction: verify again on disk before CI copies either file.
fn publish(root: &Path, dir: &Path, pubkey: Option<&str>, bytes: &[u8], sig: &str) -> Result<()> {
    verified(root, bytes, sig, pubkey)?;
    fs::create_dir_all(dir)?;
    let stage = dir.join(".vpnte-feed.pending");
    fs::create_dir(&stage).with_context(|| {
        format!(
            "cannot reserve {} for staging; check for an interrupted publication",
            stage.display()
        )
    })?;
    let mut keep_backup = false;
    let result = (|| -> Result<()> {
        fs::write(stage.join(FEED), bytes)?;
        fs::write(stage.join(SIG), sig)?;
        let had_sig = match bounded(&dir.join(SIG), SIG_CAP) {
            Ok(old) => {
                fs::write(stage.join("previous.sig"), old)?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        fs::rename(stage.join(SIG), dir.join(SIG))?;
        if let Err(error) = fs::rename(stage.join(FEED), dir.join(FEED)) {
            let restored = if had_sig {
                fs::rename(stage.join("previous.sig"), dir.join(SIG))
            } else {
                fs::remove_file(dir.join(SIG))
            };
            keep_backup = had_sig && restored.is_err();
            restored.with_context(|| {
                format!("could not restore the signature after feed replacement failed: {error}")
            })?;
            return Err(error.into());
        }
        Ok(())
    })();
    for file in [FEED, SIG] {
        let _ = fs::remove_file(stage.join(file));
    }
    if !keep_backup {
        let _ = fs::remove_file(stage.join("previous.sig"));
    }
    // Preserve the backup if a rollback itself could not complete.
    let _ = fs::remove_dir(&stage);
    result
}

fn bounded(path: &Path, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds the updater's size limit",
        ));
    }
    Ok(bytes)
}

fn read_verified(root: &Path, path: &Path, pubkey: Option<&str>) -> Result<Value> {
    let bytes = bounded(path, FEED_CAP).with_context(|| format!("read {}", path.display()))?;
    let mut sibling = path.as_os_str().to_owned();
    sibling.push(".minisig");
    let signature = bounded(Path::new(&sibling), SIG_CAP)
        .with_context(|| format!("read signature for {}", path.display()))?;
    verified(root, &bytes, std::str::from_utf8(&signature)?, pubkey)
}

fn verified(root: &Path, bytes: &[u8], sig: &str, pubkey: Option<&str>) -> Result<Value> {
    ensure!(
        bytes.len() <= FEED_CAP && sig.len() <= SIG_CAP,
        "feed or signature exceeds the updater's size limit"
    );
    let keys = match pubkey {
        Some(key) => vec![key.trim().to_owned()],
        None => compiled_keys(root)?,
    };
    ensure!(
        !keys.is_empty(),
        "no public key: pass --pubkey RW... or compile the owner's keys into the app"
    );
    let signature = minisign::SignatureBox::from_string(sig)?;
    let verified = keys.iter().any(|key| {
        minisign::PublicKey::from_base64(key)
            .and_then(|pk| {
                minisign::verify(&pk, &signature, Cursor::new(bytes), true, false, false)
            })
            .is_ok()
    });
    ensure!(verified, "the feed signature does not verify");
    let feed: Value = serde_json::from_slice(bytes)?;
    ensure!(feed["schema"] == SCHEMA, "unknown schema");
    ensure!(
        feed["seq"].is_u64()
            && feed["app"].is_object()
            && feed["engines"].is_array()
            && feed["issued"].is_string(),
        "incomplete feed"
    );
    for path in ["/app/stable", "/app/beta", "/service"] {
        if let Some(entry) = feed.pointer(path).filter(|v| !v.is_null()) {
            version_parts(
                entry["version"]
                    .as_str()
                    .context("missing release version")?,
            )?;
        }
    }
    for engine in feed["engines"].as_array().context("no engines")? {
        version_parts(
            engine["version"]
                .as_str()
                .context("missing engine version")?,
        )?;
    }
    for path in [
        "/app/warn_below",
        "/app/stable/rollback_to",
        "/app/beta/rollback_to",
    ] {
        if let Some(v) = feed.pointer(path).filter(|v| !v.is_null()) {
            version_parts(v.as_str().context("invalid version field")?)?;
        }
    }
    Ok(feed)
}

/// Checks the pair as it will be published, without signing or changing either file.
fn verify(root: &Path, dir: &Path, pubkey: Option<&str>) -> Result<()> {
    let feed = read_verified(root, &dir.join(FEED), pubkey)?;
    let seq = feed["seq"].as_u64().context("no seq")?;
    let app = feed["app"]["stable"]["version"].as_str().unwrap_or("-");
    let engines: Vec<String> = feed["engines"]
        .as_array()
        .context("no engines")?
        .iter()
        .map(|e| {
            let field = |k: &str| e[k].as_str().unwrap_or("?").to_owned();
            format!("{} {}", field("id"), field("version"))
        })
        .collect();
    println!(
        "  verified seq {seq}, app {app}, engines {}",
        engines.join(", ")
    );
    Ok(())
}

/// `CURRENT_KEY` / `BACKUP_KEY` of `crates/update/src/policy.rs` (empty = not set yet).
fn compiled_keys(root: &Path) -> Result<Vec<String>> {
    let text = fs::read_to_string(root.join("crates/update/src/policy.rs"))?;
    Ok(text
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let rest = l
                .strip_prefix("const CURRENT_KEY: &str = \"")
                .or_else(|| l.strip_prefix("const BACKUP_KEY: &str = \""))?;
            Some(rest.strip_suffix("\";")?.to_owned())
        })
        .filter(|k| !k.is_empty())
        .collect())
}

/// Unix seconds -> `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days, H. Hinnant).
fn rfc3339(secs: u64) -> String {
    let (days, rest) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m, s) = (rest / 3600, rest % 3600 / 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

#[cfg(test)]
mod tests;
