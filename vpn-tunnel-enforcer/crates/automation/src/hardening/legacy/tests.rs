use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::*;
use crate::hardening::admit;
use crate::hardening::browser::{BrowserDirs, Browsers};
use crate::hardening::fake::{Fake, reg};
use crate::hardening::location::{CONSENT, Location, POLICY_KEY};
use crate::test_support::TempDir;

const HEADER: &str = "Windows Registry Editor Version 5.00\r\n\r\n";
const HKCU_KEY: &str = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";
const HKLM_KEY: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors";

/// What `reg export` writes: UTF-16LE with a BOM.
fn utf16(text: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        out.extend(unit.to_le_bytes());
    }
    out
}

fn write_reg(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, utf16(&format!("{HEADER}{body}"))).unwrap();
}

/// `reg export` escapes `\` and `"`; DWORDs are hex; other types are recognised as such.
#[test]
fn value_lines_parse_like_reg_export() {
    let sz = |name: &str, v: &str| Some((name.to_owned(), RegLine::Sz(v.to_owned())));
    assert_eq!(value_line(r#""Value"="Deny""#), sz("Value", "Deny"));
    assert_eq!(
        value_line(r#""a\\b\"c"="x\\y\"z""#),
        sz(r#"a\b"c"#, r#"x\y"z"#)
    );
    let one = Some(("DisableLocation".to_owned(), RegLine::Dword(1)));
    assert_eq!(value_line(r#""DisableLocation"=dword:00000001"#), one);
    let other = |line: &str| value_line(line).map(|(_, v)| v);
    assert_eq!(other(r#""X"=dword:zz"#), Some(RegLine::Other));
    assert_eq!(other(r#""X"=hex(2):25,00,00,00"#), Some(RegLine::Other));
    assert_eq!(other(r#""X"="unterminated"#), Some(RegLine::Other));
    assert_eq!(other(r#""X"="a" trailing"#), Some(RegLine::Other));
    assert_eq!(value_line(r#"@="default""#), None);
    assert_eq!(value_line("25,00,00"), None);
}

/// The export must carry the version 5 header; UTF-16LE (BOM) and UTF-8 both decode.
#[test]
fn export_text_needs_the_header() {
    assert!(reg_text(&utf16(&format!("{HEADER}[X]"))).is_some());
    assert!(reg_text(format!("\u{feff}{HEADER}[X]").as_bytes()).is_some());
    assert!(reg_text(&utf16("REGEDIT4\r\n[X]")).is_none());
    assert!(reg_text(b"").is_none());
}

/// Spec §7.6: an HKCU location export with per-app subkeys (`…\location\<app>` sections with
/// their own `"Value"`) yields the parent key's value only; the section match ignores case.
#[test]
fn per_app_subkeys_yield_the_parent_value_only() {
    let text = format!(
        "{HEADER}[{HKCU_KEY}\\NonPackaged]\r\n\"Value\"=\"Deny\"\r\n\r\n\
         [{}]\r\n\"Value\"=\"Allow\"\r\n\"LastUsedTimeStart\"=hex(b):00,01\r\n\r\n\
         [{HKCU_KEY}\\Microsoft.WindowsMaps_8wekyb3d8bbwe]\r\n\"Value\"=\"Deny\"\r\n",
        HKCU_KEY.to_uppercase()
    );
    let text = reg_text(&utf16(&text)).unwrap();
    let values = section_values(&text, HKCU_KEY).unwrap();
    assert_eq!(values.get("value"), Some(&RegLine::Sz("Allow".into())));
    assert_eq!(values.len(), 2);
    assert!(section_values(&text, HKLM_KEY).is_none());
}

fn location_manifest(
    dir: &Path,
    hkcu: Option<&Path>,
    hklm: Option<&Path>,
    existed: (bool, bool),
) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let path = dir.join("latest-location-backup.json");
    let doc = serde_json::json!({
        "schemaVersion": 0,
        "hkcuBackup": hkcu,
        "hkcuKeyExisted": existed.0,
        "hklmBackup": hklm,
        "hklmKeyExisted": existed.1,
        "createdAt": 1,
    });
    fs::write(&path, doc.to_string()).unwrap();
    path
}

fn location_targets() -> [Target; 3] {
    let policy = |name: &str| reg(RegHive::Hklm, POLICY_KEY, name);
    [
        reg(CONSENT.0, CONSENT.1, CONSENT.2),
        policy("DisableLocation"),
        policy("DisableWindowsLocationProvider"),
    ]
}

/// Our values, as the old app left them.
fn location_applied() -> Fake {
    let fake = Fake::default();
    let [consent, disable, provider] = location_targets();
    fake.set(&consent, Val::Sz("Deny".into()));
    fake.set(&disable, Val::Dword(1));
    fake.set(&provider, Val::Dword(1));
    fake
}

fn sources(browser: Option<PathBuf>, location: Option<PathBuf>) -> LegacySources {
    LegacySources {
        browser_manifest: browser,
        location_manifest: location,
    }
}

/// Spec §7.6 security: an export with extra sections and extra values contributes only the
/// three allowed values; the rollback then restores exactly the old baselines.
#[test]
fn location_exports_contribute_only_our_three_values() {
    let tmp = TempDir::new("hardening");
    let backups = tmp.0.join("privacy-backups");
    let (hkcu, hklm) = (backups.join("hkcu.reg"), backups.join("hklm.reg"));
    let ifeo = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe";
    write_reg(
        &hkcu,
        &format!(
            "[{HKCU_KEY}]\r\n\"Value\"=\"Allow\"\r\n\r\n[{ifeo}]\r\n\"Debugger\"=\"evil.exe\"\r\n"
        ),
    );
    write_reg(
        &hklm,
        &format!("[{HKLM_KEY}]\r\n\"DisableLocation\"=dword:00000000\r\n\"Evil\"=\"x\"\r\n"),
    );
    let manifest = location_manifest(&backups, Some(&hkcu), Some(&hklm), (true, true));
    let fake = Arc::new(location_applied());
    let journal = Arc::new(Journal::open(&tmp.0, admit));
    let src = sources(None, Some(manifest));
    let report = import(&journal, &tmp.0, &*fake, &src);
    assert_eq!(report.adopted, 3);
    assert!(report.notices.is_empty());
    let records = journal.records(Feature::LocationPrivacy);
    let baselines: Vec<Val> = records.iter().map(|r| r.baseline.clone()).collect();
    let want = [Val::Sz("Allow".into()), Val::Dword(0), Val::Absent];
    assert_eq!(baselines, want);
    assert!(records.iter().all(|r| !r.created));

    let location = Location::new(journal.clone(), fake.clone());
    assert!(location.rollback_blocking().is_complete());
    for (target, want) in location_targets().iter().zip(want) {
        assert_eq!(fake.get(target), want);
    }
    assert_eq!(fake.write_count(), 3);
}

/// b1: an unelevated import adopts the user's consent only: the machine policies could never
/// be rolled back from here (a failure and a notice at every start, stop and toggle). While one
/// is still set the user hears of it once, from the import.
#[test]
fn unelevated_import_leaves_the_machine_policies_with_one_notice() {
    let tmp = TempDir::new("hardening");
    let backups = tmp.0.join("privacy-backups");
    let manifest = location_manifest(&backups, None, None, (false, false));
    let fake = Arc::new(Fake {
        unelevated: true,
        ..location_applied()
    });
    let journal = Arc::new(Journal::open(&tmp.0, admit));
    let report = import(&journal, &tmp.0, &*fake, &sources(None, Some(manifest)));
    assert_eq!(report.adopted, 1);
    assert_eq!(
        report.notices,
        [Msg::new("automation.hardening.legacy.locationPolicy")]
    );
    let [consent, ..] = location_targets();
    let records = journal.records(Feature::LocationPrivacy);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].target, consent);
    let again = import(&journal, &tmp.0, &*fake, &sources(None, None));
    assert!(again.notices.is_empty(), "told once");
}

/// fixauto-b2: unelevated, the machine-policy notice names only what the old app set, read from
/// its manifest as the elevated branch reads it: policies already there before it (an
/// administrator's) are nobody's leftover; one it added is; an unreadable backup gets the
/// hedged notice.
#[test]
fn unelevated_policy_notice_only_for_what_the_old_app_set() {
    let dword = |name: &str| format!("\"{name}\"=dword:00000001\r\n");
    let both = format!(
        "{}{}",
        dword("DisableLocation"),
        dword("DisableWindowsLocationProvider")
    );
    let policy = Msg::new("automation.hardening.legacy.locationPolicy");
    let leftover = Msg::new("automation.hardening.legacy.locationLeftover");
    for (before, want) in [
        (Some(both), Vec::new()),
        (Some(dword("DisableLocation")), vec![policy]),
        (None, vec![leftover]),
    ] {
        let tmp = TempDir::new("hardening");
        let backups = tmp.0.join("privacy-backups");
        let export = backups.join("hklm.reg");
        if let Some(values) = &before {
            write_reg(&export, &format!("[{HKLM_KEY}]\r\n{values}"));
        }
        let hklm = before.is_some().then_some(export.as_path());
        let manifest = location_manifest(&backups, None, hklm, (false, true));
        let fake = Fake {
            unelevated: true,
            ..location_applied()
        };
        let journal = Arc::new(Journal::open(&tmp.0, admit));
        let report = import(&journal, &tmp.0, &fake, &sources(None, Some(manifest)));
        assert_eq!(report.notices, want, "{before:?}");
        assert_eq!(report.adopted, 1, "the consent only");
    }
}

/// Spec §7.6 security: an export outside the backup folder is ignored (that value becomes a
/// leftover notice); a key that did not exist gives `Absent` baselines without any export; a
/// value that no longer holds ours is not adopted.
#[test]
fn location_export_outside_its_folder_is_ignored() {
    let tmp = TempDir::new("hardening");
    let backups = tmp.0.join("privacy-backups");
    let outside = tmp.0.join("elsewhere").join("hkcu.reg");
    write_reg(
        &outside,
        &format!("[{HKCU_KEY}]\r\n\"Value\"=\"Allow\"\r\n"),
    );
    let manifest = location_manifest(&backups, Some(&outside), None, (true, false));
    let fake = Arc::new(location_applied());
    let [_, _, provider] = location_targets();
    fake.set(&provider, Val::Dword(0));
    let journal = Arc::new(Journal::open(&tmp.0, admit));
    let report = import(&journal, &tmp.0, &*fake, &sources(None, Some(manifest)));
    assert_eq!(report.adopted, 1);
    let leftover = Msg::new("automation.hardening.legacy.locationLeftover");
    assert_eq!(report.notices, vec![leftover]);
    let records = journal.records(Feature::LocationPrivacy);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].target, location_targets()[1]);
    assert_eq!(records[0].baseline, Val::Absent);
    assert!(records[0].created);
}

/// The import runs once per data dir; old files are never changed.
#[test]
fn import_runs_once_and_leaves_old_files_alone() {
    let tmp = TempDir::new("hardening");
    let backups = tmp.0.join("privacy-backups");
    let manifest = location_manifest(&backups, None, None, (false, false));
    let before = fs::read(&manifest).unwrap();
    let fake = Arc::new(location_applied());
    let journal = Arc::new(Journal::open(&tmp.0, admit));
    let src = sources(None, Some(manifest.clone()));
    assert_eq!(import(&journal, &tmp.0, &*fake, &src).adopted, 3);
    assert!(tmp.0.join("hardening.json").is_file());
    Location::new(journal.clone(), fake.clone()).rollback_blocking();
    // The user later denies location himself: a second start must not adopt that.
    let [consent, _, _] = location_targets();
    fake.set(&consent, Val::Sz("Deny".into()));
    assert_eq!(
        import(&journal, &tmp.0, &*fake, &src),
        LegacyReport::default()
    );
    assert!(journal.records(Feature::LocationPrivacy).is_empty());
    assert_eq!(fs::read(&manifest).unwrap(), before);
}

/// No manifest (the dev machine: exports without a manifest): nothing adopted, no notice.
#[test]
fn missing_manifests_adopt_nothing() {
    let tmp = TempDir::new("hardening");
    let fake = Fake::default();
    let journal = Journal::open(&tmp.0, admit);
    let src = sources(
        Some(tmp.0.join("none.json")),
        Some(tmp.0.join("none2.json")),
    );
    assert_eq!(
        import(&journal, &tmp.0, &fake, &src),
        LegacyReport::default()
    );
    assert!(!journal.legacy_imported());
}

/// Spec §6.8 browser manifest: the exported value becomes the baseline, a key confirmed absent
/// gives `Absent`, `safeToModify: false` and unknown keys are skipped, a value that is no longer
/// ours is not adopted, old key spellings become the canonical one, and file backups are only
/// reported. The browser rollback then restores the old baselines.
#[test]
fn browser_manifest_becomes_journal_records() {
    let tmp = TempDir::new("hardening");
    let dir = tmp.0.join("browser-hardening");
    let export = dir.join("2026-01-01T00-00-00-000Z").join("chrome.reg");
    write_reg(
        &export,
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome]\r\n\
         \"WebRtcIPHandlingPolicy\"=\"default\"\r\n\"Other\"=\"x\"\r\n",
    );
    let backup = |key: &str, path: Option<&Path>, safe: bool| serde_json::json!({ "key": key, "backupPath": path, "safeToModify": safe });
    let doc = serde_json::json!({
        "schemaVersion": 0,
        "createdAt": 1,
        "registryBackups": [
            backup(r"HKLM\Software\Policies\Google\Chrome", Some(&export), true),
            backup(r"HKCU\Software\Policies\Opera Software\Opera", None, true),
            backup(r"HKLM\Software\Policies\Vivaldi", None, false),
            backup(r"HKLM\Software\Policies\Microsoft\Edge", None, true),
            backup(r"HKLM\SOFTWARE\Evil", None, true),
        ],
        "fileBackups": [{ "path": r"C:\x\Preferences", "backupPath": null, "existed": false }],
    });
    let manifest = dir.join("latest-browser-hardening.json");
    fs::write(&manifest, doc.to_string()).unwrap();

    let ours = Val::Sz("disable_non_proxied_udp".into());
    let webrtc = |hive, key: &str| reg(hive, key, "WebRtcIPHandlingPolicy");
    let chrome = webrtc(RegHive::Hklm, r"SOFTWARE\Policies\Google\Chrome");
    let opera = webrtc(RegHive::Hkcu, r"SOFTWARE\Policies\Opera Software\Opera");
    let vivaldi = webrtc(RegHive::Hklm, r"SOFTWARE\Policies\Vivaldi");
    let edge = webrtc(RegHive::Hklm, r"SOFTWARE\Policies\Microsoft\Edge");
    let fake = Arc::new(Fake::default());
    for target in [&chrome, &opera, &vivaldi] {
        fake.set(target, ours.clone());
    }
    fake.set(&edge, Val::Sz("default".into()));
    let journal = Arc::new(Journal::open(&tmp.0, admit));
    let report = import(&journal, &tmp.0, &*fake, &sources(Some(manifest), None));
    assert_eq!(report.adopted, 2);
    let files = Msg::new("automation.hardening.legacy.browserFiles");
    assert_eq!(report.notices, vec![files]);
    let records = journal.records(Feature::BrowserWebRtc);
    let got: Vec<(Target, Val, bool)> = records
        .into_iter()
        .map(|r| (r.target, r.baseline, r.created))
        .collect();
    let want = vec![
        (chrome.clone(), Val::Sz("default".into()), false),
        // The old query established no value, not that the whole key was ours.
        (opera.clone(), Val::Absent, false),
    ];
    assert_eq!(got, want);

    let browsers = Browsers::new(journal.clone(), fake.clone(), BrowserDirs::default());
    assert!(browsers.rollback_blocking().unwrap().success);
    assert_eq!(fake.get(&chrome), Val::Sz("default".into()));
    assert_eq!(fake.get(&opera), Val::Absent);
    assert!(
        fake.pruned.lock().is_empty(),
        "old value query did not establish key ownership"
    );
    assert_eq!(fake.get(&vivaldi), ours);
    assert_eq!(fake.get(&edge), Val::Sz("default".into()));
}

const CHROME: &str = r"SOFTWARE\Policies\Google\Chrome";

fn browser_manifest(root: &Path, entries: Value, files: Value) -> PathBuf {
    let dir = root.join("browser-hardening");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("latest-browser-hardening.json");
    let doc = serde_json::json!({
        "schemaVersion": 0, "createdAt": 1,
        "registryBackups": entries, "fileBackups": files,
    });
    fs::write(&path, doc.to_string()).unwrap();
    path
}

fn browser_fixture() -> (Arc<Fake>, Target) {
    let fake = Arc::new(Fake::default());
    let target = reg(RegHive::Hklm, CHROME, WEBRTC_POLICY.0);
    fake.set(&target, Val::Sz(WEBRTC_POLICY.1.to_owned()));
    (fake, target)
}

#[test]
fn missing_browser_proof_never_authorizes_deletion() {
    // browserHardening.ts would not modify the policy without an export or
    // an affirmative, successful check for an absent value.
    for entry in [
        serde_json::json!({"key": format!("HKLM\\{CHROME}"), "backupPath": null}),
        serde_json::json!({"key": format!("HKLM\\{CHROME}"), "safeToModify": true}),
        serde_json::json!({"key": format!("HKLM\\{CHROME}"), "backupPath": 0, "safeToModify": true}),
        serde_json::json!({"key": format!("HKLM\\{CHROME}"), "backupPath": null, "safeToModify": "true"}),
    ] {
        let tmp = TempDir::new("hardening");
        let path = browser_manifest(&tmp.0, serde_json::json!([entry]), serde_json::json!([]));
        let (fake, target) = browser_fixture();
        let journal = Arc::new(Journal::open(&tmp.0, admit));
        let report = import(&journal, &tmp.0, &*fake, &sources(Some(path), None));
        Browsers::new(journal, fake.clone(), BrowserDirs::default())
            .rollback_blocking()
            .unwrap();
        assert_eq!(
            fake.write_count(),
            0,
            "an ambiguous receipt must not remove another owner's value"
        );
        assert_eq!(report.adopted, 0);
        assert_eq!(fake.get(&target), Val::Sz(WEBRTC_POLICY.1.into()));
    }
}

#[test]
fn malformed_or_duplicate_registry_evidence_is_not_a_baseline() {
    let good = format!("{HEADER}[X]\r\n\"Value\"=\"Allow\"\r\n");
    let mut odd = utf16(&good);
    odd.push(0x10);
    assert!(reg_text(&odd).is_none());
    let mut unpaired = utf16(&good);
    unpaired.extend([0, 0xd8]);
    assert!(reg_text(&unpaired).is_none());
    let mut invalid = good.as_bytes().to_vec();
    invalid.push(0xff);
    assert!(reg_text(&invalid).is_none());
    for tail in ["\"VALUE\"=\"Deny\"\r\n", "[X]\r\n", "[X\\Bad\r\n"] {
        assert!(section_values(&(good.clone() + tail), "X").is_none());
    }
}

#[test]
fn a_newer_browser_manifest_is_never_used_for_rollback() {
    let tmp = TempDir::new("hardening");
    let entry = serde_json::json!({"key": format!("HKLM\\{CHROME}"), "backupPath": null, "safeToModify": true});
    let path = browser_manifest(&tmp.0, serde_json::json!([entry]), serde_json::json!([]));
    let mut doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    doc["schemaVersion"] = serde_json::json!(1);
    fs::write(&path, doc.to_string()).unwrap();
    let (fake, _) = browser_fixture();
    let journal = Journal::open(&tmp.0, admit);
    let report = import(&journal, &tmp.0, &*fake, &sources(Some(path), None));
    assert_eq!(report.adopted, 0);
    assert!(!report.notices.is_empty());
}

#[test]
fn contradictory_location_receipt_never_proves_absence() {
    let tmp = TempDir::new("hardening");
    let dir = tmp.0.join("privacy-backups");
    let manifest = location_manifest(&dir, Some(&dir.join("old.reg")), None, (false, false));
    let fake = location_applied();
    let journal = Journal::open(&tmp.0, admit);
    let report = import(&journal, &tmp.0, &fake, &sources(None, Some(manifest)));
    assert_eq!(report.adopted, 2, "only independent valid policy records");
    assert!(!report.notices.is_empty());
    assert!(
        journal
            .records(Feature::LocationPrivacy)
            .iter()
            .all(|r| r.target != location_targets()[0])
    );
}

#[test]
fn browser_retirement_needs_unchanged_sources_and_verified_rollback() {
    let dir = TempDir::new("hardening");
    let legacy = dir.0.join("old");
    let root = dir.0.join("new");
    let export = legacy
        .join("browser-hardening")
        .join("stamped")
        .join("key.reg");
    let baseline =
        format!("[HKEY_LOCAL_MACHINE\\{CHROME}]\r\n\"WebRtcIPHandlingPolicy\"=\"default\"\r\n");
    write_reg(&export, &baseline);
    let entry = serde_json::json!({"key": format!("HKLM\\{CHROME}"), "backupPath": export});
    let path = browser_manifest(&legacy, serde_json::json!([entry]), serde_json::json!([]));
    let before = fs::read(&path).unwrap();
    let (fake, target) = browser_fixture();
    let journal = Arc::new(Journal::open(&root, admit));
    let report = import(&journal, &root, &*fake, &sources(Some(path.clone()), None));
    assert_eq!(report.adopted, 1);
    assert!(!report.retry);
    let can = || can_retire_browser(&root, &legacy);
    assert!(!can(), "still needs rollback");
    assert_eq!(fake.write_count(), 0);
    let browsers = Browsers::new(journal, fake.clone(), BrowserDirs::default());
    fake.fail_write.lock().insert(target.clone());
    assert!(!browsers.rollback_blocking().unwrap().success);
    assert!(!can());
    fake.fail_write.lock().clear();
    assert!(browsers.rollback_blocking().unwrap().success);
    assert_eq!(fake.get(&target), Val::Sz("default".into()));
    assert!(can());
    let held = crate::tweaks::journal::CheckedJournal::open(&root, admit)
        .unwrap()
        .unwrap();
    assert!(!can(), "cannot prove while journal busy");
    drop(held);

    write_reg(&export, &format!("{baseline}\r\n"));
    assert!(!can(), "changed export");
    write_reg(&export, &baseline);
    assert!(can());
    fs::write(&path, [before.as_slice(), b" "].concat()).unwrap();
    assert!(!can(), "changed manifest");
    fs::write(&path, &before).unwrap();
    assert!(can());
    let proof = fs::read_to_string(root.join(HardeningDoc::FILE)).unwrap();
    assert!(
        !proof.contains("key.reg") && !proof.contains("default"),
        "hashes only"
    );

    let journal_path = root.join("tweaks.json");
    fs::write(&journal_path, b"{").unwrap();
    assert!(!can());
    assert_eq!(
        fs::read(&journal_path).unwrap(),
        b"{",
        "no quarantine at cleanup"
    );
    fs::remove_file(&journal_path).unwrap();
    assert!(!can(), "a missing rollback journal is not proof of success");
}

#[test]
fn browser_absence_old_markers_profiles_and_machine_reports_are_distinct() {
    let dir = TempDir::new("hardening");
    let legacy = dir.0.join("old");
    let root = dir.0.join("new");
    let can = || can_retire_browser(&root, &legacy);
    assert!(can(), "no browser manifest, no marker required");
    assert!(!root.exists(), "read-only");
    let path = browser_manifest(&legacy, serde_json::json!([]), serde_json::json!([]));
    assert!(!can(), "new manifest without an import");
    let journal = Journal::open(&root, admit);
    let machine = location_manifest(&dir.0.join("machine"), None, None, (false, false));
    let report = import(
        &journal,
        &root,
        &location_applied(),
        &sources(Some(path.clone()), Some(machine)),
    );
    assert_eq!(report.adopted, 3);
    assert!(
        can(),
        "machine location records do not belong to this directory"
    );
    let marker = root.join(HardeningDoc::FILE);
    for old in [
        r#"{"schemaVersion":1,"legacyImported":true}"#,
        r#"{"schemaVersion":2,"legacyImported":true}"#,
        r#"{"schemaVersion":1,"legacyImported":false,"legacyImported":true}"#,
        "{",
    ] {
        fs::write(&marker, old).unwrap();
        assert!(!can());
        assert_eq!(fs::read_to_string(&marker).unwrap(), old);
    }
    fs::remove_file(&marker).unwrap();
    let path = browser_manifest(
        &legacy,
        serde_json::json!([]),
        serde_json::json!([{"path":"Preferences","backupPath":null,"existed":false}]),
    );
    let report = import(
        &journal,
        &root,
        &Fake::default(),
        &sources(Some(path), None),
    );
    assert!(!report.retry);
    assert!(!can(), "file backups require separate review");
    assert!(
        report
            .notices
            .contains(&Msg::new("automation.hardening.legacy.browserFiles"))
    );
}

#[test]
fn unresolved_browser_receipts_do_not_gain_authority_on_a_later_start() {
    let dir = TempDir::new("hardening");
    let legacy = dir.0.join("old");
    let root = dir.0.join("new");
    let entry =
        serde_json::json!({"key":format!("HKLM\\{CHROME}"),"backupPath":null,"safeToModify":true});
    let path = browser_manifest(&legacy, serde_json::json!([entry]), serde_json::json!([]));
    let journal = Journal::open(&root, admit);
    let (fake, target) = browser_fixture();
    let src = sources(Some(path), None);
    fake.fail_read.lock().insert(target);
    let report = import(&journal, &root, &*fake, &src);
    assert_eq!(report.adopted, 0);
    assert!(
        report
            .notices
            .contains(&Msg::new("automation.hardening.legacy.browserLeftover"))
    );
    assert!(!can_retire_browser(&root, &legacy));
    fake.fail_read.lock().clear();
    assert_eq!(
        import(&journal, &root, &*fake, &src),
        LegacyReport::default()
    );
    assert!(!can_retire_browser(&root, &legacy));
    assert_eq!(fake.write_count(), 0);
}

#[test]
fn journal_or_marker_failure_blocks_outer_completion_without_adoption() {
    for name in [HardeningDoc::FILE, "tweaks.json"] {
        let dir = TempDir::new("hardening");
        let bad = dir.0.join(name);
        fs::write(&bad, r#"{"schemaVersion":99}"#).unwrap();
        let entry = serde_json::json!({"key":format!("HKLM\\{CHROME}"),"backupPath":null,"safeToModify":true});
        let path = browser_manifest(&dir.0, serde_json::json!([entry]), serde_json::json!([]));
        let journal = Journal::open(&dir.0, admit);
        let (fake, _) = browser_fixture();
        let report = import(&journal, &dir.0, &*fake, &sources(Some(path), None));
        assert!(report.retry, "{name}");
        assert_eq!(report.adopted, 0);
        assert_eq!(fs::read_to_string(&bad).unwrap(), r#"{"schemaVersion":99}"#);
        assert!(!can_retire_browser(&dir.0, &dir.0));
    }
}

#[cfg(unix)]
#[test]
fn redirected_ancestor_is_not_an_empty_browser_folder() {
    let dir = TempDir::new("hardening");
    let outside = dir.0.join("other");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, dir.0.join("browser-hardening")).unwrap();
    assert!(!can_retire_browser(&dir.0, &dir.0));
    assert!(fs::read_dir(outside).unwrap().next().is_none());
}

#[test]
fn another_user_or_conflicting_journal_is_not_browser_rollback_proof() {
    for different_user in [false, true] {
        let dir = TempDir::new("hardening");
        let entry = serde_json::json!({"key": format!("HKCU\\{CHROME}"), "backupPath": null, "safeToModify": true});
        let path = browser_manifest(&dir.0, serde_json::json!([entry]), serde_json::json!([]));
        let target = reg(RegHive::Hkcu, CHROME, WEBRTC_POLICY.0);
        let fake = Fake {
            other_user: different_user,
            ..Fake::default()
        };
        fake.set(&target, Val::Sz(WEBRTC_POLICY.1.into()));
        let journal = Journal::open(&dir.0, admit);
        if !different_user {
            journal
                .adopt_legacy(vec![Record {
                    feature: Feature::BrowserWebRtc,
                    target: target.clone(),
                    baseline: Val::Sz("default".into()),
                    applied: Val::Sz(WEBRTC_POLICY.1.into()),
                    previous_owned: None,
                    created: false,
                }])
                .unwrap();
        }
        let report = import(&journal, &dir.0, &fake, &sources(Some(path), None));
        assert_eq!(report.adopted, 0);
        assert!(
            report
                .notices
                .contains(&Msg::new("automation.hardening.legacy.browserLeftover"))
        );
        assert!(
            journal
                .rollback(&fake, &[Feature::BrowserWebRtc])
                .is_complete()
        );
        if different_user {
            assert_eq!(fake.write_count(), 0);
        } else {
            assert_eq!(fake.get(&target), Val::Sz("default".into()));
        }
        assert!(!can_retire_browser(&dir.0, &dir.0));
    }
}

#[test]
fn positional_or_doubled_browser_records_are_not_evidence() {
    let dir = TempDir::new("hardening");
    let key = format!("HKLM\\{CHROME}");
    let entry = serde_json::json!({"key":key, "backupPath": null, "safeToModify": true});
    for entries in [
        serde_json::json!([[key, null, true]]),
        serde_json::json!([entry, entry]),
    ] {
        let path = browser_manifest(&dir.0, entries, serde_json::json!([]));
        assert!(evidence::browser_inputs(&path, &fs::read(&path).unwrap()).is_err());
    }
    let invalid = format!("{HEADER}[X]\r\nValue=\"Allow\"\r\n");
    assert!(section_values(&invalid, "X").is_none());
    let continued =
        format!("{HEADER}[X]\r\n\"Multi\"=hex(7):01,00,\\\r\n  02,00\r\n\"Value\"=\"Allow\"\r\n");
    let values = section_values(&continued, "X").unwrap();
    assert_eq!(
        exported(&values, "value", false),
        Some(Val::Sz("Allow".into()))
    );
}
