use serde_json::Value;

use super::*;
use crate::test_support::{TempDir, resources, singbox_exe};

/// The Windows user whose hand-over a test sends.
const USER: &str = "S-1-5-21-1-1001";

fn bundled_set() -> RuleSetFiles {
    RuleSetFiles::read(&resources()).expect("the bundled rule sets")
}

/// The set as JSON, with `edit` applied to its files array (the wire form the app sends).
fn edited(edit: impl FnOnce(&mut Vec<Value>)) -> RuleSetFiles {
    let mut v = serde_json::to_value(bundled_set()).unwrap();
    edit(v["files"].as_array_mut().unwrap());
    serde_json::from_value(v).unwrap()
}

fn data(f: &[Value], name: &str) -> Value {
    f.iter().find(|x| x["name"] == name).unwrap()["data"].clone()
}

/// The hand-over carries every file in `RULE_SETS` order as base64, logs names and sizes only,
/// and is refused by `read` when a file is missing.
#[test]
fn a_set_is_read_in_order_and_travels_as_base64() {
    let set = bundled_set();
    let v = serde_json::to_value(&set).unwrap();
    let names: Vec<&str> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    let expected: Vec<&str> = RULE_SETS.iter().map(|(_, f, _)| *f).collect();
    assert_eq!(names, expected);
    assert!(v["files"][0]["data"].as_str().unwrap().starts_with("U1JT"));
    let back: RuleSetFiles = serde_json::from_value(v).unwrap();
    assert_eq!(back, set);
    assert_eq!(back.digest(), set.digest());
    let shown = format!("{set:?}");
    assert!(
        shown.contains("geoip-ru.srs") && shown.len() < 300,
        "{shown}"
    );

    let t = TempDir::new("handover-read");
    for (_, file, _) in RULE_SETS.iter().skip(1) {
        std::fs::copy(resources().join(file), t.path().join(file)).unwrap();
    }
    assert!(
        RuleSetFiles::read(t.path()).is_none(),
        "geoip-ru.srs missing"
    );
    let other = edited(|f| f.swap(0, 1));
    assert_ne!(other.digest(), set.digest());
}

/// The service's re-check: the app's set is checked with the service's own engine and stored as
/// `gen-<digest>-c<checks>`; the same set again is used as stored; a file that fails its canaries, a
/// changed order or an oversized set is refused and leaves nothing behind.
#[tokio::test]
async fn the_service_accepts_only_sets_that_pass_its_own_checks() {
    let Some(exe) = singbox_exe() else { return };
    let t = TempDir::new("handover-accept");
    let store = t.path().join("rulesets");
    let set = bundled_set();
    let dir = accept(&set, &exe, &store, &resources(), USER)
        .await
        .expect("the bundled set");
    assert_eq!(RuleSetFiles::read(&dir).as_ref(), Some(&set));
    for (_, file, _) in RULE_SETS {
        assert_eq!(
            std::fs::read(dir.join(file)).unwrap(),
            std::fs::read(resources().join(file)).unwrap()
        );
    }
    assert_eq!(
        accept(&set, &exe, &store, &resources(), USER).await,
        Ok(dir.clone())
    );

    let swapped = edited(|f| {
        let geoip = data(f, "geoip-ru.srs");
        f[3]["data"] = geoip;
    });
    assert_eq!(
        accept(&swapped, &exe, &store, &resources(), USER).await,
        Err(RefreshFault::Invalid {
            file: "geoip-ru-blocked.srs".into()
        })
    );
    let reordered = edited(|f| f.swap(2, 3));
    assert!(
        accept(&reordered, &exe, &store, &resources(), USER)
            .await
            .is_err()
    );
    let oversized = edited(|f| {
        let big = STANDARD.encode(vec![7u8; MAX_HANDOVER_BYTES]);
        f[0]["data"] = Value::String(big);
    });
    assert!(
        accept(&oversized, &exe, &store, &resources(), USER)
            .await
            .is_err()
    );
    let mut left: Vec<String> = std::fs::read_dir(&store)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    let name = dir.file_name().unwrap().to_string_lossy();
    let noted = note(&store, USER);
    let noted = noted.file_name().unwrap().to_string_lossy();
    assert_eq!(left, [noted.as_ref(), name.as_ref()]);

    let old = store.join(format!("{GEN_PREFIX}0123456789abcdef"));
    std::fs::create_dir_all(&old).unwrap();
    prune_store(&store, &[dir.as_path()]);
    assert!(dir.exists() && !old.exists());
}

/// psmart-a4: a stored folder is trusted by its bytes, never by its name: after a power loss a
/// renamed folder can hold zeros of the right length; the set is checked and written again.
#[tokio::test]
async fn a_stored_set_is_used_only_while_its_bytes_hash_to_it() {
    let Some(exe) = singbox_exe() else { return };
    let t = TempDir::new("handover-zeros");
    let store = t.path().join("rulesets");
    let set = bundled_set();
    let dir = accept(&set, &exe, &store, &resources(), USER)
        .await
        .unwrap();
    for (_, file, _) in RULE_SETS {
        let len = std::fs::metadata(dir.join(file)).unwrap().len();
        std::fs::write(dir.join(file), vec![0u8; len as usize]).unwrap();
    }
    assert_ne!(RuleSetFiles::read(&dir).unwrap().digest(), set.digest());
    assert_eq!(
        accept(&set, &exe, &store, &resources(), USER).await,
        Ok(dir.clone())
    );
    for (_, file, _) in RULE_SETS {
        assert_eq!(
            std::fs::read(dir.join(file)).unwrap(),
            std::fs::read(resources().join(file)).unwrap(),
            "{file}"
        );
    }
}

/// fixlists-a5/a7: after a restart the last set that passed is found again, by its bytes, not
/// by its folder's name; a note that names no such folder, a folder whose bytes changed and a
/// folder stored by older checks are all passed over (the older one is checked again).
#[tokio::test]
async fn the_last_accepted_set_is_recalled_by_its_bytes() {
    let Some(exe) = singbox_exe() else { return };
    let t = TempDir::new("handover-recall");
    let store = t.path().join("rulesets");
    assert_eq!(recall(&store, USER).await, None);
    let set = bundled_set();
    let dir = accept(&set, &exe, &store, &resources(), USER)
        .await
        .unwrap();
    assert_eq!(
        recall(&store, USER).await,
        Some((set.digest(), dir.clone()))
    );

    let older = store.join(format!("{GEN_PREFIX}{}", &set.digest()[..16]));
    std::fs::rename(&dir, &older).unwrap();
    assert_eq!(recall(&store, USER).await, None, "stored by older checks");
    assert_eq!(
        accept(&set, &exe, &store, &resources(), USER).await,
        Ok(dir.clone())
    );
    assert_eq!(RuleSetFiles::read(&dir).as_ref(), Some(&set));

    let file = dir.join(RULE_SETS[0].1);
    let len = std::fs::metadata(&file).unwrap().len();
    std::fs::write(&file, vec![0u8; len as usize]).unwrap();
    assert_eq!(recall(&store, USER).await, None, "bytes changed");
    std::fs::write(note(&store, USER), "not a digest").unwrap();
    assert_eq!(recall(&store, USER).await, None);
}

/// speed3 P-1: the note of the last set that passed is the sender's own: another Windows user
/// recalls none (his failing set then keeps the pinned files), and the same bytes from him are
/// taken without a second check.
#[tokio::test]
async fn a_users_accepted_set_is_his_own() {
    let Some(exe) = singbox_exe() else { return };
    let t = TempDir::new("handover-owner");
    let store = t.path().join("rulesets");
    let set = bundled_set();
    let dir = accept(&set, &exe, &store, &resources(), USER)
        .await
        .unwrap();
    let other = "S-1-5-21-1-1002";
    assert_eq!(recall(&store, other).await, None, "never another user's");
    assert_eq!(
        recall(&store, USER).await,
        Some((set.digest(), dir.clone()))
    );
    assert_ne!(note(&store, USER), note(&store, other));
    let again = accept(&set, &exe, &store, &resources(), other).await;
    assert_eq!(again, Ok(dir.clone()), "the same bytes, the same folder");
    assert_eq!(recall(&store, other).await, Some((set.digest(), dir)));
}

/// speed3-a2: an accepted hand-over prunes only the sets no user's note names: another user's
/// last accepted set survives it (the service has not recalled his note since it started), a
/// set nobody notes goes, and a forgotten user's set goes with the next prune.
#[tokio::test]
async fn a_prune_keeps_every_users_noted_set() {
    let t = TempDir::new("handover-prune");
    let store = t.path().join("rulesets");
    let other = "S-1-5-21-1-1002";
    let digests = ["a", "b", "c", "d"].map(|d| d.repeat(64));
    let dirs = digests.each_ref().map(|d| folder(&store, d));
    for dir in &dirs {
        std::fs::create_dir_all(dir).unwrap();
    }
    let foreign = store.join("gen-unrelated");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(note(&store, USER), b"../other").unwrap();
    assert!(read_note(&note(&store, USER)).is_none());
    remember(&store, USER, &digests[0]).await;
    remember(&store, other, &digests[1]).await;
    prune_store(&store, &[dirs[3].as_path()]);
    assert_eq!(
        dirs.each_ref().map(|d| d.is_dir()),
        [true, true, false, true]
    );
    forget(&store, other).await;
    prune_store(&store, &[dirs[3].as_path()]);
    assert!(foreign.is_dir());
    assert_eq!(
        dirs.each_ref().map(|d| d.is_dir()),
        [true, false, false, true]
    );
}

#[test]
fn local_hand_over_enforces_the_aggregate_limit_during_read() {
    let t = TempDir::new("handover-size");
    for (_, file, _) in RULE_SETS {
        std::fs::write(t.path().join(file), [1]).unwrap();
    }
    let last = t.path().join(RULE_SETS.last().unwrap().1);
    let available = MAX_HANDOVER_BYTES - (RULE_SETS.len() - 1);
    std::fs::write(&last, vec![1; available]).unwrap();
    assert!(RuleSetFiles::read(t.path()).unwrap().well_formed());
    std::fs::write(&last, vec![1; available + 1]).unwrap();
    assert!(RuleSetFiles::read(t.path()).is_none());
    std::fs::write(&last, []).unwrap();
    assert!(RuleSetFiles::read(t.path()).is_none());
}
