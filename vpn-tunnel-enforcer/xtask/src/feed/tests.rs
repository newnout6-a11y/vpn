use super::*;

#[test]
fn dates_ranges_and_checksums() {
    assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339(1_794_484_800), "2026-11-12T12:00:00Z");
    assert_eq!(minor_range("2.0.3").unwrap(), ">=2.0.0 <2.1.0");
    assert!(minor_range("2").is_err());
    let temp = crate::smoke_process::Scratch::new().unwrap();
    let dir = temp.path();
    let sha = Sha256Hex::of(b"x").to_string();
    fs::write(dir.join("checksums.txt"), format!("{sha}  a.exe\n")).unwrap();
    let sums = checksums(&dir.join("checksums.txt")).unwrap();
    assert_eq!(sums["a.exe"], sha);
    fs::write(dir.join("a.exe"), b"x").unwrap();
    assert_eq!(
        release_file(dir, &sums, "a.exe", "2.0.1").unwrap()["size"],
        1
    );
    fs::write(dir.join("a.exe"), b"y").unwrap();
    assert!(release_file(dir, &sums, "a.exe", "2.0.1").is_err());
}

/// A feed signed here verifies with the matching public key only (the app runs the same
/// prehashed check through minisign-verify).
#[test]
fn a_signed_feed_verifies() {
    let pair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let temp = crate::smoke_process::Scratch::new().unwrap();
    let dir = temp.path();
    let feed = json!({ "schema": 1, "seq": 9, "issued": rfc3339(0),
        "app": { "stable": null }, "engines": [] });
    let bytes = serde_json::to_vec(&feed).unwrap();
    fs::write(dir.join(FEED), &bytes).unwrap();
    let sig = minisign::sign(None, &pair.sk, Cursor::new(&bytes), Some("t"), None).unwrap();
    fs::write(dir.join(SIG), sig.into_string()).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    assert!(verify(root, dir, Some(&pair.pk.to_base64())).is_ok());
    let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    assert!(verify(root, dir, Some(&other.pk.to_base64())).is_err());
}

fn signed_fixture(dir: &Path) -> String {
    let keys = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let body = json!({"schema":1,"seq":37,"issued":rfc3339(0),"engines":[],
        "app":{"stable":{"version":"2.0.1","file":{"name":"installer.exe","size":1,
                   "sha256":Sha256Hex::of(b"x").to_string(),"urls":["https://example.invalid/x"]}}}});
    let bytes = serde_json::to_vec(&body).unwrap();
    let sig = minisign::sign(None, &keys.sk, Cursor::new(&bytes), Some("fixture"), None).unwrap();
    fs::write(dir.join(FEED), bytes).unwrap();
    fs::write(dir.join(SIG), sig.into_string()).unwrap();
    keys.pk.to_base64()
}

fn from_fixture(dir: &Path, pubkey: &str, seq: &str) -> String {
    // A missing file is deliberate: no download or signing in this test, even
    // if a regression incorrectly accepts an unsigned or modified base.
    let args = [
        "--base",
        &dir.join(FEED).to_string_lossy(),
        "--pubkey",
        pubkey,
        "--seq",
        seq,
        "--engines",
        &dir.join("missing.toml").to_string_lossy(),
    ]
    .map(str::to_owned);
    format!("{:#}", run(dir, &args).unwrap_err())
}

#[test]
fn a_changed_base_is_not_resigned() {
    let dir = crate::smoke_process::Scratch::new().unwrap();
    let root = dir.path();
    let key = signed_fixture(root);
    assert!(from_fixture(root, &key, "38").contains("missing.toml"));
    let path = root.join(FEED);
    let changed = fs::read_to_string(&path).unwrap().replace("2.0.1", "2.0.2");
    fs::write(path, changed).unwrap();
    let err = from_fixture(root, &key, "38");
    assert!(err.contains("signature"), "{err}");
}

#[test]
fn a_base_requires_a_strictly_newer_sequence() {
    let dir = crate::smoke_process::Scratch::new().unwrap();
    let key = signed_fixture(dir.path());
    for seq in ["36", "37"] {
        let err = from_fixture(dir.path(), &key, seq);
        assert!(err.contains("seq"), "{err}");
    }
}

#[test]
fn range_versions_must_be_readable_by_the_updater() {
    for v in [
        "2.0",
        "2.0.3.4",
        "2.0.beta",
        "2.01.4",
        "65536.0.1",
        "2.99999.0",
        "1.2.65536",
    ] {
        assert!(minor_range(v).is_err(), "accepted {v}");
    }
}

#[test]
fn no_unverified_pair_replaces_a_previous_publication() {
    let dir = crate::smoke_process::Scratch::new().unwrap();
    let other = crate::smoke_process::Scratch::new().unwrap();
    let old = signed_fixture(dir.path());
    let next = signed_fixture(other.path());
    let bytes = fs::read(other.path().join(FEED)).unwrap();
    let sig = fs::read_to_string(other.path().join(SIG)).unwrap();
    let send = |key: &str| publish(dir.path(), dir.path(), Some(key), &bytes, &sig);
    assert!(send(&old).is_err());
    verify(dir.path(), dir.path(), Some(&old)).unwrap();
    send(&next).unwrap();
    verify(dir.path(), dir.path(), Some(&next)).unwrap();
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn replacement_failure_restores_the_prior_signature() {
    let dir = crate::smoke_process::Scratch::new().unwrap();
    let other = crate::smoke_process::Scratch::new().unwrap();
    let key = signed_fixture(other.path());
    let bytes = fs::read(other.path().join(FEED)).unwrap();
    let sig = fs::read_to_string(other.path().join(SIG)).unwrap();
    fs::create_dir(dir.path().join(FEED)).unwrap();
    fs::write(dir.path().join(SIG), b"previous").unwrap();
    assert!(publish(dir.path(), dir.path(), Some(&key), &bytes, &sig).is_err());
    assert_eq!(fs::read(dir.path().join(SIG)).unwrap(), b"previous");
    assert!(dir.path().join(FEED).is_dir());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn verify_enforces_both_caps_including_trailing_data() {
    let dir = crate::smoke_process::Scratch::new().unwrap();
    for (name, cap) in [(FEED, FEED_CAP), (SIG, SIG_CAP)] {
        let key = signed_fixture(dir.path());
        let path = dir.path().join(name);
        let mut data = fs::read(&path).unwrap();
        data.resize(cap, b' ');
        fs::write(&path, &data).unwrap();
        assert_eq!(bounded(&path, cap).unwrap().len(), cap);
        data.push(b' ');
        fs::write(&path, data).unwrap();
        let err = format!(
            "{:#}",
            verify(dir.path(), dir.path(), Some(&key)).unwrap_err()
        );
        assert!(err.contains("size limit"), "{err}");
    }
    assert_eq!(
        minor_range("65535.65535.0").unwrap(),
        ">=65535.65535.0 <=65535.65535.65535"
    );
}
