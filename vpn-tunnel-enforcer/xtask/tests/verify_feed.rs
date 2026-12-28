//! Exercise the real CLI with a local synthetic pair. No network, private keys persisted,
//! source edits, or access to the release signing environment.
use std::fs;
use std::io::Cursor;
use std::process::Command;

#[test]
fn verify_uses_the_supplied_pair_and_returns_nonzero_after_a_change() {
    let dir = std::env::temp_dir().join(format!(
        "vpnte-verify-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let pair = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
    let data=br#"{"schema":1,"seq":37,"issued":"2026-01-01T00:00:00Z","app":{"stable":null},"engines":[]}"#;
    let sig = minisign::sign(None, &pair.sk, Cursor::new(data), Some("fixture"), None).unwrap();
    let json = dir.join("update.json");
    let signature = dir.join("update.json.minisig");
    fs::write(&json, data).unwrap();
    fs::write(&signature, sig.into_string()).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .env_remove("UPDATE_SIGNING_KEY")
            .env_remove("UPDATE_SIGNING_PASSWORD")
            .args([
                "feed",
                "--verify",
                "--pubkey",
                &pair.pk.to_base64(),
                "--out",
            ])
            .arg(&dir)
            .output()
            .unwrap()
    };
    let valid = run();
    fs::write(&json, [data.as_slice(), b" "].concat()).unwrap();
    let changed = run();
    fs::remove_file(&signature).unwrap();
    let missing = run();
    fs::remove_file(&json).unwrap();
    fs::remove_dir(&dir).unwrap();
    assert!(valid.status.success(), "{valid:?}");
    assert!(String::from_utf8_lossy(&valid.stdout).contains("verified seq 37"));
    for result in [changed, missing] {
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("signature"));
    }
}
