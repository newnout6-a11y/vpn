use super::*;
use crate::test_support::TempDir;
use serde_json::json;

#[test]
fn supported_sections_round_trip_with_explicit_version_and_utf8_bom() {
    for (key, value) in LISTS
        .into_iter()
        .map(|k| (k, json!([])))
        .chain(OBJECTS.into_iter().map(|k| (k, json!({}))))
    {
        let doc = json!({"version":"2.0",key:value, "extra":[-1,3,1.5,false,null,"Данные"]});
        let bytes = encode(&doc).unwrap();
        assert_eq!(parse(&bytes).unwrap(), doc);
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(&bytes);
        assert_eq!(parse(&bom).unwrap(), doc);
    }
}

#[test]
fn malformed_envelopes_and_ambiguous_keys_never_reach_preview() {
    for raw in [
        r#"{"version":"2.0","dns":[],"dns":[]}"#,
        r#"{"version":"2.0","dns":[{"id":"data","id":"other"}]}"#,
        r#"{"version":"2.0","dns":[],"profiles":null}"#,
        r#"{"version":"2.0","notifications":[]}"#,
        r#"{"version":"2.0","dns":[],"activeDnsProfileId":false}"#,
        r#"{"version":"2.0","rotation":{},"redacted":"false"}"#,
        r#"{"version":"2.0","dns":[]} {}"#,
        r#"{"version":"2.0","unknown":[]}"#,
        r#"{"version":"2.1","dns":[]}"#,
        r#"{"version":2,"dns":[]}"#,
        r#"{"dns":[]}"#,
        "[]",
        "null",
    ] {
        assert_eq!(
            parse(raw.as_bytes()).unwrap_err().kind,
            ErrorKind::Validation
        );
    }
    let err =
        parse(br#"{"version":"2.0","profiles":[{"password":"TEST-SECRET","password":"other"}]}"#)
            .unwrap_err();
    assert!(!format!("{err:?}").contains("TEST-SECRET"));
}

#[test]
fn a_preview_is_bound_to_the_selected_bytes_not_a_later_path_contents() {
    let d = TempDir::new("import-pinned");
    let path = d.write("config.json", br#"{"version":"2.0","dns":[]}"#);
    let first = SelectedFile::open(&path, || false).unwrap();
    std::fs::write(&path, br#"{"version":"2.0","themes":[]}"#).unwrap();
    assert_eq!(first.parse().unwrap(), json!({"version":"2.0","dns":[]}));
    assert!(SelectedFile::open(&path, || true).is_err_and(|e| e.kind == ErrorKind::Cancelled));
    assert!(SelectedFile::open(d.path(), || false).is_err());
}

#[test]
fn changing_size_and_cancellation_during_read_are_observed() {
    use std::cell::Cell;
    let d = TempDir::new("import-changing");
    let path = d.write("config.json", vec![b' '; 200_000]);
    let polls = Cell::new(0);
    let read = SelectedFile::open(&path, || {
        polls.set(polls.get() + 1);
        polls.get() == 3
    });
    assert!(read.is_err_and(|e| e.kind == ErrorKind::Cancelled));
    let changed = Cell::new(false);
    let read = SelectedFile::open(&path, || {
        if polls.get() > 3 && !changed.replace(true) {
            std::fs::write(&path, b"{}").unwrap();
        }
        polls.set(polls.get() + 1);
        false
    });
    assert!(read.is_err_and(|e| e.kind == ErrorKind::Conflict));
}

#[test]
fn file_size_and_shape_budgets_apply_before_writing() {
    let d = TempDir::new("import-large");
    let path = d.path().join("large.json");
    std::fs::File::create(&path)
        .unwrap()
        .set_len(MAX_BYTES as u64 + 1)
        .unwrap();
    assert!(
        SelectedFile::open(&path, || false)
            .is_err_and(|e| e.user_msg().key == "core.transfer.large")
    );
    let too_many = json!({"version":"2.0","dns":vec![0;MAX_LIST+1]});
    assert!(encode(&too_many).is_err());
    let deep = format!(
        r#"{{"version":"2.0","dns":{}0{}}}"#,
        "[".repeat(MAX_DEPTH + 1),
        "]".repeat(MAX_DEPTH + 1)
    );
    assert!(parse(deep.as_bytes()).is_err());
}
