//! The support archive's own entries (p-noadmin-ui): the event journal and this user's helper
//! service lines, redacted in the one archive transaction. Temp
//! folders only; no real service is asked (the answer is made here).
use std::fs::File;
use std::io::Read;
use std::path::Path;

use vpnte_service::proto::{ServiceLogLine, ServiceLogWire};

use crate::api_logs::ServiceAnswer;
use crate::api_maintenance::extras::gather;
use crate::api_settings::test_support::TempDir;
use tokio_util::sync::CancellationToken;
use vpnte_core::ops::{OperationRegistry, Source};
use vpnte_forensics::export::{ExportInputs, ExportProgress, ExportRequest, export_with_cancel};

const USER: &str = "Tester";
const PUBLIC_IP: &str = "93.184.216.34";

const SERVICE_LOG: &str = "service-log.txt";

async fn export_fixture(root: &Path, cancel: CancellationToken) -> vpnte_base::AppResult<usize> {
    let (progress, _) = tokio::sync::watch::channel(ExportProgress::default());
    let request = ExportRequest {
        dest: root.join("diag.zip"),
        source: Source::Ui,
        progress,
        notices: None,
        inputs: ExportInputs {
            user_name: Some(USER.into()),
            support: gather(root, Some(service(true))),
            ..Default::default()
        },
    };
    export_with_cancel(&OperationRegistry::new(), request, cancel)
        .await
        .map(|done| done.entries)
}

fn entries(path: &Path) -> Vec<(String, String)> {
    let mut zip = zip::ZipArchive::new(File::open(path).expect("archive")).expect("zip");
    (0..zip.len())
        .map(|i| {
            let mut file = zip.by_index(i).expect("entry");
            let mut body = String::new();
            file.read_to_string(&mut body).expect("utf-8");
            (file.name().expect("name").into_owned(), body)
        })
        .collect()
}

fn journal(root: &Path) {
    let current = format!(
        concat!(
            r#"{{"seq":2,"at":2,"topic":"session","tone":"info","title":{{"key":"a","args":{{"ip":"{ip}","who":"C:\\Users\\{user}\\x","token":"abc"}}}}}}"#,
            "\n",
            r#"{{"seq":3,"at":3,"top"#,
            "\n"
        ),
        ip = PUBLIC_IP,
        user = USER,
    );
    std::fs::write(root.join("events.jsonl"), current).expect("current");
    let previous = r#"{"seq":1,"at":1,"topic":"app","tone":"info","title":{"key":"b"}}"#;
    std::fs::write(root.join("events.1.jsonl"), format!("{previous}\n")).expect("previous");
}

fn service(truncated: bool) -> ServiceAnswer {
    let line = |offset, text: String| ServiceLogLine { offset, text };
    ServiceAnswer::Lines(ServiceLogWire {
        lines: vec![
            line(0, format!("INFO tunnel up for {USER} via {PUBLIC_IP}")),
            line(40, "INFO kill switch standard".into()),
        ],
        truncated,
    })
}

/// The real pack includes redacted service and rotating journals in its
/// manifest and never replaces an unrelated neighbour used by older builds.
#[tokio::test]
async fn the_archive_gets_the_journal_and_the_service_lines() {
    let dir = TempDir::new("support-extras");
    journal(&dir.0);
    let sibling = dir.0.join(".diag.zip.pack");
    let dest = dir.0.join("diag.zip");
    std::fs::write(&sibling, b"not ours").unwrap();
    let count = export_fixture(&dir.0, CancellationToken::new())
        .await
        .unwrap();
    let entries = entries(&dest);
    assert_eq!(count, entries.len());
    assert_eq!(std::fs::read(&sibling).unwrap(), b"not ours");
    let names = ["events.1.jsonl", "events.jsonl", SERVICE_LOG];
    let actual: Vec<_> = entries
        .iter()
        .filter(|(n, _)| names.contains(&n.as_str()))
        .collect();
    assert_eq!(
        actual.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        names
    );
    let manifest = &entries
        .iter()
        .find(|(n, _)| n == "diagnostics-manifest.json")
        .unwrap()
        .1;
    let manifest: serde_json::Value = serde_json::from_str(manifest).unwrap();
    for name in names {
        assert!(
            manifest["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry == name)
        );
    }
    let all: String = actual.iter().map(|(_, b)| b.as_str()).collect();
    assert!(!all.contains(USER), "{all}");
    assert!(!all.contains(PUBLIC_IP), "{all}");
    let current = &actual[1].1;
    assert_eq!(current.lines().count(), 1, "the cut-off record is left out");
    let record: serde_json::Value = serde_json::from_str(current.trim()).expect("still JSON");
    assert_eq!(record["title"]["args"]["token"], "<redacted>");
    let log = &actual[2].1;
    assert!(log.starts_with("[older lines not included]\n"), "{log}");
    assert!(log.contains("<user>"), "{log}");
    assert!(log.contains("INFO kill switch standard\n"), "{log}");
}

/// No service lines unless the service answered, no journal without an ordinary file.
#[test]
fn without_the_service_there_is_no_service_entry() {
    let dir = TempDir::new("support-extras-none");
    for answer in [
        None,
        Some(ServiceAnswer::NotInstalled),
        Some(ServiceAnswer::Old),
    ] {
        let logs = gather(&dir.0, answer);
        assert!(logs.service.is_none() && logs.events.is_none() && logs.previous_events.is_none());
    }
    journal(&dir.0);
    let logs = gather(&dir.0, Some(ServiceAnswer::Old));
    assert!(logs.events.is_some() && logs.previous_events.is_some() && logs.service.is_none());
}

#[test]
fn oversized_journals_are_not_exported_as_a_partial_record() {
    let dir = TempDir::new("support-extras-bound");
    journal(&dir.0);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.0.join("events.jsonl"))
        .unwrap();
    file.set_len(2 * crate::svc_journal::CAP_BYTES + 1).unwrap();
    let logs = gather(&dir.0, None);
    assert!(logs.events.is_none() && logs.previous_events.is_some());
}

/// A cancellation never replaces a user's earlier archive, nor their adjacent file.
#[tokio::test]
async fn cancelled_support_export_preserves_the_previous_file_and_its_neighbours() {
    let dir = TempDir::new("support-extras-fail");
    journal(&dir.0);
    let sibling = dir.0.join(".diag.zip.pack");
    let dest = dir.0.join("diag.zip");
    std::fs::write(&sibling, b"not ours").unwrap();
    std::fs::write(&dest, b"previous").unwrap();
    let token = CancellationToken::new();
    token.cancel();
    let err = export_fixture(&dir.0, token).await.unwrap_err();
    assert_eq!(err.kind, vpnte_base::ErrorKind::Cancelled);
    assert_eq!(std::fs::read(sibling).unwrap(), b"not ours");
    assert_eq!(std::fs::read(dest).unwrap(), b"previous");
    assert!(
        !std::fs::read_dir(&dir.0)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".partial"))
    );
}

#[tokio::test]
async fn pair_shaped_settings_messages_hide_sensitive_arguments() {
    let tmp = TempDir::new("support-pair-arguments");
    let event = serde_json::json!({
        "title":{"key":"fixture", "args":[["apiKey","PRIVATE-MARKER"], ["count","7"]]},
        "body":{"key":"fixture", "args":[["token","PRIVATE-MARKER"]]}
    });
    std::fs::write(tmp.0.join("events.jsonl"), event.to_string()).unwrap();
    export_fixture(&tmp.0, CancellationToken::new())
        .await
        .unwrap();
    let contents = entries(&tmp.0.join("diag.zip"));
    assert!(
        contents
            .iter()
            .all(|(_, text)| !text.contains("PRIVATE-MARKER"))
    );
    let event: serde_json::Value = serde_json::from_str(
        &contents
            .iter()
            .find(|(n, _)| n == "events.jsonl")
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(event["title"]["args"][0][1], "<redacted>");
    assert_eq!(event["body"]["args"][0][1], "<redacted>");
    assert_eq!(event["title"]["args"][1][1], "7");
}
