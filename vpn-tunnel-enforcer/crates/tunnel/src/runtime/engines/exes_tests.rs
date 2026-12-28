use super::*;

fn exes(dir: &str) -> EngineExes {
    EngineExes {
        singbox: PathBuf::from(dir).join("sing-box.exe"),
        xray: PathBuf::from(dir).join("xray.exe"),
    }
}

/// p-follow (p-updates follow-up): engines that follow the update channel start from the
/// paths current at each start, so a newly installed engine needs no app restart; fixed ones
/// (the helper service) keep theirs.
#[test]
fn every_start_reads_the_current_engine_paths() {
    let (tx, rx) = watch::channel(exes("bundled"));
    let following = RealEngines::following(rx, None);
    assert_eq!(following.singbox_exe(), exes("bundled").singbox);
    tx.send_replace(exes("1.14.5"));
    assert_eq!(following.singbox_exe(), exes("1.14.5").singbox);
    assert_eq!(following.xray_exe(), exes("1.14.5").xray);
    let fixed = RealEngines::new(exes("pinned").singbox, exes("pinned").xray, None);
    assert_eq!(fixed.singbox_exe(), exes("pinned").singbox);
    assert_eq!(fixed.xray_exe(), exes("pinned").xray);
}

/// fix-follow (pfollow-b1): each engine file a start runs is counted with its path, even a
/// file that does not spawn; nothing else bumps the counts (no file here exists, so nothing
/// runs).
#[tokio::test]
async fn every_engine_start_is_counted_with_its_file() {
    let (tx, rx) = watch::channel(exes("no-such-dir-a"));
    let engines = RealEngines::following(rx, None);
    let starts = engines.starts();
    assert_eq!(*starts.borrow(), EngineStarts::default());
    assert!(engines.spawn_core(b"{}").is_err(), "no such file");
    tx.send_replace(exes("no-such-dir-b"));
    drop(engines.slots(mpsc::channel(1).0));
    let seen = starts.borrow().clone();
    assert_eq!(seen.singbox.count, 1);
    assert_eq!(seen.singbox.exe, Some(exes("no-such-dir-a").singbox));
    assert_eq!(seen.xray.count, 1);
    assert_eq!(seen.xray.exe, Some(exes("no-such-dir-b").xray));
}
