//! The network check touches only the disposable backend's data directory.
//! Real downloads, validator, publication, repair action and disk readback;
//! unrelated process and WFP operations stay on the test host.
use vpnte_base::types::Verdict;
use vpnte_core::settings::BootstrapRouteMode;
use vpnte_engine::routing::rulesets::{ActiveSource, RuleSetsDoc};
use vpnte_engine::routing::smart_ru::RULE_SETS;
use vpnte_update::download::{parse_sha, sha256_of};

use super::*;
use crate::api_maintenance::smart_ru;
use std::io::Write;

fn enable(r: &Rig, automatic: bool) {
    r.shared
        .backend
        .settings
        .update(|s| {
            s.smart_ru_split = true;
            s.smart_ru_rule_set_auto_update = automatic;
            s.bootstrap_route_mode = BootstrapRouteMode::Direct;
        })
        .unwrap();
}

async fn step(r: &Rig) -> StepOutcome {
    let result = r.api.repair().await.unwrap();
    result
        .steps
        .into_iter()
        .find_map(|step| match step {
            (RepairStep::SmartRu, StepState::Done(result)) => Some(result),
            _ => None,
        })
        .expect("no Smart RU step")
}

fn check_pair(r: &Rig, expected: [Verdict; 2], receipt: &mut std::fs::File) {
    let state = r.shared.state.borrow();
    let proof = state
        .repair
        .evidence
        .as_ref()
        .expect("independent measurements");
    let after = proof.after.as_ref().expect("repeat completed");
    assert!(after.report.ran_at > proof.before.report.ran_at);
    for (sample, verdict) in [(&proof.before, expected[0]), (after, expected[1])] {
        let report = &sample.report;
        assert!(report.identifiable());
        let result = report
            .items
            .iter()
            .find(|row| row.id == "routing-smart-ru-files")
            .unwrap();
        assert_eq!(result.verdict, Some(verdict));
        writeln!(
            receipt,
            "Fresh system report: {} rows; Smart RU: {verdict:?}",
            report.items.len()
        )
        .unwrap();
    }
}

#[tokio::test]
async fn disabled_updates_never_create_a_managed_cache() {
    let r = rig("lists-disabled");
    enable(&r, false);
    let backend = &r.shared.backend;
    let before = backend.settings.snapshot();
    let result = step(&r).await;
    assert!(!result.success || result.changes == Some(Vec::new()));
    assert_eq!(before, backend.settings.snapshot());
    assert!(!backend.dirs.cache.join("rulesets").exists());
    assert!(!backend.dirs.cache.join("rulesets.json").exists());
}

fn read_back(r: &Rig) -> PathBuf {
    let dirs = &r.shared.backend.dirs;
    let doc = Store::<RuleSetsDoc>::open_checked(&dirs.root, |_, _| true)
        .unwrap()
        .expect("published metadata")
        .snapshot();
    assert!(doc.last_error.is_none());
    let dir = dirs.cache.join("rulesets").join(doc.current.unwrap());
    assert_eq!(doc.files.len(), RULE_SETS.len());
    for (_, name, _) in RULE_SETS {
        let info = &doc.files[name];
        let mut handle = std::fs::File::open(dir.join(name)).unwrap();
        assert_eq!(handle.metadata().unwrap().len(), info.size);
        assert_eq!(
            sha256_of(&mut handle).unwrap(),
            parse_sha(&info.sha256).unwrap()
        );
    }
    dir
}

/// AT-03-004 / AT-04-001. CI runs ignored tests as Administrator. Managed lists
/// are intentionally unavailable there. Use the same ordinary user token as
/// the installed client, never a test override of the elevation decision.
#[test]
#[ignore = "Public Smart RU repositories and the pinned release"]
fn evidence_live_smart_ru_repair_after_bit_rot() {
    const RECEIPT: &str = "VPNTE_TEST_LISTS_RECEIPT";
    let Some(path) = std::env::var_os(RECEIPT) else {
        let dir = TempDir::new("lists-result");
        let path = dir.0.join("observations.txt");
        let exe = std::env::current_exe().unwrap();
        let test = std::thread::current();
        let name = test.name().expect("named test thread");
        let mut child = crate::support::test_user::Child::spawn(
            &exe,
            &[name, "--exact", "--ignored", "--test-threads=1"],
            &[(RECEIPT, path.as_os_str())],
        );
        let code = child.exit_within(Duration::from_secs(300));
        let observations = std::fs::read_to_string(path).unwrap_or_default();
        eprintln!("Smart RU child: {code:?}\n{observations}");
        assert_eq!(code, Some(0));
        assert!(observations.ends_with("verified\n"), "no completed run");
        return;
    };
    assert!(!vpnte_winnet::elevation::is_elevated());
    let mut file = std::fs::File::create_new(path).unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(live_repair(&mut file));
    writeln!(file, "verified").unwrap();
}

async fn live_repair(receipt: &mut std::fs::File) {
    let r = rig("lists-live");
    r.host.live_measurements.store(true, Ordering::SeqCst);
    enable(&r, true);
    let backend = &r.shared.backend;
    let settings = backend.settings.snapshot();
    let check = || smart_ru::check(backend, &settings);
    assert_eq!(check().await.verdict, Some(Verdict::Warn));
    let initial = step(&r).await;
    assert!(initial.success && !initial.warning, "{initial:?}");
    check_pair(&r, [Verdict::Warn, Verdict::Ok], receipt);
    let old = read_back(&r);
    assert_eq!(check().await.verdict, Some(Verdict::Ok));

    // Change a bit well past the file signature, preserving the entire length.
    let path = old.join(RULE_SETS[1].1);
    let mut corrupted = std::fs::read(&path).unwrap();
    let at = corrupted.len() / 2;
    corrupted[at] ^= 1;
    std::fs::write(&path, &corrupted).unwrap();
    assert_eq!(check().await.verdict, Some(Verdict::Warn));
    assert_eq!(
        backend.rule_sets.active(true).unwrap().0,
        ActiveSource::Bundled
    );
    assert!(
        backend.rule_sets.for_start(true).1.is_some(),
        "visible fallback"
    );

    enable(&r, false);
    assert!(step(&r).await.blocked);
    check_pair(&r, [Verdict::Warn, Verdict::Warn], receipt);
    assert_eq!(std::fs::read(&path).unwrap(), corrupted);
    enable(&r, true);
    let restored = step(&r).await;
    assert!(restored.success && !restored.warning, "{restored:?}");
    check_pair(&r, [Verdict::Warn, Verdict::Ok], receipt);
    let new = read_back(&r);
    assert_ne!(new, old);
    assert_eq!(backend.rule_sets.active(true).unwrap().1, new);
    assert_eq!(check().await.verdict, Some(Verdict::Ok));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        corrupted,
        "no in-place mutation"
    );
    assert_eq!(
        step(&r).await,
        StepOutcome {
            message: Some(Msg::new("app.maintenance.smartRu.managed")),
            ..StepOutcome::done(Vec::new())
        }
    );
    check_pair(&r, [Verdict::Ok, Verdict::Ok], receipt);
    assert_eq!(r.host.reads.load(Ordering::SeqCst), 8);
    assert_eq!(read_back(&r), new, "healthy lists must not be replaced");
    assert_eq!(settings, backend.settings.snapshot());
}
