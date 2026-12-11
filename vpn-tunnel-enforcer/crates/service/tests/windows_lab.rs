//! Native acceptance entry point. This test is intentionally not named
//! "elevated_": regular CI must never start it. See tools/windows-lab/README.md.
#![cfg(windows)]

#[path = "../../../tools/windows-lab/installed.rs"]
mod installed;
#[path = "../../../tools/windows-lab/wire.rs"]
mod wire;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "only via tools/windows-lab/guest.ps1 inside the isolated disposable Windows 11 guest"]
async fn isolated_windows_guest() {
    // The existing CI also calls cargo test --workspace -- --ignored.
    // That selector is never consent to a guest-only network/SCM test.
    if !std::env::args().any(|a| a == "--exact") {
        eprintln!("skipped: use the isolated guest runner");
        return;
    }
    installed::run().await;
}
