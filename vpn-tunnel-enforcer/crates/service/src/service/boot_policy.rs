//! Establish the committed machine policy exactly once, before constructing any WFP owner.
//! The installer may seed an explicit choice on positively identified fresh installations;
//! this path never interprets an absent file, a sibling file, or existing filters as intent.
use crate::host::killswitch::{SavedPolicy, decode_policy};
use std::{future::Future, io, sync::Arc, time::Duration};
use tokio::sync::{Mutex, oneshot};
use tokio_util::sync::CancellationToken;
#[cfg(test)]
use vpnte_base::types::KillSwitchLevel;
#[cfg(test)]
use vpnte_winnet::wfp::ProtectionSettings;

const QUICK: Duration = Duration::from_millis(160);
const FIRST: Duration = Duration::from_millis(20);
const MAX: Duration = Duration::from_secs(10);

fn decode(read: io::Result<Vec<u8>>) -> Option<SavedPolicy> {
    decode_slice(&read.ok()?)
}
pub(super) fn decode_slice(bytes: &[u8]) -> Option<SavedPolicy> {
    decode_policy(bytes)
}

/// At most one read is outstanding, including if its caller stops waiting. A stuck file
/// system worker has no runtime-shutdown join, holds no WFP/IPC handle, and cannot apply a
/// later policy after the service stopped.
type Source = Arc<dyn Fn() -> io::Result<Vec<u8>> + Send + Sync>;
type Reply = oneshot::Sender<Option<SavedPolicy>>;
#[derive(Default)]
struct Worker {
    requests: Option<std::sync::mpsc::SyncSender<Reply>>,
    pending: Option<oneshot::Receiver<Option<SavedPolicy>>>,
}
#[derive(Clone)]
pub(super) struct Reader {
    primary: Source,
    worker: Arc<Mutex<Worker>>,
}
impl Reader {
    pub(super) fn new(primary: impl Fn() -> io::Result<Vec<u8>> + Send + Sync + 'static) -> Self {
        Self {
            primary: Arc::new(primary),
            worker: Arc::default(),
        }
    }
    pub(super) async fn read(self) -> Option<SavedPolicy> {
        let mut work = self.worker.lock().await;
        if work.pending.is_none() {
            if work.requests.is_none() {
                let (tx, rx) = std::sync::mpsc::sync_channel::<Reply>(1);
                let primary = self.primary.clone();
                // One reusable read worker, even for hours of unavailable data. No other
                // reader is issued while one is in flight. STOP cannot join on a stuck driver.
                std::thread::Builder::new()
                    .name("read-machine-policy".into())
                    .spawn(move || {
                        while let Ok(reply) = rx.recv() {
                            let _ = reply.send(decode(primary()));
                        }
                    })
                    .ok()?;
                work.requests = Some(tx);
            }
            let (tx, rx) = oneshot::channel();
            if work.requests.as_ref()?.try_send(tx).is_err() {
                work.requests = None;
                return None;
            }
            work.pending = Some(rx);
        }
        let got = work.pending.as_mut()?.await.ok().flatten();
        work.pending = None;
        got
    }
}

/// A single pinned reader spans both phases, and is dropped on resolution. The passive
/// responder has no owner and is drained before handoff, even when STOP takes precedence.
/// No timer survives activation.
pub(super) async fn acquire<T, R, RF, S, SF>(
    mut read: R,
    stop: &CancellationToken,
    announce: impl FnOnce(),
    passive: S,
) -> Option<(T, bool)>
where
    R: FnMut() -> RF,
    RF: Future<Output = Option<T>>,
    S: FnOnce(CancellationToken) -> SF,
    SF: Future<Output = ()>,
{
    let confirming = async {
        let mut pause = FIRST;
        loop {
            if let Some(settings) = read().await {
                break settings;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(MAX);
        }
    };
    tokio::pin!(confirming);
    tokio::select! {
        biased;
        ()=stop.cancelled()=>return None,
        settings=&mut confirming=>return (!stop.is_cancelled()).then_some((settings,false)),
        ()=tokio::time::sleep(QUICK)=>{}
    }
    if stop.is_cancelled() {
        return None;
    }
    announce(); // SCM: accepts STOP in this phase.
    let close = stop.child_token();
    let responder = passive(close.clone());
    tokio::pin!(responder);
    let outcome = tokio::select! {
        biased;
        ()=stop.cancelled()=>None,
        settings=&mut confirming=>Some(settings),
        ()=&mut responder=>return None,
    };
    close.cancel();
    responder.await;
    if stop.is_cancelled() {
        return None;
    }
    outcome.map(|settings| (settings, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        future::{pending, ready},
        sync::atomic::{AtomicUsize, Ordering},
    };
    fn chosen(level: KillSwitchLevel) -> ProtectionSettings {
        ProtectionSettings {
            level,
            allow_lan: false,
            ..ProtectionSettings::default()
        }
    }
    #[tokio::test]
    async fn repeated_reads_use_one_worker() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        let reader = Reader::new(move || {
            record.lock().unwrap().push(std::thread::current().id());
            Ok(br#"{"level":"off"}"#.to_vec())
        });
        for _ in 0..12 {
            assert_eq!(
                reader.clone().read().await.unwrap().settings.level,
                KillSwitchLevel::Off
            );
        }
        drop(reader);
        let a = seen.lock().unwrap();
        assert_eq!(a.len(), 12);
        assert!(a.iter().all(|x| *x == a[0]));
    }
    #[test]
    fn no_implicit_level_even_after_successful_read() {
        for b in [
            "",
            "{}",
            "{",
            "{\"level\":\"other\"}",
            "{\"level\":\"off\",\"exceptions\":false}",
        ] {
            assert!(decode(Ok(b.as_bytes().to_vec())).is_none(), "{b}");
        }
        for e in [
            io::ErrorKind::NotFound,
            io::ErrorKind::Interrupted,
            io::ErrorKind::PermissionDenied,
        ] {
            assert!(decode(Err(e.into())).is_none());
        }
    }
    #[tokio::test(start_paused = true)]
    async fn brief_failure_recovers_exact_saved_settings_without_passive() {
        for level in [
            KillSwitchLevel::Off,
            KillSwitchLevel::Standard,
            KillSwitchLevel::Strict,
        ] {
            let mut seq = [None, None, Some(chosen(level))].into_iter();
            let stop = CancellationToken::new();
            let (found, deferred) = acquire(
                || ready(seq.next().unwrap()),
                &stop,
                || panic!("premature passive"),
                |_| async { panic!("premature responder") },
            )
            .await
            .unwrap();
            assert_eq!(found, chosen(level));
            assert!(!deferred);
        }
    }
    #[tokio::test(start_paused = true)]
    async fn persistent_failure_reports_running_once_and_drains_before_single_handoff() {
        for level in [
            KillSwitchLevel::Off,
            KillSwitchLevel::Standard,
            KillSwitchLevel::Strict,
        ] {
            let reads = Cell::new(0);
            let announces = Cell::new(0);
            let drained = &Cell::new(false);
            let (found, deferred) = acquire(
                || {
                    reads.set(reads.get() + 1);
                    ready((reads.get() == 6).then(|| chosen(level)))
                },
                &CancellationToken::new(),
                || announces.set(announces.get() + 1),
                |close| async move {
                    close.cancelled().await;
                    drained.set(true);
                },
            )
            .await
            .unwrap();
            assert_eq!(found, chosen(level));
            assert!(deferred && drained.get());
            assert_eq!(reads.get(), 6);
            assert_eq!(announces.get(), 1);
        }
    }
    #[tokio::test(start_paused = true)]
    async fn stopping_an_indeterminate_or_stuck_read_never_activates() {
        let stop = CancellationToken::new();
        let s = stop.clone();
        let drained = &Cell::new(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            s.cancel();
        });
        assert!(
            acquire(
                pending::<Option<ProtectionSettings>>,
                &stop,
                || {},
                |close| async move {
                    close.cancelled().await;
                    drained.set(true);
                }
            )
            .await
            .is_none()
        );
        assert!(drained.get());
        assert!(
            acquire(
                || ready(Some(chosen(KillSwitchLevel::Strict))),
                &stop,
                || panic!(),
                |_| async { panic!() }
            )
            .await
            .is_none()
        );
    }
    #[tokio::test]
    async fn actual_committed_file_recovery_ignores_sibling_and_never_guesses() {
        static CASE: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "vpnte-boot-policy-{}-{}",
            std::process::id(),
            CASE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("protection.json");
        let want = chosen(KillSwitchLevel::Standard);
        std::fs::write(
            path.with_extension("json.tmp"),
            serde_json::to_vec(&chosen(KillSwitchLevel::Strict)).unwrap(),
        )
        .unwrap();
        let reading = path.clone();
        let reader = Reader::new(move || std::fs::read(&reading));
        assert!(reader.clone().read().await.is_none());
        std::fs::write(&path, b"{}").unwrap();
        let drained = &Cell::new(false);
        let (got, deferred) = acquire(
            || reader.clone().read(),
            &CancellationToken::new(),
            || {
                std::fs::write(&path, serde_json::to_vec(&want).unwrap()).unwrap();
            },
            |close| async move {
                close.cancelled().await;
                drained.set(true);
            },
        )
        .await
        .unwrap();
        assert!(deferred && drained.get());
        assert_eq!(want, got.settings);
        assert!(!got.recovered);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
