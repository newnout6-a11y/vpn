//! One-shot log pipes do not claim the controller slot. A session can change while
//! a read waits in the blocking pool or while a controller drains earlier events.
use std::io;
use std::sync::Arc;

use parking_lot::Mutex;
use vpnte_base::AppError;
use vpnte_engine::singbox_process::SessionLogs;

use super::Host;
use crate::proto::{EngineLog, Reply, ServiceLogWire, WireError};

type FileLookup = Box<dyn Fn(EngineLog) -> Option<Arc<()>> + Send + Sync>;

/// A token is replaced at every ownership assignment, including a return to the
/// same SID. Retaining the old allocation prevents an ABA match across a read.
#[derive(Default)]
pub(super) struct SessionOwner {
    user: Option<String>,
    epoch: Arc<()>,
    files: Option<FileLookup>,
}

pub(super) struct LogPermit {
    epoch: Arc<()>,
    log: EngineLog,
    file: Arc<()>,
}

type Answer = Result<Reply, WireError>;

impl SessionOwner {
    pub(super) fn user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    fn select(&mut self, user: Option<String>) {
        if self.user != user {
            // Observe only opens made under this owner, never files left in place by
            // a previous owner. The same user's successful start is also recorded
            // after the engines have started; do not discard its observations.
            self.files = user
                .as_ref()
                .and_then(|_| crate::logs::engine_dir())
                .map(|dir| {
                    let files = SessionLogs::observe(dir);
                    Box::new(move |log: EngineLog| files.current(log.stem())) as FileLookup
                });
        }
        self.epoch = Arc::new(());
        self.user = user;
    }

    fn permit(&self, user: &str, log: EngineLog) -> Option<LogPermit> {
        if self.user() != Some(user) {
            return None;
        }
        let file = self.files.as_ref()?(log)?;
        Some(LogPermit {
            epoch: self.epoch.clone(),
            log,
            file,
        })
    }

    fn permits(&self, user: &str, permit: &LogPermit) -> bool {
        self.user() == Some(user)
            && Arc::ptr_eq(&self.epoch, &permit.epoch)
            && self
                .files
                .as_ref()
                .and_then(|file| file(permit.log))
                .is_some_and(|current| Arc::ptr_eq(&current, &permit.file))
    }

    fn checked(&self, user: &str, permit: &LogPermit, answer: Answer) -> Answer {
        if self.permits(user, permit) {
            answer
        } else {
            Ok(Reply::EngineLog(ServiceLogWire::default()))
        }
    }
}

async fn read(
    session: &Mutex<SessionOwner>,
    user: &str,
    log: EngineLog,
    permit: Option<&LogPermit>,
    load: impl FnOnce() -> io::Result<ServiceLogWire> + Send + 'static,
) -> Answer {
    let Some(permit) = permit.filter(|p| p.log == log && session.lock().permits(user, p)) else {
        return Ok(Reply::EngineLog(ServiceLogWire::default()));
    };
    // No owner lock during dispatch, file I/O or the join.
    let answer = match tokio::task::spawn_blocking(load).await {
        Ok(Ok(lines)) => Ok(Reply::EngineLog(lines)),
        Ok(Err(err)) => Err(WireError::failed(&AppError::from(err))),
        Err(err) => Err(WireError::failed(&AppError::internal(err))),
    };
    session.lock().checked(user, permit, answer)
}

impl Host {
    pub(super) fn set_session_user(&self, user: Option<String>) {
        self.session_user.lock().select(user);
    }

    pub(super) fn log_permit(&self, user: &str, log: EngineLog) -> Option<LogPermit> {
        self.session_user.lock().permit(user, log)
    }

    pub(super) async fn engine_log(
        &self,
        user: &str,
        log: EngineLog,
        permit: Option<&LogPermit>,
    ) -> Answer {
        let sid = user.to_owned();
        let owner = self.session_user.lock().user().map(str::to_owned);
        read(&self.session_user, user, log, permit, move || {
            crate::logs::engine_for(log, &sid, owner.as_deref())
        })
        .await
    }

    pub(super) fn check_log_reply(
        &self,
        user: &str,
        permit: Option<&LogPermit>,
        answer: Answer,
    ) -> Answer {
        match permit {
            Some(p) => self.session_user.lock().checked(user, p, answer),
            None if matches!(answer, Ok(Reply::EngineLog(_))) => {
                Ok(Reply::EngineLog(ServiceLogWire::default()))
            }
            None => answer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ServiceLogLine;

    const LOG: EngineLog = EngineLog::SingBox;

    fn fixture() -> ServiceLogWire {
        ServiceLogWire {
            lines: vec![ServiceLogLine {
                offset: 3,
                text: "fixture".into(),
            }],
            truncated: false,
        }
    }

    fn owned() -> (Arc<Mutex<SessionOwner>>, LogPermit) {
        let mut session = SessionOwner::default();
        session.select(Some("A".into()));
        let file = Arc::new(());
        session.files = Some(Box::new(move |log| (log == LOG).then(|| file.clone())));
        assert!(session.permit("B", LOG).is_none());
        assert!(session.permit("A", EngineLog::XrayB).is_none());
        let permit = session.permit("A", LOG).expect("owner");
        (Arc::new(Mutex::new(session)), permit)
    }

    #[tokio::test]
    async fn owner_change_during_read_discards_the_result_even_on_return() {
        let (session, permit) = owned();
        let other = session.clone();
        let answer = read(&session, "A", LOG, Some(&permit), move || {
            let mut owner = other.try_lock().expect("no lock held during I/O");
            owner.select(Some("B".into()));
            owner.select(Some("A".into()));
            Ok(fixture())
        })
        .await;
        assert_eq!(answer, Ok(Reply::EngineLog(ServiceLogWire::default())));
    }

    #[tokio::test]
    async fn a_completed_read_loses_its_permit_before_forwarding() {
        let (session, permit) = owned();
        let answer = read(&session, "A", LOG, Some(&permit), || Ok(fixture())).await;
        assert_eq!(answer, Ok(Reply::EngineLog(fixture())));
        let mut owner = session.lock();
        owner.select(None);
        owner.select(Some("A".into()));
        assert_eq!(
            owner.checked("A", &permit, answer),
            Ok(Reply::EngineLog(ServiceLogWire::default()))
        );
    }

    #[tokio::test]
    async fn a_reopened_file_invalidates_the_pending_read_for_the_same_owner() {
        let (session, permit) = owned();
        let other = session.clone();
        let answer = read(&session, "A", LOG, Some(&permit), move || {
            let newer = Arc::new(());
            other.lock().files = Some(Box::new(move |_| Some(newer.clone())));
            Ok(fixture())
        })
        .await;
        assert_eq!(answer, Ok(Reply::EngineLog(ServiceLogWire::default())));
    }

    #[tokio::test]
    async fn a_missing_or_different_permit_skips_the_file() {
        let (session, permit) = owned();
        for (user, log, permit) in [
            ("B", LOG, None),
            ("B", LOG, Some(&permit)),
            ("A", EngineLog::XrayA, Some(&permit)),
        ] {
            let answer = read(&session, user, log, permit, || panic!("unexpected I/O")).await;
            assert_eq!(answer, Ok(Reply::EngineLog(ServiceLogWire::default())));
        }
    }
}
