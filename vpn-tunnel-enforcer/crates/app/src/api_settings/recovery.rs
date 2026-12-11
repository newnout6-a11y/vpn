//! App's recovery boundary. Reads are non-owning standalone IPC; only the explicit Settings
//! action can send the typed ticket and level to the installed elevated helper.
use std::sync::Arc;
use std::time::Duration;

use vpnte_base::types::KillSwitchLevel;
use vpnte_base::{AppError, AppResult, Msg};
use vpnte_service::per_user::{self, Elevated};
use vpnte_service::pipe::client::{Client, ServerCheck};
use vpnte_service::proto::{Reply, Request};
use vpnte_ui::settings::{KillSwitchView, PolicyRecoveryView, ProtectionStatus};

use super::Shared;
use crate::support::blocking;

const TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const REFRESH: Duration = Duration::from_secs(5);

#[derive(PartialEq, Eq)]
pub(super) enum Read {
    /// Authoritative recovery state. None means the server explicitly cleared the challenge.
    Known(Option<String>),
    /// Missing, not ready, old protocol or rejected pipe. Never cleared by failure alone.
    Unreachable,
}

fn unconfirmed() -> AppError {
    AppError::conflict(Msg::new("app.settings.killSwitch.unconfirmed"))
}

/// Verify the running helper's pipe through the existing image-pinned client. Deliberately no
/// Hello, Remote controller/link creation, Inputs handover, or ordinary app confirmation.
pub(super) async fn read() -> Read {
    let Ok(Some(exe)) = blocking(|| {
        let exe = crate::boot::service::installed_binary().map_err(AppError::internal)?;
        let expected = vpnte_service::paths::install_dir()
            .map_err(AppError::internal)?
            .join(vpnte_service::paths::EXE_NAME);
        Ok(exe.filter(|path| {
            path.is_absolute() && path.as_os_str().eq_ignore_ascii_case(expected.as_os_str())
        }))
    })
    .await
    else {
        return Read::Unreachable;
    };
    let query = async {
        let mut client = Client::connect(
            vpnte_service::sddl::PIPE_NAME,
            &ServerCheck::Image(exe),
            TIMEOUT,
        )
        .await
        .ok()?;
        client.call(Request::PolicyRecovery).await.ok()
    };
    match tokio::time::timeout(TIMEOUT, query).await {
        Ok(Some(Reply::PolicyRecovery { ticket })) => Read::Known(ticket),
        _ => Read::Unreachable,
    }
}

/// A previously verified unreadable policy stays visibly unconfirmed after loss of its link,
/// but its token is never retained as actionable. Only a positive reply can clear that state.
#[derive(Default)]
pub(super) struct Projection {
    unconfirmed: bool,
}

impl Projection {
    /// While passive (or while a previously identified passive pipe is unreachable), do
    /// not use the ordinary controller status path: it can establish a Hello link.
    pub(super) fn required(&self, read: &Read) -> bool {
        match read {
            Read::Known(ticket) => ticket.is_some(),
            Read::Unreachable => self.unconfirmed,
        }
    }

    pub(super) fn set(
        &mut self,
        view: &mut KillSwitchView,
        read: Read,
        verified: Option<KillSwitchLevel>,
    ) {
        view.recovery = match read {
            Read::Known(ticket) => {
                self.unconfirmed = ticket.is_some() || verified.is_none();
                if let Some(level) = verified.filter(|_| ticket.is_none()) {
                    view.level = level;
                }
                ticket.map(|ticket| PolicyRecoveryView { ticket })
            }
            Read::Unreachable => None,
        };
        if self.unconfirmed {
            view.status = ProtectionStatus::Unconfirmed(unconfirmed().user_msg());
        }
    }
}

fn matches(read: &Read, ticket: &str) -> bool {
    matches!(read, Read::Known(Some(found)) if !ticket.is_empty() && found == ticket)
}

async fn attempt(
    mut inspect: impl AsyncFnMut() -> Read,
    launch: impl AsyncFnOnce(String, KillSwitchLevel) -> AppResult<Elevated>,
    ticket: String,
    level: KillSwitchLevel,
) -> AppResult<()> {
    if !matches(&inspect().await, &ticket) {
        return Err(unconfirmed());
    }
    match launch(ticket, level).await? {
        Elevated::Declined => Err(AppError::cancelled()),
        Elevated::Exited(0) => {
            // The broker's contract is durable saved intent, not current network enforcement.
            // Re-read without accepting any reply here as proof of actual WFP status.
            let _ = inspect().await;
            Ok(())
        }
        Elevated::Exited(_) => Err(unconfirmed()),
    }
}

/// Only an explicit user call reaches the broker, and only while the exact read-only challenge
/// still exists. Broker success means the choice was saved, not enforced. Never reconcile
/// via the app's local settings/protection copies.
pub(super) async fn recover(
    shared: Arc<Shared>,
    ticket: String,
    level: KillSwitchLevel,
) -> AppResult<()> {
    let _write = shared.writes.lock().await;
    let done = attempt(
        read,
        async |ticket, level| {
            blocking(move || {
                per_user::request_policy_recovery(&ticket, level).map_err(AppError::internal)
            })
            .await
        },
        ticket,
        level,
    )
    .await;
    // Re-read projection on either outcome, without assuming approval or an Off fallback.
    shared.dirty.notify_one();
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_loss_removes_action_without_clearing_unknown() {
        let mut state = Projection::default();
        let mut view = KillSwitchView::default();
        state.set(&mut view, Read::Known(Some("fixture".into())), None);
        assert!(matches!(view.status, ProtectionStatus::Unconfirmed(_)));
        assert_eq!(view.recovery.unwrap().ticket, "fixture");

        let mut after_loss = KillSwitchView::default();
        state.set(&mut after_loss, Read::Unreachable, None);
        assert!(after_loss.recovery.is_none());
        assert!(matches!(
            after_loss.status,
            ProtectionStatus::Unconfirmed(_)
        ));

        let mut confirmed = KillSwitchView::default();
        state.set(&mut confirmed, Read::Known(None), None);
        assert!(matches!(confirmed.status, ProtectionStatus::Unconfirmed(_)));
        let mut confirmed = KillSwitchView::default();
        state.set(
            &mut confirmed,
            Read::Known(None),
            Some(KillSwitchLevel::Standard),
        );
        assert_eq!(confirmed.level, KillSwitchLevel::Standard);
        assert!(confirmed.recovery.is_none());
        assert_eq!(confirmed.status, KillSwitchView::default().status);
    }

    #[test]
    fn only_the_current_challenge_can_authorize_a_broker_call() {
        let now = Read::Known(Some("fixture".into()));
        assert!(matches(&now, "fixture"));
        assert!(!matches(&now, ""));
        assert!(!matches(&now, "older"));
        assert!(!matches(&Read::Known(None), "fixture"));
        assert!(!matches(&Read::Unreachable, "fixture"));
    }

    #[tokio::test]
    async fn stale_ticket_never_launches_and_success_means_saved_not_verified() {
        let stale = attempt(
            async || Read::Unreachable,
            async |_, _| panic!("stale ticket must not start the helper"),
            "fixture".into(),
            KillSwitchLevel::Strict,
        )
        .await;
        assert_eq!(stale.unwrap_err().kind, vpnte_base::ErrorKind::Conflict);

        for after in [Read::Known(None), Read::Unreachable] {
            let mut states = [Read::Known(Some("fixture".into())), after].into_iter();
            let result = attempt(
                async || states.next().unwrap(),
                async |ticket, level| {
                    assert_eq!(ticket, "fixture");
                    assert_eq!(level, KillSwitchLevel::Standard);
                    Ok(Elevated::Exited(0))
                },
                "fixture".into(),
                KillSwitchLevel::Standard,
            )
            .await;
            assert!(result.is_ok(), "the broker confirmed durable storage");
            assert!(states.next().is_none(), "the app separately re-read state");
        }
    }

    #[tokio::test]
    async fn declined_elevation_never_reports_recovered() {
        let result = attempt(
            async || Read::Known(Some("fixture".into())),
            async |_, _| Ok(Elevated::Declined),
            "fixture".into(),
            KillSwitchLevel::Off,
        )
        .await;
        assert_eq!(result.unwrap_err().kind, vpnte_base::ErrorKind::Cancelled);
    }
}
