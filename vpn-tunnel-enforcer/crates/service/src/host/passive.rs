//! Read-only session for a service that cannot establish its protection policy.
//! Only selected while the service boot policy is indeterminate. No Host, runtime, registry or WFP access.
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;
use vpnte_base::{ErrorKind, Msg};

use crate::proto::frame;
use crate::proto::{
    ClientFrame, ErrorCode, PROTOCOL, Reply, Request, ServerFrame, WireError, negotiate,
};

const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUESTS: usize = 64;

fn fail(id: u64, error: WireError) -> ServerFrame {
    ServerFrame::Failed { id, error }
}

fn reply(id: u64, reply: Reply) -> ServerFrame {
    ServerFrame::Reply {
        id,
        reply: Box::new(reply),
    }
}

fn refused(id: u64, reason: &Msg) -> ServerFrame {
    fail(
        id,
        WireError {
            code: ErrorCode::Refused,
            kind: ErrorKind::Conflict,
            msg: reason.clone(),
            warnings: Vec::new(),
        },
    )
}

fn invalid(id: u64, code: ErrorCode, key: &'static str) -> ServerFrame {
    fail(id, WireError::new(code, ErrorKind::Validation, key))
}

async fn send<T: AsyncWrite + Unpin>(
    io: &mut T,
    cancel: &CancellationToken,
    value: ServerFrame,
) -> bool {
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        result = tokio::time::timeout(WRITE_TIMEOUT, frame::write_frame(io, &value)) =>
            matches!(result, Ok(Ok(()))),
    }
}

async fn read<T: AsyncRead + Unpin>(
    io: &mut T,
    cancel: &CancellationToken,
    limit: Duration,
) -> Option<Vec<u8>> {
    // A partial timed-out frame closes the connection rather than restarting the parser.
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        result = tokio::time::timeout(limit, frame::read_frame_max(io, frame::FIRST_FRAME_MAX)) =>
            result.ok()?.ok(),
    }
}

/// Serve one connection. The named-pipe caller must use the normal pipe DACL, keep a bounded
/// connection slot by holding its permit for this entire call, and supply an identity check
/// with no registration, owner claim, or other mutation. It receives the I/O once, before any
/// response is sent. Any cancellation drops the stream, even in the middle of a frame.
#[cfg(test)]
pub async fn serve<T, F>(
    io: T,
    check_identity: F,
    service_version: String,
    reason: Msg,
    cancel: CancellationToken,
) where
    T: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&T) -> bool,
{
    serve_with(
        io,
        check_identity,
        |_| false,
        None,
        service_version,
        reason,
        cancel,
    )
    .await;
}

pub async fn serve_with<T, F, A>(
    mut io: T,
    check_identity: F,
    check_administrator: A,
    desk: Option<std::sync::Arc<super::recovery_state::RecoveryDesk>>,
    service_version: String,
    reason: Msg,
    cancel: CancellationToken,
) where
    T: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&T) -> bool,
    A: FnOnce(&T) -> bool,
{
    let Some(body) = read(&mut io, &cancel, super::HELLO_TIMEOUT).await else {
        return;
    };
    if cancel.is_cancelled() || !check_identity(&io) {
        return;
    }
    let ClientFrame { id, request } = match frame::decode::<ClientFrame>(&body) {
        Ok(first) => first,
        Err(_) => {
            if let Some(id) = frame::request_id(&body) {
                send(
                    &mut io,
                    &cancel,
                    invalid(id, ErrorCode::BadRequest, "service.pipe.badRequest"),
                )
                .await;
            }
            return;
        }
    };
    let hello = match request {
        Request::PolicyRecovery => {
            send(
                &mut io,
                &cancel,
                reply(
                    id,
                    Reply::PolicyRecovery {
                        ticket: desk.as_ref().and_then(|d| d.ticket()),
                    },
                ),
            )
            .await;
            return;
        }
        Request::ConfirmPolicyRecovery { ticket, level } => {
            // Authenticate the token of the exact connection whose first frame was read;
            // no PID, ticket, normal session/controller, or caller-supplied SID grants authority.
            if !check_administrator(&io) {
                send(&mut io, &cancel, refused(id, &reason)).await;
                return;
            }
            let Some(lease) = desk.as_ref().and_then(|d| d.begin(&ticket)) else {
                send(&mut io, &cancel, refused(id, &reason)).await;
                return;
            };
            let saved = lease.commit(ticket, level).await;
            let answer = if saved {
                reply(id, Reply::Done { removing: false })
            } else {
                refused(id, &reason)
            };
            send(&mut io, &cancel, answer).await;
            drop(lease);
            return;
        }
        Request::Hello(hello) => hello,
        Request::Status => {
            send(
                &mut io,
                &cancel,
                invalid(id, ErrorCode::HelloFirst, "service.pipe.helloFirst"),
            )
            .await;
            return;
        }
        _ => {
            send(&mut io, &cancel, refused(id, &reason)).await;
            return;
        }
    };
    if crate::validate::text(&hello.app_version, "appVersion").is_err() {
        send(
            &mut io,
            &cancel,
            invalid(id, ErrorCode::BadRequest, "service.pipe.badRequest"),
        )
        .await;
        return;
    }
    let Some(protocol) = negotiate(hello.protocol, PROTOCOL) else {
        send(&mut io, &cancel, fail(id, WireError::version(PROTOCOL))).await;
        return;
    };
    // No TUN status is confirmed either. A default "running: false" event would assert idle
    // without evidence if a previous service stopped unexpectedly. The client handshake only
    // needs Welcome; its explicit Status request receives the typed refusal below.
    if !send(
        &mut io,
        &cancel,
        reply(
            id,
            Reply::Welcome {
                protocol,
                service_version,
            },
        ),
    )
    .await
    {
        return;
    }
    for _ in 0..MAX_REQUESTS {
        let Some(body) = read(&mut io, &cancel, IDLE_TIMEOUT).await else {
            return;
        };
        let response = match frame::decode::<ClientFrame>(&body) {
            Ok(ClientFrame { id, .. }) => refused(id, &reason),
            Err(_) => match frame::request_id(&body) {
                Some(id) => invalid(id, ErrorCode::BadRequest, "service.pipe.badRequest"),
                None => return,
            },
        };
        if !send(&mut io, &cancel, response).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Hello, UpdateAsk};
    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

    async fn ask(io: &mut DuplexStream, id: u64, request: Request) -> ServerFrame {
        frame::write_frame(io, &ClientFrame { id, request })
            .await
            .unwrap();
        response(io).await
    }

    async fn response(io: &mut DuplexStream) -> ServerFrame {
        let bytes = frame::read_frame(io).await.unwrap();
        frame::decode(&bytes).unwrap()
    }

    fn open(allow: bool) -> (DuplexStream, CancellationToken, tokio::task::JoinHandle<()>) {
        let (client, server) = duplex(2048);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(serve(
            server,
            move |_| allow,
            "fixture".into(),
            Msg::new("fixture.policyUnreadable"),
            cancel.clone(),
        ));
        (client, cancel, task)
    }

    fn hello(protocol: u32) -> Request {
        Request::Hello(Hello {
            protocol,
            app_version: "fixture-app".into(),
        })
    }

    #[tokio::test]
    async fn protocols_negotiate_and_never_claim_protection_or_accept_writes() {
        for protocol in [4, 5] {
            let (mut io, cancel, task) = open(true);
            let ServerFrame::Reply { id: 1, reply } = ask(&mut io, 1, hello(protocol)).await else {
                panic!("expected welcome");
            };
            assert!(matches!(*reply, Reply::Welcome { protocol: p, .. } if p == protocol));
            // The next frame is the correlated refusal, not an unsolicited idle guess.
            for request in [
                Request::Status,
                Request::ForgetMe,
                Request::Cleanup,
                Request::Update(UpdateAsk::State),
                Request::RestartWithLast {
                    reason: "fixture".into(),
                },
                Request::Steps,
                Request::ServiceLog,
            ] {
                assert!(matches!(ask(&mut io, 3, request).await,
                    ServerFrame::Failed { id: 3, error } if error.code == ErrorCode::Refused));
            }
            cancel.cancel();
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn prehello_refusals_and_bad_identity_close() {
        let (mut io, _, task) = open(true);
        assert!(matches!(ask(&mut io, 1, Request::ForgetMe).await,
            ServerFrame::Failed { id: 1, error } if error.code == ErrorCode::Refused));
        task.await.unwrap();
        let (mut io, _, task) = open(false);
        frame::write_frame(
            &mut io,
            &ClientFrame {
                id: 1,
                request: hello(5),
            },
        )
        .await
        .unwrap();
        assert!(frame::read_frame(&mut io).await.is_err());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn cancellation_interrupts_partial_input() {
        let (mut io, cancel, task) = open(true);
        io.write_all(&[7, 0]).await.unwrap();
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn oversized_input_closes_without_waiting_for_body() {
        let (mut io, _, task) = open(true);
        let size = u32::try_from(frame::FIRST_FRAME_MAX + 1).unwrap();
        io.write_all(&size.to_le_bytes()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn missing_level_has_no_protection_value_on_wire() {
        let (mut io, cancel, task) = open(true);
        assert!(matches!(
            ask(&mut io, 1, hello(5)).await,
            ServerFrame::Reply { .. }
        ));
        assert!(matches!(ask(&mut io, 2, Request::Status).await,
            ServerFrame::Failed { id: 2, error } if error.code == ErrorCode::Refused
                && error.msg.key == "fixture.policyUnreadable"));
        cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn first_frame_capability_does_not_claim_control_and_ordinary_peer_cannot_recover() {
        let (mut io, _, task) = open(true);
        assert!(matches!(ask(&mut io,8,Request::PolicyRecovery).await,
            ServerFrame::Reply{id:8,reply} if matches!(*reply,Reply::PolicyRecovery{ticket:None})));
        task.await.unwrap();
        let (mut io, _, task) = open(true);
        assert!(
            matches!(ask(&mut io,9,Request::ConfirmPolicyRecovery{ticket:"0".repeat(32),level:vpnte_base::types::KillSwitchLevel::Off}).await,
            ServerFrame::Failed{id:9,error} if error.code==ErrorCode::Refused)
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn refuses_unsupported_version() {
        let (mut io, _, task) = open(true);
        assert!(matches!(ask(&mut io, 7, hello(3)).await,
            ServerFrame::Failed { id: 7, error } if error.code == ErrorCode::Version));
        task.await.unwrap();
    }
}
