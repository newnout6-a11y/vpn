//! Passive connections use the production ACL, authenticated local caller and bounded tasks.
//! This module intentionally has no Host, engine, service updater or WFP handle.
use crate::{
    host,
    pipe::{Listener, ident},
};
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use vpnte_base::Msg;

#[cfg(test)]
pub(super) async fn serve(listener: &mut Listener, stop: CancellationToken) {
    serve_with(listener, stop, None).await;
}
pub(super) async fn serve_with(
    listener: &mut Listener,
    stop: CancellationToken,
    desk: Option<std::sync::Arc<host::recovery_state::RecoveryDesk>>,
) {
    let mut clients = JoinSet::new();
    let mut retry = Instant::now();
    loop {
        tokio::select! {
         biased;
         ()=stop.cancelled()=>break,
         _=clients.join_next(),if !clients.is_empty()=>{},
         conn=async { if retry>Instant::now(){tokio::time::sleep_until(retry).await;} listener.accept().await },if clients.len()<host::MAX_UNIDENTIFIED=>{
           match conn {
            Ok(pipe)=>{clients.spawn(host::passive::serve_with(pipe,|p|ident::client(p).is_ok(),host::recovery_authority::elevated_client,desk.clone(),env!("CARGO_PKG_VERSION").to_string(),Msg::new("winnet.wfp.error.levelUnconfirmed"),stop.child_token()));}
            Err(error)=>{tracing::warn!(%error,"passive pipe accept failed");retry=Instant::now()+Duration::from_secs(1);}
           }
         }
        }
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::super::boot_policy::{Reader, acquire};
    use super::*;
    use crate::pipe::PipeConfig;
    use crate::pipe::client::{CallError, Client, ServerCheck};
    use crate::proto::{ErrorCode, Request};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;
    use vpnte_base::types::KillSwitchLevel;

    /// This target-native check uses only an ephemeral private named pipe and temp directory.
    /// It never registers a service, prepares a WFP owner or changes machine networking.
    #[tokio::test]
    async fn native_pipe_holds_its_claim_and_refuses_commands_until_recovery_or_stop() {
        static ID: AtomicUsize = AtomicUsize::new(0);
        for recovered in [false, true] {
            let suffix = format!(
                "{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            );
            let cfg = PipeConfig {
                name: format!(r"\\.\pipe\vpnte-private-boot-proof-{suffix}"),
                sddl: crate::sddl::PIPE_SDDL.to_owned(),
            };
            let dir = std::env::temp_dir().join(format!("vpnte-boot-proof-{suffix}"));
            std::fs::create_dir(&dir).unwrap();
            let primary = dir.join("protection.json");
            std::fs::write(&primary, b"{}").unwrap();
            let mut listener = Listener::bind(&cfg).unwrap();
            assert!(Listener::bind(&cfg).is_err());
            let stop = CancellationToken::new();
            let file = primary.clone();
            let reader = Reader::new(move || std::fs::read(&file));
            let (ready, wait) = oneshot::channel();
            let confirm = acquire(
                || reader.clone().read(),
                &stop,
                || {
                    ready.send(()).unwrap();
                },
                |close| serve(&mut listener, close),
            );
            let observer = async {
                wait.await.unwrap();
                let mut client =
                    Client::connect(&cfg.name, &ServerCheck::Any, Duration::from_secs(2))
                        .await
                        .unwrap();
                assert_eq!(
                    client.hello("private-fixture").await.unwrap().0,
                    crate::proto::PROTOCOL
                );
                for req in [Request::Status, Request::Cleanup, Request::ForgetMe] {
                    assert!(
                        matches!(client.call(req).await,Err(CallError::Service(ref e))
                        if e.code==ErrorCode::Refused && e.msg.key=="winnet.wfp.error.levelUnconfirmed")
                    );
                }
                if recovered {
                    crate::paths::write_synced(
                        &primary,
                        br#"{"level":"standard","allowLan":false}"#,
                    )
                    .unwrap();
                } else {
                    stop.cancel();
                }
                client
            };
            let (outcome, _client) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(confirm, observer)
            })
            .await
            .unwrap();
            match outcome {
                Some((p, true)) if recovered => {
                    assert_eq!(p.settings.level, KillSwitchLevel::Standard);
                    assert!(!p.settings.allow_lan)
                }
                None if !recovered => {}
                _ => panic!("wrong completion"),
            }
            assert!(
                Listener::bind(&cfg).is_err(),
                "claim must survive the transition"
            );
            drop(listener);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
