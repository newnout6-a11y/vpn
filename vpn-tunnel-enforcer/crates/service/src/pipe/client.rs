//! The app's end of the pipe: connect, verify who serves it, request / reply, pushed events.
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use vpnte_base::{AppError, ErrorKind, Msg};

use crate::proto::frame::{self, FrameError};
use crate::proto::{ClientFrame, Event, Hello, PROTOCOL, Reply, Request, ServerFrame, WireError};

mod split;

pub use split::{Frames, Incoming, Requests};

/// `ERROR_ACCESS_DENIED`: the pipe's DACL does not admit this account.
const ERROR_ACCESS_DENIED: i32 = 5;
/// `ERROR_PIPE_BUSY`: every instance is taken for a moment; retry.
const ERROR_PIPE_BUSY: i32 = 231;

/// Who must serve the pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerCheck {
    /// The server is the installed service: the process the SCM runs for it, or a process running
    /// this image (the installed service exe from the SCM).
    Image(PathBuf),
    /// No check: a private test pipe.
    Any,
}

/// A failed call.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The pipe broke or carried something undecodable.
    #[error("pipe: {0}")]
    Pipe(AppError),
    /// The service refused or failed the request.
    #[error("service: {:?}", .0.code)]
    Service(WireError),
}

/// A connected client. Cancel-safe: a `call` or `next_event` dropped half-way (raced in a
/// `select!`, or a call abandoned for a `Stop`) loses nothing, because the bytes read so far and
/// the rest of a request being written stay here; the abandoned reply is dropped when it comes
/// (review service-a12).
pub struct Client {
    reader: ReadHalf<NamedPipeClient>,
    writer: WriteHalf<NamedPipeClient>,
    next_id: u64,
    events: VecDeque<Event>,
    /// Read, not yet a whole frame.
    inbox: Vec<u8>,
    /// Not yet written: the rest of a request whose call was dropped goes out before the next.
    outbox: Vec<u8>,
    /// The negotiated version (the lowest until `Hello` is answered): requests are sent as the
    /// service reads them ([`Request::speak`]).
    protocol: u32,
}

fn failure(key: &'static str, err: impl std::fmt::Display) -> AppError {
    tracing::debug!(error = %err, key, "service pipe failed");
    AppError::msg(ErrorKind::Network, Msg::new(key))
}

/// Why opening the pipe failed: no service, not for this account, or no answer in time.
fn open_failed(err: &std::io::Error) -> AppError {
    let key = match err.raw_os_error() {
        Some(ERROR_ACCESS_DENIED) => "service.pipe.denied",
        Some(ERROR_PIPE_BUSY) => "service.pipe.noAnswer",
        _ => "service.pipe.unavailable",
    };
    failure(key, err)
}

/// A broken connection, or a frame from the service this build cannot read (review service-b7).
fn read_failed(err: FrameError) -> CallError {
    match err {
        FrameError::Closed | FrameError::Io(_) => {
            CallError::Pipe(failure("service.pipe.lost", err))
        }
        // An unknown JSON variant can put peer-supplied text directly into serde's error.
        FrameError::Length(_) | FrameError::Json(_) => bad_reply(),
    }
}

impl Client {
    /// Opens `name` (retrying a busy pipe until `timeout`) and checks the server process.
    pub async fn connect(
        name: &str,
        check: &ServerCheck,
        timeout: Duration,
    ) -> Result<Self, AppError> {
        let deadline = Instant::now() + timeout;
        let pipe = loop {
            match ClientOptions::new().open(name) {
                Ok(pipe) => break pipe,
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(open_failed(&e)),
            }
        };
        if let ServerCheck::Image(expected) = check {
            verify_server(&pipe, expected)?;
        }
        let (reader, writer) = tokio::io::split(pipe);
        Ok(Self {
            reader,
            writer,
            next_id: 1,
            events: VecDeque::new(),
            inbox: Vec::new(),
            outbox: Vec::new(),
            protocol: 1,
        })
    }

    /// `Hello` with this build's version; returns the negotiated version and the service's.
    pub async fn hello(&mut self, app_version: &str) -> Result<(u32, String), CallError> {
        let hello = Request::Hello(Hello {
            protocol: PROTOCOL,
            app_version: app_version.to_owned(),
        });
        match self.call(hello).await? {
            Reply::Welcome {
                protocol,
                service_version,
            } => {
                self.protocol = protocol;
                Ok((protocol, service_version))
            }
            _ => Err(bad_reply()),
        }
    }

    /// Sends `request` and waits for its answer; events arriving meanwhile are queued.
    pub async fn call(&mut self, request: Request) -> Result<Reply, CallError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = request.speak(self.protocol);
        let bytes = frame::encode(&ClientFrame { id, request })
            .map_err(|e| CallError::Pipe(failure("service.pipe.tooLarge", e)))?;
        self.outbox.extend_from_slice(&bytes);
        self.send().await?;
        loop {
            match self.read().await? {
                ServerFrame::Reply { id: got, reply } if got == id => return Ok(*reply),
                ServerFrame::Failed { id: got, error } if got == id => {
                    return Err(CallError::Service(error));
                }
                ServerFrame::Event { event } => self.events.push_back(*event),
                // The previous operation may have been cancelled. Never dump its
                // late result (it can contain log lines or private session data).
                ServerFrame::Reply { id: got, .. } | ServerFrame::Failed { id: got, .. } => {
                    tracing::debug!(expected = id, received = got, "late pipe reply dropped");
                }
            }
        }
    }

    /// The next pushed event (queued ones first).
    pub async fn next_event(&mut self) -> Result<Event, CallError> {
        if let Some(event) = self.events.pop_front() {
            return Ok(event);
        }
        loop {
            if let ServerFrame::Event { event } = self.read().await? {
                return Ok(*event);
            }
        }
    }

    /// Writes the outbox; each `write` is cancel-safe, and what it wrote leaves the outbox.
    async fn send(&mut self) -> Result<(), CallError> {
        while !self.outbox.is_empty() {
            match self.writer.write(&self.outbox).await {
                Ok(0) => return Err(read_failed(FrameError::Closed)),
                Ok(n) => drop(self.outbox.drain(..n)),
                Err(e) => return Err(read_failed(FrameError::Io(e))),
            }
        }
        Ok(())
    }

    /// The next frame; each `read` is cancel-safe, and what it read stays in the inbox.
    async fn read(&mut self) -> Result<ServerFrame, CallError> {
        read_from(&mut self.reader, &mut self.inbox).await
    }
}

/// The next frame from `reader`, cancel-safe: what was read stays in `inbox`.
async fn read_from(
    reader: &mut ReadHalf<NamedPipeClient>,
    inbox: &mut Vec<u8>,
) -> Result<ServerFrame, CallError> {
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(body) = frame::take_frame(inbox).map_err(read_failed)? {
            return frame::decode(&body).map_err(read_failed);
        }
        match reader.read(&mut chunk).await {
            Ok(0) => return Err(read_failed(FrameError::Closed)),
            Ok(n) => inbox.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(read_failed(FrameError::Io(e))),
        }
    }
}

pub(crate) fn bad_reply() -> CallError {
    tracing::warn!("unexpected service pipe reply");
    CallError::Pipe(AppError::msg(
        ErrorKind::Network,
        Msg::new("service.pipe.badReply"),
    ))
}

/// The server end is the installed service, or the pipe is refused before anything is sent. The
/// process the SCM runs for the service is the check an unelevated app can make: it cannot open a
/// LocalSystem process to read its image, so the image check alone refused every call on the
/// owner's PC (13.11.2026: Tunnel mode never worked unelevated). The image stays the check where
/// it can be read and the SCM names no process. An unprivileged process cannot create a pipe
/// under `ProtectedPrefix\Administrators` in the first place.
fn verify_server(pipe: &NamedPipeClient, expected: &Path) -> Result<(), AppError> {
    let server = super::ident::server_pid(pipe).ok();
    let service = crate::scm::manage::process_id().ok().flatten();
    let ours = accepts(server, service, expected, |pid| {
        vpnte_winnet::process::image_path(pid).ok()
    });
    if ours {
        Ok(())
    } else {
        tracing::warn!(
            ?server,
            ?service,
            "the pipe's server is not the installed service"
        );
        Err(AppError::msg(
            ErrorKind::Permission,
            Msg::new("service.pipe.notOurs"),
        ))
    }
}

/// [`verify_server`]'s rule: the pipe's server process is the service's process (`service`, from
/// the SCM), or its image (read only when needed) is `expected` (Windows-style case-insensitive).
pub(super) fn accepts(
    server: Option<u32>,
    service: Option<u32>,
    expected: &Path,
    image: impl FnOnce(u32) -> Option<PathBuf>,
) -> bool {
    let Some(server) = server else {
        return false;
    };
    if service == Some(server) {
        return true;
    }
    image(server).is_some_and(|got| {
        got.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.as_os_str().to_string_lossy())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn invalid_reply_diagnostics_never_echo_the_json_body() {
        #[derive(Clone, Default)]
        struct Capture(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = Capture::default();
        let sink = output.clone();
        let scope = tracing_subscriber::fmt()
            .with_writer(move || sink.clone())
            .with_max_level(tracing::Level::TRACE)
            .without_time()
            .finish();
        tracing::subscriber::with_default(scope, || {
            let error = frame::decode::<ServerFrame>(br#"{"type":"private-fixture"}"#)
                .expect_err("unknown reply");
            assert!(error.to_string().contains("private-fixture"));
            let CallError::Pipe(error) = read_failed(error) else {
                panic!("not a pipe error")
            };
            assert_eq!(error.user_msg().key, "service.pipe.badReply");
            assert!(error.source.is_none());
        });
        let log = String::from_utf8(output.0.lock().clone()).expect("UTF-8");
        assert!(!log.is_empty(), "expected a diagnostic");
        assert!(!log.contains("private-fixture"));
    }
}
