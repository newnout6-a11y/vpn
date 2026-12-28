//! Records the steps of the operation in flight into the status (p-connect-live) and logs each
//! operation's step times as one INFO line (no server names, addresses or keys), so the owner's
//! log shows where the seconds of a connect, a switch or a recovery went.
//!
//! A step is begun where the runtime really takes it and ended with its result; a step an early
//! return left open is cut short when its operation ends (the last one carries the failure).
use std::fmt::Write as _;

use tokio::sync::watch;
use tokio::time::Instant;
use vpnte_base::types::{UnixMs, now_ms};
use vpnte_base::{AppError, AppResult, ErrorKind, Msg};

use super::actor::Actor;
use crate::api::{
    OpEnd, OpKind, OpOutcome, OpSteps, Step, StepKind, StepNote, StepState, TunStatus,
};

/// A step in flight: its operation, its place and its monotonic start.
pub(super) struct Mark {
    seq: u64,
    index: usize,
    at: Instant,
}

impl Actor {
    /// Begins an operation of `kind`; the previous operation's steps go.
    pub(super) fn begin_op(&mut self, kind: OpKind) {
        self.op_at = Instant::now();
        begin_op(&self.status, kind);
    }

    /// Ends the operation in flight by `outcome` ([`end_op_as`]).
    pub(super) fn end_op(&self, outcome: Result<(), &AppError>) {
        let (outcome, reason) = match outcome {
            Ok(()) => (OpOutcome::Ok, None),
            Err(e) if e.kind == ErrorKind::Cancelled => (OpOutcome::Cancelled, None),
            Err(e) => (OpOutcome::Failed, Some(e.user_msg())),
        };
        end_op_as(&self.status, self.op_at, outcome, reason);
    }

    /// Ends the operation in flight with the outcome and the reason as they are.
    pub(super) fn end_op_as(&self, outcome: OpOutcome, reason: Option<Msg>) {
        end_op_as(&self.status, self.op_at, outcome, reason);
    }
}

fn begin_op(status: &watch::Sender<TunStatus>, kind: OpKind) {
    status.send_modify(|s| {
        let seq = s.steps.as_ref().map_or(1, |op| op.seq.wrapping_add(1));
        s.steps = Some(OpSteps {
            kind,
            seq,
            started_at: now_ms(),
            steps: Vec::new(),
            end: None,
        });
    });
}

/// The operation in flight, if one runs.
pub(super) fn open_op(status: &watch::Sender<TunStatus>) -> Option<OpKind> {
    let s = status.borrow();
    s.steps
        .as_ref()
        .filter(|op| op.end.is_none())
        .map(|op| op.kind)
}

/// Begins a running step of the operation in flight (none runs: the mark records nothing).
pub(super) fn begin(status: &watch::Sender<TunStatus>, kind: StepKind) -> Mark {
    push(status, kind, StepState::Running, None, false)
}

/// [`begin`], or the open step of `kind` when one runs already (a proof begun around its echo).
pub(super) fn begin_once(status: &watch::Sender<TunStatus>, kind: StepKind) -> Mark {
    push(status, kind, StepState::Running, None, true)
}

/// Begins a step that waits until `until` (wall clock).
pub(super) fn wait(status: &watch::Sender<TunStatus>, kind: StepKind, until: UnixMs) -> Mark {
    push(status, kind, StepState::Waiting, Some(until), false)
}

fn push(
    status: &watch::Sender<TunStatus>,
    kind: StepKind,
    state: StepState,
    until: Option<UnixMs>,
    reuse: bool,
) -> Mark {
    let mut mark = Mark {
        seq: 0,
        index: usize::MAX,
        at: Instant::now(),
    };
    status.send_if_modified(|s| {
        let Some(op) = s.steps.as_mut().filter(|op| op.end.is_none()) else {
            return false;
        };
        mark.seq = op.seq;
        let open = (op.steps.iter()).rposition(|st| st.kind == kind && st.state.is_open());
        if let Some(index) = open.filter(|_| reuse) {
            // Its time counts from its own start, not from this later turn.
            let since = std::time::Duration::from_millis(wall_ms(op.steps[index].started_at));
            mark.index = index;
            mark.at = mark.at.checked_sub(since).unwrap_or(mark.at);
            return false;
        }
        mark.index = op.steps.len();
        op.steps.push(Step {
            kind,
            state,
            started_at: now_ms(),
            ms: None,
            until,
            note: None,
            reason: None,
        });
        true
    });
    mark
}

/// Ends the step as done, with what it found.
pub(super) fn done(status: &watch::Sender<TunStatus>, mark: Mark, note: Option<StepNote>) {
    finish(status, &mark, StepState::Done, note, None);
}

/// Ends the step as cut short: a best-effort wait ran out without seeing what it waited for.
pub(super) fn stopped(status: &watch::Sender<TunStatus>, mark: Mark) {
    finish(status, &mark, StepState::Stopped, None, None);
}

/// Ends the step by `result`: done (with `note`), failed with its reason, or stopped by a cancel.
pub(super) fn end<T>(
    status: &watch::Sender<TunStatus>,
    mark: Mark,
    result: &AppResult<T>,
    note: Option<StepNote>,
) {
    match result {
        Ok(_) => done(status, mark, note),
        Err(e) => {
            let (state, reason) = failure(e);
            finish(status, &mark, state, None, reason);
        }
    }
}

/// Ends the open step of `kind` (begun in another turn of the actor, a recovery's wait) as done.
pub(super) fn done_open(status: &watch::Sender<TunStatus>, kind: StepKind) {
    status.send_if_modified(|s| {
        let op = s.steps.as_mut().filter(|op| op.end.is_none());
        let open = op
            .and_then(|op| (op.steps.iter_mut()).rfind(|st| st.kind == kind && st.state.is_open()));
        let Some(step) = open else {
            return false;
        };
        step.state = StepState::Done;
        step.ms = Some(wall_ms(step.started_at));
        step.until = None;
        true
    });
}

/// The session's own traffic proved the exit (`ms` after the proof began) while its echo still
/// waited or ran: the wait ends, and the proof step is done with `note` (or added done).
pub(super) fn proven(status: &watch::Sender<TunStatus>, note: StepNote, ms: u64) {
    status.send_if_modified(|s| {
        let Some(op) = s.steps.as_mut().filter(|op| op.end.is_none()) else {
            return false;
        };
        for step in op.steps.iter_mut().filter(|st| st.state.is_open()) {
            if matches!(step.kind, StepKind::HandshakeSlot | StepKind::Proof) {
                step.state = StepState::Done;
                step.ms = Some(wall_ms(step.started_at));
                step.until = None;
                if step.kind == StepKind::Proof {
                    step.note = Some(note);
                }
            }
        }
        if !op.steps.iter().any(|st| st.kind == StepKind::Proof) {
            let ms_back = UnixMs::try_from(ms).unwrap_or(0);
            op.steps.push(Step {
                kind: StepKind::Proof,
                state: StepState::Done,
                started_at: now_ms().saturating_sub(ms_back),
                ms: Some(ms),
                until: None,
                note: Some(note),
                reason: None,
            });
        }
        true
    });
}

fn finish(
    status: &watch::Sender<TunStatus>,
    mark: &Mark,
    state: StepState,
    note: Option<StepNote>,
    reason: Option<Msg>,
) {
    let ms = ms_since(mark.at);
    status.send_if_modified(|s| {
        let op = s.steps.as_mut().filter(|op| op.seq == mark.seq);
        let Some(step) = op.and_then(|op| op.steps.get_mut(mark.index)) else {
            return false;
        };
        if !step.state.is_open() {
            return false;
        }
        step.state = state;
        step.ms = Some(ms);
        step.until = None;
        step.note = note.or(step.note);
        step.reason = reason;
        true
    });
}

/// A cancel cuts the step short; anything else fails it with the error's own words.
fn failure(err: &AppError) -> (StepState, Option<Msg>) {
    if err.kind == ErrorKind::Cancelled {
        (StepState::Stopped, None)
    } else {
        (StepState::Failed, Some(err.user_msg()))
    }
}

fn ms_since(at: Instant) -> u64 {
    u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn wall_ms(since: UnixMs) -> u64 {
    u64::try_from(now_ms().saturating_sub(since)).unwrap_or(0)
}

/// Ends the operation in flight (begun `at`): open steps are cut short, and a failure lands on
/// the last of them (or on the operation when no step owns it). Logs the operation's line.
fn end_op_as(
    status: &watch::Sender<TunStatus>,
    at: Instant,
    outcome: OpOutcome,
    mut reason: Option<Msg>,
) {
    let ms = ms_since(at);
    let mut line = None;
    status.send_if_modified(|s| {
        let Some(op) = s.steps.as_mut().filter(|op| op.end.is_none()) else {
            return false;
        };
        // A done operation's reason is a note (a switch's old slot left running): no step fails.
        let failing = outcome == OpOutcome::Failed;
        let owned = failing && op.steps.iter().any(|st| st.state == StepState::Failed);
        let last_open = op.steps.iter().rposition(|st| st.state.is_open());
        for (i, step) in op.steps.iter_mut().enumerate() {
            if !step.state.is_open() {
                continue;
            }
            step.ms = Some(wall_ms(step.started_at));
            step.until = None;
            step.state = StepState::Stopped;
            if failing && !owned && Some(i) == last_open && reason.is_some() {
                step.state = StepState::Failed;
                step.reason = reason.take();
            }
        }
        if owned {
            // The failed step says why; the operation does not say it twice.
            reason = None;
        }
        op.end = Some(OpEnd {
            outcome,
            ms,
            reason,
        });
        line = Some((op.kind, outcome, ms, summary(&op.steps)));
        true
    });
    if let Some((kind, outcome, ms, steps)) = line {
        tracing::info!(op = ?kind, ?outcome, ms, %steps, "operation steps");
    }
}

/// `address 12 ms looked-up, xray 340 ms, proof 1210 ms failed`: kinds, times and notes only.
fn summary(steps: &[Step]) -> String {
    let mut out = String::new();
    for step in steps {
        if !out.is_empty() {
            out.push_str(", ");
        }
        let _ = write!(out, "{} {} ms", log_name(step.kind), step.ms.unwrap_or(0));
        if let Some(note) = step.note {
            let _ = write!(out, " {}", log_note(note));
        }
        match step.state {
            StepState::Failed => out.push_str(" failed"),
            StepState::Stopped => out.push_str(" stopped"),
            _ => {}
        }
    }
    out
}

fn log_name(kind: StepKind) -> &'static str {
    match kind {
        StepKind::Address => "address",
        StepKind::Xray => "xray",
        StepKind::HandshakeSlot => "handshake-slot",
        StepKind::Routing => "routing",
        StepKind::SingBox => "sing-box",
        StepKind::Tun => "tun",
        StepKind::Inbound => "inbound",
        StepKind::Proof => "proof",
        StepKind::Candidate => "candidate",
        StepKind::HandOver => "hand-over",
        StepKind::Restore => "restore",
        StepKind::Backoff => "backoff",
        StepKind::TunGone => "tun-gone",
        StepKind::SystemProxy => "system-proxy",
        StepKind::Other => "other",
    }
}

fn log_note(note: StepNote) -> &'static str {
    match note {
        StepNote::Ahead => "ahead",
        StepNote::LookedUp => "looked-up",
        StepNote::EngineLookup => "engine-lookup",
        StepNote::SlotA => "slot-a",
        StepNote::SlotB => "slot-b",
        StepNote::Echo => "echo",
        StepNote::Traffic => "traffic",
        StepNote::Other => "other",
    }
}
