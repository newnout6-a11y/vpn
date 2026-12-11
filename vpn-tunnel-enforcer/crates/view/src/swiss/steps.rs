//! The steps of a connect, a server switch or a crash recovery as the start page shows them
//! (p-connect-live): one cell per step with its state and its time, and the operation's line
//! once it ended («Подключено за 2,1 с»). Plain data the app projects from the runtime's steps;
//! texts as `Msg` (decimal separators live in the locale templates, never in an argument).
use vpnte_base::Msg;
use vpnte_base::types::UnixMs;

use crate::fmt::{elapsed_ms, rounded_units};

/// One operation's steps, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepsView {
    pub op: OpView,
    pub steps: Vec<StepView>,
    /// `None` while the operation runs.
    pub end: Option<EndView>,
}

/// What the operation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpView {
    Connect,
    Switch,
    Recovery,
}

/// How the operation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndView {
    pub outcome: Outcome,
    pub ms: u64,
    /// A failure no step owns.
    pub reason: Option<Msg>,
}

/// The end of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Failed,
    Cancelled,
}

/// One step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepView {
    pub kind: StepKind,
    pub state: StepState,
    pub started_at: UnixMs,
    pub ms: Option<u64>,
    pub until: Option<UnixMs>,
    pub note: Option<StepNote>,
    pub reason: Option<Msg>,
    /// The proven exit's country (ISO 3166-1 alpha-2), when the app knows it.
    pub country: Option<String>,
}

/// What a step does (the runtime's kinds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    Address,
    Xray,
    HandshakeSlot,
    Routing,
    SingBox,
    Tun,
    Inbound,
    Proof,
    Candidate,
    HandOver,
    Restore,
    Backoff,
    TunGone,
    SystemProxy,
    Other,
}

/// Where a step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    Running,
    Waiting,
    Done,
    Failed,
    Stopped,
}

/// What a step found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepNote {
    Ahead,
    LookedUp,
    EngineLookup,
    SlotA,
    SlotB,
    Echo,
    Traffic,
}

impl StepKind {
    /// The cell's label: a short noun that reads in every state.
    pub fn label(self) -> Msg {
        Msg::new(match self {
            Self::Address => "view.steps.address",
            Self::Xray => "view.steps.xray",
            Self::HandshakeSlot => "view.steps.handshake",
            Self::Routing => "view.steps.routing",
            Self::SingBox => "view.steps.singBox",
            Self::Tun => "view.steps.tun",
            Self::Inbound => "view.steps.inbound",
            Self::Proof => "view.steps.proof",
            Self::Candidate => "view.steps.candidate",
            Self::HandOver => "view.steps.handOver",
            Self::Restore => "view.steps.restore",
            Self::Backoff => "view.steps.backoff",
            Self::TunGone => "view.steps.tunGone",
            Self::SystemProxy => "view.steps.systemProxy",
            Self::Other => "view.steps.other",
        })
    }
}

impl StepNote {
    /// The note as the cell's tooltip says it.
    pub fn text(self) -> Msg {
        Msg::new(match self {
            Self::Ahead => "view.steps.note.ahead",
            Self::LookedUp => "view.steps.note.lookedUp",
            Self::EngineLookup => "view.steps.note.engineLookup",
            Self::SlotA => "view.steps.note.slotA",
            Self::SlotB => "view.steps.note.slotB",
            Self::Echo => "view.steps.note.echo",
            Self::Traffic => "view.steps.note.traffic",
        })
    }
}

impl StepState {
    /// Running or waiting.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Running | Self::Waiting)
    }
}

/// A duration as the page writes it: «340 мс» under a second, «2,1 с» under ten, «14 с» after.
pub fn duration(ms: u64) -> Msg {
    if ms < 1_000 {
        return Msg::new("view.steps.ms").arg("ms", ms);
    }
    let tenths = rounded_units(ms, 100);
    if tenths < 100 {
        return Msg::new("view.steps.seconds")
            .arg("whole", tenths / 10)
            .arg("tenth", tenths % 10);
    }
    Msg::new("view.steps.wholeSeconds").arg("s", rounded_units(ms, 1_000))
}

/// The step's time at `now`: its own once it ended, the time so far while it runs, the seconds
/// left while it waits (none once the moment passed); none for a step cut short.
pub fn step_time(step: &StepView, now: UnixMs) -> Option<Msg> {
    match step.state {
        StepState::Done | StepState::Failed => step.ms.map(duration),
        StepState::Running => Some(duration(elapsed_ms(step.started_at, now))),
        StepState::Waiting => {
            let left = elapsed_ms(now, step.until?);
            (left > 0).then(|| Msg::new("view.steps.left").arg("s", left.div_ceil(1_000)))
        }
        StepState::Stopped => None,
    }
}

/// The operation's line once it ended: «Подключено за» (the time follows), «Не подключено»,
/// «Отменено»; `None` while it runs.
pub fn headline(view: &StepsView) -> Option<Msg> {
    let end = view.end.as_ref()?;
    let key = match (end.outcome, view.op) {
        (Outcome::Ok, OpView::Connect) => "view.steps.done.connect",
        (Outcome::Ok, OpView::Switch) => "view.steps.done.switch",
        (Outcome::Ok, OpView::Recovery) => "view.steps.done.recovery",
        (Outcome::Failed, OpView::Connect) => "view.steps.failed.connect",
        (Outcome::Failed, OpView::Switch) => "view.steps.failed.switch",
        (Outcome::Failed, OpView::Recovery) => "view.steps.failed.recovery",
        (Outcome::Cancelled, _) => "view.steps.cancelled",
    };
    Some(Msg::new(key))
}

/// The failure's own words: the failed step's reason, else the operation's.
pub fn failure(view: &StepsView) -> Option<&Msg> {
    let step = view
        .steps
        .iter()
        .rev()
        .find(|s| s.state == StepState::Failed);
    step.and_then(|s| s.reason.as_ref())
        .or_else(|| view.end.as_ref()?.reason.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_locales::{assert_resolves, catalogs};

    /// `msg` in ru and en, placeholders filled from its arguments.
    fn render(msg: &Msg) -> [String; 2] {
        catalogs().map(|cat| {
            let mut text = cat[msg.key.as_ref()].clone();
            for (name, value) in &msg.args {
                text = text.replace(&format!("{{{{{name}}}}}"), value);
            }
            text
        })
    }

    fn step(state: StepState) -> StepView {
        StepView {
            kind: StepKind::Proof,
            state,
            started_at: 1_000,
            ms: Some(340),
            until: None,
            note: None,
            reason: None,
            country: None,
        }
    }

    /// p-connect-live: under a second in ms, under ten seconds with one decimal (the locale's
    /// own separator), whole seconds after.
    #[test]
    fn durations_read_as_the_page_writes_them() {
        let cases = [
            (340, ["340 мс", "340 ms"]),
            (999, ["999 мс", "999 ms"]),
            (1_000, ["1,0 с", "1.0 s"]),
            (2_149, ["2,1 с", "2.1 s"]),
            (2_150, ["2,2 с", "2.2 s"]),
            (9_949, ["9,9 с", "9.9 s"]),
            (9_950, ["10 с", "10 s"]),
            (14_400, ["14 с", "14 s"]),
        ];
        for (ms, want) in cases {
            assert_eq!(render(&duration(ms)), want.map(String::from), "{ms}");
        }
    }

    /// A done or failed step shows its own time, a running one the time so far, a waiting one
    /// the whole seconds left (none once passed), a step cut short none.
    #[test]
    fn a_steps_time_follows_its_state() {
        let now = 2_000;
        let time = |s: &StepView| step_time(s, now).map(|m| render(&m)[0].clone());
        assert_eq!(time(&step(StepState::Done)).as_deref(), Some("340 мс"));
        assert_eq!(time(&step(StepState::Failed)).as_deref(), Some("340 мс"));
        assert_eq!(time(&step(StepState::Running)).as_deref(), Some("1,0 с"));
        let waiting = |until| StepView {
            until: Some(until),
            ..step(StepState::Waiting)
        };
        assert_eq!(time(&waiting(now + 13_200)).as_deref(), Some("через 14 с"));
        assert_eq!(time(&waiting(now)), None);
        assert_eq!(time(&step(StepState::Stopped)), None);
    }

    /// The line after the end: what happened, by operation; the failure's words come from its
    /// step (or the operation when no step owns it); nothing while it runs.
    #[test]
    fn the_operations_line_and_its_failure() {
        let failed_step = StepView {
            reason: Some(Msg::new("tunnel.runtime.exitSilent")),
            ..step(StepState::Failed)
        };
        let end = |outcome| {
            Some(EndView {
                outcome,
                ms: 15_400,
                reason: None,
            })
        };
        let mut view = StepsView {
            op: OpView::Connect,
            steps: vec![step(StepState::Done), failed_step],
            end: None,
        };
        assert_eq!(headline(&view), None);
        view.end = end(Outcome::Failed);
        let key = headline(&view).map(|m| m.key.to_string());
        assert_eq!(key.as_deref(), Some("view.steps.failed.connect"));
        let reason = failure(&view).map(|m| m.key.to_string());
        assert_eq!(reason.as_deref(), Some("tunnel.runtime.exitSilent"));
        view.steps.truncate(1);
        view.end = Some(EndView {
            reason: Some(Msg::new("tunnel.runtime.tunUnavailable")),
            ..end(Outcome::Failed).expect("end")
        });
        let reason = failure(&view).map(|m| m.key.to_string());
        assert_eq!(reason.as_deref(), Some("tunnel.runtime.tunUnavailable"));
        view.end = end(Outcome::Cancelled);
        let key = headline(&view).map(|m| m.key.to_string());
        assert_eq!(key.as_deref(), Some("view.steps.cancelled"));
        view.op = OpView::Switch;
        view.end = end(Outcome::Ok);
        assert_eq!(
            render(&headline(&view).expect("line"))[0],
            "Сервер сменён за"
        );
    }

    /// Every text this module emits resolves in ru and en with its placeholders.
    #[test]
    fn every_key_resolves() {
        let cats = catalogs();
        let kinds = [
            StepKind::Address,
            StepKind::Xray,
            StepKind::HandshakeSlot,
            StepKind::Routing,
            StepKind::SingBox,
            StepKind::Tun,
            StepKind::Inbound,
            StepKind::Proof,
            StepKind::Candidate,
            StepKind::HandOver,
            StepKind::Restore,
            StepKind::Backoff,
            StepKind::TunGone,
            StepKind::SystemProxy,
            StepKind::Other,
        ];
        for kind in kinds {
            assert_resolves(&kind.label(), &cats);
        }
        let notes = [
            StepNote::Ahead,
            StepNote::LookedUp,
            StepNote::EngineLookup,
            StepNote::SlotA,
            StepNote::SlotB,
            StepNote::Echo,
            StepNote::Traffic,
        ];
        for note in notes {
            assert_resolves(&note.text(), &cats);
        }
        for ms in [5, 2_100, 30_000] {
            assert_resolves(&duration(ms), &cats);
        }
        let waiting = StepView {
            until: Some(9_000),
            ..step(StepState::Waiting)
        };
        assert_resolves(&step_time(&waiting, 2_000).expect("left"), &cats);
        for op in [OpView::Connect, OpView::Switch, OpView::Recovery] {
            for outcome in [Outcome::Ok, Outcome::Failed, Outcome::Cancelled] {
                let view = StepsView {
                    op,
                    steps: Vec::new(),
                    end: Some(EndView {
                        outcome,
                        ms: 1,
                        reason: None,
                    }),
                };
                assert_resolves(&headline(&view).expect("line"), &cats);
            }
        }
    }

    #[test]
    fn extreme_clock_running_waiting_and_durations_never_wrap() {
        let waiting = StepView {
            until: Some(i64::MAX),
            ..step(StepState::Waiting)
        };
        let left = step_time(&waiting, i64::MIN).expect("positive wait");
        assert_eq!(left.args[0].1, u64::MAX.div_ceil(1_000).to_string());
        let running = StepView {
            started_at: i64::MIN,
            ..step(StepState::Running)
        };
        let elapsed = step_time(&running, i64::MAX).expect("elapsed");
        assert_eq!(elapsed, duration(u64::MAX));
        assert_eq!(elapsed.args[0].1, u64::MAX.div_ceil(1_000).to_string());
        let future = StepView {
            started_at: i64::MAX,
            ..step(StepState::Running)
        };
        assert_eq!(step_time(&future, i64::MIN), Some(duration(0)));
    }
}
