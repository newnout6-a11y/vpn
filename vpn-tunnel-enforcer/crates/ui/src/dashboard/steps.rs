//! The steps of the operation in flight in place of the ten-cell ruler (p-connect-live, owner
//! 15.11.2026: «мы правда должны показывать, что делаем»): one cell per step with its number,
//! its name and its time (running ticks, waiting counts down, failed says why in the one red),
//! and once the operation ended its line («Подключено за 2,1 с») before the steps, folded.
use std::time::Duration;

use dioxus::prelude::*;
use vpnte_base::types::{UnixMs, now_ms};
use vpnte_view::swiss::steps::{
    Outcome, StepState, StepsView, duration, failure, headline, step_time,
};

use crate::lang::tr;
use crate::pages::{nav_number, use_page_active};
use crate::panels::Flag;
use crate::t;

/// How often a running step's time is read again (it shows tenths of a second).
const TICK: Duration = Duration::from_millis(100);

/// One cell as rendered: texts already in the page's language.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Cell {
    number: String,
    label: String,
    /// The time, or a failed step's reason.
    value: Option<String>,
    state: StepState,
    /// The note and the reason, for the tooltip.
    title: String,
    country: Option<String>,
}

/// The operation's line once it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    text: String,
    outcome: Outcome,
}

#[cfg(test)]
thread_local! { static CELL_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

/// What the strip shows at `now`.
fn cells(view: &StepsView, now: UnixMs) -> (Option<Line>, Vec<Cell>) {
    #[cfg(test)]
    CELL_RUNS.set(CELL_RUNS.get() + 1);
    let line = headline(view).zip(view.end.as_ref()).map(|(head, end)| {
        let text = match end.outcome {
            Outcome::Ok => format!("{} {}", tr(&head), tr(&duration(end.ms))),
            Outcome::Failed | Outcome::Cancelled => tr(&head),
        };
        Line {
            text,
            outcome: end.outcome,
        }
    });
    let unowned = failure(view).filter(|_| !view.steps.iter().any(|s| s.reason.is_some()));
    let cells = (view.steps.iter().enumerate())
        .map(|(i, step)| {
            let reason = step.reason.as_ref().map(tr);
            let value = match step.state {
                StepState::Failed => reason
                    .clone()
                    .or_else(|| step_time(step, now).map(|m| tr(&m))),
                _ => step_time(step, now).map(|m| tr(&m)),
            };
            let note = step.note.map(|n| tr(&n.text()));
            let title = [Some(tr(&step.kind.label())), note, reason]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" · ");
            Cell {
                number: nav_number(i),
                label: tr(&step.kind.label()),
                value,
                state: step.state,
                title,
                country: step.country.clone(),
            }
        })
        .collect();
    let line = line.map(|mut line| {
        if let Some(reason) = unowned {
            line.text = format!("{} · {}", line.text, tr(reason));
        }
        line
    });
    (line, cells)
}

/// The class of a cell's state.
fn state_class(state: StepState) -> &'static str {
    match state {
        StepState::Running => "is-running",
        StepState::Waiting => "is-waiting",
        StepState::Done => "is-done",
        StepState::Failed => "is-failed",
        StepState::Stopped => "is-stopped",
    }
}

/// The class of the operation's line.
fn outcome_class(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Ok => "is-ok",
        Outcome::Failed => "is-failed",
        Outcome::Cancelled => "is-stopped",
    }
}

/// `ol.swiss-steps`. Its 100 ms ticker (paused while the page is not shown) feeds a memo, so the
/// strip renders only when a shown time changes: never once every step ended.
#[component]
pub(super) fn StepStrip(steps: StepsView) -> Element {
    let active = use_page_active();
    let ticking = steps.steps.iter().any(|step| step.state.is_open());
    let mut tick = use_signal(|| ());
    use_resource(use_reactive!(|ticking| {
        let shown = active();
        async move {
            if !shown || !ticking {
                return;
            }
            loop {
                tick.set(());
                tokio::time::sleep(TICK).await;
            }
        }
    }));
    let shown = use_memo(use_reactive!(|steps| {
        tick.read();
        cells(&steps, now_ms())
    }));
    let (line, cells) = shown();
    let ended = line.is_some();
    rsx! {
        ol {
            class: "swiss-steps",
            class: if ended { "is-ended" },
            aria_label: t!("ui.dashboard.stepsLabel"),
            if let Some(line) = line {
                li {
                    class: "swiss-steps-line {outcome_class(line.outcome)}",
                    title: "{line.text}",
                    span { class: "truncate", "{line.text}" }
                }
            }
            for cell in cells {
                li {
                    key: "{cell.number}",
                    class: "swiss-step {state_class(cell.state)}",
                    title: "{cell.title}",
                    span { class: "swiss-mono swiss-step-num", "{cell.number}" }
                    span { class: "swiss-step-label truncate", "{cell.label}" }
                    if let Some(country) = cell.country.clone() {
                        Flag { country, size: 12 }
                    }
                    if let Some(value) = cell.value.clone() {
                        span { class: "swiss-step-value", "{value}" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use vpnte_base::Msg;
    use vpnte_base::i18n::Lang;
    use vpnte_view::swiss::steps::{EndView, OpView, StepKind, StepNote, StepView};

    use super::*;
    use crate::test_support::{Shown, shown};

    fn strip_root() -> Element {
        let steps = use_context::<StepsView>();
        rsx! {
            StepStrip { steps }
        }
    }

    async fn render(view: StepsView) -> Shown {
        crate::test_locales::init_locales();
        let mut dom = VirtualDom::new(strip_root).with_root_context(view);
        shown(&mut dom).await
    }

    /// `msg` as either language shows it.
    fn shows(seen: &Shown, msg: &Msg) -> bool {
        [Lang::Ru, Lang::En]
            .iter()
            .any(|l| seen.shows(&msg.render(*l)))
    }

    fn step(kind: StepKind, state: StepState, ms: Option<u64>) -> StepView {
        StepView {
            kind,
            state,
            started_at: now_ms() - 400,
            ms,
            until: None,
            note: None,
            reason: None,
            country: None,
        }
    }

    fn connect(steps: Vec<StepView>, end: Option<EndView>) -> StepsView {
        StepsView {
            op: OpView::Connect,
            steps,
            end,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ended_steps_no_longer_build_cells_on_a_clock() {
        let end = EndView {
            outcome: Outcome::Ok,
            ms: 500,
            reason: None,
        };
        let view = connect(
            vec![step(StepKind::Proof, StepState::Done, Some(500))],
            Some(end),
        );
        crate::test_locales::init_locales();
        let mut dom = VirtualDom::new(strip_root).with_root_context(view);
        dom.rebuild_in_place();
        crate::test_support::settle(&mut dom, 4, 5).await;
        CELL_RUNS.set(0);
        crate::test_support::settle(&mut dom, 12, 150).await;
        eprintln!(
            "ended memo recomputations across 12 x 150ms polls = {}",
            CELL_RUNS.get()
        );
        assert_eq!(CELL_RUNS.get(), 0);
    }

    /// p-connect-live: while a connect runs, each step is one numbered cell with its state and
    /// its time; no line yet.
    #[tokio::test]
    async fn running_steps_show_their_state_and_time() {
        let address = StepView {
            note: Some(StepNote::LookedUp),
            ..step(StepKind::Address, StepState::Done, Some(120))
        };
        let view = connect(
            vec![
                address,
                step(StepKind::Xray, StepState::Done, Some(340)),
                step(StepKind::Proof, StepState::Running, None),
            ],
            None,
        );
        let seen = render(view).await;
        assert!(seen.has("class", "swiss-step is-done"), "{:?}", seen.attrs);
        assert!(seen.has("class", "swiss-step is-running"));
        assert!(seen.shows("01") && seen.shows("03"));
        assert!(shows(&seen, &StepKind::Xray.label()));
        assert!(shows(&seen, &duration(340)));
        assert!(
            !seen
                .attrs
                .iter()
                .any(|(_, v)| v.contains("swiss-steps-line"))
        );
    }

    /// Once done: «Подключено за 2,1 с» before the steps, which stay readable.
    #[tokio::test]
    async fn a_done_connect_says_how_long_it_took() {
        let end = EndView {
            outcome: Outcome::Ok,
            ms: 2_100,
            reason: None,
        };
        let view = connect(
            vec![step(StepKind::Proof, StepState::Done, Some(900))],
            Some(end),
        );
        let seen = render(view.clone()).await;
        assert!(
            seen.has("class", "swiss-steps-line is-ok"),
            "{:?}",
            seen.attrs
        );
        let head = headline(&view).expect("line");
        let line = [Lang::Ru, Lang::En]
            .map(|l| format!("{} {}", head.render(l), duration(2_100).render(l)));
        assert!(line.iter().any(|t| seen.shows(t)), "{:?}", seen.texts);
        assert!(shows(&seen, &duration(900)));
    }

    /// A failure shows its step in the failed state with the plain reason in place of a time.
    #[tokio::test]
    async fn a_failed_step_says_why() {
        let reason = Msg::new("ui.dashboard.provingExit");
        let failed = StepView {
            reason: Some(reason.clone()),
            ..step(StepKind::Proof, StepState::Failed, Some(15_000))
        };
        let end = EndView {
            outcome: Outcome::Failed,
            ms: 15_400,
            reason: None,
        };
        let view = connect(
            vec![step(StepKind::Xray, StepState::Done, Some(300)), failed],
            Some(end),
        );
        let seen = render(view).await;
        assert!(
            seen.has("class", "swiss-step is-failed"),
            "{:?}",
            seen.attrs
        );
        assert!(seen.has("class", "swiss-steps-line is-failed"));
        assert!(shows(&seen, &reason), "{:?}", seen.texts);
    }

    /// Review connectlive-a3: on the lit slab of a connected session a failed switch step's
    /// reason was the signal colour on the signal background. The lit slab's rules give the
    /// failed value and its underline the on-signal colour (later and more specific than the
    /// plain failed rules), and the failure keeps its weight.
    #[test]
    fn a_failed_step_reads_on_the_lit_slab() {
        const CSS: &str = include_str!("../../assets/css/pages/dashboard.css");
        let rule = |selector: &str| -> &str {
            let at = CSS
                .find(&format!(
                    "
{selector} {{"
                ))
                .unwrap_or_else(|| panic!("no rule {selector}"));
            let body = &CSS[at..];
            &body[body.find('{').expect("open") + 1..body.find('}').expect("close")]
        };
        let value = rule(".swiss-slab.is-on .swiss-step.is-failed .swiss-step-value");
        assert!(value.contains("color: var(--on-signal)"), "{value}");
        assert!(value.contains("font-weight: 600"), "{value}");
        let line = rule(".swiss-slab.is-on .swiss-step.is-failed::after");
        assert!(line.contains("background: var(--on-signal)"), "{line}");
        let plain = CSS
            .find(".c-swiss .swiss-step.is-failed .swiss-step-value")
            .expect("plain rule");
        let lit = CSS
            .find(".swiss-slab.is-on .swiss-step.is-failed .swiss-step-value")
            .expect("lit rule");
        assert!(lit > plain, "the lit rule comes after the plain one");
    }
}
