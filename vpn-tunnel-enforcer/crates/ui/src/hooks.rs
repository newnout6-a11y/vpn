//! Hooks shared by the pages: pushed state and retimed clocks.
use std::time::Duration;

use dioxus::prelude::*;
use tokio::sync::watch;
use vpnte_base::types::{UnixMs, now_ms};

use crate::pages::use_page_active;

/// Turns the receiver `subscribe` returns (called once, on the first render) into a signal that
/// follows every published value; equal values do not re-render. One pump task per call, owned by
/// the calling component.
pub fn use_watch<T: Clone + PartialEq + 'static>(
    subscribe: impl FnOnce() -> watch::Receiver<T>,
) -> Signal<T> {
    let rx = use_hook(subscribe);
    let mut value = use_signal(|| rx.borrow().clone());
    use_future(move || {
        let mut rx = rx.clone();
        async move {
            loop {
                // A value published between the first render and this task's first poll is
                // picked up here before waiting.
                let next = rx.borrow_and_update().clone();
                if *value.peek() != next {
                    value.set(next);
                }
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }
    });
    value
}

/// Read the clock on this frame. While visible, wake only at the next change of
/// the displayed time. A new anchor or a visibility change cancels a stale sleep.
/// The supplied schedule is a fixed function of (anchor, now) for this clock.
pub(crate) fn use_page_clock(
    anchor: Option<UnixMs>,
    schedule: fn(UnixMs, UnixMs) -> Option<Duration>,
) -> UnixMs {
    let active = use_page_active();
    let mut tick = use_signal(|| ());
    use_resource(use_reactive!(|anchor| {
        let shown = active();
        async move {
            let Some(at) = anchor.filter(|_| shown) else {
                return;
            };
            loop {
                // A short deadline may have elapsed between render and first poll.
                tick.set(());
                let Some(wait) = schedule(at, now_ms()) else {
                    return;
                };
                tokio::time::sleep(wait).await;
            }
        }
    }));
    tick.read();
    active.read();
    now_ms()
}

/// Read a countdown that rounds a partial second up. No ticking after zero.
pub(crate) fn use_countdown(until: Option<UnixMs>) -> UnixMs {
    use_page_clock(until, |at, now| {
        let left = vpnte_view::fmt::elapsed_ms(now, at);
        (left > 0).then(|| Duration::from_millis((left - 1) % 1_000 + 1 + 5))
    })
}

/// An already mounted page sleeps while hidden and resumes without an API push.
/// This tests the same visibility gate used by dashboard, speed and schedule clocks.
#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn hidden_clock_pauses_and_restarts_in_place() {
    use crate::{pages::WindowState, test_support::settle};
    use std::{cell::Cell, rc::Rc};

    fn root() -> Element {
        let visibility = use_context::<watch::Sender<bool>>();
        let page_hidden = use_watch(|| visibility.subscribe());
        use_context_provider(|| WindowState {
            page_hidden,
            minimized: Signal::new(false),
            maximized: Signal::new(false),
            focused: Signal::new(true),
        });
        rsx! { Counter {} }
    }
    #[component]
    fn Counter() -> Element {
        let renders = use_context::<Rc<Cell<usize>>>();
        use_page_clock(Some(0), |_, _| Some(Duration::from_millis(100)));
        renders.set(renders.get() + 1);
        rsx! {}
    }
    let renders = Rc::new(Cell::new(0usize));
    let hidden = watch::Sender::new(false);
    let mut dom = VirtualDom::new(root)
        .with_root_context(hidden.clone())
        .with_root_context(renders.clone());
    dom.rebuild_in_place();
    for hide in [false, true, false] {
        hidden.send_replace(hide);
        settle(&mut dom, 6, 10).await;
        renders.set(0);
        settle(&mut dom, 6, 155).await;
        if hide {
            assert_eq!(renders.get(), 0);
        } else {
            assert!(renders.get() > 2);
        }
    }
}
