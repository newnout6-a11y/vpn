//! What the page's buttons do. Every task is spawned in the page root's scope (the shell keeps the
//! page mounted), so collapsing a group or leaving the page never drops a running ping, import,
//! refresh, health check or export; texts for toasts are rendered when the result lands.
use std::future::Future;
use std::rc::Rc;

use dioxus::core::{Runtime, Task};
use dioxus::prelude::*;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vpnte_base::{AppError, AppResult, ErrorKind};

use super::api::{CheckWatch, ServersApi};
use super::model::{CountryCheck, HealthReport, ServerView};
use super::state::{RunKey, Store};
use crate::lang::{tr_now, translate_now};
use crate::widgets::Toasts;

mod group;
mod request;
mod server;

pub(crate) use group::{fetch_error_text, health_body};
pub(crate) use server::save_key_label;

/// Shows an action's error unless it was a cancellation (silent everywhere).
pub(crate) fn toast_error(toasts: Toasts, title: String, err: &AppError) {
    if err.kind != ErrorKind::Cancelled {
        toasts.error(title, Some(tr_now(&err.user_msg())));
    }
}

/// The backend's answer to a check started while another check of the servers runs (the
/// Maintenance page's): one at a time, said calmly (a1).
const CHECK_RUNNING: &str = "app.servers.checkRunning";

/// A key check's error: a refusal because another check runs is a calm note, not an error.
pub(crate) fn check_error(toasts: Toasts, title: String, err: &AppError) {
    match err.user_msg() {
        msg if msg.key == CHECK_RUNNING => {
            toasts.info(title, Some(tr_now(&msg)));
        }
        _ => toast_error(toasts, title, err),
    }
}

/// Handles the page parts share: the store, the backend and the toast queue.
#[derive(Clone)]
pub(crate) struct Actions {
    pub store: Store,
    pub api: Rc<dyn ServersApi>,
    pub toasts: Toasts,
}

impl Actions {
    /// Spawns `fut` in the page root's scope.
    pub fn spawn(&self, fut: impl Future<Output = ()> + 'static) -> Task {
        Runtime::current().in_scope(self.store.scope, || spawn(fut))
    }

    pub fn ping_one(&self, id: &str) {
        let store = self.store;
        let Some(pending) = store.row(id, |r| r.begin_ping()) else {
            return;
        };
        let (api, id) = (self.api.clone(), id.to_owned());
        self.spawn(async move {
            let answer = api.ping_one(&id).await;
            store.row(&id, |r| match answer {
                Ok(ms) => pending.finish(r, ms),
                Err(_) => pending.restore(r),
            });
        });
    }

    /// Pings every server five at a time; a second call cancels the run and puts the rows back.
    pub fn ping_all(&self) {
        let store = self.store;
        let mut running = store.ping_task;
        if let Some(task) = running.take() {
            task.cancel();
            self.restore_pings();
            return;
        }
        let mut ids = Vec::new();
        {
            let mut before = store.ping_before;
            let mut before = before.write();
            let mut rows = store.rows;
            let mut rows = rows.write();
            for server in &store.view.peek().servers {
                if server.host.is_empty() || server.port == 0 || server.placeholder {
                    continue;
                }
                let row = rows.entry(server.id.clone()).or_default();
                if let Some(pending) = row.begin_ping() {
                    before.insert(server.id.clone(), pending);
                    ids.push(server.id.clone());
                }
            }
        }
        if ids.is_empty() {
            return;
        }
        let (api, actions) = (self.api.clone(), self.clone());
        let task = self.spawn(async move {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let run = api.ping_many(ids, tx);
            let finish = |id: &str, ms| {
                if let Some(pending) = store.ping_before.peek().get(id).copied() {
                    store.row(id, |r| pending.finish(r, ms));
                }
            };
            futures_util::pin_mut!(run);
            loop {
                tokio::select! {
                    _ = &mut run => break,
                    Some((id, ms)) = rx.recv() => finish(&id, ms),
                }
            }
            while let Ok((id, ms)) = rx.try_recv() {
                finish(&id, ms);
            }
            let mut running = store.ping_task;
            running.set(None);
            actions.restore_pings();
        });
        running.set(Some(task));
    }

    /// «Проверить работу» (RU-2026 item 6): every server through itself, under each server
    /// name's handshake budget. Rows tell their stage as it happens (p-check-live) and take their
    /// results as they land, the strip sums up, a toast at the end; a call while it runs is
    /// «Отменить»: what landed is kept, the strip says the check stopped. Nothing while a
    /// group's check runs (one check of the servers at a time, a1).
    pub fn check_all(&self) {
        let run = RunKey::List;
        match self.store.current_run() {
            Some(current) if current == run => return self.store.stop_run(&run),
            Some(_) => return,
            None => {}
        }
        let (api, toasts) = (self.api.clone(), self.toasts);
        let start = move |watch| async move { api.check_all_health_watched(watch).await };
        self.run_check(run, start, move |answer| {
            let title = translate_now("ui.servers.checkAll.done", &[]);
            match answer {
                Some(Ok(report)) => {
                    toasts.info(title, Some(health_body(&report)));
                }
                Some(Err(err)) => check_error(toasts, title, &err),
                None => {}
            }
        });
    }

    /// Runs the key check `run` in the page root: each key's stages and results go to its row as
    /// they come (unless the row holds another key now); at the end the rows without a result
    /// are not checked and `done` gets the answer (`None` after «Отменить»: the strip says it,
    /// no toast).
    pub(crate) fn run_check<Fut>(
        &self,
        run: RunKey,
        start: impl FnOnce(CheckWatch) -> Fut + 'static,
        done: impl FnOnce(Option<AppResult<HealthReport>>) + 'static,
    ) where
        Fut: Future<Output = AppResult<HealthReport>> + 'static,
    {
        let store = self.store;
        let stop = CancellationToken::new();
        store.run_started(run.clone(), stop.clone());
        self.spawn(async move {
            let (results, mut landed) = mpsc::unbounded_channel();
            let (stages, mut staged) = mpsc::unbounded_channel();
            let call = start(CheckWatch {
                results,
                stages,
                stop: stop.clone(),
            });
            futures_util::pin_mut!(call);
            let result = loop {
                tokio::select! {
                    biased;
                    Some((key, stage)) = staged.recv() => store.staged(&run, &key, stage),
                    Some((key, health)) = landed.recv() => store.health_landed(&key, health),
                    result = &mut call => break result,
                }
            };
            while let Ok((key, stage)) = staged.try_recv() {
                store.staged(&run, &key, stage);
            }
            while let Ok((key, health)) = landed.try_recv() {
                store.health_landed(&key, health);
            }
            store.run_ended(&run);
            done((!stop.is_cancelled()).then_some(result));
        });
    }

    /// Rows a ping-all left measuring (cancelled, failed) get their previous state back.
    fn restore_pings(&self) {
        let store = self.store;
        let mut before = store.ping_before;
        let mut rows = store.rows;
        let mut rows = rows.write();
        for (id, pending) in before.take() {
            if let Some(row) = rows.get_mut(&id) {
                pending.restore(row);
            }
        }
    }

    pub fn verify_country(&self, server: &ServerView) {
        let (store, toasts, api) = (self.store, self.toasts, self.api.clone());
        let (id, name) = (server.id.clone(), server.name.clone());
        let target = server.clone();
        store.row(&id, |r| r.verifying = true);
        self.spawn(async move {
            let result = api.verify_country(&id).await;
            store.row(&id, |r| r.verifying = false);
            let current = store.view.peek();
            if !current
                .servers
                .iter()
                .any(|s| s.measurement_identity() == target.measurement_identity())
                || (current.geo_lookup_disabled && matches!(result, Ok(CountryCheck::Verified(_))))
            {
                return;
            }
            drop(current);
            match result {
                Ok(CountryCheck::Verified(code)) => {
                    toasts.success(
                        name,
                        Some(translate_now(
                            "ui.servers.country.verified",
                            &[("country", code)],
                        )),
                    );
                }
                Ok(CountryCheck::GeoDisabled) => {
                    toasts.warning(
                        name,
                        Some(translate_now("ui.servers.country.geoDisabled", &[])),
                    );
                }
                Ok(CountryCheck::Failed) => {
                    toasts.warning(name, Some(translate_now("ui.servers.country.failed", &[])));
                }
                Err(err) => toast_error(toasts, name, &err),
            }
        });
    }
}
