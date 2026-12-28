//! Pure rules of the panel row: the proxy column's refresh cadence, slot choice, country
//! summary, picker labels and selection, row read-outs, and the servers panel's rows with the
//! pings measured from the panel.
use std::collections::HashMap;
use std::time::Duration;

use vpnte_base::Msg;
use vpnte_base::types::UnixMs;
use vpnte_view::fmt::minutes_ago;
use vpnte_view::identity::{LocalPing, ServerHealth, best_index, ping_of};

use super::model::{
    ProxiesView, ProxyChoice, ProxyHealth, ProxyRowView, ServerRowView, ServersView,
};

/// Refresh cadence while a running proxy is starting or unhealthy.
pub const UNSTABLE_REFRESH: Duration = Duration::from_secs(3);
/// Refresh cadence while every running proxy is healthy.
pub const HEALTHY_REFRESH: Duration = Duration::from_secs(10);
/// Refresh cadence while no proxy process runs.
pub const IDLE_REFRESH: Duration = Duration::from_secs(10);
/// At most this many countries are named in the summary; the rest become « +N».
pub const SUMMARY_COUNTRIES: usize = 6;
/// Separator of compound labels («Poland · Warsaw · PL · HYSTERIA2»).
pub const DOT: &str = " · ";
/// Placeholder for a missing value.
pub const DASH: &str = "—";

/// How often the proxy column asks the backend to re-read the slots' health: quickly while a
/// running route is not yet ready or not healthy, slowly otherwise.
pub fn refresh_interval(view: &ProxiesView) -> Duration {
    let mut running = view.rows.iter().filter(|r| r.process_running).peekable();
    if running.peek().is_none() {
        return IDLE_REFRESH;
    }
    if running.any(|r| !r.ready || r.health != ProxyHealth::Healthy) {
        UNSTABLE_REFRESH
    } else {
        HEALTHY_REFRESH
    }
}

/// Number of slots whose engine process runs (the big count).
pub fn running_count(rows: &[ProxyRowView]) -> usize {
    rows.iter().filter(|r| r.process_running).count()
}

/// Slot for a new proxy: the smallest slot from 1 not taken by a running process (a failed or
/// auto-disabled slot is reused).
pub fn first_free_slot(rows: &[ProxyRowView]) -> u16 {
    (1..=u16::MAX)
        .find(|s| !rows.iter().any(|r| r.process_running && r.slot == *s))
        .unwrap_or(u16::MAX)
}

/// The countries of the running proxies: shown text and full list (tooltip).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountrySummary {
    pub text: String,
    pub title: String,
}

/// Distinct countries of the running proxies in slot order; `None` when there are none.
pub fn country_summary(rows: &[ProxyRowView]) -> Option<CountrySummary> {
    let mut countries: Vec<&str> = Vec::new();
    for c in rows
        .iter()
        .filter(|r| r.process_running)
        .filter_map(|r| r.country.as_deref())
        .filter(|c| !c.is_empty())
    {
        if !countries.contains(&c) {
            countries.push(c);
        }
    }
    if countries.is_empty() {
        return None;
    }
    let title = countries.join(", ");
    let text = if countries.len() <= SUMMARY_COUNTRIES {
        title.clone()
    } else {
        let head = countries[..SUMMARY_COUNTRIES].join(", ");
        format!("{head} +{}", countries.len() - SUMMARY_COUNTRIES)
    };
    Some(CountrySummary { text, title })
}

/// Colour of a picker option's status dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Indicator {
    Success,
    Danger,
    Muted,
}

impl Indicator {
    /// The dot for a server's health.
    pub fn of(health: ServerHealth) -> Indicator {
        match health {
            ServerHealth::Online => Indicator::Success,
            ServerHealth::Offline => Indicator::Danger,
            ServerHealth::Unknown => Indicator::Muted,
        }
    }

    /// Accessible name of the dot.
    pub fn label(self) -> Msg {
        Msg::new(match self {
            Indicator::Success => "ui.panels.proxy.serverUp",
            Indicator::Danger => "ui.panels.proxy.serverDown",
            Indicator::Muted => "ui.panels.proxy.serverUnchecked",
        })
    }
}

/// Why an option cannot be picked, as a label suffix.
pub fn assignment(choice: &ProxyChoice) -> Option<Msg> {
    if choice.in_proxy {
        Some(Msg::new("ui.panels.proxy.inProxy"))
    } else if choice.vpn_server {
        Some(Msg::new("ui.panels.proxy.vpnServer"))
    } else {
        None
    }
}

/// Option label: name · country · PROTOCOL · assignment, empty parts left out.
pub fn choice_label(choice: &ProxyChoice, render: impl Fn(&Msg) -> String) -> String {
    let protocol = choice.protocol.as_deref().map(str::to_uppercase);
    let assignment = assignment(choice).map(|m| render(&m));
    [
        Some(choice.name.clone()),
        choice.country.clone(),
        protocol,
        assignment,
    ]
    .into_iter()
    .flatten()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(DOT)
}

/// The picker's value after a refresh: the current one while it stays usable, else the first
/// usable server, else nothing.
pub fn keep_selection(current: Option<&str>, choices: &[ProxyChoice]) -> Option<String> {
    let usable = |id: &str| choices.iter().any(|c| c.id == id && c.usable());
    current
        .filter(|id| usable(id))
        .map(str::to_owned)
        .or_else(|| choices.iter().find(|c| c.usable()).map(|c| c.id.clone()))
}

/// Classes of a proxy row's health dot: hollow and blinking while starting, orange when not
/// healthy.
pub fn proxy_dot_class(row: &ProxyRowView) -> &'static str {
    if row.starting() {
        "swiss-health-dot shrink-0 is-unknown is-wait"
    } else if row.health != ProxyHealth::Healthy {
        "swiss-health-dot shrink-0 is-offline"
    } else {
        "swiss-health-dot shrink-0"
    }
}

/// Tooltip of a proxy row's health dot: the last error, else the health word.
pub fn proxy_dot_title(row: &ProxyRowView) -> Msg {
    row.last_error
        .clone()
        .unwrap_or_else(|| Msg::new(row.health.i18n_key()))
}

/// The meta line of a proxy row as the two text nodes the reference renders: the address
/// (`:18001`, else the URL, else «—», then « · Xray» while an engine runs) and, when there is
/// one, « · запуск…» or « · 46 мс».
pub fn proxy_meta(row: &ProxyRowView, render: impl Fn(&Msg) -> String) -> (String, Option<String>) {
    if row.health == ProxyHealth::AutoDisabled {
        return (render(&Msg::new(row.health.i18n_key())), None);
    }
    let head = match (row.port, &row.proxy_url) {
        (Some(port), _) => format!(":{port}"),
        (None, Some(url)) => url.clone(),
        (None, None) => DASH.to_owned(),
    };
    // The engine is never hidden: a slot on Xray behaves differently from one on sing-box.
    let head = match row.engine {
        Some(engine) => format!("{head}{DOT}{}", crate::servers::engine_name(engine)),
        None => head,
    };
    let tail = if row.starting() {
        Some(render(&Msg::new("ui.panels.proxy.metaStarting")))
    } else {
        row.latency_ms
            .map(|ms| render(&Msg::new("ui.panels.proxy.metaLatency").arg("ms", ms)))
    };
    (head, tail.map(|t| format!("{DOT}{t}")))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PanelPing {
    epoch: u64,
    endpoint_tag: u64,
    state: LocalPing,
    // Restore a prior answer on a backend error, not on Ok(None) (no answer).
    previous: Option<(u64, Option<u32>)>,
}

/// Pings measured from the servers panel, shared with the slab's node line.
/// An id can be reused for a different endpoint after a subscription refresh.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LocalPings {
    route: u64,
    pings: HashMap<String, PanelPing>,
}

impl LocalPings {
    /// The panel's measurement for a server, if any.
    pub fn get(&self, id: &str) -> Option<LocalPing> {
        self.pings.get(id).map(|p| p.state)
    }

    /// Check at read time too: the two consumers subscribe independently.
    pub(crate) fn for_row(&self, row: &ServerRowView) -> Option<LocalPing> {
        self.pings
            .get(&row.id)
            .filter(|p| p.endpoint_tag == row.endpoint_tag)
            .map(|p| p.state)
    }

    /// Starts a measurement for an untagged row and returns its ticket.
    pub fn begin(&mut self, id: &str) -> u64 {
        self.begin_at(id, 0)
    }

    pub(super) fn begin_at(&mut self, id: &str, endpoint_tag: u64) -> u64 {
        let old = self.pings.get(id).copied();
        if old.is_some() {
            self.route += 1;
        }
        let previous = old
            .filter(|p| p.endpoint_tag == endpoint_tag)
            .and_then(|p| match p.state {
                LocalPing::Pinging => p.previous,
                LocalPing::Done(ms) => Some((p.epoch, ms)),
            });
        self.pings.insert(
            id.to_owned(),
            PanelPing {
                epoch: self.route,
                endpoint_tag,
                state: LocalPing::Pinging,
                previous,
            },
        );
        self.route
    }

    fn pending(&mut self, id: &str, epoch: u64) -> Option<&mut PanelPing> {
        self.pings
            .get_mut(id)
            .filter(|p| p.epoch == epoch && p.state == LocalPing::Pinging)
    }

    /// Stores the result only while the matching measurement is outstanding.
    pub fn finish(&mut self, id: &str, epoch: u64, ms: Option<u32>) {
        if let Some(p) = self.pending(id, epoch) {
            p.state = LocalPing::Done(ms);
            p.previous = None;
        }
    }

    pub(super) fn failed(&mut self, id: &str, epoch: u64) {
        let Some(p) = self.pending(id, epoch) else {
            return;
        };
        if let Some((previous_epoch, ms)) = p.previous.take() {
            p.epoch = previous_epoch;
            p.state = LocalPing::Done(ms);
        } else {
            self.pings.remove(id);
            self.route += 1;
        }
    }

    /// An older bulk operation only supersedes individual pings started before it.
    pub(super) fn begin_bulk(&mut self) -> u64 {
        let through = self.route;
        self.route += 1;
        through
    }

    pub(super) fn finish_bulk(&mut self, through: u64) {
        self.pings.retain(|_, p| {
            p.previous = p.previous.filter(|(epoch, _)| *epoch > through);
            p.epoch > through
        });
    }

    pub(super) fn sync_endpoints(&mut self, view: &ServersView) {
        if self.pings.is_empty() {
            return;
        }
        let tags: HashMap<_, _> = view
            .rows
            .iter()
            .map(|r| (r.id.as_str(), r.endpoint_tag))
            .collect();
        let count = self.pings.len();
        self.pings
            .retain(|id, p| tags.get(id.as_str()) == Some(&p.endpoint_tag));
        if self.pings.len() != count {
            self.route += 1;
        }
    }

    /// Forgets every measurement, including results still outstanding.
    pub fn clear(&mut self) {
        self.route += 1;
        self.pings.clear();
    }

    /// The route changed: forget everything and discard measurements still in flight.
    pub fn new_route(&mut self) {
        self.clear();
    }
}

/// One rendered row of the servers panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerLine {
    pub id: String,
    pub name: String,
    pub country: Option<String>,
    /// The active server (ink row).
    pub selected: bool,
    /// Offline and not selected (muted row).
    pub muted: bool,
    /// Lowest ping among servers that are not offline (orange chip).
    pub best: bool,
    /// A measurement from the panel is in flight (spinner, button disabled).
    pub pinging: bool,
    /// Ping to show, ms.
    pub ping: Option<u32>,
    /// What the ping cell measured (its hover text).
    pub ping_title: Msg,
    pub health: ServerHealth,
    /// What the last key check said: «работает», «не отвечает», «не проверялся».
    pub state: Msg,
    /// When that check ran: «9 мин назад»; `None` before the first check.
    pub age: Option<Msg>,
    /// What was checked and what answered (the status hover text).
    pub health_title: Msg,
}

/// «только что», «9 мин назад», «2 ч назад», «3 дн назад».
pub fn age(minutes: u64) -> Msg {
    match minutes {
        0 => Msg::new("ui.panels.server.age.now"),
        1..60 => Msg::new("ui.panels.server.age.minutes").arg("n", minutes),
        60..1440 => Msg::new("ui.panels.server.age.hours").arg("n", minutes / 60),
        _ => Msg::new("ui.panels.server.age.days").arg("n", minutes / 1440),
    }
}

/// The status word and its hover text from the last key check (a request through the server;
/// `rtt_ms` is how long its answer took).
pub fn health_texts(health: ServerHealth, rtt_ms: Option<u32>) -> (Msg, Msg) {
    match (health, rtt_ms) {
        (ServerHealth::Online, Some(ms)) => (
            Msg::new("ui.panels.server.state.up"),
            Msg::new("ui.panels.server.title.up").arg("ms", ms),
        ),
        (ServerHealth::Online, None) => (
            Msg::new("ui.panels.server.state.up"),
            Msg::new("ui.panels.server.title.upNoTime"),
        ),
        (ServerHealth::Offline, _) => (
            Msg::new("ui.panels.server.state.down"),
            Msg::new("ui.panels.server.title.down"),
        ),
        (ServerHealth::Unknown, _) => (
            Msg::new("ui.panels.server.state.unchecked"),
            Msg::new("ui.panels.server.title.unchecked"),
        ),
    }
}

/// What the ping cell shows was measured: a ping of the server's address (from the panel or
/// stored), the key check's latency when no ping exists, a ping without an answer, or nothing.
pub fn ping_title(local: Option<LocalPing>, ping: Option<u32>, check_ms: Option<u32>) -> Msg {
    let measured = |ms| Msg::new("ui.panels.server.ping.measured").arg("ms", ms);
    match (local, ping, check_ms) {
        (Some(LocalPing::Done(Some(ms))), ..) | (None, Some(ms), _) => measured(ms),
        (Some(LocalPing::Done(None)), ..) => Msg::new("ui.panels.server.ping.noAnswer"),
        (Some(LocalPing::Pinging), ..) => Msg::new("ui.panels.server.ping.running"),
        (None, None, Some(ms)) => Msg::new("ui.panels.server.ping.check").arg("ms", ms),
        (None, None, None) => Msg::new("ui.panels.server.ping.none"),
    }
}

impl ServerLine {
    /// The status line under the name: «работает · 9 мин назад», «не проверялся».
    pub fn status(&self, render: impl Fn(&Msg) -> String) -> String {
        match &self.age {
            Some(age) => format!("{}{DOT}{}", render(&self.state), render(age)),
            None => render(&self.state),
        }
    }

    /// The ping cell: «166 мс», or «—» without a figure.
    pub fn ping_text(&self, render: impl Fn(&Msg) -> String) -> String {
        self.ping.map_or_else(
            || DASH.to_owned(),
            |ms| render(&Msg::new("ui.panels.server.ping.ms").arg("ms", ms)),
        )
    }

    /// The ping cell's hover text, led by «Лучший пинг в списке.» on the best row.
    pub fn ping_hover(&self, render: impl Fn(&Msg) -> String) -> String {
        let what = render(&self.ping_title);
        if self.best {
            format!("{} {what}", render(&Msg::new("ui.panels.server.best")))
        } else {
            what
        }
    }
}

/// The servers panel's rows at `now`.
pub fn server_lines(view: &ServersView, local: &LocalPings, now: UnixMs) -> Vec<ServerLine> {
    let pings: Vec<Option<u32>> = view
        .rows
        .iter()
        .map(|r| ping_of(local.for_row(r), r.ping, r.health_latency))
        .collect();
    let best = best_index(
        pings
            .iter()
            .copied()
            .zip(view.rows.iter().map(|r| r.health)),
    );
    view.rows
        .iter()
        .zip(pings)
        .enumerate()
        .map(|(i, (row, ping))| {
            let selected = view.active_id.as_deref() == Some(row.id.as_str());
            let (state, health_title) = health_texts(row.health, row.health_latency);
            let checked =
                minutes_ago(row.checked_at, now).filter(|_| row.health != ServerHealth::Unknown);
            ServerLine {
                id: row.id.clone(),
                name: row.name.clone(),
                country: row.country.clone().filter(|c| !c.is_empty()),
                selected,
                muted: row.health == ServerHealth::Offline && !selected,
                best: best == Some(i),
                pinging: local.for_row(row) == Some(LocalPing::Pinging),
                ping,
                ping_title: ping_title(local.for_row(row), row.ping, row.health_latency),
                health: row.health,
                state,
                age: checked.map(age),
                health_title,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
